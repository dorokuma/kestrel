#!/usr/bin/env python3
"""Shared stdlib-only helpers for Kestrel scripts.

Single source of truth for:
- slot-name normalization and 28-char prefix disambiguation (keepalive.sh,
  scripts/snipe.sh, scripts/hot_swap.py historically duplicated these);
- credential-shaped secret redaction (bin/colab_mcp.py, scripts/tg_bot.py,
  examples/llama_server_hook.py, examples/llama_swap_hook.py);
- safe atomic text writes and deploy_script path-whitelist resolution
  (scripts/hot_swap.py, scripts/tg_bot.py, scripts/snipe.sh).

Also usable as a lightweight CLI from shell scripts:
  kestrel_common.py slot-stem <raw> [prefix]
  kestrel_common.py slot-id   <raw> [prefix]
  kestrel_common.py disambig  <raw_slot_prefix>
  kestrel_common.py redact    (reads text on stdin)
  kestrel_common.py account-proxy [--ka <dir>] [--account <acct>] [--token-file <path>]
"""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


# ---------------------------------------------------------------------------
# Slot-name normalization (byte-equivalent to the canonical hot_swap/snipe.sh
# implementations; keepalive.sh previously had a slightly looser prefix guard).
# ---------------------------------------------------------------------------


def normalize_full_slot_stem(raw: object, prefix: str = "s-") -> str:
    s = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9-]+", "-", str(raw or "").strip().lower())).strip("-")
    if not s:
        return ""
    if not ("a" <= s[0] <= "z"):
        p = re.sub(r"[^a-z0-9-]+", "-", str(prefix or "s-").strip().lower()).strip("-") or "s"
        if not ("a" <= p[0] <= "z"):
            p = f"s-{p}"
        s = f"{p}-{s}"
    return s


def normalize_slot_id(raw: object, prefix: str = "s-") -> str:
    return normalize_full_slot_stem(raw, prefix)[:32].rstrip("-")


def disambiguate_slot_prefix(raw_pf: str, pf_map: dict[str, str]) -> str:
    full = normalize_full_slot_stem(raw_pf) or "s-slot"
    cand = full[:28].rstrip("-") or "s-slot"
    if pf_map.get(cand) in (None, full):
        pf_map[cand] = full
        return cand
    stem = full[:23].rstrip("-") or "s"
    cand = f"{stem}-{hashlib.sha1(full.encode('utf-8')).hexdigest()[:4]}"
    idx = 2
    while cand in pf_map and pf_map[cand] != full:
        cand = f"{stem}-{hashlib.sha1(f'{full}:{idx}'.encode('utf-8')).hexdigest()[:4]}"
        idx += 1
    pf_map[cand] = full
    return cand


# ---------------------------------------------------------------------------
# Credential redaction (union of the historical per-script pattern sets;
# replacement tokens stay identical to tg_bot/colab_mcp so existing log
# assertions keep matching).
# ---------------------------------------------------------------------------

_REDACT_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"ya29\.[A-Za-z0-9._-]+"), "ya29.***"),
    (re.compile(r"1//[A-Za-z0-9_-]+"), "1//***"),
    (re.compile(r"hf_[A-Za-z0-9]{8,}"), "hf_***"),
    (re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "eyJ***"),
    (re.compile(r"bot[0-9]+:[A-Za-z0-9_-]+"), "bot***"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer ***"),
    # Authorization header: mask the credential body but keep the scheme word
    # visible (Basic/Digest/Token <secret> -> <scheme> ***); the bare fallback
    # covers Authorization: <secret> without a known scheme.
    # Optional quotes around the key/value cover JSON and dict shapes such as
    # {"Authorization": "Basic ..."} and {'Authorization': '...'}; the
    # (?<![A-Za-z0-9]) lookbehind keeps longer words from matching.
    (re.compile(r"(?i)(?<![A-Za-z0-9])(authorization[\"']?\s*[:=]\s*[\"']?(?:basic|digest|token)\s+)[^\s,\"'}<>&]+"), r"\1***"),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(authorization[\"']?\s*[:=]\s*[\"']?)"
            r"(?!(?:basic|digest|token|bearer)\b)(?!\*\*\*)[^\s,\"'}<>&]+"
        ),
        r"\1***",
    ),
    (re.compile(r"(https?://)([^/@\s:]+:[^/@\s]*)@"), r"\1***:***@"),
    (re.compile(r"(?i)([?&](?:token|access_token|api_key|key|sig|signature|auth)=)[^&\s'\"]+"), r"\1***"),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(token|secret|key|cookie|bearer|password)([=:\"'\s]+)[^\s,\"'}<>&]+",
            re.IGNORECASE,
        ),
        r"\1\2***",
    ),
)


def redact_secrets_text(text: object) -> str:
    """Mask credential-shaped secrets (OAuth tokens, refresh tokens, HF tokens,
    JWTs, bot tokens, Bearer headers, URL userinfo, and sensitive KV pairs)."""
    s = str(text or "")
    for pat, repl in _REDACT_RULES:
        s = pat.sub(repl, s)
    return s


# ---------------------------------------------------------------------------
# Per-account optional HTTP/HTTPS proxy validation & resolution (fail-closed)
# ---------------------------------------------------------------------------

_ACCT_PROXY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_IPV6_NETLOC_RE = re.compile(r"^\[([^\]]+)\]:([0-9]{1,5})$")
_HOST_NETLOC_RE = re.compile(r"^([^:\[\]/\s]+):([0-9]{1,5})$")


def _validate_proxy_host(host: str, *, is_bracketed_ipv6: bool) -> str:
    if is_bracketed_ipv6:
        if "%" in host:
            raise ValueError("account proxy IPv6 host must not include zone id")
        try:
            addr6 = ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError("invalid IPv6 address in account proxy") from exc
        if addr6.is_unspecified or (addr6.ipv4_mapped is not None and addr6.ipv4_mapped.is_unspecified):
            raise ValueError("account proxy host must not be an unspecified address")
        return f"[{host}]"
    labels = host.split(".")
    if all(lbl.isdigit() for lbl in labels if lbl):
        try:
            addr4 = ipaddress.IPv4Address(host)
        except ValueError as exc:
            raise ValueError("invalid IPv4 address in account proxy") from exc
        if addr4.is_unspecified:
            raise ValueError("account proxy host must not be an unspecified address")
        return host
    try:
        addr4 = ipaddress.IPv4Address(host)
        if addr4.is_unspecified:
            raise ValueError("account proxy host must not be an unspecified address")
        return host
    except ValueError:
        pass
    if len(host) > 253 or not labels or any(not _HOST_LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError("invalid hostname in account proxy")
    if len(labels) > 1 and labels[-1].isdigit():
        raise ValueError("invalid top-level label in account proxy hostname")
    return host


def validate_account_proxy(raw_proxy: object) -> str:
    """Validate optional per-account HTTP/HTTPS proxy URL (`http(s)://<host>:<port>`).

    Returns '' for None/blank; raises ValueError on any unsupported scheme (e.g.
    socks*), embedded userinfo credentials, missing/out-of-range port, path/query,
    or control/whitespace characters so callers fail closed instead of falling
    back to direct connections.
    """
    if raw_proxy is None:
        return ""
    if not isinstance(raw_proxy, str):
        raise ValueError("account proxy must be a string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_proxy):
        raise ValueError("account proxy must not contain control or newline characters")
    trimmed = raw_proxy.strip(" ")
    if not trimmed:
        return ""
    if any(ch.isspace() for ch in trimmed):
        raise ValueError("account proxy must not contain whitespace")
    if "@" in trimmed:
        raise ValueError("account proxy must not contain embedded userinfo credentials")
    if "?" in trimmed or "#" in trimmed:
        raise ValueError("account proxy must match http(s)://<host>:<port> without path, query, or fragment")
    if "://" not in trimmed:
        raise ValueError("account proxy must start with http:// or https://")
    parts = urllib.parse.urlsplit(trimmed)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported account proxy scheme {scheme!r}; expected http:// or https://")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("account proxy must not contain embedded userinfo credentials")
    if parts.path or parts.query or parts.fragment:
        raise ValueError("account proxy must match http(s)://<host>:<port> without path, query, or fragment")
    m6 = _IPV6_NETLOC_RE.match(parts.netloc)
    if m6:
        raw_host, port_s = m6.group(1), m6.group(2)
        is_v6 = True
    else:
        mh = _HOST_NETLOC_RE.match(parts.netloc)
        if not mh:
            raise ValueError("account proxy must include an explicit host and numeric port (1..65535)")
        raw_host, port_s = mh.group(1), mh.group(2)
        is_v6 = False
    port = int(port_s)
    if not (1 <= port <= 65535):
        raise ValueError("account proxy port out of range (1..65535)")
    host_out = _validate_proxy_host(raw_host, is_bracketed_ipv6=is_v6)
    return f"{scheme}://{host_out}:{port}"


def _normalize_acct_token_candidate(ka_dir: str, acct_id: str, raw_tf: object = "") -> str:
    s = str(raw_tf or "").strip()
    if not s:
        return os.path.abspath(os.path.join(ka_dir, "accounts", acct_id, ".config", "colab-cli", "token.json"))
    exp = os.path.expanduser(s)
    return os.path.abspath(exp) if os.path.isabs(exp) else os.path.abspath(os.path.join(ka_dir, exp))


def _infer_profiles_from_token_path(token_file: str) -> tuple[str, str, str]:
    tf_abs = os.path.abspath(os.path.expanduser(token_file.strip()))
    tf_path = pathlib.Path(tf_abs)
    parts = tf_path.parts
    for idx in range(len(parts) - 2, 0, -1):
        if parts[idx] == "accounts":
            ka_cand = pathlib.Path(*parts[:idx])
            acct_cand = parts[idx + 1] if idx + 1 < len(parts) - 1 else ""
            pf_cand = ka_cand / "profiles.json"
            if str(ka_cand) != os.sep and pf_cand.exists():
                return str(ka_cand), str(pf_cand), acct_cand
    stop_dirs = {
        pathlib.Path(os.sep),
        pathlib.Path("/tmp"),
        pathlib.Path("/var/tmp"),
        pathlib.Path(tempfile.gettempdir()).resolve(),
    }
    cur = tf_path.parent
    for _ in range(3):
        if cur in stop_dirs or cur.resolve() in stop_dirs:
            break
        pf_cand = cur / "profiles.json"
        if pf_cand.exists():
            return str(cur), str(pf_cand), ""
        if cur.parent == cur:
            break
        cur = cur.parent
    return "", "", ""


def _locate_profiles_for_proxy(
    ka_dir: str | None,
    token_file: str | None,
    profiles_path: str | None,
) -> tuple[str, str, str]:
    explicit_ka = (
        os.path.abspath(os.path.expanduser(str(ka_dir).strip()))
        if (ka_dir is not None and str(ka_dir).strip())
        else ""
    )
    raw_env_ka = (os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or "").strip()
    env_ka = os.path.abspath(os.path.expanduser(raw_env_ka)) if raw_env_ka else ""
    if profiles_path is not None and str(profiles_path).strip():
        cfg_p = os.path.abspath(os.path.expanduser(str(profiles_path).strip()))
        eff_ka = explicit_ka or env_ka or os.path.dirname(cfg_p)
        return eff_ka, cfg_p, ""
    env_pf = os.environ.get("KA_PROFILES_FILE", "").strip()
    if env_pf:
        cfg_p = os.path.abspath(os.path.expanduser(env_pf))
        eff_ka = explicit_ka or env_ka or os.path.dirname(cfg_p)
        return eff_ka, cfg_p, ""
    if explicit_ka:
        return explicit_ka, os.path.join(explicit_ka, "profiles.json"), ""
    inferred_acct = ""
    if token_file is not None and str(token_file).strip():
        inf_ka, inf_pf, inferred_acct = _infer_profiles_from_token_path(str(token_file))
        if inf_pf:
            return inf_ka, inf_pf, inferred_acct
    if env_ka:
        return env_ka, os.path.join(env_ka, "profiles.json"), inferred_acct
    return "", "", inferred_acct


def _load_accounts_map_strict(cfg_path: str) -> dict[str, object]:
    try:
        raw_text = pathlib.Path(cfg_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read profiles.json at {cfg_path}: {exc}") from exc
    try:
        parsed = json.loads(raw_text)
    except ValueError as exc:
        raise ValueError(f"corrupted JSON in {cfg_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"profiles.json root at {cfg_path} must be a JSON object")
    accts = parsed.get("accounts")
    if accts is None:
        return {}
    if not isinstance(accts, dict):
        raise ValueError(f"profiles.json 'accounts' at {cfg_path} must be a JSON object")
    return accts


def _extract_account_from_token_path(token_file: str) -> str:
    tf_abs = os.path.abspath(os.path.expanduser(token_file.strip()))
    parts = pathlib.Path(tf_abs).parts
    for idx in range(len(parts) - 2, 0, -1):
        if parts[idx] == "accounts" and idx + 1 < len(parts) - 1:
            return parts[idx + 1]
    return ""


def _pick_unambiguous_matched_proxy(tf_abs: str, matched: list[tuple[str, str]]) -> str:
    unique_proxies = {px for _, px in matched}
    if len(unique_proxies) > 1:
        names = ", ".join(aid for aid, _ in matched)
        raise ValueError(
            f"ambiguous token_file {tf_abs} shared by accounts ({names}) with conflicting proxy settings"
        )
    return matched[0][1]


def _resolve_account_proxy_with_match(
    ka_dir: str | None = None,
    account: str | None = None,
    token_file: str | None = None,
    profiles_path: str | None = None,
) -> tuple[bool, str]:
    acct_clean = str(account or "").strip()
    if acct_clean and (".." in acct_clean or not _ACCT_PROXY_ID_RE.match(acct_clean)):
        raise ValueError(f"invalid account id: {acct_clean!r}")
    eff_ka, cfg_p, inferred_acct = _locate_profiles_for_proxy(ka_dir, token_file, profiles_path)
    if not cfg_p or not os.path.exists(cfg_p):
        return False, ""
    accts = _load_accounts_map_strict(cfg_p)
    if acct_clean and acct_clean in accts:
        entry = accts[acct_clean]
        if not isinstance(entry, dict):
            raise ValueError(f"invalid account entry for {acct_clean!r} in {cfg_p}")
        return True, validate_account_proxy(entry.get("proxy"))
    if token_file is not None and str(token_file).strip():
        tf_str = str(token_file).strip()
        tf_abs = os.path.abspath(os.path.expanduser(tf_str))
        tf_real = os.path.realpath(tf_abs)
        path_acct = _extract_account_from_token_path(tf_str)
        base_ka = eff_ka or os.path.dirname(cfg_p)
        cfg_dir = os.path.dirname(cfg_p)
        alt_base_ka = cfg_dir if (cfg_dir and os.path.abspath(cfg_dir) != os.path.abspath(base_ka)) else ""
        primary_matched: list[tuple[str, str]] = []
        alt_matched: list[tuple[str, str]] = []
        for aid_raw, entry in accts.items():
            aid = str(aid_raw or "").strip()
            if not aid:
                continue
            if not isinstance(entry, dict):
                if aid == inferred_acct or aid == path_acct or not aid.startswith("_"):
                    raise ValueError(f"invalid account entry for {aid!r} in {cfg_p}")
                continue
            cand_abs = _normalize_acct_token_candidate(base_ka, aid, entry.get("token_file"))
            if cand_abs == tf_abs or os.path.realpath(cand_abs) == tf_real:
                primary_matched.append((aid, validate_account_proxy(entry.get("proxy"))))
            elif alt_base_ka:
                cand_alt = _normalize_acct_token_candidate(alt_base_ka, aid, entry.get("token_file"))
                if cand_alt == tf_abs or os.path.realpath(cand_alt) == tf_real:
                    alt_matched.append((aid, validate_account_proxy(entry.get("proxy"))))
        if primary_matched:
            return True, _pick_unambiguous_matched_proxy(tf_abs, primary_matched)
        if alt_matched:
            return True, _pick_unambiguous_matched_proxy(tf_abs, alt_matched)
        if inferred_acct and inferred_acct in accts:
            entry = accts[inferred_acct]
            if not isinstance(entry, dict):
                raise ValueError(f"invalid account entry for {inferred_acct!r} in {cfg_p}")
            return True, validate_account_proxy(entry.get("proxy"))
    return False, ""


def resolve_account_proxy(
    ka_dir: str | None = None,
    account: str | None = None,
    token_file: str | None = None,
    profiles_path: str | None = None,
) -> str:
    """Resolve and validate `profiles.json['accounts'][acct]['proxy']` fail-closed.

    Raises ValueError if `profiles.json` exists and is unreadable/corrupted or if
    the matched account's `proxy` field is invalid. Returns '' when unconfigured.
    """
    _matched, resolved = _resolve_account_proxy_with_match(
        ka_dir=ka_dir,
        account=account,
        token_file=token_file,
        profiles_path=profiles_path,
    )
    return resolved


def resolve_effective_account_proxy(
    proxy: object = None,
    *,
    ka_dir: str | None = None,
    account: str | None = None,
    token_file: str | None = None,
    profiles_path: str | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Resolve explicit `proxy` -> `KESTREL_ACCOUNT_PROXY` -> `profiles.json` lookup."""
    if proxy is not None:
        return validate_account_proxy(proxy)
    eff_env = os.environ if env is None else env
    raw_env_px = eff_env.get("KESTREL_ACCOUNT_PROXY")
    if isinstance(raw_env_px, str) and (
        raw_env_px.strip(" ") != "" or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_env_px)
    ):
        return validate_account_proxy(raw_env_px)
    return resolve_account_proxy(
        ka_dir=ka_dir,
        account=account,
        token_file=token_file,
        profiles_path=profiles_path,
    )


# ---------------------------------------------------------------------------
# Safe atomic write + deploy_script whitelist
# ---------------------------------------------------------------------------


def atomic_write_text(path: str, text: str, mode: int = 0o600) -> None:
    """Write text atomically (tmp + fsync + os.replace) with 0600 default."""
    abs_p = os.path.abspath(path)
    parent = os.path.dirname(abs_p)
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(abs_p)}.", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            fd = -1  # fdopen took ownership; never double-close in except
            wf.write(text)
            wf.flush()
            os.fsync(wf.fileno())
        os.replace(tmp, abs_p)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _allowed_roots(ka_dir: str, repo_root: str | None) -> tuple[str, ...]:
    roots = [os.path.realpath(ka_dir)]
    rr = os.path.realpath(repo_root or ka_dir)
    if rr not in roots:
        roots.append(rr)
    return tuple(r for r in roots if r)


def _within_allowed_roots(real_cand: str, roots: tuple[str, ...]) -> bool:
    return any(real_cand == r or real_cand.startswith(r.rstrip(os.sep) + os.sep) for r in roots if r)


def within_allowed_roots(real_cand: str, ka_dir: str, repo_root: str | None = None) -> bool:
    """True when real_cand equals or sits inside realpath(ka_dir)/realpath(repo_root)."""
    return _within_allowed_roots(real_cand, _allowed_roots(ka_dir, repo_root))


def _deploy_script_candidates(raw_script: str, ka_dir: str, repo_root: str | None) -> list[str]:
    s = str(raw_script or "").strip()
    if not s or any(c in s for c in "\n\r\0"):
        return []
    if os.path.isabs(s):
        return [s]
    return [os.path.join(ka_dir, s), os.path.join(repo_root or ka_dir, s)]


def resolve_allowed_deploy_script(raw_script: str, ka_dir: str, repo_root: str | None = None) -> str:
    """Return the realpath of deploy_script when it exists inside
    realpath(ka_dir) or realpath(repo_root); otherwise '' (hot_swap semantics)."""
    roots = _allowed_roots(ka_dir, repo_root)
    for cand in _deploy_script_candidates(str(raw_script or ""), ka_dir, repo_root):
        real_cand = os.path.realpath(cand)
        if os.path.isfile(real_cand) and _within_allowed_roots(real_cand, roots):
            return real_cand
    return ""


def deploy_script_path_allowed(raw_script: str, ka_dir: str, repo_root: str | None = None) -> bool:
    """Lenient whitelist check (tg_bot semantics): every candidate must stay
    inside the allowed roots, and existing candidates must be regular files.
    Not-yet-existing paths stay allowed here (strictly blocked at launch)."""
    s = str(raw_script or "").strip()
    if not s or any(c in s for c in "\n\r\0"):
        return False
    roots = _allowed_roots(ka_dir, repo_root)
    for cand in _deploy_script_candidates(s, ka_dir, repo_root):
        real_cand = os.path.realpath(cand)
        if not _within_allowed_roots(real_cand, roots):
            return False
        if os.path.exists(real_cand) and not os.path.isfile(real_cand):
            return False
    return True


# ---------------------------------------------------------------------------
# Slot host-port ownership (dual-mode extra_local_ports)
#
# Single source of truth for the ports a slot actually owns: the primary
# local_port plus any extra_local_ports the profile declares. keepalive.sh,
# scripts/tg_bot.py, scripts/hot_swap.py and scripts/snipe.sh all share these
# so a sibling's secondary tunnel is never allocated twice nor SIGTERMed.
# ---------------------------------------------------------------------------


def _coerce_host_port(raw: object) -> int:
    try:
        port = int(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0
    return port if 1 <= port <= 65535 else 0


def normalize_port_list(raw: object) -> list[int]:
    """Valid 1..65535 host ports from a list/tuple/set, de-duplicated in order."""
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return []
    out: list[int] = []
    for item in raw:
        port = _coerce_host_port(item)
        if port and port not in out:
            out.append(port)
    return out


def profile_extra_local_ports(profile: object) -> list[int]:
    """Union of a profile's extra_local_ports (root, llama_server, krea2, snapshot blocks)."""
    if not isinstance(profile, dict):
        return []
    blocks = [profile]
    for sub_key in ("llama_server", "krea2", "profile_snapshot"):
        sub = profile.get(sub_key)
        if isinstance(sub, dict):
            blocks.append(sub)
            for nested_key in ("llama_server", "krea2"):
                nested = sub.get(nested_key)
                if isinstance(nested, dict):
                    blocks.append(nested)
    out: list[int] = []
    for blk in blocks:
        for port in normalize_port_list(blk.get("extra_local_ports")):
            if port not in out:
                out.append(port)
    return out


def slot_port_set(local_port: object = 0, extra_local_ports: object = None) -> set[int]:
    """Every host port a slot owns: {local_port} | set(extra_local_ports), > 0."""
    ports: set[int] = set()
    primary = _coerce_host_port(local_port)
    if primary:
        ports.add(primary)
    ports.update(normalize_port_list(extra_local_ports))
    return ports


def task_extra_local_ports(task: object, ka_dir: str = "", profiles: object = None) -> list[int]:
    """A task's extra_local_ports, falling back to its profile for v0.4.2 tasks.

    M3: a task written before `extra_local_ports` existed carries no such key
    while the slot's dual-mode secondary tunnels are still listening. Resolve in
    three steps: the task's own `extra_local_ports` (authoritative even when empty),
    then its `profile_snapshot`, then `profiles[profile_id]` — from the caller's
    `profiles` dict, or read safely from `<ka_dir>/profiles.json` when only
    `ka_dir` is given. Every caller (stale-deploy health probe, hot-swap port
    claiming, tg_bot) shares this so a legacy dual-mode slot is never
    misjudged as ready, nor its secondary tunnel stolen or SIGTERMed.
    """
    if not isinstance(task, dict):
        return []
    raw_ports = task.get("extra_local_ports")
    if isinstance(raw_ports, (list, tuple)):
        return normalize_port_list(raw_ports)
    if "extra_local_ports" in task and raw_ports is not None:
        return []  # Malformed explicit values are not legacy missing-key tasks.
    ports = profile_extra_local_ports(task.get("profile_snapshot"))
    if ports:
        return ports
    pid = str(task.get("profile_id") or "").strip()
    if not pid:
        return []
    profs: object = profiles
    if not isinstance(profs, dict) and str(ka_dir or "").strip():
        cfg = _read_json_dict(os.path.join(os.path.abspath(ka_dir), "profiles.json"))
        profs = cfg.get("profiles")
    if not isinstance(profs, dict):
        return []
    return profile_extra_local_ports(profs.get(pid))


# ---------------------------------------------------------------------------
# Stale sniping/deploying task state self-heal (KESTREL_STATE_STALE_SEC)
#
# A sniper killed by OOM/SIGKILL can leave status=sniping|deploying behind
# forever: keepalive.sh then skips idle shutdown, the panel shows "deploying"
# permanently and hot_swap.py refuses every /switch. A task is only stale when
# it aged past the threshold AND no sniper process/unit and no hot-swap owns
# the slot, so live work is never misclassified.
# ---------------------------------------------------------------------------

STATE_STALE_DEFAULT_SEC = 1800
STATE_ACTIVE_STATUSES = ("sniping", "deploying")
SNIPER_UNIT_BUSY_STATES = ("active", "activating", "reloading", "deactivating")
TASKS_LOCK_FILENAME = "tasks.lock"
SAFE_SLOT_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def parse_state_stale_sec(raw: object = None) -> int:
    """KESTREL_STATE_STALE_SEC: 1800s default, 0 disables, invalid -> 1800."""
    if raw is None:
        raw = os.environ.get("KESTREL_STATE_STALE_SEC", "")
    s = str(raw or "").strip()
    if not s:
        return STATE_STALE_DEFAULT_SEC
    try:
        val = int(float(s))
    except (TypeError, ValueError):
        return STATE_STALE_DEFAULT_SEC
    return val if val >= 0 else STATE_STALE_DEFAULT_SEC


def parse_nonneg_env_int(name: str, default: int) -> int:
    """Non-negative integer env var; blank/invalid/negative falls back to default."""
    s = str(os.environ.get(name, "") or "").strip()
    if not s:
        return default
    try:
        val = int(float(s))
    except (TypeError, ValueError):
        return default
    return val if val >= 0 else default


def _read_json_dict(path: str) -> dict:
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _task_json_path(ka_dir: str, slot: str) -> str:
    return os.path.join(os.path.abspath(ka_dir), "state", "tasks", f"{slot}.json")


def _read_bound_runtime(ka_dir: str, slot: str) -> str:
    try:
        return pathlib.Path(os.path.abspath(ka_dir), "bound", slot).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _with_tasks_lock(ka_dir: str, fn):
    lock_p = os.path.join(os.path.abspath(ka_dir), "state", TASKS_LOCK_FILENAME)
    os.makedirs(os.path.dirname(lock_p), exist_ok=True)
    with open(lock_p, "a+", encoding="utf-8") as lf:
        try:
            os.chmod(lock_p, 0o600)
        except OSError:
            pass
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            return fn()
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def _proc_stat_state(pid: int) -> str:
    try:
        stat = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""
    rp = stat.rfind(")")
    return stat[rp + 2:].split()[0] if rp >= 0 else ""


def _proc_cmdline(pid: int) -> str:
    try:
        raw = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return ""
    return raw.replace(b"\0", b" ").decode("utf-8", "replace").strip()


def pid_alive(pid: int) -> bool:
    """True when pid exists and is not a zombie/X state."""
    if not isinstance(pid, int) or pid <= 1:
        return False
    if _proc_stat_state(pid) in ("Z", "X"):
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _read_pid_file(path: str) -> int:
    try:
        raw = pathlib.Path(path).read_text(encoding="utf-8").strip()
        return int(raw.split()[0]) if raw else 0
    except (OSError, ValueError, IndexError):
        return 0


def sniper_unit_prefix() -> str:
    return os.environ.get("KESTREL_SNIPER_UNIT_PREFIX", "kestrel-sniper@").strip() or "kestrel-sniper@"


def resolve_systemd_scope() -> str:
    """Effective systemd scope: 'user', 'system' or 'auto' (unknown).

    `KESTREL_RESOLVED_SYSTEMD_SCOPE` (exported by scripts/snipe.sh and
    keepalive.sh) wins, then `KESTREL_SYSTEMD_SCOPE` ('user' | 'system' |
    'auto'). Anything else stays 'auto' so callers probe both scopes instead of
    silently assuming the system bus and reporting every unit as inactive.
    """
    for key in ("KESTREL_RESOLVED_SYSTEMD_SCOPE", "KESTREL_SYSTEMD_SCOPE"):
        raw = str(os.environ.get(key, "") or "").strip().lower()
        if raw in ("user", "system"):
            return raw
    return "auto"


def systemd_scope_candidates() -> tuple[str, ...]:
    """Scopes to probe: the resolved one, or both when unresolved/auto."""
    scope = resolve_systemd_scope()
    if scope in ("user", "system"):
        return (scope,)
    return ("system", "user")


def _systemd_user_env() -> dict[str, str] | None:
    """Env for `systemctl --user`, filling XDG_RUNTIME_DIR / DBUS when known."""
    env = os.environ.copy()
    xdg_rt = str(env.get("XDG_RUNTIME_DIR", "") or "").strip()
    if not xdg_rt:
        try:
            uid = os.geteuid()
        except OSError:
            return env
        cand = f"/run/user/{uid}"
        if os.path.isdir(cand):
            env["XDG_RUNTIME_DIR"] = cand
            xdg_rt = cand
    if xdg_rt and not str(env.get("DBUS_SESSION_BUS_ADDRESS", "") or "").strip():
        bus = os.path.join(xdg_rt, "bus")
        if os.path.exists(bus):
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
    return env


def _systemd_unit_busy_in_scope(unit: str, scope: str) -> bool:
    cmd = ["systemctl"]
    if scope == "user":
        cmd.append("--user")
    cmd += ["--no-ask-password", "is-active", unit]
    env = _systemd_user_env() if scope == "user" else None
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False, env=env)
    except (OSError, subprocess.SubprocessError):
        return False
    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    return bool(lines) and lines[0] in SNIPER_UNIT_BUSY_STATES


def systemd_unit_busy(unit: str) -> bool:
    """True when systemd reports the unit busy in the resolved (or either) scope."""
    if not unit:
        return False
    return any(_systemd_unit_busy_in_scope(unit, scope) for scope in systemd_scope_candidates())


def slot_sniper_alive(ka_dir: str, slot: str) -> bool:
    """True when the slot's sniper pid is alive or its systemd unit is busy."""
    pid = _read_pid_file(os.path.join(os.path.abspath(ka_dir), "state", slot, "sniper.pid"))
    if pid and pid_alive(pid):
        return True
    return systemd_unit_busy(f"{sniper_unit_prefix()}{slot}.service")


def slot_swap_active(ka_dir: str, slot: str) -> bool:
    """True when a hot-swap owns the slot (live switch.pid or busy switch.lock)."""
    st_dir = os.path.join(os.path.abspath(ka_dir), "state", slot)
    pid = _read_pid_file(os.path.join(st_dir, "switch.pid"))
    if pid and pid_alive(pid):
        cmd = _proc_cmdline(pid)
        if not cmd or "hot_swap.py" in cmd:
            return True
    lock_p = os.path.join(st_dir, "switch.lock")
    if not os.path.isfile(lock_p):
        return False
    try:
        fd = os.open(lock_p, os.O_RDONLY)
    except OSError:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def task_state_age_sec(task: dict, task_path: str = "", now: float | None = None) -> float | None:
    """Age of a task's state: updated_at, else created_at, else the file mtime."""
    t_now = time.time() if now is None else float(now)
    ts = 0.0
    for key in ("updated_at", "created_at"):
        try:
            cand = float(task.get(key) or 0.0)
        except (TypeError, ValueError):
            cand = 0.0
        if cand > 0.0:
            ts = cand
            break
    if ts <= 0.0 and task_path:
        try:
            ts = os.path.getmtime(task_path)
        except OSError:
            ts = 0.0
    if ts <= 0.0:
        return None
    return max(0.0, t_now - ts)


STALE_DEPLOY_HEALTH_TIMEOUT_SEC = 1.5


def _normalize_health_path(raw: object) -> str:
    p = str(raw or "").strip()
    if not p or any(c in p for c in "\n\r\0"):
        return ""
    return p if p.startswith("/") else "/" + p


def _profile_health_path(prof: object) -> str:
    """Host path precedence; swap overrides require llama_swap_hook.py.

    Host probes never synthesize hot_swap's /upstream/<model>/health fallback.
    """
    if not isinstance(prof, dict):
        return ""
    explicit = _normalize_health_path(prof.get("health_path"))
    if explicit:
        return explicit
    ls = prof.get("llama_server")
    if isinstance(ls, dict):
        ls_hp = _normalize_health_path(ls.get("health_path")) or _normalize_health_path(
            ls.get("check_endpoint")
        )
        if ls_hp:
            return ls_hp
    k2 = prof.get("krea2")
    if isinstance(k2, dict):
        k2_hp = _normalize_health_path(k2.get("health_path")) or _normalize_health_path(
            k2.get("check_endpoint")
        )
        if k2_hp:
            return k2_hp
    sw = prof.get("llama_swap")
    if isinstance(sw, dict) and os.path.basename(str(prof.get("deploy_script") or "").strip()) == "llama_swap_hook.py":
        sw_hp = _normalize_health_path(sw.get("health_path"))
        if sw_hp:
            return sw_hp
    return ""


def _task_health_path(ka_dir: str, task: dict) -> str:
    """Health probe path for a task: task field, then its profile, else /health."""
    hp = _normalize_health_path(task.get("health_path"))
    if hp:
        return hp
    prof = None
    pid = str(task.get("profile_id") or "").strip()
    if pid:
        cfg = _read_json_dict(os.path.join(os.path.abspath(ka_dir), "profiles.json"))
        profs = cfg.get("profiles") if isinstance(cfg.get("profiles"), dict) else {}
        prof = profs.get(pid)
    if not isinstance(prof, dict):
        snap = task.get("profile_snapshot")
        prof = snap if isinstance(snap, dict) else None
    return _profile_health_path(prof) or "/health"


def _http_probe_ready(port: int, path: str, timeout: float) -> bool:
    """Strict HTTP readiness probe, aligned with hot_swap._probe_local_health_once.

    Requires HTTP 200 and, when the body parses as a JSON object carrying a
    `loaded` key, requires `loaded is True` — `200 {"loaded": false}` means the
    tunnel/model is still loading and must never count as ready.
    """
    if not (1 <= int(port) <= 65535):
        return False
    url = f"http://127.0.0.1:{int(port)}{path}"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 - loopback only
            if int(getattr(resp, "status", 0) or 0) != 200:
                return False
            body = resp.read(4096)
    except urllib.error.HTTPError as exc:
        exc.close()
        return False
    except Exception:
        return False
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return True
    try:
        parsed = json.loads(text)
    except ValueError:
        return True
    if isinstance(parsed, dict) and str(parsed.get("load_error") or "").strip():
        return False
    if isinstance(parsed, dict) and "loaded" in parsed:
        return parsed["loaded"] is True
    return True


def _stale_deploy_locally_healthy(ka_dir: str, task: dict) -> bool:
    """True when every port of a stale task is already HTTP-ready.

    The primary port and every extra port — the task's own `extra_local_ports`,
    or for a v0.4.2 legacy dual-mode task its profile's (M3, via
    `task_extra_local_ports`) — use the same strict readiness probe: a 503, a
    non-200 or `{"loaded": false}` on any secondary tunnel means the deploy is
    still in progress, so the task must not advance to `online`.
    """
    if str(task.get("deploy_mode") or "").strip().lower() == "keepalive_only":
        return False
    port = _coerce_host_port(task.get("local_port"))
    if port <= 0:
        return False
    extras = task_extra_local_ports(task, ka_dir=ka_dir)
    if port in extras:
        return False
    path = _task_health_path(ka_dir, task)
    ports = [port] + extras
    return all(_http_probe_ready(p, path, STALE_DEPLOY_HEALTH_TIMEOUT_SEC) for p in ports)


def evaluate_stale_slot_task(
    ka_dir: str,
    slot: str,
    now: float | None = None,
    stale_sec: int | None = None,
) -> dict:
    """Classify a slot's sniping/deploying task as busy, stale or none.

    kind=none  -> no task, or status outside sniping/deploying
    kind=busy  -> still live (young, disabled, or sniper/swap owns the slot)
    kind=stale -> aged out with nothing alive; new_status is the status to
                  advance to (online / deploy_failed / stopped), or "" when
                  the slot is wanted-but-unbound and nothing should be rewritten.
    """
    t_path = _task_json_path(ka_dir, slot)
    task = _read_json_dict(t_path)
    status = str(task.get("status") or "")
    res: dict = {
        "kind": "none",
        "status": status,
        "new_status": "",
        "age_sec": 0.0,
        "stale_sec": parse_state_stale_sec() if stale_sec is None else int(stale_sec),
    }
    if not task or status not in STATE_ACTIVE_STATUSES:
        return res
    age = task_state_age_sec(task, t_path, now)
    if age is not None:
        res["age_sec"] = age
    if res["stale_sec"] <= 0 or age is None or age <= res["stale_sec"]:
        res["kind"] = "busy"
        return res
    if slot_sniper_alive(ka_dir, slot) or slot_swap_active(ka_dir, slot):
        res["kind"] = "busy"
        return res
    res["kind"] = "stale"
    if _read_bound_runtime(ka_dir, slot):
        res["new_status"] = "deploy_failed"
        # S1: a stale `deploying` slot whose local service already answers 200 is
        # a successful deploy whose sniper died before writing the state back.
        # Oracle-R3: the same holds for a stale `sniping` slot — a sniper killed
        # right after writing bound/<slot> but before advancing the task to
        # `deploying` still left a fully ready local service behind.
        if _stale_deploy_locally_healthy(ka_dir, task):
            res["new_status"] = "online"
    elif not os.path.isfile(os.path.join(os.path.abspath(ka_dir), "want", slot)):
        res["new_status"] = "stopped"
    return res


def advance_stale_slot_task(
    ka_dir: str,
    slot: str,
    now: float | None = None,
    stale_sec: int | None = None,
) -> dict:
    """Atomically advance a stale sniping/deploying task under state/tasks.lock.

    The evaluation (systemctl + HTTP /health probes, up to seconds) runs
    *outside* `state/tasks.lock`; the lock is taken only when the task really is
    stale, and inside it the task file is re-checked (`status` + `updated_at`)
    so a concurrent refresh by a live sniper/hot-swap is never clobbered.
    """
    t_path = _task_json_path(ka_dir, slot)
    before = _read_json_dict(t_path)
    res = evaluate_stale_slot_task(ka_dir, slot, now, stale_sec)
    if res["kind"] != "stale" or not res["new_status"]:
        return res
    before_status = str(before.get("status") or "")
    before_updated = before.get("updated_at")

    def _step() -> dict:
        task = _read_json_dict(t_path)
        if not task:
            return res
        if str(task.get("status") or "") != before_status or task.get("updated_at") != before_updated:
            # A concurrent writer refreshed the task between the unlocked probe
            # and the lock: it is live again, so leave it untouched.
            res["kind"] = "busy"
            res["new_status"] = ""
            return res
        task["status"] = res["new_status"]
        if res["new_status"] == "online":
            task["last_error"] = ""
        else:
            task["last_error"] = (
                "stale_deploy_timeout" if res["new_status"] == "deploy_failed" else "stale_snipe_timeout"
            )
        task["updated_at"] = time.time() if now is None else float(now)
        atomic_write_text(t_path, json.dumps(task, ensure_ascii=False, indent=2) + "\n", mode=0o600)
        return res

    return _with_tasks_lock(ka_dir, _step)


# ---------------------------------------------------------------------------
# Resident orphan reconciler (keepalive.sh periodic pass)
#
# A crash-leftover create-inflight cannot be told apart from a Colab instance the
# user opened by hand after the crash: `list_runtimes` carries neither createTime
# nor requestId. So the default mode never deletes anything in the cloud — it
# only drops the stale local marker (and the leftover `sniping` task) and lets
# the unmanaged-runtime alert tell the operator. Auto-reaping is opt-in through
# KESTREL_RECONCILE_AUTO_REAP=1 and stays behind six gates:
#   1) the record carries an explicit `pre=` token (legacy 5-field records never
#      auto-reap);
#   2) the record carries an exact `rt=<runtimes/...>` credential written right
#      after create_runtime returned — without it (crash before the RPC
#      answered, or an old record) nothing is deleted, because a same-spec
#      Colab the user opened by hand afterwards would be the only candidate;
#   3) no sibling slot of the same account is starting (fresh inflight, live
#      sniper or active hot-swap) — otherwise the whole account defers;
#   4) only the runtime whose name equals `rt=` is a candidate, so a second
#      same-spec instance (a user's hand-started Colab) is never touched;
#   5) the protection set and the sibling gate are re-read from disk right
#      before every delete;
#   6) the marker is consumed (CAS: re-read and compared with the scanned
#      snapshot) only when every delete succeeded (or there was no orphan at
#      all); a failed delete keeps it for the next pass.
#
# Unmanaged billable runtimes are never blind-deleted: they are written to
# state/orphans/<acct>.json and alerted once per instance-set per time window.
# ---------------------------------------------------------------------------

RECONCILE_INFLIGHT_AGE_DEFAULT_SEC = 240
RECONCILE_ORPHAN_ALERT_WINDOW_DEFAULT_SEC = 3600
RECONCILE_SIBLING_FRESH_SEC = 210


def reconcile_auto_reap_enabled(raw: object = None) -> bool:
    """KESTREL_RECONCILE_AUTO_REAP: only an explicit `1` turns cloud reaping on."""
    if raw is None:
        raw = os.environ.get("KESTREL_RECONCILE_AUTO_REAP", "")
    return str(raw or "").strip().lower() == "1"


def parse_inflight_record(raw: object) -> dict:
    """Parse state/<slot>/create-inflight.

    Current format: <ts> <acct> <req_id> <variant> <gpu> pre=<rt1,rt2>|- [rt=<runtimes/...>]
    `pre=` lists the runtimes that already existed before the create round;
    `rt=` is the exact runtime created by that round (appended right after
    create_runtime returned). Legacy 5-field records (no pre= token) stay
    supported; `has_pre` tells them apart so the auto-reaper can refuse to guess.
    """
    rec: dict = {
        "ts": 0.0,
        "account": "",
        "req_id": "",
        "variant": "",
        "gpu": "",
        "pre": set(),
        "has_pre": False,
        "rt": "",
    }
    parts = str(raw or "").split()
    if parts:
        try:
            rec["ts"] = float(parts[0])
        except (TypeError, ValueError):
            rec["ts"] = 0.0
    for idx, key in enumerate(("account", "req_id", "variant", "gpu"), start=1):
        if len(parts) > idx:
            rec[key] = parts[idx]
    for tok in parts[5:]:
        if tok.startswith("pre="):
            rec["has_pre"] = True
            val = tok[4:].strip()
            rec["pre"] = {x for x in val.split(",") if x} if val and val != "-" else set()
        elif tok.startswith("rt="):
            rec["rt"] = tok[3:].strip()
    return rec


def runtime_spec_matches_target(rt: dict, target_variant: str, target_gpu: str) -> bool:
    """True unless the runtime's runtimeSpec clearly contradicts the target.

    Entries without any runtimeSpec stay compatible so legacy/unknown listings
    keep the historical delete behavior.
    """
    var = str(rt.get("variant") or "").strip()
    acc = str(rt.get("accelerator") or "").strip()
    if not var and not acc:
        return True
    t_var = str(target_variant or "").strip()
    t_gpu = str(target_gpu or "").strip()
    if t_var == "VARIANT_CPU":
        cpu_accs = ("", "NONE", "ACCELERATOR_NONE") if t_gpu in ("NONE", "ACCELERATOR_NONE", "") else ("", t_gpu)
        if var and var != "VARIANT_CPU":
            return False
        return (not acc) or acc in cpu_accs
    if t_var and var and var != t_var:
        return False
    if t_gpu and acc:
        if t_gpu in ("NONE", "ACCELERATOR_NONE"):
            return acc in ("NONE", "ACCELERATOR_NONE")
        return acc == t_gpu
    return True


def _list_inflight_slots(ka_dir: str, now: float) -> list[dict]:
    st_dir = os.path.join(os.path.abspath(ka_dir), "state")
    out: list[dict] = []
    if not os.path.isdir(st_dir):
        return out
    for fn in sorted(os.listdir(st_dir)):
        if not SAFE_SLOT_RE.match(fn):
            continue
        path = os.path.join(st_dir, fn, "create-inflight")
        if not os.path.isfile(path):
            continue
        try:
            raw = pathlib.Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            continue
        rec = parse_inflight_record(raw)
        ts = float(rec.get("ts") or 0.0)
        if ts <= 0.0:
            try:
                ts = os.path.getmtime(path)
            except OSError:
                ts = now
        out.append({"slot": fn, "path": path, "rec": rec, "raw": raw, "age": max(0.0, now - ts)})
    return out


def _active_task_runtime_names(ka_dir: str) -> set[str]:
    names: set[str] = set()
    t_dir = os.path.join(os.path.abspath(ka_dir), "state", "tasks")
    if not os.path.isdir(t_dir):
        return names
    for fn in os.listdir(t_dir):
        if not fn.endswith(".json") or fn.startswith("."):
            continue
        td = _read_json_dict(os.path.join(t_dir, fn))
        if str(td.get("status") or "") in ("online", "deploying", "sniping", "deploy_failed"):
            rt = str(td.get("runtime_name") or "").strip()
            if rt:
                names.add(rt)
    return names


def _managed_runtime_names(ka_dir: str, inflight: list[dict]) -> set[str]:
    managed: set[str] = set()
    b_dir = os.path.join(os.path.abspath(ka_dir), "bound")
    if os.path.isdir(b_dir):
        for fn in os.listdir(b_dir):
            if fn.startswith("."):
                continue
            try:
                val = pathlib.Path(b_dir, fn).read_text(encoding="utf-8").strip()
            except OSError:
                continue
            if val:
                managed.add(val)
    managed |= _active_task_runtime_names(ka_dir)
    for item in inflight:
        managed |= set(item["rec"].get("pre") or ())
    return managed


def _mark_slot_task_stopped(ka_dir: str, slot: str, now: float | None = None) -> None:
    """Mark a leftover `sniping` task stopped under state/tasks.lock (CAS).

    Reviewer-R3: `slot_sniper_alive` may spawn `systemctl` (up to seconds), so it
    runs *before* the lock is taken; inside the lock only the fast pid-file
    re-check plus the `status` / `updated_at` CAS remain.
    """
    if slot_sniper_alive(ka_dir, slot):
        return
    sniper_pid_p = os.path.join(os.path.abspath(ka_dir), "state", slot, "sniper.pid")

    def _step() -> None:
        t_path = _task_json_path(ka_dir, slot)
        task = _read_json_dict(t_path)
        if not task or str(task.get("status") or "") != "sniping":
            return
        pid = _read_pid_file(sniper_pid_p)
        if pid and pid_alive(pid):
            return
        if now is not None:
            try:
                updated = float(task.get("updated_at") or 0.0)
            except (TypeError, ValueError):
                updated = 0.0
            if updated > float(now):
                # Refreshed after this pass began: a new round owns the task.
                return
        task["status"] = "stopped"
        task["updated_at"] = time.time()
        atomic_write_text(t_path, json.dumps(task, ensure_ascii=False, indent=2) + "\n", mode=0o600)

    _with_tasks_lock(ka_dir, _step)


def _slot_is_bound(ka_dir: str, slot: str) -> bool:
    return bool(_read_bound_runtime(ka_dir, slot))


def _account_slots(ka_dir: str, acct: str) -> list[str]:
    """Slots known to belong to an account (state/<slot>/account or task json)."""
    ka = os.path.abspath(ka_dir)
    slots: list[str] = []
    st_dir = os.path.join(ka, "state")
    if os.path.isdir(st_dir):
        for fn in sorted(os.listdir(st_dir)):
            if not SAFE_SLOT_RE.match(fn):
                continue
            try:
                owner = pathlib.Path(st_dir, fn, "account").read_text(encoding="utf-8").strip()
            except OSError:
                continue
            if owner == acct and fn not in slots:
                slots.append(fn)
    t_dir = os.path.join(ka, "state", "tasks")
    if os.path.isdir(t_dir):
        for fn in sorted(os.listdir(t_dir)):
            if not fn.endswith(".json") or fn.startswith("."):
                continue
            td = _read_json_dict(os.path.join(t_dir, fn))
            name = fn[:-5]
            if str(td.get("account") or "") == acct and name not in slots:
                slots.append(name)
    return slots


def _account_sibling_active(ka_dir: str, acct: str, slot: str, inflight: list[dict]) -> bool:
    """Gate 3: a sibling slot of the same account is actively starting."""
    for other in _account_slots(ka_dir, acct):
        if other == slot:
            continue
        if slot_sniper_alive(ka_dir, other) or slot_swap_active(ka_dir, other):
            return True
    for item in inflight:
        if item["slot"] == slot:
            continue
        if str(item["rec"].get("account") or "") != acct:
            continue
        if item["age"] <= RECONCILE_SIBLING_FRESH_SEC and not _slot_is_bound(ka_dir, item["slot"]):
            return True
    return False


def _consume_inflight_marker(ka_dir: str, item: dict, now: float) -> bool:
    """CAS-consume a stale create-inflight marker and stop its leftover task.

    S-1: the marker is re-read and compared verbatim with the snapshot this pass
    scanned before it is unlinked; the task stop then runs under
    `state/tasks.lock` re-checking `updated_at` and the sniper pid file (the slow
    `slot_sniper_alive` probe runs outside the lock). If a new snipe round
    already rewrote the marker, nothing is touched.
    """
    path = item["path"]
    # Keep the slow liveness probe outside the lock, then re-read the marker.
    if slot_sniper_alive(ka_dir, item["slot"]):
        return False

    def _consume() -> bool:
        try:
            cur = pathlib.Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            return False
        if not cur or cur != item["raw"]:
            return False
        try:
            os.unlink(path)
        except OSError:
            return False
        return True

    if not _with_tasks_lock(ka_dir, _consume):
        return False
    _mark_slot_task_stopped(ka_dir, item["slot"], now)
    return True


def _handle_stale_inflight(
    ka_dir: str,
    item: dict,
    age_lim: int,
    protected: set[str],
    runtimes_fn,
    delete_fn,
    messages: list[tuple[str, str]],
    auto_reap: bool,
    inflight: list[dict],
    now: float,
    reaped: dict[str, set[str]],
) -> None:
    """Handle one create-inflight record: local cleanup, or gated auto-reap."""
    slot = item["slot"]
    if item["age"] <= age_lim:
        return
    if _slot_is_bound(ka_dir, slot):
        return
    if slot_sniper_alive(ka_dir, slot) or slot_swap_active(ka_dir, slot):
        return
    rec = item["rec"]
    acct = str(rec.get("account") or "")
    if not acct:
        return
    if _account_sibling_active(ka_dir, acct, slot, inflight):
        messages.append(
            (
                "LOG",
                f"reconcile: deferring stale create-inflight for {slot} ({acct}); a sibling slot is actively starting",
            )
        )
        return

    def _consume(log_msg: str, notify_text: str = "") -> None:
        # S-1 CAS: a new snipe round may have rewritten the marker while this
        # pass was probing; never delete or stop the new round.
        if not _consume_inflight_marker(ka_dir, item, now):
            messages.append(
                (
                    "LOG",
                    f"reconcile: create-inflight for {slot} ({acct}) changed during reconcile; "
                    "skipping cleanup to protect the new round",
                )
            )
            return
        messages.append(("LOG", log_msg))
        if notify_text:
            messages.append(("NOTIFY", notify_text))

    if not auto_reap:
        _consume(
            f"reconcile: cleared stale create-inflight for {slot} ({acct}) without deleting cloud runtimes "
            "(KESTREL_RECONCILE_AUTO_REAP=0); unmanaged instances are alerted instead"
        )
        return
    if not rec.get("has_pre"):
        _consume(
            f"reconcile: legacy create-inflight without pre= for {slot} ({acct}); refusing auto-reap, "
            "clearing the local marker and alerting instead"
        )
        return
    target_rt = str(rec.get("rt") or "").strip()
    if not target_rt:
        # Gate 2 (M2): no exact runtime credential means the crash happened
        # before create_runtime returned (or this is an old record). A same-spec
        # Colab the user opened by hand afterwards would be the only candidate,
        # so never guess by spec: clear locally and let the alert report it.
        _consume(
            f"reconcile: create-inflight for {slot} ({acct}) has no rt= runtime credential; refusing auto-reap, "
            "clearing the local marker and alerting instead"
        )
        return
    runtimes = runtimes_fn(acct)
    if runtimes is None:
        return
    # Gate 4: only the runtime this round actually created is a candidate, so a
    # same-spec instance the user opened by hand is never touched.
    cands = sorted(
        {
            name
            for name in (str(rt.get("name") or "").strip() for rt in runtimes)
            if name and name == target_rt and name not in protected
        }
    )
    if not cands:
        _consume(f"reconcile: consumed stale create-inflight for {slot} ({acct}); no orphan runtime")
        return
    deleted: list[str] = []
    for name in cands:
        # Gate 5: re-read the protection set and the sibling gate from disk right before deleting.
        fresh = _list_inflight_slots(ka_dir, now)
        if name in _managed_runtime_names(ka_dir, fresh):
            continue
        if _account_sibling_active(ka_dir, acct, slot, fresh):
            messages.append(
                (
                    "LOG",
                    f"reconcile: deferring auto-reap for {slot} ({acct}); a sibling slot became active",
                )
            )
            return
        if delete_fn(acct, name):
            deleted.append(name)
            reaped.setdefault(acct, set()).add(name)
        else:
            # Gate 6: keep the marker so the next pass retries the delete.
            messages.append(
                (
                    "LOG",
                    f"reconcile: auto-reap failed for {name} ({acct}); keeping create-inflight for {slot} to retry",
                )
            )
            return
    _consume(
        f"reconcile: consumed stale create-inflight for {slot} ({acct}); deleted {len(deleted)} orphan runtime(s)",
        f"🧹 已自动回收 {len(deleted)} 个上次启动异常遗留的实例（账号 {acct}），当前计费实例已对齐" if deleted else "",
    )


def _matches_any_inflight(rt: dict, specs: list[tuple[str, str]]) -> bool:
    return any(runtime_spec_matches_target(rt, v, g) for v, g in specs)


def _record_orphan_alert(
    ka_dir: str,
    acct: str,
    unmanaged: list[str],
    now: float,
    window: int,
    messages: list[tuple[str, str]],
) -> None:
    op_path = os.path.join(os.path.abspath(ka_dir), "state", "orphans", f"{acct}.json")
    if not unmanaged:
        if os.path.isfile(op_path):
            try:
                os.unlink(op_path)
            except OSError:
                pass
            messages.append(("LOG", f"reconcile: account {acct} unmanaged runtimes cleared"))
        return
    prev = _read_json_dict(op_path)
    prev_inst = sorted(str(x) for x in (prev.get("instances") or []))
    same = prev_inst == unmanaged
    last_notify = float(prev.get("last_notify_ts") or 0.0)
    notify = (not same) or last_notify <= 0 or (now - last_notify) >= window
    payload = {
        "account": acct,
        "instances": unmanaged,
        "first_seen_ts": prev.get("first_seen_ts") if (same and prev.get("first_seen_ts")) else now,
        "updated_ts": now,
        "last_notify_ts": now if notify else last_notify,
    }
    atomic_write_text(op_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n", mode=0o600)
    if notify:
        messages.append(("LOG", f"reconcile: account {acct} unmanaged runtimes alert ({len(unmanaged)}): " + ",".join(unmanaged)))
        messages.append(
            ("NOTIFY", f"⚠️ 账号 {acct} 有 {len(unmanaged)} 个未纳管实例仍在计费（可能是手动开启），如非本人操作请核查或执行 /down 释放")
        )
    else:
        messages.append(("LOG", f"reconcile: account {acct} unmanaged runtimes unchanged ({len(unmanaged)}); alert suppressed"))


def _alert_unmanaged_runtimes(
    ka_dir: str,
    accounts: list[str],
    now: float,
    window: int,
    inflight: list[dict],
    protected: set[str],
    runtimes_fn,
    messages: list[tuple[str, str]],
    reaped: dict[str, set[str]] | None = None,
) -> None:
    specs: dict[str, list[tuple[str, str]]] = {}
    for item in inflight:
        rec = item["rec"]
        acct = str(rec.get("account") or "")
        if acct:
            specs.setdefault(acct, []).append((rec["variant"], rec["gpu"]))
    reaped_map = reaped or {}
    for acct in accounts:
        runtimes = runtimes_fn(acct)
        if runtimes is None:
            continue
        skip = reaped_map.get(acct) or set()
        unmanaged: list[str] = []
        for rt in runtimes:
            name = str(rt.get("name") or "").strip()
            if not name or name in protected or name in unmanaged or name in skip:
                continue
            if _matches_any_inflight(rt, specs.get(acct, [])):
                continue
            unmanaged.append(name)
        _record_orphan_alert(ka_dir, acct, sorted(unmanaged), now, window, messages)


def reconcile_slot_state(
    ka_dir: str,
    list_runtimes_fn,
    delete_runtime_fn,
    accounts: list[str] | None = None,
    now: float | None = None,
    inflight_age_sec: int | None = None,
    alert_window_sec: int | None = None,
    auto_reap: bool | None = None,
) -> list[tuple[str, str]]:
    """One reconciler pass. Returns ("LOG"|"NOTIFY", text) messages to emit.

    `auto_reap` defaults to KESTREL_RECONCILE_AUTO_REAP (off unless explicitly 1).
    """
    t_now = time.time() if now is None else float(now)
    age_lim = int(RECONCILE_INFLIGHT_AGE_DEFAULT_SEC if inflight_age_sec is None else inflight_age_sec)
    window = int(RECONCILE_ORPHAN_ALERT_WINDOW_DEFAULT_SEC if alert_window_sec is None else alert_window_sec)
    reap = reconcile_auto_reap_enabled() if auto_reap is None else bool(auto_reap)
    messages: list[tuple[str, str]] = []
    inflight = _list_inflight_slots(ka_dir, t_now)
    protected = _managed_runtime_names(ka_dir, inflight)
    cache: dict[str, list[dict] | None] = {}
    reaped: dict[str, set[str]] = {}

    def _runtimes(acct: str) -> list[dict] | None:
        if acct not in cache:
            cache[acct] = list_runtimes_fn(acct)
        return cache[acct]

    for item in inflight:
        _handle_stale_inflight(
            ka_dir, item, age_lim, protected, _runtimes, delete_runtime_fn, messages, reap, inflight, t_now, reaped
        )
    # The alert pass must see the markers that survived, so a consumed stale
    # marker no longer suppresses the alert for the orphan it left behind.
    surviving = _list_inflight_slots(ka_dir, t_now)
    protected_after = _managed_runtime_names(ka_dir, surviving)
    scan_accounts: list[str] = list(accounts or [])
    for item in inflight + surviving:
        acct = str(item["rec"].get("account") or "")
        if acct and acct not in scan_accounts:
            scan_accounts.append(acct)
    _alert_unmanaged_runtimes(
        ka_dir, scan_accounts, t_now, window, surviving, protected_after, _runtimes, messages, reaped
    )
    return messages


def _load_configured_accounts(ka_dir: str) -> list[str]:
    raw = _read_json_dict(os.path.join(os.path.abspath(ka_dir), "profiles.json"))
    accts = raw.get("accounts")
    if not isinstance(accts, dict):
        return []
    return [str(k).strip() for k, v in accts.items() if isinstance(v, dict) and str(k).strip()]


def _mcp_acct_call(
    mcp_acct_bin: str, ka_dir: str, acct: str, tool: str, args_json: str = "", timeout: int = 30
) -> tuple[int, str]:
    cmd = [mcp_acct_bin, acct, tool]
    if args_json:
        cmd.append(args_json)
    env = dict(os.environ, KESTREL_HOME=os.path.abspath(ka_dir), KA_DIR=os.path.abspath(ka_dir))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, check=False)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return proc.returncode, (proc.stdout or "")


def mcp_acct_list_runtimes(mcp_acct_bin: str, ka_dir: str, acct: str) -> list[dict] | None:
    rc, out = _mcp_acct_call(mcp_acct_bin, ka_dir, acct, "list_runtimes")
    if rc != 0:
        return None
    try:
        data = json.loads(out or "{}") or {}
    except ValueError:
        return None
    rts: list[dict] = []
    for rt in data.get("runtimes") or []:
        if not isinstance(rt, dict):
            continue
        name = str(rt.get("name") or "").strip()
        if not name:
            continue
        spec = rt.get("runtimeSpec") if isinstance(rt.get("runtimeSpec"), dict) else {}
        rts.append(
            {
                "name": name,
                "variant": str(spec.get("variant") or ""),
                "accelerator": str(spec.get("accelerator") or ""),
                "shape": str(spec.get("shape") or ""),
            }
        )
    return rts


def mcp_acct_delete_runtime(mcp_acct_bin: str, ka_dir: str, acct: str, name: str) -> bool:
    rc, out = _mcp_acct_call(
        mcp_acct_bin, ka_dir, acct, "delete_runtime", json.dumps({"name": name}), timeout=60
    )
    return rc == 0 or "NOT_FOUND" in out.upper()


# ---------------------------------------------------------------------------
# Idle activity sampler (remote Colab kernel) & locked host state machine
# ---------------------------------------------------------------------------

IDLE_GUARD_FILENAME = "idle_guard.json"
IDLE_GUARD_LOCKNAME = "idle_guard.lock"

REMOTE_IDLE_SAMPLER_CODE = r"""# KESTREL_IDLE_SAMPLER
import ctypes, json, os, pathlib, re, shutil, subprocess, tempfile, time

ACT_P = "/tmp/kestrel_idle_activity.json"
PID_P = "/tmp/kestrel_idle_sampler.pid"
HB_P = "/tmp/kestrel_idle_heartbeat"
LOG_PATHS = (
    "/content/kestrel-direct/llama-server.log",
    "/content/kestrel-direct/dual-model1.log",
    "/content/kestrel-direct/dual-model2.log",
    "/content/kestrel-swap/llama-swap.log",
    "/content/krea2/krea2-server.log",
)
_REAL_CALL_RE = re.compile(
    r'(?:POST\s+/(?:v1/|completion|tokenize|detokenize|embedding|rerank|infill|api/chat|api/generate|generate\b|edit\b|mcp\b)'
    r'|prompt eval time\s*=|slot release:)',
    re.IGNORECASE,
)
_NOISE_PROBE_RE = re.compile(r'(?:GET\s+/(?:health|v1/models|running)\b|DUAL_HEALTH_OK)', re.IGNORECASE)


class _NvmlUtil(ctypes.Structure):
    _fields_ = [("gpu", ctypes.c_uint), ("memory", ctypes.c_uint)]


def _awrite_act(ts_val):
    fd, tmp = tempfile.mkstemp(prefix=".kestrel_act.", dir="/tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            fd = -1
            wf.write(json.dumps({"last_active_ts": int(ts_val)}))
        os.replace(tmp, ACT_P)
    except BaseException:
        if fd >= 0:
            try: os.close(fd)
            except OSError: pass
        try: os.unlink(tmp)
        except OSError: pass


def _owns_pid_file(my_pid):
    try:
        ps = pathlib.Path(PID_P).read_text(encoding="utf-8").strip().split()
        return bool(ps) and int(ps[0]) == my_pid
    except Exception:
        return True


def _init_nvml():
    for name in ("libnvidia-ml.so.1", "libnvidia-ml.so"):
        try:
            lib = ctypes.CDLL(name)
            if lib.nvmlInit_v2() != 0:
                continue
            cnt = ctypes.c_uint(0)
            if lib.nvmlDeviceGetCount_v2(ctypes.byref(cnt)) != 0 or cnt.value == 0:
                continue
            handles = []
            for idx in range(cnt.value):
                h = ctypes.c_void_p()
                if lib.nvmlDeviceGetHandleByIndex_v2(ctypes.c_uint(idx), ctypes.byref(h)) == 0:
                    handles.append(h)
            if handles:
                return lib, handles
        except Exception:
            continue
    return None, []


def _gpu_busy(lib, handles, smi_bin, tick):
    if lib is not None and handles:
        u = _NvmlUtil()
        for h in handles:
            try:
                if lib.nvmlDeviceGetUtilizationRates(h, ctypes.byref(u)) == 0 and int(u.gpu) >= 5:
                    return True
            except Exception:
                pass
        return False
    if smi_bin and (tick % 5 == 0):
        try:
            p = subprocess.run(
                [smi_bin, "--query-gpu=utilization.gpu", "--format=csv,noheader,nounits"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=3,
            )
            if p.returncode == 0:
                return any(int(x.strip()) >= 5 for x in p.stdout.splitlines() if x.strip().isdigit())
        except Exception:
            pass
    return False


def _logs_had_inference(offsets):
    hit = False
    for lp in LOG_PATHS:
        try:
            st = os.stat(lp)
        except OSError:
            continue
        prev = offsets.get(lp)
        if prev is None:
            offsets[lp] = (st.st_ino, st.st_size)
            continue
        p_ino, p_off = prev
        read_from = p_off if (p_ino == st.st_ino and st.st_size >= p_off) else 0
        if st.st_size <= read_from:
            offsets[lp] = (st.st_ino, st.st_size)
            continue
        read_from = max(read_from, st.st_size - 65536)
        try:
            with open(lp, "rb") as rf:
                rf.seek(read_from)
                chunk = rf.read(65536).decode("utf-8", errors="ignore")
            offsets[lp] = (st.st_ino, st.st_size)
        except OSError:
            continue
        for ln in chunk.splitlines():
            if not _NOISE_PROBE_RE.search(ln) and _REAL_CALL_RE.search(ln):
                hit = True
    return hit


def _read_cpu_jiffies():
    try:
        first = pathlib.Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()
        vals = [int(x) for x in first[1:9]]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        return sum(vals), idle
    except Exception:
        return 0, 0


def _main():
    my_pid = os.getpid()
    lib, handles = _init_nvml()
    smi_bin = "" if handles else (shutil.which("nvidia-smi") or "")
    has_gpu = bool(handles or smi_bin)
    ncpu = max(1, os.cpu_count() or 1)
    offsets = {}
    _logs_had_inference(offsets)
    prev_tot, prev_idle = _read_cpu_jiffies()
    cpu_streak = 0
    last_written = 0
    tick = 0
    while True:
        time.sleep(1.0)
        tick += 1
        if tick % 10 == 0:
            if not _owns_pid_file(my_pid):
                break
            try:
                if os.path.isfile(HB_P) and (time.time() - os.path.getmtime(HB_P)) > 1200:
                    break
            except OSError:
                pass
        active = _gpu_busy(lib, handles, smi_bin, tick) or _logs_had_inference(offsets)
        if not active and not has_gpu:
            tot, idle = _read_cpu_jiffies()
            dt = tot - prev_tot
            di = idle - prev_idle
            prev_tot, prev_idle = tot, idle
            busy_cores = ((dt - di) / float(dt) * ncpu) if dt > 0 else 0.0
            cpu_streak = (cpu_streak + 1) if busy_cores >= 0.25 else 0
            if cpu_streak >= 3:
                active = True
        if active:
            now_i = int(time.time())
            if now_i - last_written >= 2:
                _awrite_act(now_i)
                last_written = now_i


if __name__ == "__main__":
    _main()
"""


def build_keepalive_probe_code() -> str:
    """Build the Python snippet executed inside Colab by keepalive.sh probe_exec()."""
    return (
        "import fcntl, json, os, pathlib, sys, tempfile, time\n"
        f"SAMPLER_CODE = {REMOTE_IDLE_SAMPLER_CODE!r}\n"
        "ACT_P = '/tmp/kestrel_idle_activity.json'\n"
        "PID_P = '/tmp/kestrel_idle_sampler.pid'\n"
        "LOCK_P = '/tmp/kestrel_idle_sampler.lock'\n"
        "HB_P = '/tmp/kestrel_idle_heartbeat'\n"
        "def _proc_start(pid):\n"
        "    try:\n"
        "        s = pathlib.Path(f'/proc/{pid}/stat').read_text(encoding='utf-8', errors='ignore')\n"
        "        rp = s.rfind(')')\n"
        "        fs = s[rp + 2:].split() if rp >= 0 else []\n"
        "        return (fs[0] if fs else ''), (fs[19] if len(fs) > 19 else '')\n"
        "    except OSError:\n"
        "        return '', ''\n"
        "def _sampler_alive():\n"
        "    if not os.path.isfile(PID_P):\n"
        "        return False\n"
        "    try:\n"
        "        ps = pathlib.Path(PID_P).read_text(encoding='utf-8').strip().split()\n"
        "        pid = int(ps[0])\n"
        "        exp = ps[1] if len(ps) > 1 else ''\n"
        "        st, cur = _proc_start(pid)\n"
        "        if not st or st == 'Z' or (exp and cur and exp != cur):\n"
        "            return False\n"
        "        return b'KESTREL_IDLE_SAMPLER' in pathlib.Path(f'/proc/{pid}/cmdline').read_bytes()\n"
        "    except Exception:\n"
        "        return False\n"
        "def _ensure_sampler():\n"
        "    if os.environ.get('KESTREL_DISABLE_REMOTE_SAMPLER') == '1' or _sampler_alive():\n"
        "        return\n"
        "    lfd = os.open(LOCK_P, os.O_WRONLY | os.O_CREAT, 0o600)\n"
        "    try:\n"
        "        try:\n"
        "            fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "        except OSError:\n"
        "            return\n"
        "        if _sampler_alive():\n"
        "            return\n"
        "        rfd, wfd = os.pipe()\n"
        "        p1 = os.fork()\n"
        "        if p1 == 0:\n"
        "            try:\n"
        "                os.close(rfd)\n"
        "                if os.fork() > 0:\n"
        "                    os._exit(0)\n"
        "                os.setsid()\n"
        "                os.write(wfd, f'{os.getpid()}\\n'.encode('ascii'))\n"
        "                os.close(wfd)\n"
        "                nfd = os.open(os.devnull, os.O_RDWR)\n"
        "                for tfd in (0, 1, 2):\n"
        "                    os.dup2(nfd, tfd)\n"
        "                os.closerange(3, 4096)\n"
        "                os.execv(sys.executable, [sys.executable, '-c', SAMPLER_CODE])\n"
        "            except BaseException:\n"
        "                os._exit(127)\n"
        "        os.close(wfd)\n"
        "        raw = os.read(rfd, 64)\n"
        "        os.close(rfd)\n"
        "        os.waitpid(p1, 0)\n"
        "        gpid = int(raw.decode('ascii', errors='ignore').strip() or '0')\n"
        "        if gpid > 1:\n"
        "            _, st_tok = _proc_start(gpid)\n"
        "            fd, tmp = tempfile.mkstemp(prefix='.ksmp.', dir='/tmp')\n"
        "            os.fchmod(fd, 0o600)\n"
        "            with os.fdopen(fd, 'w', encoding='utf-8') as wf:\n"
        "                wf.write(f'{gpid} {st_tok}\\n' if st_tok else f'{gpid}\\n')\n"
        "            os.replace(tmp, PID_P)\n"
        "    finally:\n"
        "        try: os.close(lfd)\n"
        "        except OSError: pass\n"
        "try:\n"
        "    pathlib.Path(HB_P).write_text(str(int(time.time())), encoding='utf-8')\n"
        "    os.chmod(HB_P, 0o600)\n"
        "    _ensure_sampler()\n"
        "except Exception:\n"
        "    pass\n"
        "act_ts = 0\n"
        "try:\n"
        "    if os.path.isfile(ACT_P):\n"
        "        act_ts = int((json.loads(pathlib.Path(ACT_P).read_text(encoding='utf-8')) or {}).get('last_active_ts') or 0)\n"
        "except Exception:\n"
        "    act_ts = 0\n"
        "print(f'ka {time.time()} act={act_ts}')\n"
    )


def _idle_guard_paths(ka_dir: str, slot: str) -> tuple[str, str]:
    s_dir = os.path.join(os.path.abspath(ka_dir), "state", slot)
    return os.path.join(s_dir, IDLE_GUARD_FILENAME), os.path.join(s_dir, IDLE_GUARD_LOCKNAME)


def _with_idle_guard_lock(ka_dir: str, slot: str, fn):
    st_path, lk_path = _idle_guard_paths(ka_dir, slot)
    os.makedirs(os.path.dirname(lk_path), exist_ok=True)
    with open(lk_path, "a+", encoding="utf-8") as lf:
        try:
            os.chmod(lk_path, 0o600)
        except OSError:
            pass
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            return fn(st_path)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def _load_idle_guard_file(st_path: str, bound_runtime: str = "") -> dict:
    if not os.path.isfile(st_path):
        return {}
    try:
        data = json.loads(pathlib.Path(st_path).read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    if bound_runtime and str(data.get("runtime") or "") != bound_runtime:
        return {}
    return data


def read_slot_idle_guard(ka_dir: str, slot: str, bound_runtime: str = "") -> dict:
    """Read state/<slot>/idle_guard.json without mutating state."""
    st_path, _ = _idle_guard_paths(ka_dir, slot)
    return _load_idle_guard_file(st_path, bound_runtime)


def _save_idle_guard_record(st_path: str, record: dict) -> None:
    atomic_write_text(st_path, json.dumps(record, ensure_ascii=False, indent=2) + "\n", mode=0o600)


def _evaluate_warned_idle_record(
    rec: dict,
    now_ts: int,
    last_act: int,
    warn_deadline: int,
    grace_sec: int,
) -> tuple[str, dict, int]:
    warned_at = int(rec.get("warned_at") or now_ts)
    prev_msg_id = int(rec.get("warn_message_id") or 0)
    if last_act >= warned_at or now_ts < warn_deadline:
        rec.update({"state": "active", "warned_at": 0, "shutdown_at": 0, "warn_message_id": 0})
        return "resumed", rec, max(1, warn_deadline - now_ts)
    shutdown_at = int(rec.get("shutdown_at") or (warned_at + grace_sec))
    rec["shutdown_at"] = shutdown_at
    if now_ts >= shutdown_at:
        return "shutdown", rec, 0
    return "grace_wait", rec, max(1, shutdown_at - now_ts)


def _resolve_mapped_remote_activity(
    now_ts: int,
    prev_last: int,
    prev_remote_raw: int,
    remote_act_ts: int,
    remote_now_ts: int,
) -> tuple[int, int]:
    if remote_act_ts <= 0 or remote_act_ts == prev_remote_raw:
        return prev_last, prev_remote_raw
    if remote_now_ts > 0:
        mapped = now_ts - max(0, remote_now_ts - remote_act_ts)
    else:
        if remote_act_ts < prev_remote_raw:
            return prev_last, prev_remote_raw
        mapped = min(remote_act_ts, now_ts)
    return max(prev_last, mapped), remote_act_ts


def evaluate_slot_idle_guard(
    ka_dir: str,
    slot: str,
    bound_runtime: str,
    now_ts: int,
    warn_sec: int,
    grace_sec: int,
    remote_act_ts: int = 0,
    is_exempt: bool = False,
    remote_now_ts: int = 0,
) -> dict:
    """Advance per-slot two-stage idle guard state under exclusive flock."""
    def _step(st_path: str) -> dict:
        if warn_sec <= 0 or not bound_runtime:
            try:
                os.unlink(st_path)
            except OSError:
                pass
            return {"action": "none", "state": "disabled", "idle_sec": 0, "next_due_sec": 0, "warn_message_id": 0}
        prev = _load_idle_guard_file(st_path, bound_runtime)
        prev_state = str(prev.get("state") or "active")
        prev_msg_id = int(prev.get("warn_message_id") or 0)
        snooze_until = int(prev.get("snooze_until") or 0)
        prev_remote_raw = int(prev.get("last_remote_act_raw") or 0)
        if is_exempt:
            rec = {
                "slot": slot,
                "runtime": bound_runtime,
                "state": "active",
                "last_active_ts": now_ts,
                "last_remote_act_raw": max(prev_remote_raw, max(0, remote_act_ts)),
                "warned_at": 0,
                "shutdown_at": 0,
                "snooze_until": snooze_until,
                "warn_message_id": 0,
                "updated_at": now_ts,
            }
            _save_idle_guard_record(st_path, rec)
            act = "resumed" if prev_state == "warned" else "none"
            return {"action": act, "state": "active", "idle_sec": 0, "next_due_sec": warn_sec, "warn_message_id": prev_msg_id}
        prev_last = int(prev.get("last_active_ts") or now_ts)
        last_act, new_remote_raw = _resolve_mapped_remote_activity(
            now_ts, prev_last, prev_remote_raw, remote_act_ts, remote_now_ts
        )
        warn_deadline = max(last_act + warn_sec, snooze_until)
        rec = {
            "slot": slot,
            "runtime": bound_runtime,
            "state": prev_state if prev_state == "warned" else "active",
            "last_active_ts": last_act,
            "last_remote_act_raw": new_remote_raw,
            "warned_at": int(prev.get("warned_at") or 0),
            "shutdown_at": int(prev.get("shutdown_at") or 0),
            "snooze_until": snooze_until,
            "warn_message_id": prev_msg_id,
            "updated_at": now_ts,
        }
        if prev_state == "warned":
            action, rec, due = _evaluate_warned_idle_record(rec, now_ts, last_act, warn_deadline, grace_sec)
            _save_idle_guard_record(st_path, rec)
            return {
                "action": action,
                "state": str(rec["state"]),
                "idle_sec": max(0, now_ts - last_act),
                "next_due_sec": due,
                "warn_message_id": prev_msg_id,
            }
        if now_ts >= warn_deadline:
            rec.update({"state": "warned", "warned_at": now_ts, "shutdown_at": now_ts + grace_sec, "warn_message_id": 0})
            _save_idle_guard_record(st_path, rec)
            return {
                "action": "warn",
                "state": "warned",
                "idle_sec": max(0, now_ts - last_act),
                "next_due_sec": max(1, grace_sec),
                "warn_message_id": 0,
            }
        _save_idle_guard_record(st_path, rec)
        return {
            "action": "none",
            "state": "active",
            "idle_sec": max(0, now_ts - last_act),
            "next_due_sec": max(1, warn_deadline - now_ts),
            "warn_message_id": 0,
        }

    return _with_idle_guard_lock(ka_dir, slot, _step)


def set_slot_idle_warn_message_id(ka_dir: str, slot: str, bound_runtime: str, message_id: int) -> bool:
    """Record Telegram message_id for an active idle warning card under flock."""
    if message_id <= 0 or not bound_runtime:
        return False

    def _step(st_path: str) -> bool:
        rec = _load_idle_guard_file(st_path, bound_runtime)
        if not rec or rec.get("state") != "warned":
            return False
        rec["warn_message_id"] = int(message_id)
        _save_idle_guard_record(st_path, rec)
        return True

    return _with_idle_guard_lock(ka_dir, slot, _step)


def extend_slot_idle_guard(
    ka_dir: str,
    slot: str,
    bound_runtime: str,
    extend_sec: int = 3600,
    now_ts: int | None = None,
) -> dict:
    """Snooze/extend a bound slot's idle timer by extend_sec and cancel pending auto-shutdown."""
    eff_now = int(time.time()) if now_ts is None else int(now_ts)
    eff_ext = max(60, int(extend_sec))

    def _step(st_path: str) -> dict:
        prev = _load_idle_guard_file(st_path, bound_runtime)
        prev_msg_id = int(prev.get("warn_message_id") or 0)
        snooze_until = eff_now + eff_ext
        rec = {
            "slot": slot,
            "runtime": bound_runtime,
            "state": "active",
            "last_active_ts": max(int(prev.get("last_active_ts") or 0), eff_now),
            "last_remote_act_raw": int(prev.get("last_remote_act_raw") or 0),
            "warned_at": 0,
            "shutdown_at": 0,
            "snooze_until": snooze_until,
            "warn_message_id": 0,
            "updated_at": eff_now,
        }
        _save_idle_guard_record(st_path, rec)
        return {"snooze_until": snooze_until, "prev_warn_message_id": prev_msg_id}

    return _with_idle_guard_lock(ka_dir, slot, _step)


# ---------------------------------------------------------------------------
# Lightweight CLI for shell callers
# ---------------------------------------------------------------------------


def _usage() -> int:
    sys.stderr.write(
        "usage: kestrel_common.py "
        "<slot-stem|slot-id|disambig|redact|probe-code|idle-eval|stale-task-eval|reconcile|account-proxy> [args]\n"
    )
    return 2


def _cli_account_proxy(rest: list[str]) -> int:
    ka_dir = ""
    account = ""
    token_file = ""
    profiles_path = ""
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok == "--ka" and idx + 1 < len(rest):
            ka_dir = rest[idx + 1]
            idx += 2
        elif tok.startswith("--ka="):
            ka_dir = tok.split("=", 1)[1]
            idx += 1
        elif tok in ("--account", "--acct") and idx + 1 < len(rest):
            account = rest[idx + 1]
            idx += 2
        elif tok.startswith("--account=") or tok.startswith("--acct="):
            account = tok.split("=", 1)[1]
            idx += 1
        elif tok == "--token-file" and idx + 1 < len(rest):
            token_file = rest[idx + 1]
            idx += 2
        elif tok.startswith("--token-file="):
            token_file = tok.split("=", 1)[1]
            idx += 1
        elif tok == "--profiles" and idx + 1 < len(rest):
            profiles_path = rest[idx + 1]
            idx += 2
        elif tok.startswith("--profiles="):
            profiles_path = tok.split("=", 1)[1]
            idx += 1
        else:
            return _usage()
    if not account.strip() and not token_file.strip():
        return _usage()
    try:
        resolved = resolve_account_proxy(
            ka_dir=ka_dir or None,
            account=account or None,
            token_file=token_file or None,
            profiles_path=profiles_path or None,
        )
    except ValueError as exc:
        sys.stderr.write(f"ERROR: {redact_secrets_text(exc)}\n")
        return 1
    print(resolved)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        return _usage()
    cmd, rest = args[0], args[1:]
    if cmd == "slot-stem":
        if not rest:
            return _usage()
        print(normalize_full_slot_stem(rest[0], rest[1] if len(rest) > 1 else "s-"))
        return 0
    if cmd == "slot-id":
        if not rest:
            return _usage()
        print(normalize_slot_id(rest[0], rest[1] if len(rest) > 1 else "s-"))
        return 0
    if cmd == "disambig":
        if not rest:
            return _usage()
        pf_map: dict[str, str] = {}
        print(disambiguate_slot_prefix(rest[0], pf_map))
        return 0
    if cmd == "redact":
        sys.stdout.write(redact_secrets_text(sys.stdin.read()))
        return 0
    if cmd == "probe-code":
        sys.stdout.write(build_keepalive_probe_code())
        return 0
    if cmd == "idle-eval":
        if len(rest) < 8:
            return _usage()
        res = evaluate_slot_idle_guard(
            ka_dir=rest[0],
            slot=rest[1],
            bound_runtime=rest[2],
            now_ts=int(rest[3]),
            warn_sec=int(rest[4]),
            grace_sec=int(rest[5]),
            remote_act_ts=int(rest[6] or 0),
            is_exempt=(rest[7] == "1"),
            remote_now_ts=(int(rest[8] or 0) if len(rest) >= 9 else 0),
        )
        print(
            f"{res['action']} {res['state']} {res['idle_sec']} {res['next_due_sec']} {res['warn_message_id']}"
        )
        return 0
    if cmd == "stale-task-eval":
        if len(rest) < 2:
            return _usage()
        now = float(rest[2]) if len(rest) > 2 and rest[2] else None
        res = advance_stale_slot_task(rest[0], rest[1], now=now)
        print(f"{res['kind']} {res['new_status'] or '-'}")
        return 0
    if cmd == "reconcile":
        if not rest:
            return _usage()
        ka = os.path.abspath(rest[0])
        mcp_bin = rest[1] if len(rest) > 1 and rest[1] else os.path.join(ka, "bin", "mcp_acct.sh")
        if not os.path.isfile(mcp_bin):
            return 0
        messages = reconcile_slot_state(
            ka,
            lambda acct: mcp_acct_list_runtimes(mcp_bin, ka, acct),
            lambda acct, name: mcp_acct_delete_runtime(mcp_bin, ka, acct, name),
            accounts=_load_configured_accounts(ka),
            inflight_age_sec=parse_nonneg_env_int(
                "KESTREL_INFLIGHT_RECONCILE_AGE_SEC", RECONCILE_INFLIGHT_AGE_DEFAULT_SEC
            ),
            alert_window_sec=parse_nonneg_env_int(
                "KESTREL_ORPHAN_ALERT_WINDOW_SEC", RECONCILE_ORPHAN_ALERT_WINDOW_DEFAULT_SEC
            ),
        )
        for kind, text in messages:
            print(f"{kind} {text}")
        return 0
    if cmd == "account-proxy":
        return _cli_account_proxy(rest)
    return _usage()


if __name__ == "__main__":
    raise SystemExit(main())
