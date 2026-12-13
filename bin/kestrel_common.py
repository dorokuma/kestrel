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
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
import tempfile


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
# Lightweight CLI for shell callers
# ---------------------------------------------------------------------------


def _usage() -> int:
    sys.stderr.write(
        "usage: kestrel_common.py <slot-stem|slot-id|disambig|redact> [args]\n"
    )
    return 2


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
    return _usage()


if __name__ == "__main__":
    raise SystemExit(main())
