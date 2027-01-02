#!/usr/bin/env python3
"""Reference post-boot workload hook for Kestrel using the Google Colab MCP endpoint.

Invoked automatically by `scripts/snipe.sh` after acquiring and arming a Colab
runtime whenever the active profile defines `"deploy_script"` and the target
hardware spec matches `"compatible_specs"`:

    python3 examples/post_boot_hook.py <runtime_name> \
        --account <account_id> --slot <slot_id> \
        --spec-label <label> --local-port <port> --log-file <path>

Extend `BOOTSTRAP_SNIPPET` below to start your own SSH reverse tunnel, model
server, ComfyUI worker, or JAX training job inside the remote Colab runtime.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import uuid

KESTREL_SUPPORTS_DEPLOY_PHASES = 1

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT_KA_DIR = (os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or _REPO_ROOT).strip()
KA_DIR = _DEFAULT_KA_DIR
_DEFAULT_PROFILES_PATH = os.path.join(_DEFAULT_KA_DIR, "profiles.json")
PROFILES_PATH = _DEFAULT_PROFILES_PATH

_KC_DIR = os.path.join(_REPO_ROOT, "bin")
if _KC_DIR not in sys.path:
    sys.path.insert(0, _KC_DIR)
import kestrel_common  # noqa: E402
SAFE_ID_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VALID_PHASES = ("full", "prepull", "cutover", "rollback")

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bhf_[A-Za-z0-9]{8,}\b"), "hf_***REDACTED***"),
    (re.compile(r"1//[A-Za-z0-9_-]{8,}"), "1//***REDACTED***"),
    (re.compile(r"ya29\.[A-Za-z0-9._-]+"), "ya29.***REDACTED***"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9._-]+)+"), "eyJ***REDACTED***"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1***REDACTED***"),
    (re.compile(r"(https?://)([^/@\s]+:[^/@\s]+)@"), r"\1***:***@"),
    (
        re.compile(r"(?i)([?&](?:token|access_token|api_key|key|sig|signature|auth)=)[^&\s'\"]+"),
        r"\1***REDACTED***",
    ),
)

VRAM_PROBE_SNIPPET = """
import subprocess
p = subprocess.run(
    ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
    capture_output=True,
    text=True,
)
if p.returncode != 0 or not p.stdout.strip():
    raise RuntimeError(f"nvidia-smi unavailable: {p.stderr or p.stdout}")
first = p.stdout.strip().splitlines()[0]
print("VRAM_PROBE_OK:" + first)
""".strip()

BOOTSTRAP_SNIPPET = """
import os, platform, subprocess
gpu_line = "none"
p = subprocess.run(
    ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"],
    capture_output=True,
    text=True,
)
if p.returncode == 0 and p.stdout.strip():
    gpu_line = p.stdout.strip().splitlines()[0]
print(f"KESTREL_HOOK_OK host={platform.node()} cpus={os.cpu_count()} gpu={gpu_line}")
""".strip()


class CliArgs(tuple):
    """4-tuple (runtime, force, account, local_port) with named attributes."""

    runtime: str
    force: bool
    account: str
    local_port: int
    slot: str
    spec_label: str
    log_file: str
    profile: str
    phase: str

    def __new__(
        cls,
        runtime: str,
        force: bool,
        account: str,
        local_port: int,
        slot: str = "",
        spec_label: str = "",
        log_file: str = "",
        profile: str = "",
        phase: str = "full",
    ) -> "CliArgs":
        obj = super().__new__(cls, (runtime, force, account, local_port))
        obj.runtime = runtime
        obj.force = force
        obj.account = account
        obj.local_port = local_port
        obj.slot = slot
        obj.spec_label = spec_label
        obj.log_file = log_file
        obj.profile = profile
        obj.phase = phase
        return obj


def redact_secrets(text: object) -> str:
    out = str(text or "")
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _effective_ka_dir() -> str:
    if KA_DIR != _DEFAULT_KA_DIR:
        return KA_DIR
    return (os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or _REPO_ROOT).strip()


def _effective_profiles_path(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    if PROFILES_PATH != _DEFAULT_PROFILES_PATH:
        return PROFILES_PATH
    env_pf = os.environ.get("KA_PROFILES_FILE", "").strip()
    if env_pf:
        return os.path.abspath(os.path.expanduser(env_pf))
    return os.path.join(_effective_ka_dir(), "profiles.json")


def _load_raw_profiles(profiles_path: str | None = None) -> dict:
    p = _effective_profiles_path(profiles_path)
    if not p or not os.path.isfile(p):
        return {}
    with open(p, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, dict) else {}


def _resolve_default_account(profiles_path: str | None = None) -> str:
    env_acct = os.environ.get("COLAB_ACCOUNT", "").strip()
    if env_acct:
        return env_acct
    raw = _load_raw_profiles(profiles_path)
    accts = raw.get("accounts")
    if isinstance(accts, dict) and accts:
        top_def = str(raw.get("default_account") or "").strip()
        if top_def and top_def in accts:
            return top_def
        return str(next(iter(accts))).strip()
    return "default"


def _explicit_ka_dir() -> str:
    if KA_DIR != _DEFAULT_KA_DIR:
        raw = str(KA_DIR or "").strip()
    else:
        raw = (os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or "").strip()
    return os.path.abspath(os.path.expanduser(raw)) if raw else ""


def _resolve_account_token_path(base_dir: str, acct: str, entry: dict) -> str:
    raw_tf = str(entry.get("token_file") or "").strip()
    if not raw_tf:
        return os.path.abspath(os.path.expanduser(os.path.join(base_dir, "accounts", acct, ".config", "colab-cli", "token.json")))
    exp = os.path.expanduser(raw_tf)
    return exp if os.path.isabs(exp) else os.path.abspath(os.path.join(base_dir, exp))


def resolve_account_credentials(account: str, profiles_path: str | None = None) -> tuple[str, str, str]:
    """Return (token_file, quota_project, tier) for a configured account."""
    acct = str(account or "").strip()
    if not acct or not SAFE_ID_RE.match(acct):
        raise RuntimeError(f"invalid account id: {account!r}")
    p = _effective_profiles_path(profiles_path)
    accts = _load_raw_profiles(p).get("accounts")
    entry = accts.get(acct) if isinstance(accts, dict) else None
    if not isinstance(entry, dict):
        raise RuntimeError(f"unknown account in profiles.json: {acct!r}")
    base_dir = _explicit_ka_dir() or (os.path.dirname(os.path.abspath(p)) if p else _effective_ka_dir())
    token_file = _resolve_account_token_path(base_dir, acct, entry)
    quota_project = str(entry.get("quota_project") or "").strip()
    if not token_file or not quota_project:
        raise RuntimeError(f"account {acct!r} missing token_file or quota_project")
    return token_file, quota_project, str(entry.get("tier") or acct).strip()


def _build_post_boot_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="post_boot_hook.py",
        description="Kestrel reference post-boot hook executed over Google Colab MCP.",
    )
    parser.add_argument("runtime", help="Target Colab runtime resource name (e.g. runtimes/abc123).")
    parser.add_argument("--force", action="store_true", help="Force re-run post-boot setup even if already healthy.")
    parser.add_argument("--account", default="", help="Account ID from profiles.json['accounts'].")
    parser.add_argument("--slot", default="", help="Slot identifier (e.g. pro-slot-01).")
    parser.add_argument("--spec-label", default="", help="Short hardware spec label (e.g. L4, G4, A100).")
    parser.add_argument("--local-port", type=int, default=18090, help="Allocated local tunnel port (0 or 1024..65535).")
    parser.add_argument("--log-file", default="", help="Optional slot log file path.")
    parser.add_argument("--profile", default="", help="Optional active workload profile ID.")
    parser.add_argument(
        "--phase",
        choices=VALID_PHASES,
        default=None,
        help="Deployment phase (full, prepull, cutover, or rollback).",
    )
    return parser


def _validate_optional_ids(parser: argparse.ArgumentParser, slot: str, profile_id: str, port: int) -> None:
    if slot and not SAFE_ID_RE.match(slot):
        parser.error(f"invalid slot id: {slot!r}")
    if profile_id and not SAFE_ID_RE.match(profile_id):
        parser.error(f"invalid profile id: {profile_id!r}")
    if port != 0 and (port < 1024 or port > 65535 or port in (22, 1022)):
        parser.error(f"invalid local_port: {port}")


def _resolve_cli_phase(raw_phase: str | None) -> str:
    if raw_phase:
        return str(raw_phase).strip().lower()
    env_ph = os.environ.get("KESTREL_DEPLOY_PHASE", "").strip().lower()
    return env_ph if env_ph in VALID_PHASES else "full"


def parse_cli_args(argv: list[str] | None = None) -> CliArgs:
    parser = _build_post_boot_parser()
    ns = parser.parse_args(argv)
    runtime = str(ns.runtime or "").strip()
    if not runtime.startswith("runtimes/"):
        parser.error(f"invalid runtime resource name: {runtime!r}")

    acct = str(ns.account or "").strip() or _resolve_default_account()
    if not SAFE_ID_RE.match(acct):
        parser.error(f"invalid account id: {acct!r}")

    slot = str(ns.slot or "").strip()
    port = int(ns.local_port)
    profile_id = str(ns.profile or os.environ.get("KESTREL_PROFILE_ID") or "").strip()
    _validate_optional_ids(parser, slot, profile_id, port)

    return CliArgs(
        runtime=runtime,
        force=bool(ns.force),
        account=acct,
        local_port=port,
        slot=slot,
        spec_label=str(ns.spec_label or "").strip(),
        log_file=str(ns.log_file or "").strip(),
        profile=profile_id,
        phase=_resolve_cli_phase(ns.phase),
    )


def _safe_delete_session(mcp: object, session: str) -> None:
    if not session:
        return
    try:
        mcp.call("delete_session", {"name": session})  # type: ignore[attr-defined]
    except (Exception, StopIteration):
        pass


def _safe_close_mcp(mcp: object) -> None:
    close_fn = getattr(mcp, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


def _parse_vram_probe_stdout(stdout: str) -> tuple[str, int]:
    for line in stdout.splitlines():
        if not line.startswith("VRAM_PROBE_OK:"):
            continue
        parts = [x.strip() for x in line[len("VRAM_PROBE_OK:"):].strip().split(",")]
        if len(parts) < 2:
            continue
        gpu_name = parts[0]
        try:
            return gpu_name, int(float(parts[1]))
        except ValueError as exc:
            raise RuntimeError(f"unable to parse GPU VRAM MiB ({parts[1]!r}) for {gpu_name}") from exc
    raise RuntimeError(f"unexpected VRAM probe output: {redact_secrets(stdout)[:240]!r}")


def verify_deploy_vram(mcp: object, session: str, min_vram_mib: int = 20000) -> tuple[str, int]:
    """Verify attached GPU VRAM via MCP execute_code; clean up session on failure or undersized GPU."""
    res = mcp.call_reattaching(  # type: ignore[attr-defined]
        "execute_code",
        {"session": session, "code": VRAM_PROBE_SNIPPET, "executionId": str(uuid.uuid4())},
    )
    try:
        if res.get("executionError"):
            raise RuntimeError(f"VRAM probe executionError: {redact_secrets(res['executionError'])}")
        gpu_name, vram_mib = _parse_vram_probe_stdout(str(res.get("stdout") or ""))
        if vram_mib < min_vram_mib:
            raise RuntimeError(f"allocated GPU {gpu_name} has {vram_mib} MiB VRAM (< {min_vram_mib} MiB minimum)")
        return gpu_name, vram_mib
    except Exception:
        _safe_delete_session(mcp, session)
        raise


def sanitize_colab_session_id(raw: object) -> str:
    """Normalize an arbitrary string into a Colab AIP-122 sessionId."""
    orig = str(raw or "").strip()
    s = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9-]+", "-", orig.lower())).strip("-")
    if not s:
        s = "k-session"
    elif not ("a" <= s[0] <= "z"):
        s = f"k-{s}"
    if len(s) > 63:
        digest = hashlib.sha1(orig.encode("utf-8")).hexdigest()[:8]
        s = f"{(s[:54].rstrip('-') or 'k')}-{digest}"
    return s


def ensure_hook_session(mcp: object, runtime: str, session_id: str = "kestrel-hook") -> str:
    sid = sanitize_colab_session_id(session_id)
    want = f"{runtime}/sessions/{sid}"
    listed = mcp.call("list_sessions", {"parent": runtime}) or {}  # type: ignore[attr-defined]
    for item in listed.get("sessions") or []:
        if isinstance(item, dict) and str(item.get("name") or "") == want:
            return want
    created = mcp.call("create_session", {"parent": runtime, "sessionId": sid}) or {}  # type: ignore[attr-defined]
    name = str(created.get("name") or "").strip()
    if not name:
        raise RuntimeError(f"failed to create kernel session {want}")
    return name


def _emit_log(msg: str, log_file: str = "") -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    line = f"[{ts}] [deploy] {redact_secrets(msg)}"
    print(line, flush=True)
    if log_file:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(log_file)), exist_ok=True)
            with open(log_file, "a", encoding="utf-8") as lf:
                lf.write(line + "\n")
        except OSError:
            pass


def _load_colab_mcp_class():
    bin_dir = os.path.join(_REPO_ROOT, "bin")
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    from colab_mcp import ColabMCP  # type: ignore

    return ColabMCP


def _should_cleanup_hook_session(session: str, phase: str) -> bool:
    return bool(session and phase == "full" and os.environ.get("KESTREL_HOT_SWAP", "").strip() != "1")


def _resolve_account_proxy(
    account: str,
    token_file: str = "",
    profiles_path: str | None = None,
) -> str:
    ka_dir = _explicit_ka_dir() or None
    cfg_p = _effective_profiles_path(profiles_path)
    if cfg_p and os.path.exists(cfg_p):
        matched, resolved = kestrel_common._resolve_account_proxy_with_match(
            ka_dir=ka_dir,
            account=account or None,
            token_file=token_file or None,
            profiles_path=cfg_p,
        )
        if matched:
            return resolved
    inf_ka, inf_cfg, _ = kestrel_common._locate_profiles_for_proxy(None, token_file or None, None)
    if inf_cfg and os.path.exists(inf_cfg) and os.path.abspath(inf_cfg) != os.path.abspath(cfg_p or ""):
        matched, resolved = kestrel_common._resolve_account_proxy_with_match(
            ka_dir=inf_ka or None,
            account=account or None,
            token_file=token_file or None,
            profiles_path=inf_cfg,
        )
        if matched:
            return resolved
    return kestrel_common.resolve_effective_account_proxy(
        None,
        ka_dir=ka_dir or _effective_ka_dir(),
        account=account or None,
        token_file=token_file or None,
        profiles_path=None,
    )


def main(argv: list[str] | None = None) -> int:
    args = parse_cli_args(argv)
    token_file, quota_project, tier = resolve_account_credentials(args.account)
    acct_proxy = _resolve_account_proxy(args.account, token_file=token_file)
    colab_mcp_cls = _load_colab_mcp_class()

    _emit_log(
        f"STAGE=starting phase={args.phase} profile={args.profile or '-'} account={args.account}/{tier} "
        f"slot={args.slot or '-'} runtime={args.runtime} spec={args.spec_label or '-'} port={args.local_port}",
        args.log_file,
    )
    mcp = colab_mcp_cls(timeout=320.0, token_file=token_file, quota_project=quota_project, proxy=acct_proxy)
    session = ""
    try:
        hook_sid = os.environ.get("KESTREL_MCP_SESSION_ID", "").strip() or "kestrel-hook"
        session = ensure_hook_session(mcp, args.runtime, session_id=hook_sid)
        if args.phase == "prepull":
            _emit_log(f"STAGE=prepull_ok profile={args.profile or '-'}", args.log_file)
            return 0
        res = mcp.call_reattaching(
            "execute_code",
            {
                "session": session,
                "code": BOOTSTRAP_SNIPPET,
                "executionId": str(uuid.uuid4()),
            },
        )
        if res.get("executionError"):
            _emit_log(f"FATAL ({args.account}/{tier}): executionError={res['executionError']}", args.log_file)
            return 1
        out = str(res.get("stdout") or "").strip()
        _emit_log(f"STAGE=ready {out}", args.log_file)
        return 0
    finally:
        if _should_cleanup_hook_session(session, args.phase):
            _safe_delete_session(mcp, session)
        _safe_close_mcp(mcp)


if __name__ == "__main__":
    raise SystemExit(main())
