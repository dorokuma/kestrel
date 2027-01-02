#!/usr/bin/env python3
"""In-place zero-teardown Colab workload hot-swap orchestrator for Kestrel.

Switches or reloads the active workload profile on an already-bound Colab runtime
slot without releasing `bound/<slot>` or interrupting `keepalive.sh` heartbeats:

1. `prepull`  — pre-fetches target weights/assets while the current model keeps serving;
2. `cutover`  — switches the workload and verifies local tunnel `/health` (or
                `/upstream/<model_id>/health` for `llama-swap` profiles) HTTP 200;
3. `rollback` — automatically restores the previous workload (or cleans up port/remote
                processes back to `keepalive_only`) on cutover failure while always
                keeping `bound/<slot>` and `want/<slot>` intact.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import errno
import fcntl
import hashlib
import inspect
import json
import os
import pathlib
import pwd
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_KC_DIR = os.path.join(_REPO_ROOT, "bin")
if _KC_DIR not in sys.path:
    sys.path.insert(0, _KC_DIR)
import kestrel_common  # noqa: E402

SAFE_ID_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
DEFAULT_PORT_POOL = (18090, 18091, 18092, 18093, 18094, 18095, 18096, 18097, 18098, 18099)
_HOOK_STDERR_TAIL_BYTES = 8192

EXIT_OK = 0
EXIT_CUTOVER_FAILED = 1
EXIT_VALIDATION = 2
EXIT_LOCK_BUSY = 73
EXIT_PREPULL_FAILED = 74
EXIT_SLOT_ABORTED = 75

_REMOTE_KEEPALIVE_CLEANUP_CODE = r"""
import os
import pathlib
import signal
import time


def _is_live_pid(pid, expected_st=""):
    if pid <= 1:
        return False
    try:
        txt = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return False
    rp = txt.rfind(")")
    if rp < 0:
        return False
    rest = txt[rp + 2 :].split()
    if len(rest) < 20 or rest[0] == "Z":
        return False
    return (not expected_st) or (rest[19] == expected_st)


tracked = []
for root_d in ("/content/kestrel-swap", "/content/kestrel-direct", "/content/krea2"):
    for fn in ("llama-swap.pid", "server.pid", "tunnel.pid", "tunnel.spec"):
        fp = os.path.join(root_d, fn)
        if fn.endswith(".pid") and os.path.isfile(fp):
            try:
                parts = pathlib.Path(fp).read_text(encoding="utf-8").split()
                tpid = int(parts[0]) if parts else 0
                tst = parts[1] if len(parts) > 1 else ""
                if _is_live_pid(tpid, tst):
                    tracked.append((tpid, tst, True))
                    try:
                        os.killpg(tpid, signal.SIGTERM)
                    except OSError:
                        os.kill(tpid, signal.SIGTERM)
            except Exception:
                pass
        try:
            os.unlink(fp)
        except OSError:
            pass

_proc_root = os.environ.get("KESTREL_PROC_ROOT") or "/proc"
_ancestors = {os.getpid()}
_cur_p = os.getpid()
for _ in range(64):
    try:
        _st_txt = pathlib.Path(f"{_proc_root}/{_cur_p}/stat").read_text(encoding="utf-8", errors="replace")
        _rp = _st_txt.rfind(")")
        if _rp < 0:
            break
        _ppid = int(_st_txt[_rp + 2:].split()[1])
    except Exception:
        break
    if _ppid <= 1 or _ppid in _ancestors:
        break
    _ancestors.add(_ppid)
    _cur_p = _ppid


def _matches_rollback_target(cmd_bytes):
    argv = [a for a in cmd_bytes.split(b"\x00") if a]
    if not argv:
        return False
    arg0 = os.path.basename(argv[0])
    if arg0 in (b"llama-swap", b"llama-server", b"flyx", b"flyx-server", b"run_flyx.sh", b"run_flyx_server.sh", b"vllm", b"sglang", b"basalt", b"uvicorn"):
        return True
    if any(b"krea2/server.py" in a for a in argv):
        return True
    if arg0.startswith(b"python") or arg0 in (b"sh", b"bash", b"dash"):
        if any(os.path.basename(a) in (b"llama-swap", b"llama-server", b"kestrel_model_runner.py", b"run_llama_server.sh", b"flyx", b"flyx-server", b"run_flyx.sh", b"run_flyx_server.sh", b"vllm", b"sglang", b"basalt", b"uvicorn") for a in argv[1:5]):
            return True
    if arg0.startswith(b"python") and len(argv) >= 3 and argv[1] == b"-c":
        if b"KESTREL_PREPULL_WORKER" in argv[2] or b"KESTREL_TUNNEL_SUPERVISOR" in argv[2]:
            return True
    return False


for entry in (os.listdir(_proc_root) if os.environ.get("KESTREL_SKIP_PROC_RETIRE") != "1" and os.path.isdir(_proc_root) else ()):
    if not entry.isdigit():
        continue
    pid = int(entry)
    if pid <= 1 or pid in _ancestors or not _is_live_pid(pid):
        continue
    try:
        cmd_b = pathlib.Path(f"{_proc_root}/{pid}/cmdline").read_bytes()
    except OSError:
        continue
    if _matches_rollback_target(cmd_b):
        try:
            os.kill(pid, signal.SIGTERM)
            tracked.append((pid, "", False))
        except OSError:
            pass

deadline = time.monotonic() + 1.0
while tracked and time.monotonic() < deadline:
    if not any(_is_live_pid(p, st) for p, st, _ in tracked):
        break
    time.sleep(0.05)

for pid, st, is_pg in tracked:
    if _is_live_pid(pid, st):
        try:
            if is_pg:
                os.killpg(pid, signal.SIGKILL)
            else:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
print("KEEPALIVE_ROLLBACK_CLEAN_OK")
"""


class _SwapInterrupted(BaseException):
    """Raised by SIGTERM/SIGHUP/SIGINT handlers so finally blocks unwind cleanly."""

    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = int(signum)


@dataclasses.dataclass
class SwapPlan:
    ka_dir: str
    slot: str
    runtime: str
    account: str
    tier: str
    acct_cfg: dict
    spec_id: str
    spec_label: str
    log_file: str
    swap_session_id: str
    prev_profile_id: str
    prev_profile: dict
    prev_deploy_mode: str
    prev_supports_deploy: bool
    prev_status: str
    prev_raw_script: str
    prev_script_path: str
    prev_local_port: int
    target_profile_id: str
    target_profile: dict
    target_raw_script: str
    target_script_path: str
    compat_profiles: dict[str, dict]
    port_pool: list[int]
    notify_tg: bool
    force: bool
    last_hook_stderr: str = ""


@contextlib.contextmanager
def _install_swap_signal_handlers():
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    handled = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
    prev_handlers = {sig: signal.getsignal(sig) for sig in handled}

    def _on_signal(signum: int, _frame: object) -> None:
        raise _SwapInterrupted(signum)

    for sig in handled:
        signal.signal(sig, _on_signal)
    try:
        yield
    finally:
        for sig, old_h in prev_handlers.items():
            signal.signal(sig, old_h)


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


# Slot-name normalization is shared with keepalive.sh / scripts/snipe.sh via
# bin/kestrel_common.py (single source of truth, byte-equivalent semantics).
_normalize_full_slot_stem = kestrel_common.normalize_full_slot_stem
normalize_slot_id = kestrel_common.normalize_slot_id
_disambiguate_slot_prefix = kestrel_common.disambiguate_slot_prefix


def _parse_dotenv_kv(raw: str) -> tuple[str, str]:
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        return "", ""
    if line.startswith("export "):
        line = line[7:].strip()
    k, v = [x.strip() for x in line.split("=", 1)]
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        v = v[1:-1]
    return k, v


def load_dotenv_defaults(ka_dir: str) -> None:
    env_p = pathlib.Path(ka_dir, ".env")
    if not env_p.is_file():
        return
    for raw in env_p.read_text(encoding="utf-8").splitlines():
        k, v = _parse_dotenv_kv(raw)
        if (k.startswith("KESTREL_") or k.startswith("TG_")) and k not in os.environ:
            os.environ[k] = v


def _read_json_dict(path: str) -> dict:
    if not os.path.isfile(path):
        return {}
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_json_atomic(path: str, payload: dict, mode: int = 0o600) -> None:
    kestrel_common.atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2), mode=mode)


def _resolve_python_bin(ka_dir: str) -> str:
    for base in (ka_dir, _REPO_ROOT):
        for rel in (".venv/bin/python", "venv/bin/python"):
            cand = os.path.join(base, rel)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    return sys.executable or "python3"


def _is_within_allowed_roots(real_cand: str, ka_dir: str) -> bool:
    return kestrel_common.within_allowed_roots(real_cand, ka_dir, _REPO_ROOT)


def _resolve_script_path(ka_dir: str, raw_script: str) -> str:
    """Resolve deploy_script strictly within realpath(ka_dir) or realpath(_REPO_ROOT)."""
    return kestrel_common.resolve_allowed_deploy_script(raw_script, ka_dir, _REPO_ROOT)


def _parse_compatible_specs(prof: dict) -> list[str]:
    raw_cs = prof.get("compatible_specs")
    if isinstance(raw_cs, (list, tuple, set)):
        return [str(x).strip().lower() for x in raw_cs if str(x).strip()]
    if isinstance(raw_cs, str) and raw_cs.strip():
        return [x.strip().lower() for x in raw_cs.split(",") if x.strip()]
    return []


def is_profile_compatible_with_spec(prof: dict, spec_id: str, ka_dir: str) -> bool:
    raw_script = str(prof.get("deploy_script") or "").strip()
    if not raw_script or not _resolve_script_path(ka_dir, raw_script):
        return False
    comp = _parse_compatible_specs(prof)
    return (not comp) or (spec_id.lower() in comp)


def _profile_display_name(prof: dict, fallback: str) -> str:
    for key in ("short_name", "name", "id"):
        v = str(prof.get(key) or "").strip()
        if v:
            return re.sub(r"\s*\([^)]*\)\s*$", "", v).strip() or v
    return fallback or "keepalive-only"


def _resolve_slot_name(ka_dir: str, raw_slot: str) -> str:
    cand = str(raw_slot or "").strip()
    if cand and SAFE_ID_RE.match(cand) and os.path.isfile(os.path.join(ka_dir, "bound", cand)):
        return cand
    norm = normalize_slot_id(cand)
    if norm and SAFE_ID_RE.match(norm):
        return norm
    return cand if SAFE_ID_RE.match(cand) else ""


def _read_bound_runtime(ka_dir: str, slot: str) -> str:
    bp = pathlib.Path(ka_dir, "bound", slot)
    if not bp.is_file():
        return ""
    try:
        val = bp.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    return val if val.startswith("runtimes/") else ""


def is_slot_still_owned(ka_dir: str, slot: str, expected_runtime: str) -> bool:
    if _read_bound_runtime(ka_dir, slot) != expected_runtime:
        return False
    if not os.path.isfile(os.path.join(ka_dir, "want", slot)):
        return False
    if os.path.isfile(os.path.join(ka_dir, "dead", slot)):
        return False
    return not os.path.isfile(os.path.join(ka_dir, "state", slot, "stop-pending"))


class _FileLock:
    def __init__(self, lock_path: str, non_blocking: bool = False) -> None:
        self.lock_path = lock_path
        self.non_blocking = non_blocking
        self._fp = None

    def __enter__(self) -> "_FileLock":
        os.makedirs(os.path.dirname(os.path.abspath(self.lock_path)), exist_ok=True)
        self._fp = open(self.lock_path, "a+", encoding="utf-8")
        try:
            os.chmod(self.lock_path, 0o600)
        except OSError:
            pass
        flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if self.non_blocking else 0)
        try:
            fcntl.flock(self._fp.fileno(), flags)
        except OSError:
            self._fp.close()
            self._fp = None
            raise
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._fp is not None:
            try:
                fcntl.flock(self._fp.fileno(), fcntl.LOCK_UN)
            finally:
                self._fp.close()
                self._fp = None


def _account_raw_slot_prefix(aid: str, acfg: dict) -> str:
    raw_sl = str(acfg.get("slot") or "").strip()
    raw_pf = str(acfg.get("slot_prefix") or "").strip()
    if raw_pf:
        return raw_pf
    return re.sub(r"-[0-9]{2}$", "", raw_sl) if re.search(r"-[0-9]{2}$", raw_sl) else f"{aid}-slot"


def _slot_has_prefix(slot: str, norm_slot: str, prefix: str) -> bool:
    if not prefix:
        return False
    tag = prefix + "-"
    return slot.startswith(tag) or bool(norm_slot and norm_slot.startswith(tag))


def _build_resolved_account_prefixes(accounts: dict[str, dict]) -> list[tuple[str, str, str, str]]:
    pf_map: dict[str, str] = {}
    resolved: list[tuple[str, str, str, str]] = []
    for aid, acfg in accounts.items():
        if not isinstance(acfg, dict):
            continue
        raw_sl = str(acfg.get("slot") or "").strip()
        raw_pf = _account_raw_slot_prefix(aid, acfg)
        dis_pf = _disambiguate_slot_prefix(raw_pf, pf_map)
        resolved.append((aid, raw_sl, dis_pf, normalize_slot_id(raw_pf)[:28].rstrip("-")))
    return resolved


def _match_slot_prefix_account(slot: str, accounts: dict[str, dict]) -> str:
    ns = normalize_slot_id(slot)
    resolved = _build_resolved_account_prefixes(accounts)
    for aid, raw_sl, _dis_pf, _legacy_pf in resolved:
        norm_sl = normalize_slot_id(raw_sl) if raw_sl else ""
        if slot in (raw_sl, norm_sl) or (ns and ns == norm_sl):
            return aid
    # Longest-prefix-first, exactly like tg_bot._slot_account_for_display,
    # keepalive.sh and snipe.sh: `pro-slot-2-01` belongs to `pro-slot-2`,
    # not to the shorter `pro-slot`.
    pref_pairs: list[tuple[str, str]] = []
    for aid, _raw_sl, dis_pf, legacy_pf in resolved:
        if dis_pf:
            pref_pairs.append((dis_pf, aid))
        if legacy_pf and legacy_pf != dis_pf:
            pref_pairs.append((legacy_pf, aid))
    for pfx, aid in sorted(pref_pairs, key=lambda item: len(item[0]), reverse=True):
        if _slot_has_prefix(slot, ns, pfx):
            return aid
    return next(iter(accounts), "")


def _infer_slot_account(ka_dir: str, slot: str, task: dict, accounts: dict[str, dict]) -> str:
    t_acct = str(task.get("account") or "").strip()
    if t_acct in accounts:
        return t_acct
    ap = pathlib.Path(ka_dir, "state", slot, "account")
    if ap.is_file():
        st_a = ap.read_text(encoding="utf-8").strip()
        if st_a in accounts:
            return st_a
    return _match_slot_prefix_account(slot, accounts)


def _extract_port_pool(raw_cfg: dict) -> list[int]:
    pp = raw_cfg.get("port_pool")
    if isinstance(pp, list) and pp:
        valid = [int(x) for x in pp if 1024 <= int(x) <= 65535 and int(x) not in (22, 1022)]
        if valid:
            return valid
    return list(DEFAULT_PORT_POOL)


def _collect_compatible_profiles(profiles_raw: dict, spec_id: str, ka_dir: str) -> dict[str, dict]:
    compat: dict[str, dict] = {}
    for pid, pcfg in profiles_raw.items():
        pid_s = str(pid).strip()
        if not isinstance(pcfg, dict) or not SAFE_ID_RE.match(pid_s):
            continue
        item = dict(pcfg)
        item["id"] = pid_s
        if is_profile_compatible_with_spec(item, spec_id, ka_dir):
            compat[pid_s] = item
    return compat


def _profile_uses_no_tunnel(prof: dict) -> bool:
    return "local_port" in prof and int(prof.get("local_port") or 0) == 0


def _is_llama_server_profile(prof: dict, raw_script: str = "") -> bool:
    eff_sc = str(raw_script or prof.get("deploy_script") or "").strip()
    return isinstance(prof.get("llama_server"), dict) or os.path.basename(eff_sc) == "llama_server_hook.py"


def _is_llama_swap_profile(prof: dict, raw_script: str) -> bool:
    if _is_llama_server_profile(prof, raw_script):
        return False
    return isinstance(prof.get("llama_swap"), dict) or os.path.basename(str(raw_script or "").strip()) == "llama_swap_hook.py"


def _is_image_server_profile(prof: dict, raw_script: str = "") -> bool:
    eff_sc = str(raw_script or prof.get("deploy_script") or "").strip()
    return isinstance(prof.get("krea2"), dict) or os.path.basename(eff_sc) == "image_server_hook.py"


def _is_managed_llm_hook_profile(prof: dict, raw_script: str) -> bool:
    return _is_llama_server_profile(prof, raw_script) or _is_llama_swap_profile(prof, raw_script)


def _infer_prev_mode_and_status(ka_dir: str, slot: str, task: dict, raw_port: int) -> tuple[str, bool, str]:
    default_mode = "deploy" if (raw_port > 0 or bool(task.get("supports_deploy"))) else "keepalive_only"
    prev_mode = str(task.get("deploy_mode") or default_mode).strip()
    prev_sup = bool(task.get("supports_deploy")) if "supports_deploy" in task else (prev_mode == "deploy")
    fallback_st = "online" if os.path.isfile(os.path.join(ka_dir, "bound", slot)) else ""
    prev_status = str(task.get("status") or fallback_st).strip()
    return prev_mode, prev_sup, prev_status


def _select_prev_profile_dict(prev_pid: str, task: dict, raw_profiles: dict) -> dict:
    snap = task.get("profile_snapshot")
    if isinstance(snap, dict) and str(snap.get("id") or prev_pid).strip() == prev_pid and snap:
        prof = dict(snap)
        prof["id"] = prev_pid
        return prof
    base_prof = raw_profiles.get(prev_pid)
    prof = dict(base_prof) if isinstance(base_prof, dict) else {"id": prev_pid, "name": prev_pid or "keepalive-only"}
    prof.setdefault("id", prev_pid)
    return prof


def _resolve_prev_workload(ka_dir: str, slot: str, task: dict, raw_profiles: dict) -> tuple[str, dict, str, bool, str, str, str, int, str]:
    prev_pid = str(task.get("profile_id") or "").strip()
    prev_prof = _select_prev_profile_dict(prev_pid, task, raw_profiles)
    raw_port = int(task.get("local_port") or 0)
    prev_mode, prev_sup, prev_status = _infer_prev_mode_and_status(ka_dir, slot, task, raw_port)
    prev_raw_sc = str(prev_prof.get("deploy_script") or task.get("deploy_script") or "").strip()
    if prev_raw_sc and "deploy_script" not in prev_prof:
        prev_prof["deploy_script"] = prev_raw_sc
    prev_sc_path = _resolve_script_path(ka_dir, prev_raw_sc) if prev_mode == "deploy" else ""
    prev_port = raw_port if prev_mode == "deploy" else 0
    log_file = str(task.get("log_file") or os.path.join(ka_dir, "logs", f"sniper_{slot}.log")).strip()
    return prev_pid, prev_prof, prev_mode, prev_sup, prev_status, prev_raw_sc, prev_sc_path, prev_port, log_file


def _resolve_slot_spec_meta(task: dict, raw_cfg: dict) -> tuple[str, str]:
    spec_id = str(task.get("spec_id") or raw_cfg.get("default_spec") or "l4").strip().lower()
    cat = raw_cfg.get("hardware_catalog")
    scfg = cat.get(spec_id) if isinstance(cat, dict) and isinstance(cat.get(spec_id), dict) else {}
    spec_label = str(task.get("spec_label") or scfg.get("short_label") or spec_id.upper()).strip()
    return spec_id, spec_label


def _load_validated_target_profile(ka_dir: str, raw_profiles: dict, t_pid: str, spec_id: str) -> tuple[dict | None, str, str, str]:
    entry = raw_profiles.get(t_pid)
    if not isinstance(entry, dict):
        return None, "", "", f"unknown profile {t_pid!r} in profiles.json"
    target_prof = dict(entry)
    target_prof["id"] = t_pid
    t_raw_script = str(target_prof.get("deploy_script") or "").strip()
    t_script_path = _resolve_script_path(ka_dir, t_raw_script)
    if not t_raw_script or not t_script_path:
        return None, "", "", f"profile {t_pid!r} has no valid deploy_script inside allowed workspace"
    if not is_profile_compatible_with_spec(target_prof, spec_id, ka_dir):
        return None, "", "", f"profile {t_pid!r} is incompatible with slot spec {spec_id!r}"
    return target_prof, t_raw_script, t_script_path, ""


def _load_profiles_and_accounts(ka_dir: str) -> tuple[dict, dict, dict]:
    raw_cfg = _read_json_dict(os.path.join(ka_dir, "profiles.json"))
    raw_profiles = raw_cfg.get("profiles") if isinstance(raw_cfg.get("profiles"), dict) else {}
    raw_accts = raw_cfg.get("accounts") if isinstance(raw_cfg.get("accounts"), dict) else {}
    return raw_cfg, raw_profiles, raw_accts


def _task_deploy_state_stale(ka_dir: str, slot: str) -> bool:
    """F2: stale deploying task with no live sniper/hot-swap must not block /switch."""
    try:
        ev = kestrel_common.evaluate_stale_slot_task(ka_dir, slot)
    except Exception:
        return False
    return ev.get("kind") == "stale"


def build_swap_plan(
    ka_dir: str,
    raw_slot: str,
    target_profile_id: str,
    notify_tg: bool = False,
    force: bool = False,
) -> tuple[SwapPlan | None, str]:
    t_pid = str(target_profile_id or "").strip()
    if not SAFE_ID_RE.match(t_pid):
        return None, f"invalid target profile id: {target_profile_id!r}"
    slot = _resolve_slot_name(ka_dir, raw_slot)
    runtime = _read_bound_runtime(ka_dir, slot) if slot else ""
    if not runtime or not is_slot_still_owned(ka_dir, slot, runtime):
        return None, f"slot {raw_slot!r} is not actively bound to a live runtime"

    raw_cfg, raw_profiles, raw_accts = _load_profiles_and_accounts(ka_dir)
    task = _read_json_dict(os.path.join(ka_dir, "state", "tasks", f"{slot}.json"))
    if str(task.get("status") or "").strip() == "deploying" and not _task_deploy_state_stale(ka_dir, slot):
        return None, f"slot {slot!r} is currently deploying; wait for initial deployment to finish"
    acct = _infer_slot_account(ka_dir, slot, task, raw_accts)
    if acct not in raw_accts:
        return None, f"unable to resolve account for slot {slot!r}"

    acct_cfg = dict(raw_accts[acct])
    tier = str(acct_cfg.get("tier") or task.get("tier") or acct).strip()
    spec_id, spec_label = _resolve_slot_spec_meta(task, raw_cfg)
    target_prof, t_raw_script, t_script_path, err = _load_validated_target_profile(ka_dir, raw_profiles, t_pid, spec_id)
    if target_prof is None:
        return None, err

    prev_pid, prev_prof, prev_mode, prev_sup, prev_status, prev_raw_sc, prev_sc_path, prev_port, log_file = _resolve_prev_workload(
        ka_dir, slot, task, raw_profiles
    )
    return (
        SwapPlan(
            ka_dir=ka_dir,
            slot=slot,
            runtime=runtime,
            account=acct,
            tier=tier,
            acct_cfg=acct_cfg,
            spec_id=spec_id,
            spec_label=spec_label,
            log_file=log_file,
            swap_session_id=sanitize_colab_session_id(f"swap-{slot}"),
            prev_profile_id=prev_pid,
            prev_profile=prev_prof,
            prev_deploy_mode=prev_mode,
            prev_supports_deploy=prev_sup,
            prev_status=prev_status,
            prev_raw_script=prev_raw_sc,
            prev_script_path=prev_sc_path,
            prev_local_port=prev_port,
            target_profile_id=t_pid,
            target_profile=target_prof,
            target_raw_script=t_raw_script,
            target_script_path=t_script_path,
            compat_profiles=_collect_compatible_profiles(raw_profiles, spec_id, ka_dir),
            port_pool=_extract_port_pool(raw_cfg),
            notify_tg=notify_tg,
            force=bool(force),
        ),
        "",
    )


def _append_slot_log(plan: SwapPlan, msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    line = f"[{ts}] [{plan.slot}] {msg}"
    print(line, flush=True)
    try:
        os.makedirs(os.path.dirname(os.path.abspath(plan.log_file)), exist_ok=True)
        with open(plan.log_file, "a", encoding="utf-8") as lf:
            lf.write(line + "\n")
    except OSError:
        pass


def _notify_telegram(plan: SwapPlan, text: str) -> None:
    if not plan.notify_tg:
        return
    candidates = [
        os.environ.get("TG_NOTIFY", "").strip(),
        os.environ.get("KA_TG_NOTIFY", "").strip(),
        os.path.join(plan.ka_dir, "bin", "tg_notify.sh"),
        os.path.join(_REPO_ROOT, "bin", "tg_notify.sh"),
    ]
    for bin_p in candidates:
        if bin_p and os.path.isfile(bin_p) and os.access(bin_p, os.X_OK):
            try:
                subprocess.run([bin_p, text], timeout=15, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass
            return


def _write_switch_progress(plan: SwapPlan, phase: str, started_at: float) -> None:
    st_path = os.path.join(plan.ka_dir, "state", plan.slot, "switch_state.json")
    _write_json_atomic(
        st_path,
        {
            "slot": plan.slot,
            "from_profile": plan.prev_profile_id,
            "to_profile": plan.target_profile_id,
            "to_name": _profile_display_name(plan.target_profile, plan.target_profile_id),
            "phase": phase,
            "pid": os.getpid(),
            "runtime_name": plan.runtime,
            "started_at": started_at,
            "updated_at": time.time(),
        },
    )


def _inspect_hook_capabilities(script_path: str) -> tuple[bool, bool, bool]:
    try:
        txt = pathlib.Path(script_path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False, False, False
    has_phases = "KESTREL_SUPPORTS_DEPLOY_PHASES" in txt
    return has_phases, (has_phases or "--force" in txt), (has_phases or "--profile" in txt)


def _terminate_child_proc_group(proc: subprocess.Popen) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if proc.poll() is not None:
            break
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            try:
                proc.send_signal(sig)
            except OSError:
                break
        try:
            proc.wait(timeout=1.0 if sig == signal.SIGTERM else 0.5)
        except subprocess.TimeoutExpired:
            continue
    if proc.poll() is None:
        proc.wait()


def _resolve_hook_phase_timeout(profile: dict, phase: str) -> float:
    """Bounded timeout for one hook phase subprocess.

    KESTREL_HOOK_PHASE_TIMEOUT_SEC (positive float) wins; otherwise a profile may
    declare `<phase>_timeout_sec` / `hook_phase_timeout_sec` (root or
    llama_server block); otherwise a safe per-phase default applies.
    """
    raw = str(os.environ.get("KESTREL_HOOK_PHASE_TIMEOUT_SEC") or "").strip()
    if raw:
        try:
            val = float(raw)
        except ValueError:
            val = 0.0
        if val > 0:
            return val
    blocks: list[dict] = [profile] if isinstance(profile, dict) else []
    ls = profile.get("llama_server") if isinstance(profile, dict) else None
    if isinstance(ls, dict):
        blocks.append(ls)
    for blk in blocks:
        for key in (f"{phase}_timeout_sec", "hook_phase_timeout_sec"):
            try:
                val = float(blk.get(key) or 0.0)
            except (TypeError, ValueError):
                continue
            if val > 0:
                return val
    return {"prepull": 1800.0, "rollback": 300.0}.get(phase, 900.0)


def _resolve_plan_account_proxy(plan: SwapPlan, token_file: str = "") -> str:
    acct_cfg = getattr(plan, "acct_cfg", None)
    if not isinstance(acct_cfg, dict):
        acct_cfg = {}
    tf = str(token_file or "").strip()
    if not tf:
        raw_tf = str(acct_cfg.get("token_file") or "").strip()
        if raw_tf:
            exp_tf = os.path.expanduser(raw_tf)
            tf = os.path.abspath(exp_tf) if os.path.isabs(exp_tf) else os.path.abspath(os.path.join(plan.ka_dir, exp_tf))
        else:
            tf = os.path.abspath(os.path.join(plan.ka_dir, "accounts", plan.account, ".config", "colab-cli", "token.json"))
    env_pf = os.environ.get("KA_PROFILES_FILE", "").strip()
    cfg_p = os.path.expanduser(env_pf) if env_pf else os.path.join(plan.ka_dir, "profiles.json")
    if os.path.exists(cfg_p):
        return kestrel_common.resolve_account_proxy(
            ka_dir=plan.ka_dir,
            account=plan.account,
            token_file=tf,
            profiles_path=cfg_p,
        )
    if "proxy" in acct_cfg and acct_cfg.get("proxy") is not None:
        return kestrel_common.validate_account_proxy(acct_cfg.get("proxy"))
    return ""


def _invoke_hook_phase(
    plan: SwapPlan,
    script_path: str,
    phase_profile_id: str,
    phase_profile: dict,
    phase: str,
    local_port: int,
    force_hook: bool = False,
) -> int:
    has_phases, has_force, has_prof_arg = _inspect_hook_capabilities(script_path)
    if phase == "prepull" and not has_phases:
        return 0
    try:
        eff_proxy = _resolve_plan_account_proxy(plan)
    except ValueError as exc:
        err_line = f"[hot_swap] invalid account proxy for {plan.account}: {kestrel_common.redact_secrets_text(exc)}\n"
        sys.stderr.write(err_line)
        sys.stderr.flush()
        plan.last_hook_stderr = err_line
        return EXIT_VALIDATION
    cmd = [
        _resolve_python_bin(plan.ka_dir),
        script_path,
        plan.runtime,
        "--account",
        plan.account,
        "--slot",
        plan.slot,
        "--spec-label",
        plan.spec_label,
        "--local-port",
        str(local_port),
        "--log-file",
        plan.log_file,
    ]
    if phase in ("cutover", "rollback") and has_force and (plan.force or force_hook or not has_phases):
        cmd.append("--force")
    if has_prof_arg and phase_profile_id:
        cmd.extend(["--profile", phase_profile_id])
    if has_phases:
        cmd.extend(["--phase", phase])

    compat_json = json.dumps(plan.compat_profiles, ensure_ascii=False)
    need_compat_file = len(compat_json.encode("utf-8")) > 120000
    compat_dir = os.path.join(plan.ka_dir, "state", plan.slot) if need_compat_file else ""
    compat_file = ""
    env = dict(
        os.environ,
        KESTREL_HOME=str(plan.ka_dir),
        KESTREL_HOT_SWAP="1",
        KESTREL_DEPLOY_PHASE=phase,
        KESTREL_PROFILE_ID=phase_profile_id,
        KESTREL_PREV_PROFILE_ID=plan.prev_profile_id,
        KESTREL_TARGET_PROFILE_ID=plan.target_profile_id,
        KESTREL_SPEC_ID=plan.spec_id,
        KESTREL_MCP_SESSION_ID=plan.swap_session_id,
        KESTREL_PROFILE_JSON=json.dumps(phase_profile, ensure_ascii=False),
        KESTREL_COMPATIBLE_PROFILES_JSON="" if need_compat_file else compat_json,
        KESTREL_COMPATIBLE_PROFILES_FILE="",
    )
    if eff_proxy:
        env["KESTREL_ACCOUNT_PROXY"] = eff_proxy
    else:
        env.pop("KESTREL_ACCOUNT_PROXY", None)
    # Creation, write AND Popen live in one try/finally so ANY failure (including
    # a spawn error) still removes the secret-carrying spill file. tempfile.mkstemp
    # uses O_CREAT | O_EXCL (never follows symlinks, unique per call) and fchmod
    # guarantees 0600 from creation.
    # Hook stderr is captured to a temp file instead of being inherited so the
    # caller can inspect the tail for transient Colab control-plane errors; the
    # tail is then replayed verbatim to our own stderr to preserve log behavior.
    err_fp = tempfile.TemporaryFile()
    phase_timeout = _resolve_hook_phase_timeout(phase_profile, phase)
    timed_out = False
    try:
        if need_compat_file:
            # A single env string is capped at 128 KiB (MAX_ARG_STRLEN); overflow it to a
            # unique slot-local 0600 temp file and hand the hook the path instead.
            os.makedirs(compat_dir, exist_ok=True)
            compat_fd, compat_file = tempfile.mkstemp(
                prefix=".compat-profiles-",
                suffix=".json",
                dir=compat_dir,
            )
            try:
                os.fchmod(compat_fd, 0o600)
                cf = os.fdopen(compat_fd, "w", encoding="utf-8")
                compat_fd = -1
                with cf:
                    cf.write(compat_json)
            except BaseException:
                if compat_fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(compat_fd)
                raise
            env["KESTREL_COMPATIBLE_PROFILES_FILE"] = compat_file
        proc = subprocess.Popen(cmd, env=env, start_new_session=True, stdin=subprocess.DEVNULL, stderr=err_fp)
        try:
            try:
                rc = int(proc.wait(timeout=phase_timeout))
            except subprocess.TimeoutExpired:
                # A hung hook must never keep switch.lock forever: kill the whole
                # child process group and report 124 (timeout) like timeout(1).
                timed_out = True
                rc = 124
                _terminate_child_proc_group(proc)
        finally:
            if proc.poll() is None:
                _terminate_child_proc_group(proc)
    finally:
        try:
            err_fp.seek(0, os.SEEK_END)
            err_size = err_fp.tell()
            err_fp.seek(max(0, err_size - _HOOK_STDERR_TAIL_BYTES), os.SEEK_SET)
            tail = err_fp.read(_HOOK_STDERR_TAIL_BYTES)
        finally:
            err_fp.close()
        if compat_file:
            # The compat JSON carries tunnel material; never leave a third secret copy
            # lying around in state/<slot>/ after the hook has consumed it.
            with contextlib.suppress(OSError):
                os.unlink(compat_file)
    tail_text = tail.decode("utf-8", "replace")
    if timed_out:
        tail_text += f"\n[hot_swap] hook phase {phase} timed out after {phase_timeout:g}s; child process group terminated\n"
    if tail_text:
        sys.stderr.write(tail_text)
        sys.stderr.flush()
    plan.last_hook_stderr = tail_text
    return rc


def _get_listening_tcp_ports() -> set[int]:
    try:
        proc = subprocess.run(["ss", "-ltn"], capture_output=True, text=True, timeout=5, check=False)
    except Exception:
        return set()
    ports: set[int] = set()
    for m in re.finditer(r":(\d{2,5})\s", proc.stdout or ""):
        ports.add(int(m.group(1)))
    return ports


def _is_task_slot_live(ka_dir: str, slot_name: str, td: dict) -> bool:
    if not slot_name or os.path.isfile(os.path.join(ka_dir, "dead", slot_name)):
        return False
    markers = (
        os.path.join(ka_dir, "want", slot_name),
        os.path.join(ka_dir, "bound", slot_name),
        os.path.join(ka_dir, "state", slot_name, "stop-pending"),
    )
    if any(os.path.isfile(p) for p in markers):
        return True
    if str(td.get("status") or "") in ("sniping", "deploying"):
        ts = float(td.get("updated_at") or td.get("created_at") or 0.0)
        return (time.time() - ts) < 45.0
    return False


def _collect_claimed_task_ports(ka_dir: str, exclude_slot: str) -> set[int]:
    tasks_dir = os.path.join(ka_dir, "state", "tasks")
    if not os.path.isdir(tasks_dir):
        return set()
    # M3: read profiles.json once so a v0.4.2 sibling task (no extra_local_ports
    # key) still resolves its profile's secondary tunnels.
    cfg = _read_json_dict(os.path.join(ka_dir, "profiles.json"))
    profs = cfg.get("profiles") if isinstance(cfg.get("profiles"), dict) else {}
    claimed: set[int] = set()
    inactive = {"stopped", "quota_capped", "entitlement_error"}
    for fn in os.listdir(tasks_dir):
        if fn.endswith(".json") and not fn.startswith(".") and fn != f"{exclude_slot}.json":
            slot_name = fn[:-5]
            td = _read_json_dict(os.path.join(tasks_dir, fn))
            if str(td.get("status") or "") in inactive or not _is_task_slot_live(ka_dir, slot_name, td):
                continue
            # F3: a sibling's secondary tunnels are as protected as its primary
            # port, so neither _allocate_port_locked nor _cleanup_host_relay_port
            # can steal or SIGTERM them.
            claimed |= kestrel_common.slot_port_set(
                td.get("local_port"),
                kestrel_common.task_extra_local_ports(td, ka_dir=ka_dir, profiles=profs),
            )
    return claimed


def _slot_existing_extra_ports(
    ka_dir: str, slot: str, prev_profile: dict | None = None
) -> set[int]:
    """Secondary tunnel ports this slot already owns.

    M3: a v0.4.2 task json carries no `extra_local_ports` key even though its
    dual-mode tunnels are still listening; fall back to the task's
    `profile_snapshot` and the plan's previous profile so /redeploy and a forced
    /switch recognise them as the slot's own ports instead of aborting.
    """
    td = _read_json_dict(os.path.join(ka_dir, "state", "tasks", f"{slot}.json"))
    raw_ports = td.get("extra_local_ports")
    ports = set(kestrel_common.normalize_port_list(raw_ports))
    explicit_empty = (
        "extra_local_ports" in td and raw_ports is not None and not ports
        and str(td.get("status") or "").strip() != "deploying"
    )
    snap = td.get("profile_snapshot")
    if isinstance(snap, dict) and not explicit_empty:
        ports |= set(_profile_extra_local_ports(snap))
    if isinstance(prev_profile, dict):
        ports |= set(_profile_extra_local_ports(prev_profile))
    return ports


def _target_extra_ports_conflict(
    plan: SwapPlan, sibling_ports: set[int], listening: set[int] | None = None
) -> bool:
    """S5: target profile extras must not collide with a sibling slot or a foreign listener.

    Ports the slot already owns (its current local_port and its own
    extra_local_ports) are not conflicts.
    """
    extras = _profile_extra_local_ports(plan.target_profile)
    if not extras:
        return False
    if any(p in sibling_ports for p in extras):
        return True
    if listening is None:
        listening = _get_listening_tcp_ports()
    own = _slot_existing_extra_ports(plan.ka_dir, plan.slot, getattr(plan, "prev_profile", None))
    if plan.prev_local_port > 0:
        own.add(plan.prev_local_port)
    return any(p in listening and p not in own for p in extras)


def _allocate_port_locked(plan: SwapPlan) -> int:
    sibling_ports = _collect_claimed_task_ports(plan.ka_dir, plan.slot)
    listening = _get_listening_tcp_ports()
    if _target_extra_ports_conflict(plan, sibling_ports, listening):
        return 0
    used = listening | sibling_ports | set(_profile_extra_local_ports(plan.target_profile))
    pref = int(plan.target_profile.get("local_port") or 0)
    ordered = ([pref] if pref in plan.port_pool else []) + [p for p in plan.port_pool if p != pref]
    return next((cand for cand in ordered if cand not in used), 0)


def _update_task_locked(plan: SwapPlan, updates: dict) -> bool:
    lock_p = os.path.join(plan.ka_dir, "state", "tasks.lock")
    t_path = os.path.join(plan.ka_dir, "state", "tasks", f"{plan.slot}.json")
    with _FileLock(lock_p):
        if not is_slot_still_owned(plan.ka_dir, plan.slot, plan.runtime):
            return False
        data = _read_json_dict(t_path)
        if not data:
            data = {
                "slot": plan.slot,
                "account": plan.account,
                "tier": plan.tier,
                "spec_id": plan.spec_id,
                "spec_label": plan.spec_label,
                "runtime_name": plan.runtime,
                "log_file": plan.log_file,
                "created_at": time.time(),
            }
        data.update(updates)
        data["updated_at"] = time.time()
        _write_json_atomic(t_path, data, mode=0o600)
    return True


def _extract_primary_swap_model_id(prof: dict, sw: dict) -> str:
    nested = sw.get("models")
    if isinstance(nested, dict) and nested:
        first_k = sorted(nested)[0]
        first_v = nested[first_k]
        return str((first_v.get("model_id") if isinstance(first_v, dict) else "") or first_k).strip()
    return str(sw.get("model_id") or prof.get("id") or "").strip()


def _normalize_probe_path(raw_path: object) -> str:
    p = str(raw_path or "").strip()
    if not p:
        return ""
    return p if p.startswith("/") else f"/{p}"


def _resolve_health_probe_path(prof: dict) -> str:
    explicit = _normalize_probe_path(prof.get("health_path"))
    if explicit:
        return explicit
    for key in ("llama_server", "krea2"):
        block = prof.get(key)
        if isinstance(block, dict):
            path = _normalize_probe_path(block.get("health_path")) or _normalize_probe_path(block.get("check_endpoint"))
            if path:
                return path
    if _is_llama_server_profile(prof) or _is_image_server_profile(prof):
        return "/health"
    sw = prof.get("llama_swap")
    if not isinstance(sw, dict):
        return "/health"
    sw_hp = _normalize_probe_path(sw.get("health_path"))
    if sw_hp:
        return sw_hp
    mid = _extract_primary_swap_model_id(prof, sw)
    return f"/upstream/{urllib.parse.quote(mid, safe='')}/health" if mid else "/health"


def _profile_extra_local_ports(prof: dict) -> list[int]:
    """Optional extra host-side tunnel ports (e.g. dual-model M2) to health-probe."""
    blocks = [prof]
    for sub_key in ("llama_server", "krea2"):
        sub = prof.get(sub_key)
        if isinstance(sub, dict):
            blocks.append(sub)
    out: list[int] = []
    for blk in blocks:
        raw = blk.get("extra_local_ports")
        if not isinstance(raw, (list, tuple)):
            continue
        for item in raw:
            try:
                p = int(item)
            except (TypeError, ValueError):
                continue
            if 1 <= p <= 65535 and p not in out:
                out.append(p)
    return out


def _profile_defers_health(prof: dict) -> bool:
    if "deferred_health" in prof and prof.get("deferred_health") is not None:
        return bool(prof.get("deferred_health"))
    ls = prof.get("llama_server")
    if isinstance(ls, dict) and "deferred_health" in ls and ls.get("deferred_health") is not None:
        return bool(ls.get("deferred_health"))
    k2 = prof.get("krea2")
    if isinstance(k2, dict):
        return bool(k2.get("deferred_health", True))
    return False


def _resolve_swap_health_timeout(prof: dict) -> float:
    """Host-side cutover health budget.

    Deferred-health profiles return from the hook as soon as the process survives
    spawn; the real readiness wait happens here. A 15s default is shorter than any
    realistic cold engine load, so deferred profiles default to max(1200s, their
    own configured startup/health timeout). Everything else keeps the 15s default.
    An explicit KESTREL_SWAP_HEALTH_TIMEOUT always wins.
    """
    raw = str(os.environ.get("KESTREL_SWAP_HEALTH_TIMEOUT") or "").strip()
    if raw:
        try:
            return max(0.5, float(raw))
        except ValueError:
            pass
    if _profile_defers_health(prof):
        blocks = [prof]
        for sub_key in ("llama_server", "krea2"):
            sub = prof.get(sub_key)
            if isinstance(sub, dict):
                blocks.append(sub)
        base = 0.0
        for blk in blocks:
            for key in ("health_timeout_sec", "startup_timeout_sec"):
                try:
                    base = max(base, float(blk.get(key) or 0.0))
                except (TypeError, ValueError):
                    continue
        return max(1200.0, base)
    return 15.0


def _probe_local_health_state(url: str) -> tuple[bool, str]:
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            if int(resp.status) != 200:
                return False, ""
            body = resp.read(8192)
    except urllib.error.HTTPError as exc:
        fatal = ""
        if int(exc.code) == 503:
            try:
                err_parsed = json.loads(exc.read(8192).decode("utf-8", errors="replace"))
                if isinstance(err_parsed, dict):
                    fatal = str(err_parsed.get("load_error") or "").strip()
            except Exception:
                fatal = ""
        exc.close()
        return False, fatal
    except (urllib.error.URLError, OSError, ValueError):
        return False, ""
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return True, ""
    try:
        parsed = json.loads(text)
    except ValueError:
        return True, ""
    if isinstance(parsed, dict):
        fatal = str(parsed.get("load_error") or "").strip()
        if fatal:
            return False, fatal
        if "loaded" in parsed:
            return (parsed["loaded"] is True), ""
    return True, ""


def _probe_local_health_once(url: str) -> bool:
    ok, _ = _probe_local_health_state(url)
    return ok


def _wait_local_health(port: int, prof: dict) -> bool:
    if port <= 0 or bool(prof.get("skip_local_health_check")) or os.environ.get("KESTREL_SKIP_LOCAL_HEALTH") == "1":
        return True
    timeout_s = _resolve_swap_health_timeout(prof)
    deadline = time.monotonic() + timeout_s
    probe_path = _resolve_health_probe_path(prof)
    ports = [port] + [p for p in _profile_extra_local_ports(prof) if p != port]
    urls = [f"http://127.0.0.1:{p}{probe_path}" for p in ports]
    while True:
        all_ok = True
        for u in urls:
            ok, fatal = _probe_local_health_state(u)
            if fatal:
                return False
            if not ok:
                all_ok = False
                break
        if all_ok:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.35)


def _load_colab_mcp(
    timeout: float,
    token_file: str,
    quota_project: str,
    proxy: str | None = None,
):
    for bdir in (os.path.join(_REPO_ROOT, "bin"),):
        if os.path.isdir(bdir) and bdir not in sys.path:
            sys.path.insert(0, bdir)
    from colab_mcp import ColabMCP  # type: ignore

    return ColabMCP(timeout=timeout, token_file=token_file, quota_project=quota_project, proxy=proxy)


def _invoke_colab_mcp(timeout: float, token_file: str, quota_project: str, proxy: str):
    supports_proxy = True
    side_eff = getattr(_load_colab_mcp, "side_effect", None)
    sig_target = side_eff if callable(side_eff) else _load_colab_mcp
    try:
        sig = inspect.signature(sig_target)
        supports_proxy = "proxy" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
    except (TypeError, ValueError):
        supports_proxy = True
    if supports_proxy or proxy:
        return _load_colab_mcp(timeout, token_file, quota_project, proxy=proxy)
    return _load_colab_mcp(timeout, token_file, quota_project)


def _resolve_mcp_creds(plan: SwapPlan) -> tuple[str, str, bool]:
    raw_tf = str(plan.acct_cfg.get("token_file") or "").strip()
    if raw_tf:
        exp_tf = os.path.expanduser(raw_tf)
        tf = os.path.abspath(exp_tf) if os.path.isabs(exp_tf) else os.path.abspath(os.path.join(plan.ka_dir, exp_tf))
    else:
        tf = os.path.abspath(os.path.join(plan.ka_dir, "accounts", plan.account, ".config", "colab-cli", "token.json"))
    qp = str(plan.acct_cfg.get("quota_project") or "").strip()
    tok_obj = _read_json_dict(tf)
    has_creds = bool(tok_obj.get("refresh_token") or tok_obj.get("token") or tok_obj.get("access_token"))
    is_mocked = getattr(_load_colab_mcp, "__module__", "") != __name__
    return tf, qp, bool(qp and (has_creds or is_mocked))


def _safe_close_mcp(mcp: object) -> None:
    close_fn = getattr(mcp, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


def _cleanup_swap_mcp_session(plan: SwapPlan) -> None:
    if os.environ.get("KESTREL_SKIP_MCP_SESSION_CLEANUP") == "1":
        return
    if not is_slot_still_owned(plan.ka_dir, plan.slot, plan.runtime):
        return
    tf, qp, ready = _resolve_mcp_creds(plan)
    if not ready:
        return
    mcp = None
    try:
        eff_proxy = _resolve_plan_account_proxy(plan, token_file=tf)
        mcp = _invoke_colab_mcp(8.0, tf, qp, eff_proxy)
        mcp.call("delete_session", {"name": f"{plan.runtime}/sessions/{plan.swap_session_id}"})
    except Exception:
        pass
    finally:
        _safe_close_mcp(mcp)


def _cleanup_remote_keepalive_rollback(plan: SwapPlan) -> None:
    if not is_slot_still_owned(plan.ka_dir, plan.slot, plan.runtime):
        return
    tf, qp, ready = _resolve_mcp_creds(plan)
    if not ready:
        return
    mcp = None
    try:
        eff_proxy = _resolve_plan_account_proxy(plan, token_file=tf)
        mcp = _invoke_colab_mcp(12.0, tf, qp, eff_proxy)
        want_sess = f"{plan.runtime}/sessions/{plan.swap_session_id}"
        listed = mcp.call("list_sessions", {"parent": plan.runtime})
        sessions = listed.get("sessions") if isinstance(listed, dict) else []
        if not any(isinstance(x, dict) and x.get("name") == want_sess for x in (sessions or [])):
            mcp.call("create_session", {"parent": plan.runtime, "sessionId": plan.swap_session_id})
        exec_fn = getattr(mcp, "call_reattaching", None) or mcp.call
        exec_fn(
            "execute_code",
            {"session": want_sess, "code": _REMOTE_KEEPALIVE_CLEANUP_CODE, "executionId": str(uuid.uuid4())},
        )
    except Exception:
        pass
    finally:
        _safe_close_mcp(mcp)


def _allowed_relay_users() -> set[str]:
    users = {"relay"}
    env_u = os.environ.get("KESTREL_RELAY_USER", "").strip()
    if env_u:
        users.add(env_u)
    if os.geteuid() != 0:
        with contextlib.suppress(Exception):
            users.add(pwd.getpwuid(os.geteuid()).pw_name)
    return users


def _is_pid_running_non_zombie(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        txt = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    rp = txt.rfind(")")
    return rp >= 0 and not txt[rp + 1 :].lstrip().startswith("Z")


def _is_relay_or_forwarder_pid(pid: int, port: int) -> bool:
    if pid <= 1 or pid == os.getpid():
        return False
    try:
        proc = subprocess.run(["ps", "-o", "user=,comm=", "-p", str(pid)], capture_output=True, text=True, timeout=3, check=False)
        row = (proc.stdout or "").strip().splitlines()
        if row:
            cols = row[0].split(None, 1)
            if len(cols) == 2 and cols[0].strip() in _allowed_relay_users() and os.path.basename(cols[1].strip()) in ("sshd", "sshd-session"):
                return True
        raw_cmd = pathlib.Path(f"/proc/{pid}/cmdline").read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return False
    return str(port) in raw_cmd and any(k in raw_cmd for k in ("ssh", "autossh", "socat", "kestrel_test_relay"))


def _extract_port_listener_pids(ss_out: str, port: int) -> list[int]:
    targets = {f"127.0.0.1:{port}", f"[::1]:{port}", f"0.0.0.0:{port}", f"[::]:{port}", f"*:{port}"}
    pids: list[int] = []
    for line in (ss_out or "").splitlines():
        cols = line.split()
        local_col = cols[3] if (len(cols) >= 5 and cols[0] == "LISTEN") else (cols[2] if len(cols) >= 4 else "")
        if local_col in targets:
            for m in re.findall(r"\bpid=(\d+)\b", line):
                val = int(m)
                if val > 1 and val not in pids:
                    pids.append(val)
    return pids


def _escalate_lingering_pids(pids: list[int], timeout_s: float = 1.0) -> None:
    if not pids:
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not any(_is_pid_running_non_zombie(p) for p in pids):
            return
        time.sleep(0.05)
    for pid in pids:
        if _is_pid_running_non_zombie(pid):
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)


def _cleanup_host_relay_port(ka_dir: str, slot: str, port: int) -> list[int]:
    if port < 1024 or port > 65535 or port in (22, 1022):
        return []
    if port in _collect_claimed_task_ports(ka_dir, slot):
        return []
    try:
        proc = subprocess.run(["ss", "-ltnp"], capture_output=True, text=True, timeout=5, check=False)
    except Exception:
        return []
    cleaned: list[int] = []
    for pid in _extract_port_listener_pids(proc.stdout or "", port):
        if not _is_relay_or_forwarder_pid(pid, port):
            continue
        try:
            os.kill(pid, signal.SIGTERM)
            cleaned.append(pid)
        except OSError:
            continue
    _escalate_lingering_pids(cleaned, timeout_s=1.0)
    return cleaned


def _cleanup_cross_hook_transition(
    plan: SwapPlan,
    from_prof: dict,
    from_raw_script: str,
    from_port: int,
    to_prof: dict,
    to_raw_script: str,
    to_port: int,
) -> None:
    from_is_llm = _is_managed_llm_hook_profile(from_prof, from_raw_script)
    to_is_llm = _is_managed_llm_hook_profile(to_prof, to_raw_script)
    from_is_img = _is_image_server_profile(from_prof, from_raw_script)
    to_is_img = _is_image_server_profile(to_prof, to_raw_script)
    if (from_is_llm and not to_is_llm) or (from_is_img and not to_is_img):
        _cleanup_remote_keepalive_rollback(plan)
    to_ports = {p for p in ([to_port] + _profile_extra_local_ports(to_prof)) if p > 0}
    from_ports = [p for p in ([from_port] + _profile_extra_local_ports(from_prof)) if p > 0]
    for fp in dict.fromkeys(from_ports):
        if fp not in to_ports:
            _cleanup_host_relay_port(plan.ka_dir, plan.slot, fp)


def _is_local_tunnel_responsive(port: int, timeout: float = 1.5) -> bool:
    if port <= 0:
        return False
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/health", method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = int(resp.status)
            return 200 <= code < 600
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        exc.close()
        return 200 <= code < 600
    except Exception:
        return False


def _ensure_clean_target_relay_port(plan: SwapPlan, port: int, prev_port: int = 0) -> bool:
    if port <= 0:
        return plan.force
    if plan.force or prev_port != port or not _is_local_tunnel_responsive(port, timeout=1.5):
        _cleanup_host_relay_port(plan.ka_dir, plan.slot, port)
        return True
    return False


def _rollback_to_deploy_profile(plan: SwapPlan, prev_name: str, tgt_name: str, target_port: int = 0) -> int:
    _cleanup_cross_hook_transition(
        plan,
        plan.target_profile,
        plan.target_raw_script,
        target_port,
        plan.prev_profile,
        plan.prev_raw_script,
        plan.prev_local_port,
    )
    force_rb = _ensure_clean_target_relay_port(plan, plan.prev_local_port, target_port)
    rb_rc = _invoke_hook_phase(
        plan,
        plan.prev_script_path,
        plan.prev_profile_id,
        plan.prev_profile,
        "rollback",
        plan.prev_local_port,
        force_hook=force_rb,
    )
    if rb_rc == 0 and _wait_local_health(plan.prev_local_port, plan.prev_profile):
        committed = _update_task_locked(
            plan,
            {
                "profile_id": plan.prev_profile_id,
                "profile_snapshot": dict(plan.prev_profile),
                "supports_deploy": True,
                "deploy_mode": "deploy",
                "deploy_script": plan.prev_raw_script,
                "local_port": plan.prev_local_port,
                "extra_local_ports": _profile_extra_local_ports(plan.prev_profile),
                "status": "online",
                "runtime_name": plan.runtime,
                "last_error": f"hot_swap_rolled_back:{plan.target_profile_id}",
            },
        )
        if not committed:
            return EXIT_SLOT_ABORTED
        _append_slot_log(plan, f"[deploy] STAGE=ready rollback succeeded; restored {plan.prev_profile_id} on :{plan.prev_local_port}")
        _notify_telegram(plan, f"⚠️ 切换 {tgt_name} 失败，已自动恢复为 {prev_name}，服务未中断")
        return EXIT_CUTOVER_FAILED

    committed = _update_task_locked(
        plan,
        {
            "status": "deploy_failed",
            "local_port": plan.prev_local_port,
            "extra_local_ports": _profile_extra_local_ports(plan.prev_profile),
            "runtime_name": plan.runtime,
            "last_error": f"hot_swap_rollback_failed:{plan.target_profile_id}",
        },
    )
    if not committed:
        return EXIT_SLOT_ABORTED
    _append_slot_log(plan, f"ERROR: hot-swap cutover and rollback both failed; runtime {plan.runtime} kept alive")
    _notify_telegram(plan, "🔴 切换模型失败且无法自动恢复，可点「硬件与日志」查看详情")
    return EXIT_CUTOVER_FAILED


def _execute_rollback(plan: SwapPlan, started_at: float, target_port: int = 0) -> int:
    if not is_slot_still_owned(plan.ka_dir, plan.slot, plan.runtime):
        return EXIT_SLOT_ABORTED
    _write_switch_progress(plan, "rollback", started_at)
    prev_name = _profile_display_name(plan.prev_profile, plan.prev_profile_id)
    tgt_name = _profile_display_name(plan.target_profile, plan.target_profile_id)
    _append_slot_log(plan, f"[deploy] STAGE=rollback target={plan.target_profile_id} restoring={plan.prev_profile_id or 'keepalive-only'}")

    if plan.prev_deploy_mode == "deploy" and plan.prev_script_path:
        return _rollback_to_deploy_profile(plan, prev_name, tgt_name, target_port=target_port)

    _cleanup_remote_keepalive_rollback(plan)
    _cleanup_host_relay_port(plan.ka_dir, plan.slot, target_port)
    committed = _update_task_locked(
        plan,
        {
            "profile_id": plan.prev_profile_id or "keepalive-only",
            "profile_snapshot": None,
            "supports_deploy": False,
            "deploy_mode": "keepalive_only",
            "deploy_script": "",
            "local_port": 0,
            "extra_local_ports": [],
            "status": "online",
            "runtime_name": plan.runtime,
            "last_error": f"hot_swap_rolled_back:{plan.target_profile_id}",
        },
    )
    if not committed:
        return EXIT_SLOT_ABORTED
    _append_slot_log(plan, "[deploy] rollback restored keepalive_only state (local_port=0, runtime preserved)")
    _notify_telegram(plan, f"⚠️ 切换 {tgt_name} 失败，已回退为仅保活（实例已保留）")
    return EXIT_CUTOVER_FAILED


def _reserve_cutover_slot_and_port(plan: SwapPlan) -> tuple[int, int, str]:
    """Return (exit_code_if_failed_else_0, allocated_port, error_reason)."""
    lock_p = os.path.join(plan.ka_dir, "state", "tasks.lock")
    t_path = os.path.join(plan.ka_dir, "state", "tasks", f"{plan.slot}.json")
    with _FileLock(lock_p):
        if not is_slot_still_owned(plan.ka_dir, plan.slot, plan.runtime):
            return EXIT_SLOT_ABORTED, 0, "slot_aborted"
        if _profile_uses_no_tunnel(plan.target_profile):
            port = 0
        else:
            sibling_ports = _collect_claimed_task_ports(plan.ka_dir, plan.slot)
            listening = _get_listening_tcp_ports()
            if _target_extra_ports_conflict(plan, sibling_ports, listening):
                _append_slot_log(
                    plan,
                    "[deploy] target profile extra_local_ports conflict (owned by a sibling slot or a local "
                    "listener); aborting cutover",
                )
                return EXIT_VALIDATION, 0, "extra_ports_conflict"
            port = (
                plan.prev_local_port
                if plan.prev_local_port > 0 and plan.prev_local_port not in _profile_extra_local_ports(plan.target_profile)
                else _allocate_port_locked(plan)
            )
            if port <= 0:
                return EXIT_VALIDATION, 0, "port_pool_exhausted"
        data = _read_json_dict(t_path)
        if not data:
            data = {"slot": plan.slot, "account": plan.account, "tier": plan.tier, "spec_id": plan.spec_id, "spec_label": plan.spec_label}
        data.update(
            {
                "status": "deploying",
                "deploy_mode": "deploy",
                "supports_deploy": True,
                "local_port": port,
                "extra_local_ports": _profile_extra_local_ports(plan.target_profile),
                "runtime_name": plan.runtime,
                "updated_at": time.time(),
            }
        )
        _write_json_atomic(t_path, data, mode=0o600)
    return 0, port, ""


def _restore_interrupted_cutover(plan: SwapPlan, reserved_port: int) -> None:
    if not is_slot_still_owned(plan.ka_dir, plan.slot, plan.runtime):
        return
    if plan.prev_deploy_mode == "keepalive_only":
        _cleanup_remote_keepalive_rollback(plan)
        if reserved_port > 0:
            _cleanup_host_relay_port(plan.ka_dir, plan.slot, reserved_port)
    elif reserved_port > 0 and reserved_port != plan.prev_local_port:
        _cleanup_host_relay_port(plan.ka_dir, plan.slot, reserved_port)
    _update_task_locked(
        plan,
        {
            "profile_id": plan.prev_profile_id or ("keepalive-only" if plan.prev_deploy_mode == "keepalive_only" else ""),
            "profile_snapshot": dict(plan.prev_profile) if plan.prev_deploy_mode == "deploy" else None,
            "supports_deploy": plan.prev_supports_deploy,
            "deploy_mode": plan.prev_deploy_mode,
            "deploy_script": plan.prev_raw_script if plan.prev_deploy_mode == "deploy" else "",
            "local_port": plan.prev_local_port if plan.prev_deploy_mode == "deploy" else 0,
            "extra_local_ports": _profile_extra_local_ports(plan.prev_profile) if plan.prev_deploy_mode == "deploy" else [],
            "status": plan.prev_status or "online",
            "runtime_name": plan.runtime,
            "last_error": f"hot_swap_interrupted:{plan.target_profile_id}",
        },
    )


def _extract_running_entry_id(item: object) -> str:
    if isinstance(item, str):
        return item.strip()
    if not isinstance(item, dict):
        return ""
    st = str(item.get("state") or "").strip().lower()
    if st in ("stopped", "stopping", "shutdown", "starting", "loading", "unloaded"):
        return ""
    return str(item.get("model") or item.get("name") or item.get("id") or "").strip()


def _parse_running_models_payload(raw_body: str) -> tuple[bool, list[str]]:
    try:
        parsed = json.loads(raw_body)
    except Exception:
        return False, []
    if not isinstance(parsed, dict) or not isinstance(parsed.get("running"), list):
        return False, []
    models: list[str] = []
    for item in parsed["running"]:
        mid = _extract_running_entry_id(item)
        if mid and mid not in models:
            models.append(mid)
    return True, models


def _probe_local_endpoint_200(url: str, timeout: float = 2.0) -> bool:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=timeout) as resp:
            return int(resp.status) == 200
    except urllib.error.HTTPError as exc:
        exc.close()
        return False
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _is_target_model_confirmed_running(plan: SwapPlan) -> bool:
    """Confirm local tunnel health and (for llama-swap) that GET /running matches the target model."""
    if plan.prev_local_port <= 0:
        return True
    if _is_llama_server_profile(plan.target_profile, plan.target_raw_script):
        hp = _resolve_health_probe_path(plan.target_profile)
        return _probe_local_endpoint_200(f"http://127.0.0.1:{plan.prev_local_port}{hp}", timeout=2.0)
    sw = plan.target_profile.get("llama_swap")
    if not isinstance(sw, dict):
        return _probe_local_endpoint_200(
            f"http://127.0.0.1:{plan.prev_local_port}{_resolve_health_probe_path(plan.target_profile)}",
            timeout=2.0,
        )
    expected_mid = _extract_primary_swap_model_id(plan.target_profile, sw)
    if not expected_mid:
        return True
    url = f"http://127.0.0.1:{plan.prev_local_port}/running"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            if resp.status != 200:
                return False
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        exc.close()
        return code in (404, 405, 501)
    except (urllib.error.URLError, OSError, ValueError):
        return False
    is_swap_router, running_models = _parse_running_models_payload(body)
    return (not is_swap_router) or (expected_mid in running_models)


def _is_noop_same_profile(plan: SwapPlan) -> bool:
    return (
        not plan.force
        and plan.prev_deploy_mode == "deploy"
        and plan.prev_status == "online"
        and plan.prev_profile_id == plan.target_profile_id
        and _is_target_model_confirmed_running(plan)
    )


_PREPULL_TRANSIENT_MARKERS = (
    "service is currently unavailable",
    "currently unavailable",
    "unavailable",
    "deadline_exceeded",
    "too many requests",
    "429",
    "502",
    "503",
    "connection reset",
    "timed out",
    "temporarily unavailable",
)
_PREPULL_RETRY_LADDER_SEC = (15.0, 30.0, 60.0, 90.0, 120.0)


def _is_transient_prepull_failure(text: str) -> bool:
    low = (text or "").lower()
    return any(marker in low for marker in _PREPULL_TRANSIENT_MARKERS)


def _env_number(name: str, default: float) -> float:
    raw = str(os.environ.get(name, "")).strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _prepull_retry_delay(attempt: int, base_sec: float, max_sec: float) -> float:
    if base_sec <= 0 or max_sec <= 0:
        return 0.0
    idx = min(max(attempt - 1, 0), len(_PREPULL_RETRY_LADDER_SEC) - 1)
    delay = min(_PREPULL_RETRY_LADDER_SEC[idx] * (base_sec / 15.0), max_sec)
    return max(0.0, delay * random.uniform(0.8, 1.2))


def _run_prepull_step(plan: SwapPlan, started_at: float, prev_name: str, tgt_name: str) -> int:
    _write_switch_progress(plan, "prepull", started_at)
    _append_slot_log(plan, f"[deploy] STAGE=prepull from={plan.prev_profile_id or 'keepalive-only'} to={plan.target_profile_id}")
    if _profile_uses_no_tunnel(plan.target_profile):
        pre_port = 0
    else:
        pre_port = plan.prev_local_port or int(plan.target_profile.get("local_port") or 18090)
    pre_rc = _invoke_hook_phase(plan, plan.target_script_path, plan.target_profile_id, plan.target_profile, "prepull", pre_port)
    max_retries = int(_env_number("KESTREL_PREPULL_RETRIES", 5.0))
    base_sec = _env_number("KESTREL_PREPULL_RETRY_BASE_SEC", 15.0)
    max_sec = _env_number("KESTREL_PREPULL_RETRY_MAX_SEC", 120.0)
    attempt = 0
    while pre_rc != 0 and attempt < max_retries and _is_transient_prepull_failure(plan.last_hook_stderr):
        attempt += 1
        delay = _prepull_retry_delay(attempt, base_sec, max_sec)
        _append_slot_log(plan, f"[deploy] STAGE=prepull_retry attempt={attempt}/{max_retries} delay={delay:.0f}s")
        if not _update_task_locked(plan, {"last_error": f"prepull_retry_failed:{plan.target_profile_id}:rc={pre_rc}:attempt={attempt}"}):
            return EXIT_SLOT_ABORTED
        if attempt == 1:
            _notify_telegram(plan, f"⚠️ 预加载新模型 {tgt_name} 遇到 Colab 控制面瞬时错误，自动重试中（{attempt}/{max_retries}），当前 {prev_name} 继续可用未中断")
        if delay > 0:
            time.sleep(delay)
        pre_rc = _invoke_hook_phase(plan, plan.target_script_path, plan.target_profile_id, plan.target_profile, "prepull", pre_port)
    if pre_rc == 0:
        return 0
    if not _update_task_locked(plan, {"last_error": f"prepull_failed:{plan.target_profile_id}:rc={pre_rc}"}):
        return EXIT_SLOT_ABORTED
    _append_slot_log(plan, f"ERROR: hot-swap prepull failed (rc={pre_rc}); active model {prev_name} kept online")
    _notify_telegram(plan, f"⚠️ 预加载新模型 {tgt_name} 失败，当前 {prev_name} 继续可用未中断")
    return EXIT_PREPULL_FAILED


def _refresh_compat_profiles_from_disk(plan: SwapPlan) -> None:
    _, raw_profiles, _ = _load_profiles_and_accounts(plan.ka_dir)
    compat = _collect_compatible_profiles(raw_profiles, plan.spec_id, plan.ka_dir)
    compat[plan.target_profile_id] = dict(plan.target_profile)
    if plan.prev_deploy_mode == "deploy" and plan.prev_profile_id and is_profile_compatible_with_spec(
        plan.prev_profile, plan.spec_id, plan.ka_dir
    ):
        compat.setdefault(plan.prev_profile_id, dict(plan.prev_profile))
    plan.compat_profiles = compat


def _commit_cutover_success(plan: SwapPlan, target_port: int, prev_name: str, tgt_name: str) -> int:
    committed = _update_task_locked(
        plan,
        {
            "profile_id": plan.target_profile_id,
            "profile_snapshot": dict(plan.target_profile),
            "supports_deploy": True,
            "deploy_mode": "deploy",
            "deploy_script": plan.target_raw_script,
            "local_port": target_port,
            "extra_local_ports": _profile_extra_local_ports(plan.target_profile),
            "status": "online",
            "runtime_name": plan.runtime,
            "last_error": "",
        },
    )
    if not committed:
        return EXIT_SLOT_ABORTED
    with contextlib.suppress(OSError):
        os.unlink(os.path.join(plan.ka_dir, "state", plan.slot, "tunnel-fails"))
    with contextlib.suppress(OSError):
        os.unlink(os.path.join(plan.ka_dir, "state", plan.slot, "tunnel-loading-since"))
    if os.environ.get("KESTREL_TUNNEL_SELF_HEAL", "").strip() != "1":
        with contextlib.suppress(OSError):
            os.unlink(os.path.join(plan.ka_dir, "state", plan.slot, "idle_guard.json"))
    _append_slot_log(
        plan, f"ACTION=switch slot={plan.slot} from={plan.prev_profile_id or 'keepalive-only'} to={plan.target_profile_id} port={target_port}"
    )
    _append_slot_log(plan, f"[deploy] STAGE=ready hot-swap completed profile={plan.target_profile_id} port={target_port}")
    _notify_telegram(plan, f"✅ 已切换为 {tgt_name}（原：{prev_name}），直接可用")
    return EXIT_OK


def _run_swap_phases_locked(plan: SwapPlan, pid_path: str, cutover_tracker: dict | None = None) -> int:
    if not is_slot_still_owned(plan.ka_dir, plan.slot, plan.runtime):
        return EXIT_SLOT_ABORTED
    if _is_noop_same_profile(plan):
        _append_slot_log(
            plan,
            f"[deploy] STAGE=ready profile={plan.target_profile_id} already online on :{plan.prev_local_port} (noop; pass --force to reload)",
        )
        return EXIT_OK

    started_at = time.time()
    pathlib.Path(pid_path).write_text(f"{os.getpid()}\n", encoding="utf-8")
    os.chmod(pid_path, 0o600)
    prev_name = _profile_display_name(plan.prev_profile, plan.prev_profile_id)
    tgt_name = _profile_display_name(plan.target_profile, plan.target_profile_id)

    pre_status = _run_prepull_step(plan, started_at, prev_name, tgt_name)
    if pre_status != 0:
        return pre_status

    err_code, target_port, err_reason = _reserve_cutover_slot_and_port(plan)
    if err_code != 0:
        if err_code == EXIT_VALIDATION:
            if err_reason == "extra_ports_conflict":
                _append_slot_log(
                    plan, "ERROR: target profile extra_local_ports conflict during hot-swap (ports already owned)"
                )
            else:
                _append_slot_log(plan, "ERROR: local tunnel port pool exhausted during hot-swap")
        return err_code
    if cutover_tracker is not None:
        cutover_tracker["reserved"] = True
        cutover_tracker["port"] = target_port

    _refresh_compat_profiles_from_disk(plan)
    _write_switch_progress(plan, "cutover", started_at)
    _append_slot_log(plan, f"[deploy] STAGE=cutover to={plan.target_profile_id} port={target_port}")
    if plan.prev_deploy_mode == "deploy":
        _cleanup_cross_hook_transition(
            plan,
            plan.prev_profile,
            plan.prev_raw_script,
            plan.prev_local_port,
            plan.target_profile,
            plan.target_raw_script,
            target_port,
        )
    force_cut = _ensure_clean_target_relay_port(plan, target_port, plan.prev_local_port)
    cut_rc = _invoke_hook_phase(
        plan,
        plan.target_script_path,
        plan.target_profile_id,
        plan.target_profile,
        "cutover",
        target_port,
        force_hook=force_cut,
    )
    cut_ok = cut_rc == 0 and _wait_local_health(target_port, plan.target_profile)
    cut_max_retries = int(_env_number("KESTREL_PREPULL_RETRIES", 5.0))
    cut_base_sec = _env_number("KESTREL_PREPULL_RETRY_BASE_SEC", 15.0)
    cut_max_sec = _env_number("KESTREL_PREPULL_RETRY_MAX_SEC", 120.0)
    cut_attempt = 0
    while not cut_ok and cut_attempt < cut_max_retries and _is_transient_prepull_failure(plan.last_hook_stderr):
        cut_attempt += 1
        cut_delay = _prepull_retry_delay(cut_attempt, cut_base_sec, cut_max_sec)
        _append_slot_log(plan, f"[deploy] STAGE=cutover_retry attempt={cut_attempt}/{cut_max_retries} delay={cut_delay:.0f}s")
        if not _update_task_locked(plan, {"last_error": f"cutover_retry_failed:{plan.target_profile_id}:rc={cut_rc}:attempt={cut_attempt}"}):
            return EXIT_SLOT_ABORTED
        if cut_attempt == 1:
            _notify_telegram(plan, f"⚠️ 切换 {tgt_name} 遇到 Colab 控制面瞬时错误，自动重试中（{cut_attempt}/{cut_max_retries}），当前 {prev_name} 继续可用未中断")
        if cut_delay > 0:
            time.sleep(cut_delay)
        cut_rc = _invoke_hook_phase(
            plan,
            plan.target_script_path,
            plan.target_profile_id,
            plan.target_profile,
            "cutover",
            target_port,
            force_hook=force_cut,
        )
        cut_ok = cut_rc == 0 and _wait_local_health(target_port, plan.target_profile)
    if not cut_ok:
        _append_slot_log(plan, f"ERROR: cutover failed for {plan.target_profile_id} (rc={cut_rc}); starting automatic rollback")
        rc = _execute_rollback(plan, started_at, target_port=target_port)
        if cutover_tracker is not None:
            cutover_tracker["finalized"] = True
        return rc

    rc = _commit_cutover_success(plan, target_port, prev_name, tgt_name)
    if cutover_tracker is not None:
        cutover_tracker["finalized"] = True
    return rc


def execute_swap_plan(plan: SwapPlan) -> int:
    slot_state_dir = os.path.join(plan.ka_dir, "state", plan.slot)
    os.makedirs(slot_state_dir, exist_ok=True)
    lock_path = os.path.join(slot_state_dir, "switch.lock")
    pid_path = os.path.join(slot_state_dir, "switch.pid")
    state_path = os.path.join(slot_state_dir, "switch_state.json")
    skip_rollback_flag = os.path.join(slot_state_dir, "skip-swap-rollback")
    tracker: dict = {"reserved": False, "finalized": False, "port": 0}

    try:
        with _FileLock(lock_path, non_blocking=True):
            # A fresh swap always starts clean of any stale /down skip marker.
            # Clearing it must happen UNDER the slot lock, otherwise a concurrent
            # /down could recreate the marker right after our pre-lock unlink and
            # the new swap would wrongly skip its rollback.
            with contextlib.suppress(FileNotFoundError):
                os.unlink(skip_rollback_flag)
            try:
                with _install_swap_signal_handlers():
                    return _run_swap_phases_locked(plan, pid_path, cutover_tracker=tracker)
            except _SwapInterrupted as sig_exc:
                if (
                    tracker.get("reserved")
                    and not tracker.get("finalized")
                    and not os.path.exists(skip_rollback_flag)
                ):
                    _restore_interrupted_cutover(plan, int(tracker.get("port") or 0))
                return 128 + sig_exc.signum
            finally:
                for fp in (pid_path, state_path):
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(fp)
                _cleanup_swap_mcp_session(plan)
    except OSError as exc:
        if exc.errno in (errno.EAGAIN, errno.EACCES):
            print(f"ERROR: slot {plan.slot} already has an active hot-swap in progress", file=sys.stderr)
            return EXIT_LOCK_BUSY
        raise


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hot_swap.py",
        description="In-place zero-teardown Colab workload hot-swapper for Kestrel.",
    )
    parser.add_argument("--slot", required=True, help="Bound runtime slot ID (e.g. pro-slot-01).")
    parser.add_argument("--profile", required=True, help="Target workload profile ID from profiles.json['profiles'].")
    parser.add_argument("--ka-dir", default="", help="Kestrel home directory (defaults to KESTREL_HOME or repo root).")
    parser.add_argument("--notify-tg", action="store_true", help="Send Telegram notification on completion or failure.")
    parser.add_argument("--force", action="store_true", help="Force hot-reload even if target profile matches current profile.")
    return parser


def main(argv: list[str] | None = None) -> int:
    ns = build_cli_parser().parse_args(argv)
    ka_dir = (ns.ka_dir or os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or _REPO_ROOT).strip()
    load_dotenv_defaults(ka_dir)
    plan, err = build_swap_plan(
        ka_dir=ka_dir,
        raw_slot=ns.slot,
        target_profile_id=ns.profile,
        notify_tg=bool(ns.notify_tg),
        force=bool(ns.force),
    )
    if plan is None:
        print(f"ERROR: {err}", file=sys.stderr)
        return EXIT_VALIDATION
    return execute_swap_plan(plan)


if __name__ == "__main__":
    raise SystemExit(main())
