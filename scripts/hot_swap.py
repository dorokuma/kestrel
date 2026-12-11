#!/usr/bin/env python3
"""In-place zero-teardown Colab workload hot-swap orchestrator for Kestrel.

Switches or reloads the active workload profile on an already-bound Colab runtime
slot without releasing `bound/<slot>` or interrupting `keepalive.sh` heartbeats:

1. `prepull`  — pre-fetches target weights/assets while the current model keeps serving;
2. `cutover`  — switches the workload and verifies local tunnel `/health` HTTP 200;
3. `rollback` — automatically restores the previous workload on cutover failure while
                always keeping `bound/<slot>` and `want/<slot>` intact.
"""

from __future__ import annotations

import argparse
import dataclasses
import errno
import fcntl
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAFE_ID_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
DEFAULT_PORT_POOL = (18090, 18091, 18092, 18093, 18094, 18095, 18096, 18097, 18098, 18099)

EXIT_OK = 0
EXIT_CUTOVER_FAILED = 1
EXIT_VALIDATION = 2
EXIT_LOCK_BUSY = 73
EXIT_PREPULL_FAILED = 74
EXIT_SLOT_ABORTED = 75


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


def normalize_slot_id(raw: object, prefix: str = "s-") -> str:
    s = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9-]+", "-", str(raw or "").strip().lower())).strip("-")
    if not s:
        return ""
    if not ("a" <= s[0] <= "z"):
        p = re.sub(r"[^a-z0-9-]+", "-", str(prefix or "s-").strip().lower()).strip("-") or "s"
        if not ("a" <= p[0] <= "z"):
            p = f"s-{p}"
        s = f"{p}-{s}"
    return s[:32].rstrip("-")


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
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".swap.", dir=parent)
    os.fchmod(fd, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        json.dump(payload, wf, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _resolve_python_bin(ka_dir: str) -> str:
    for base in (ka_dir, _REPO_ROOT):
        for rel in (".venv/bin/python", "venv/bin/python"):
            cand = os.path.join(base, rel)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    return sys.executable or "python3"


def _resolve_script_path(ka_dir: str, raw_script: str) -> str:
    s = str(raw_script or "").strip()
    if not s or any(c in s for c in "\n\r\0"):
        return ""
    if os.path.isabs(s):
        return s if os.path.isfile(s) else ""
    for base in (ka_dir, _REPO_ROOT):
        cand = os.path.normpath(os.path.join(base, s))
        if os.path.isfile(cand):
            return cand
    return ""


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


def _match_slot_prefix_account(slot: str, accounts: dict[str, dict]) -> str:
    ns = normalize_slot_id(slot)
    for aid, acfg in accounts.items():
        raw_sl = str(acfg.get("slot") or "").strip()
        pf = normalize_slot_id(str(acfg.get("slot_prefix") or f"{aid}-slot").strip())[:28].rstrip("-")
        if slot == raw_sl or (pf and (slot.startswith(pf + "-") or (ns and ns.startswith(pf + "-")))):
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


def _resolve_prev_workload(ka_dir: str, slot: str, task: dict, raw_profiles: dict) -> tuple[str, dict, str, str, str, int, str]:
    prev_pid = str(task.get("profile_id") or "").strip()
    base_prof = raw_profiles.get(prev_pid)
    prev_prof = dict(base_prof) if isinstance(base_prof, dict) else {"id": prev_pid, "name": prev_pid or "keepalive-only"}
    prev_prof.setdefault("id", prev_pid)
    raw_port = int(task.get("local_port") or 0)
    prev_mode = str(task.get("deploy_mode") or ("deploy" if raw_port > 0 else "keepalive_only")).strip()
    prev_raw_sc = str(task.get("deploy_script") or prev_prof.get("deploy_script") or "").strip()
    prev_sc_path = _resolve_script_path(ka_dir, prev_raw_sc) if prev_mode == "deploy" else ""
    prev_port = raw_port if prev_mode == "deploy" else 0
    log_file = str(task.get("log_file") or os.path.join(ka_dir, "logs", f"sniper_{slot}.log")).strip()
    return prev_pid, prev_prof, prev_mode, prev_raw_sc, prev_sc_path, prev_port, log_file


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
        return None, "", "", f"profile {t_pid!r} has no valid deploy_script"
    if not is_profile_compatible_with_spec(target_prof, spec_id, ka_dir):
        return None, "", "", f"profile {t_pid!r} is incompatible with slot spec {spec_id!r}"
    return target_prof, t_raw_script, t_script_path, ""


def _load_profiles_and_accounts(ka_dir: str) -> tuple[dict, dict, dict]:
    raw_cfg = _read_json_dict(os.path.join(ka_dir, "profiles.json"))
    raw_profiles = raw_cfg.get("profiles") if isinstance(raw_cfg.get("profiles"), dict) else {}
    raw_accts = raw_cfg.get("accounts") if isinstance(raw_cfg.get("accounts"), dict) else {}
    return raw_cfg, raw_profiles, raw_accts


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
    acct = _infer_slot_account(ka_dir, slot, task, raw_accts)
    if acct not in raw_accts:
        return None, f"unable to resolve account for slot {slot!r}"

    acct_cfg = dict(raw_accts[acct])
    tier = str(acct_cfg.get("tier") or task.get("tier") or acct).strip()
    spec_id, spec_label = _resolve_slot_spec_meta(task, raw_cfg)
    target_prof, t_raw_script, t_script_path, err = _load_validated_target_profile(ka_dir, raw_profiles, t_pid, spec_id)
    if target_prof is None:
        return None, err

    prev_pid, prev_prof, prev_mode, prev_raw_sc, prev_sc_path, prev_port, log_file = _resolve_prev_workload(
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


def _invoke_hook_phase(
    plan: SwapPlan,
    script_path: str,
    phase_profile_id: str,
    phase_profile: dict,
    phase: str,
    local_port: int,
) -> int:
    has_phases, has_force, has_prof_arg = _inspect_hook_capabilities(script_path)
    if phase == "prepull" and not has_phases:
        return 0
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
    if phase in ("cutover", "rollback") and has_force:
        cmd.append("--force")
    if has_prof_arg and phase_profile_id:
        cmd.extend(["--profile", phase_profile_id])
    if has_phases:
        cmd.extend(["--phase", phase])

    env = dict(
        os.environ,
        KESTREL_HOME=plan.ka_dir,
        KESTREL_HOT_SWAP="1",
        KESTREL_DEPLOY_PHASE=phase,
        KESTREL_PROFILE_ID=phase_profile_id,
        KESTREL_PREV_PROFILE_ID=plan.prev_profile_id,
        KESTREL_TARGET_PROFILE_ID=plan.target_profile_id,
        KESTREL_SPEC_ID=plan.spec_id,
        KESTREL_MCP_SESSION_ID=plan.swap_session_id,
        KESTREL_PROFILE_JSON=json.dumps(phase_profile, ensure_ascii=False),
        KESTREL_COMPATIBLE_PROFILES_JSON=json.dumps(plan.compat_profiles, ensure_ascii=False),
    )
    proc = subprocess.run(cmd, env=env, check=False)
    return int(proc.returncode)


def _get_listening_tcp_ports() -> set[int]:
    try:
        proc = subprocess.run(["ss", "-ltn"], capture_output=True, text=True, timeout=5, check=False)
    except Exception:
        return set()
    ports: set[int] = set()
    for m in re.finditer(r":(\d{2,5})\s", proc.stdout or ""):
        ports.add(int(m.group(1)))
    return ports


def _collect_claimed_task_ports(ka_dir: str, exclude_slot: str) -> set[int]:
    tasks_dir = os.path.join(ka_dir, "state", "tasks")
    if not os.path.isdir(tasks_dir):
        return set()
    claimed: set[int] = set()
    inactive = {"stopped", "quota_capped", "entitlement_error"}
    for fn in os.listdir(tasks_dir):
        if fn.endswith(".json") and not fn.startswith(".") and fn != f"{exclude_slot}.json":
            td = _read_json_dict(os.path.join(tasks_dir, fn))
            pt = int(td.get("local_port") or 0)
            if pt > 0 and str(td.get("status") or "") not in inactive:
                claimed.add(pt)
    return claimed


def _allocate_port_locked(plan: SwapPlan) -> int:
    used = _get_listening_tcp_ports() | _collect_claimed_task_ports(plan.ka_dir, plan.slot)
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


def _wait_local_health(port: int, prof: dict) -> bool:
    if port <= 0 or bool(prof.get("skip_local_health_check")) or os.environ.get("KESTREL_SKIP_LOCAL_HEALTH") == "1":
        return True
    timeout_s = max(0.5, float(os.environ.get("KESTREL_SWAP_HEALTH_TIMEOUT") or 15.0))
    deadline = time.monotonic() + timeout_s
    url = f"http://127.0.0.1:{port}/health"
    while True:
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status == 200:
                    return True
        except urllib.error.HTTPError as exc:
            exc.close()
        except (urllib.error.URLError, OSError, ValueError):
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.35)


def _load_colab_mcp(timeout: float, token_file: str, quota_project: str):
    for bdir in (os.path.join(_REPO_ROOT, "bin"),):
        if os.path.isdir(bdir) and bdir not in sys.path:
            sys.path.insert(0, bdir)
    from colab_mcp import ColabMCP  # type: ignore

    return ColabMCP(timeout=timeout, token_file=token_file, quota_project=quota_project)


def _cleanup_swap_mcp_session(plan: SwapPlan) -> None:
    if os.environ.get("KESTREL_SKIP_MCP_SESSION_CLEANUP") == "1":
        return
    tf = os.path.expanduser(
        str(plan.acct_cfg.get("token_file") or os.path.join(plan.ka_dir, "accounts", plan.account, ".config", "colab-cli", "token.json")).strip()
    )
    qp = str(plan.acct_cfg.get("quota_project") or "").strip()
    tok_obj = _read_json_dict(tf)
    has_creds = bool(tok_obj.get("refresh_token") or tok_obj.get("token") or tok_obj.get("access_token"))
    is_mocked = getattr(_load_colab_mcp, "__module__", "") != __name__
    if not qp or (not has_creds and not is_mocked):
        return
    try:
        mcp = _load_colab_mcp(8.0, tf, qp)
        mcp.call("delete_session", {"name": f"{plan.runtime}/sessions/{plan.swap_session_id}"})
    except Exception:
        pass


def _execute_rollback(plan: SwapPlan, started_at: float) -> int:
    if not is_slot_still_owned(plan.ka_dir, plan.slot, plan.runtime):
        return EXIT_SLOT_ABORTED
    _write_switch_progress(plan, "rollback", started_at)
    prev_name = _profile_display_name(plan.prev_profile, plan.prev_profile_id)
    tgt_name = _profile_display_name(plan.target_profile, plan.target_profile_id)
    _append_slot_log(plan, f"[deploy] STAGE=rollback target={plan.target_profile_id} restoring={plan.prev_profile_id or 'keepalive-only'}")

    if plan.prev_deploy_mode == "deploy" and plan.prev_script_path:
        rb_rc = _invoke_hook_phase(
            plan, plan.prev_script_path, plan.prev_profile_id, plan.prev_profile, "rollback", plan.prev_local_port
        )
        rb_ok = (rb_rc == 0) and _wait_local_health(plan.prev_local_port, plan.prev_profile)
        if rb_ok:
            committed = _update_task_locked(
                plan,
                {
                    "profile_id": plan.prev_profile_id,
                    "supports_deploy": True,
                    "deploy_mode": "deploy",
                    "deploy_script": plan.prev_raw_script,
                    "local_port": plan.prev_local_port,
                    "status": "online",
                    "runtime_name": plan.runtime,
                    "last_error": f"hot_swap_rolled_back:{plan.target_profile_id}",
                },
            )
            if not committed:
                return EXIT_SLOT_ABORTED
            _append_slot_log(plan, f"[deploy] STAGE=ready rollback succeeded; restored {plan.prev_profile_id} on :{plan.prev_local_port}")
            _notify_telegram(plan, f"↩️ [{plan.slot}] 换模至 {tgt_name} 失败，已自动回滚恢复原模型 {prev_name}（:{plan.prev_local_port} 在线，未退卡）")
            return EXIT_CUTOVER_FAILED

        committed = _update_task_locked(
            plan,
            {
                "status": "deploy_failed",
                "runtime_name": plan.runtime,
                "last_error": f"hot_swap_rollback_failed:{plan.target_profile_id}",
            },
        )
        if not committed:
            return EXIT_SLOT_ABORTED
        _append_slot_log(plan, f"ERROR: hot-swap cutover and rollback both failed; runtime {plan.runtime} kept alive")
        _notify_telegram(plan, f"❌ [{plan.slot}] 换模至 {tgt_name} 及自动回滚均失败，实例 {plan.runtime} 仍保持保活未退卡")
        return EXIT_CUTOVER_FAILED

    committed = _update_task_locked(
        plan,
        {
            "profile_id": plan.prev_profile_id or "keepalive-only",
            "supports_deploy": False,
            "deploy_mode": "keepalive_only",
            "deploy_script": "",
            "local_port": 0,
            "status": "online",
            "runtime_name": plan.runtime,
            "last_error": f"hot_swap_rolled_back:{plan.target_profile_id}",
        },
    )
    if not committed:
        return EXIT_SLOT_ABORTED
    _append_slot_log(plan, "[deploy] rollback restored keepalive_only state (local_port=0, runtime preserved)")
    _notify_telegram(plan, f"↩️ [{plan.slot}] 热升级部署 {tgt_name} 失败，已回退为纯保活在线（未退卡）")
    return EXIT_CUTOVER_FAILED


def _reserve_cutover_slot_and_port(plan: SwapPlan) -> tuple[int, int]:
    """Return (exit_code_if_failed_else_0, allocated_port)."""
    lock_p = os.path.join(plan.ka_dir, "state", "tasks.lock")
    t_path = os.path.join(plan.ka_dir, "state", "tasks", f"{plan.slot}.json")
    with _FileLock(lock_p):
        if not is_slot_still_owned(plan.ka_dir, plan.slot, plan.runtime):
            return EXIT_SLOT_ABORTED, 0
        port = plan.prev_local_port if plan.prev_local_port > 0 else _allocate_port_locked(plan)
        if port <= 0:
            return EXIT_VALIDATION, 0
        data = _read_json_dict(t_path)
        if not data:
            data = {"slot": plan.slot, "account": plan.account, "tier": plan.tier, "spec_id": plan.spec_id, "spec_label": plan.spec_label}
        data.update({"status": "deploying", "local_port": port, "runtime_name": plan.runtime, "updated_at": time.time()})
        _write_json_atomic(t_path, data, mode=0o600)
    return 0, port


def _run_swap_phases_locked(plan: SwapPlan, pid_path: str) -> int:
    if not is_slot_still_owned(plan.ka_dir, plan.slot, plan.runtime):
        return EXIT_SLOT_ABORTED
    started_at = time.time()
    pathlib.Path(pid_path).write_text(f"{os.getpid()}\n", encoding="utf-8")
    os.chmod(pid_path, 0o600)
    prev_name = _profile_display_name(plan.prev_profile, plan.prev_profile_id)
    tgt_name = _profile_display_name(plan.target_profile, plan.target_profile_id)

    _write_switch_progress(plan, "prepull", started_at)
    _append_slot_log(plan, f"[deploy] STAGE=prepull from={plan.prev_profile_id or 'keepalive-only'} to={plan.target_profile_id}")
    pre_port = plan.prev_local_port or int(plan.target_profile.get("local_port") or 18090)
    pre_rc = _invoke_hook_phase(plan, plan.target_script_path, plan.target_profile_id, plan.target_profile, "prepull", pre_port)
    if pre_rc != 0:
        _update_task_locked(plan, {"last_error": f"prepull_failed:{plan.target_profile_id}:rc={pre_rc}"})
        _append_slot_log(plan, f"ERROR: hot-swap prepull failed (rc={pre_rc}); active model {prev_name} kept online")
        _notify_telegram(plan, f"⚠️ [{plan.slot}] 预拉取模型 {tgt_name} 失败 (rc={pre_rc})，原模型 {prev_name} 继续在线未中断")
        return EXIT_PREPULL_FAILED

    err_code, target_port = _reserve_cutover_slot_and_port(plan)
    if err_code != 0:
        if err_code == EXIT_VALIDATION:
            _append_slot_log(plan, "ERROR: local tunnel port pool exhausted during hot-swap")
        return err_code

    _write_switch_progress(plan, "cutover", started_at)
    _append_slot_log(plan, f"[deploy] STAGE=cutover to={plan.target_profile_id} port={target_port}")
    cut_rc = _invoke_hook_phase(plan, plan.target_script_path, plan.target_profile_id, plan.target_profile, "cutover", target_port)
    if cut_rc != 0 or not _wait_local_health(target_port, plan.target_profile):
        _append_slot_log(plan, f"ERROR: cutover failed for {plan.target_profile_id} (rc={cut_rc}); starting automatic rollback")
        return _execute_rollback(plan, started_at)

    committed = _update_task_locked(
        plan,
        {
            "profile_id": plan.target_profile_id,
            "supports_deploy": True,
            "deploy_mode": "deploy",
            "deploy_script": plan.target_raw_script,
            "local_port": target_port,
            "status": "online",
            "runtime_name": plan.runtime,
            "last_error": "",
        },
    )
    if not committed:
        return EXIT_SLOT_ABORTED
    _append_slot_log(plan, f"ACTION=switch slot={plan.slot} from={plan.prev_profile_id or 'keepalive-only'} to={plan.target_profile_id} port={target_port}")
    _append_slot_log(plan, f"[deploy] STAGE=ready hot-swap completed profile={plan.target_profile_id} port={target_port}")
    _notify_telegram(plan, f"✅ [{plan.slot}] 原机换模完成：{prev_name} → {tgt_name}（:{target_port} · 实例未退卡）")
    return EXIT_OK


def execute_swap_plan(plan: SwapPlan) -> int:
    slot_state_dir = os.path.join(plan.ka_dir, "state", plan.slot)
    os.makedirs(slot_state_dir, exist_ok=True)
    lock_path = os.path.join(slot_state_dir, "switch.lock")
    pid_path = os.path.join(slot_state_dir, "switch.pid")
    state_path = os.path.join(slot_state_dir, "switch_state.json")

    try:
        with _FileLock(lock_path, non_blocking=True):
            try:
                return _run_swap_phases_locked(plan, pid_path)
            finally:
                for fp in (pid_path, state_path):
                    try:
                        os.unlink(fp)
                    except FileNotFoundError:
                        pass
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
