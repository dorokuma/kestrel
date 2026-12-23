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

import fcntl
import hashlib
import json
import os
import pathlib
import re
import sys
import tempfile
import time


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
        "usage: kestrel_common.py <slot-stem|slot-id|disambig|redact|probe-code|idle-eval> [args]\n"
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
    return _usage()


if __name__ == "__main__":
    raise SystemExit(main())
