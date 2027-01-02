#!/usr/bin/env python3
"""Krea 2 Turbo image-server deployment hook for Kestrel.

KESTREL_SUPPORTS_DEPLOY_PHASES = 1

Deploys the Krea 2 image/MCP server on 127.0.0.1:<listen_port> (default
18080) inside a Colab runtime behind a reverse SSH tunnel, mirroring
llama_server_hook.py:

- `prepull`  — reuses _hook_common's prepull worker (`.part` Range resume,
               HF_TOKEN, `.sha256` stamps, tmpfs rejection) for the
               sha256-verified weights, then runs
               scripts/prepull/krea2-nsfw-l4.sh (venv/deps, pipeline.py,
               LoRA/SNOFS handling, FP8 quantization with SNOFS LoKr merged
               into the transformer).
- `cutover`  — uploads examples/remote/krea2_server.py to
               /content/krea2/server.py (chunked, sha256-verified), starts
               it, polls /health up to startup_timeout_sec, and supervises
               tunnel_cmd.
- `rollback` — stops the Krea 2 server and its tunnel and clears the
               listen port. Restoring a previous text model is done by
               invoking that model's own hook, not from here.

The profile's nested `krea2:{...}` block is the sole configuration source
for this hook (work_dir, listen_port, cmd, tunnel_cmd, weights,
prepull_cmd_file, env including KREA2_MCP_TOKEN).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import sys

KESTREL_SUPPORTS_DEPLOY_PHASES = 1

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
_EXAMPLES_DIR = os.path.dirname(os.path.realpath(__file__))
if _EXAMPLES_DIR not in sys.path:
    sys.path.insert(0, _EXAMPLES_DIR)

import _hook_common  # noqa: E402
import llama_server_hook as _llama  # noqa: E402  shared host-side helpers

VALID_PHASES = ("full", "prepull", "cutover", "rollback")
DEFAULT_WORK_DIR = "/content/krea2"
DEFAULT_LISTEN_PORT = 18080
DEFAULT_STARTUP_TIMEOUT = 1200.0
DEFAULT_PREPULL_TIMEOUT = 10800.0
DEFAULT_MIN_FREE_GB = 50.0

_TUNNEL_SUPERVISOR_CODE = _hook_common.TUNNEL_SUPERVISOR_CODE

# ---------------------------------------------------------------------------
# Spec extraction (krea2 block only)
# ---------------------------------------------------------------------------

def _render_server_cmd(raw_cmd: str, listen_port: int) -> str:
    cmd_s = raw_cmd.strip()
    if not cmd_s:
        return ""
    for tok in ("${PORT}", "{PORT}", "${LISTEN_PORT}", "{LISTEN_PORT}", "{listen_port}"):
        cmd_s = cmd_s.replace(tok, str(listen_port))
    if "--port" in cmd_s or "--host" in cmd_s and "--port" in cmd_s:
        return cmd_s
    if any(tok in cmd_s for tok in ("--port",)):
        return cmd_s
    return f"{cmd_s} --port {listen_port}"


def _render_tunnel_cmd(raw_tunnel: str, local_port: int, listen_port: int) -> str:
    if local_port <= 0 or not raw_tunnel:
        return ""
    rendered = raw_tunnel
    for tok in ("${LOCAL_PORT}", "{LOCAL_PORT}", "{local_port}"):
        rendered = rendered.replace(tok, str(local_port))
    for tok in ("${REMOTE_PORT}", "{REMOTE_PORT}", "${LISTEN_PORT}", "{LISTEN_PORT}", "{listen_port}"):
        rendered = rendered.replace(tok, str(listen_port))
    return rendered


def extract_krea2_spec(profile_id: str, prof: dict, local_port: int = 18095, allow_empty_cmd: bool = False) -> dict:
    block = prof.get("krea2") if isinstance(prof, dict) else None
    if not isinstance(block, dict) or not block:
        raise ValueError(f"profile {profile_id!r} missing krea2 block")
    raw_cmd = str(block.get("cmd") or "").strip()
    if not raw_cmd and not allow_empty_cmd:
        raise ValueError(f"profile {profile_id!r} missing krea2.cmd")
    listen_port = int(block.get("listen_port", DEFAULT_LISTEN_PORT) or DEFAULT_LISTEN_PORT)
    if listen_port < 1024 or listen_port > 65535 or listen_port in (22, 1022):
        raise ValueError(f"invalid listen_port {listen_port!r} in profile {profile_id!r}")
    check_ep = str(block.get("check_endpoint") or "/health").strip() or "/health"
    if not check_ep.startswith("/"):
        check_ep = "/" + check_ep
    work_dir = str(block.get("work_dir") or DEFAULT_WORK_DIR).strip() or DEFAULT_WORK_DIR
    weights = _llama._normalize_weights_list(block.get("weights", []))
    prepull_cmd = _hook_common.resolve_prepull_cmd(
        str(block.get("prepull_cmd") or ""),
        str(block.get("prepull_cmd_file") or ""),
        _REPO_ROOT,
        _REPO_ROOT,
    )
    env_map = {}
    if isinstance(prof.get("env"), dict):
        env_map.update({str(k): str(v) for k, v in prof["env"].items() if k and v is not None})
    if isinstance(block.get("env"), dict):
        env_map.update({str(k): str(v) for k, v in block["env"].items() if k and v is not None})
    return {
        "profile_id": profile_id,
        "model_id": str(block.get("model_id") or profile_id).strip() or profile_id,
        "work_dir": work_dir,
        "listen_port": listen_port,
        "check_endpoint": check_ep,
        "raw_cmd": raw_cmd,
        "rendered_cmd": _render_server_cmd(raw_cmd, listen_port),
        "weights": weights,
        "prepull_cmd": prepull_cmd,
        "min_free_gb": max(0.0, float(block.get("min_free_gb", DEFAULT_MIN_FREE_GB) or 0.0)) if block.get("min_free_gb") is not None else DEFAULT_MIN_FREE_GB,
        "startup_timeout_sec": float(block.get("startup_timeout_sec", DEFAULT_STARTUP_TIMEOUT) or DEFAULT_STARTUP_TIMEOUT),
        "prepull_timeout_sec": float(block.get("prepull_timeout_sec", DEFAULT_PREPULL_TIMEOUT) or DEFAULT_PREPULL_TIMEOUT),
        "deferred_health": bool(block.get("deferred_health", prof.get("deferred_health", True))),
        "env": env_map,
        "tunnel_cmd": _render_tunnel_cmd(str(block.get("tunnel_cmd") or ""), int(local_port), listen_port),
    }


# ---------------------------------------------------------------------------
# Server code upload (chunked, sha256-verified)
# ---------------------------------------------------------------------------

def _remote_hash_check(mcp: object, session: str, remote_path: str) -> str:
    code = (
        "import hashlib, pathlib\n"
        f"p = pathlib.Path({remote_path!r})\n"
        "print(hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else 'missing')\n"
    )
    out = _llama._mcp_exec_checked(mcp, session, code).strip()
    return out.splitlines()[-1].strip() if out else "missing"


def _upload_server_code(mcp: object, session: str, work_dir: str) -> None:
    local_path = os.path.join(_EXAMPLES_DIR, "remote", "krea2_server.py")
    if not os.path.isfile(local_path):
        raise RuntimeError(f"krea2 server source missing: {local_path}")
    with open(local_path, "rb") as f:
        data = f.read()
    want = hashlib.sha256(data).hexdigest()
    remote_path = os.path.join(work_dir, "server.py")
    if _remote_hash_check(mcp, session, remote_path) == want:
        return
    encoded = base64.b64encode(data).decode("ascii")
    chunk_size = 32768
    for idx, start in enumerate(range(0, len(encoded), chunk_size)):
        chunk = encoded[start:start + chunk_size]
        if idx == 0:
            code = (
                "import base64, pathlib\n"
                f"p = pathlib.Path({remote_path!r})\n"
                "p.parent.mkdir(parents=True, exist_ok=True)\n"
                "p.write_bytes(base64.b64decode(" + repr(chunk) + "))\n"
            )
        else:
            code = (
                "import base64, pathlib\n"
                f"p = pathlib.Path({remote_path!r})\n"
                "p.open('ab').write(base64.b64decode(" + repr(chunk) + "))\n"
            )
        _llama._mcp_exec_checked(mcp, session, code)
    if _remote_hash_check(mcp, session, remote_path) != want:
        raise RuntimeError("krea2 server upload verification failed")


# ---------------------------------------------------------------------------
# Remote cutover / rollback bodies
# ---------------------------------------------------------------------------

_REMOTE_CUTOVER_BODY = r"""
import json
import os
import pathlib
import signal
import sys
import tempfile
import time
import urllib.error
import urllib.request

P = json.loads(P_JSON)
work_d = P["work_dir"]
spec = P["spec"]
os.makedirs(work_d, exist_ok=True)

def awrite(dst, txt, mode=0o600):
    parent = os.path.dirname(os.path.abspath(dst))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".krea2.", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            wf.write(txt)
        os.replace(tmp, dst)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

def proc_stat_info(pid):
    if pid <= 1:
        return "", ""
    try:
        st_txt = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return "", ""
    rp = st_txt.rfind(")")
    if rp < 0:
        return "", ""
    fs = st_txt[rp + 2:].split()
    return (fs[0] if fs else ""), (fs[19] if len(fs) > 19 else "")

def parse_pid_record(pid_path):
    if not os.path.isfile(pid_path):
        return 0, ""
    try:
        ps = pathlib.Path(pid_path).read_text(encoding="utf-8").strip().split()
    except OSError:
        return 0, ""
    if not ps:
        return 0, ""
    try:
        return int(ps[0]), (ps[1] if len(ps) > 1 else "")
    except ValueError:
        return 0, ""

def is_live_pid(pid, exp_start=""):
    if pid <= 1 or not os.path.isfile(f"/proc/{pid}/cmdline"):
        return False
    state_ch, cur_start = proc_stat_info(pid)
    if not state_ch or state_ch == "Z":
        return False
    if exp_start and cur_start and cur_start != exp_start:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

def is_live_tunnel_pid(pid, exp_start=""):
    if not is_live_pid(pid, exp_start):
        return False
    try:
        cmd_b = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return b"KESTREL_TUNNEL_SUPERVISOR" in cmd_b

def _signal_pid_and_group(pid, sig):
    my_pgid = os.getpgrp()
    try:
        pgid = os.getpgid(pid)
    except OSError:
        pgid = 0
    if pgid > 1 and pgid != my_pgid:
        try:
            os.killpg(pgid, sig)
        except OSError:
            pass
    try:
        os.kill(pid, sig)
    except OSError:
        pass

def terminate_pid_group(pid, exp_start="", wait_term=2.0):
    for sig, wait_s in ((signal.SIGTERM, wait_term), (signal.SIGKILL, 1.5)):
        if not is_live_pid(pid, exp_start):
            return
        _signal_pid_and_group(pid, sig)
        dl = time.monotonic() + wait_s
        while time.monotonic() < dl and is_live_pid(pid, exp_start):
            time.sleep(0.05)

def close_inherited_fds():
    try:
        max_fd = int(os.sysconf("SC_OPEN_MAX"))
    except (AttributeError, ValueError, OSError):
        max_fd = 4096
    if max_fd <= 3 or max_fd > 65536:
        try:
            max_fd = max([int(x) for x in os.listdir("/proc/self/fd") if x.isdigit()] + [4096]) + 1
        except OSError:
            max_fd = 65536
    os.closerange(3, max_fd)

def spawn_double_fork(argv, child_env, stdout_path="", stderr_path="", trunc_out=False):
    rfd, wfd = os.pipe()
    pid1 = os.fork()
    if pid1 == 0:
        try:
            os.close(rfd)
            pid2 = os.fork()
            if pid2 > 0:
                os._exit(0)
            os.setsid()
            os.write(wfd, f"{os.getpid()}\n".encode("ascii"))
            os.close(wfd)
            null_fd = os.open(os.devnull, os.O_RDWR)
            o_flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if trunc_out else os.O_APPEND)
            out_fd = os.open(stdout_path, o_flags, 0o600) if stdout_path else null_fd
            if stderr_path and stderr_path == stdout_path:
                err_fd = out_fd
            elif stderr_path:
                err_fd = os.open(stderr_path, o_flags, 0o600)
            else:
                err_fd = null_fd
            os.dup2(null_fd, 0)
            os.dup2(out_fd, 1)
            os.dup2(err_fd, 2)
            for fd_c in {null_fd, out_fd, err_fd}:
                if fd_c > 2:
                    os.close(fd_c)
            close_inherited_fds()
            os.execve(argv[0], argv, child_env)
        except BaseException:
            os._exit(127)
    os.close(wfd)
    chunks = []
    while True:
        buf = os.read(rfd, 64)
        if not buf:
            break
        chunks.append(buf)
    os.close(rfd)
    os.waitpid(pid1, 0)
    gpid = int(b"".join(chunks).decode("ascii", errors="ignore").strip() or "0")
    _, st_tok = proc_stat_info(gpid)
    return gpid, st_tok

def clear_stray_listen_port(port_num):
    hex_ports = {f"{int(port_num):04X}"}
    inodes = set()
    for net_p in ("/proc/net/tcp", "/proc/net/tcp6"):
        if not os.path.isfile(net_p):
            continue
        try:
            lines = pathlib.Path(net_p).read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
        except OSError:
            continue
        for ln in lines:
            cols = ln.split()
            if len(cols) >= 10 and cols[3] == "0A" and any(cols[1].upper().endswith(":" + hp) for hp in hex_ports) and cols[9] != "0":
                inodes.add(f"socket:[{cols[9]}]")
    if not inodes or not os.path.isdir("/proc"):
        return
    my_pid = os.getpid()
    owners = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid <= 1 or pid == my_pid:
            continue
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        for fn in fds:
            try:
                if os.readlink(f"/proc/{pid}/fd/{fn}") in inodes:
                    owners.append(pid)
                    break
            except OSError:
                continue
    for pid in owners:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    dl = time.monotonic() + 1.5
    while owners and time.monotonic() < dl and any(proc_stat_info(p)[0] not in ("", "Z") for p in owners):
        time.sleep(0.05)
    for pid in owners:
        if proc_stat_info(pid)[0] not in ("", "Z"):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

srv_pid_p = os.path.join(work_d, "server.pid")
srv_log_p = os.path.join(work_d, "krea2-server.log")
active_p = os.path.join(work_d, "active_spec.json")
prev_p = os.path.join(work_d, "active_spec.prev.json")

cur_active_spec = {}
if os.path.isfile(active_p):
    try:
        parsed = json.loads(pathlib.Path(active_p).read_text(encoding="utf-8"))
        if isinstance(parsed, dict):
            cur_active_spec = parsed
    except Exception:
        cur_active_spec = {}

listen_port = int(spec["listen_port"])
health_url = f"http://127.0.0.1:{listen_port}{spec['check_endpoint']}"
old_spid, old_sstart = parse_pid_record(srv_pid_p)
force_restart = str(os.environ.get("KESTREL_FORCE_SERVER_RESTART") or "") == "1" or bool(P.get("force"))
same_server = (
    not force_restart
    and old_spid > 1
    and is_live_pid(old_spid, old_sstart)
    and str(cur_active_spec.get("rendered_cmd") or "") == str(spec.get("rendered_cmd") or "")
    and dict(cur_active_spec.get("env") or {}) == dict(spec.get("env") or {})
    and int(cur_active_spec.get("listen_port") or 0) == listen_port
)
def _probe_krea2_health(url, timeout=3.0):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=timeout) as resp:
            if int(resp.status) != 200:
                return False, ""
            body = resp.read(8192)
    except urllib.error.HTTPError as he:
        load_err = ""
        if int(he.code) == 503:
            try:
                parsed_err = json.loads(he.read(8192).decode("utf-8", errors="replace"))
                if isinstance(parsed_err, dict):
                    load_err = str(parsed_err.get("load_error") or "").strip()
            except Exception:
                load_err = ""
        he.close()
        return False, load_err
    except Exception:
        return False, ""
    try:
        parsed = json.loads(body.decode("utf-8", errors="replace"))
    except Exception:
        return True, ""
    if isinstance(parsed, dict):
        load_err = str(parsed.get("load_error") or "").strip()
        if load_err:
            return False, load_err
        if "loaded" in parsed:
            return (parsed.get("loaded") is True), ""
    return True, ""


if same_server:
    ok_now, _ = _probe_krea2_health(health_url, timeout=3.0)
    if not ok_now:
        same_server = False

if same_server:
    pass
else:
    if cur_active_spec:
        try:
            awrite(prev_p, json.dumps(cur_active_spec, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            pass
    if old_spid > 1:
        terminate_pid_group(old_spid, old_sstart, wait_term=8.0)
    try:
        os.unlink(srv_pid_p)
    except OSError:
        pass
    clear_stray_listen_port(listen_port)
    child_env = dict(os.environ)
    for ek, ev in (spec.get("env") or {}).items():
        child_env[str(ek)] = str(ev)
    spid, sstart = spawn_double_fork(
        ["/bin/sh", "-c", "exec " + str(spec["rendered_cmd"])],
        child_env, stdout_path=srv_log_p, stderr_path=srv_log_p, trunc_out=True,
    )
    awrite(srv_pid_p, f"{spid} {sstart}\n" if sstart else f"{spid}\n")
    deferred_health = bool(spec.get("deferred_health", True))
    if deferred_health:
        # Spawn-and-return mode so slow Krea2 model loading never stalls past the
        # 320s Colab MCP execute_code timeout. Still fail-fast if the process dies
        # or reports a fatal load_error during the stabilization window.
        stab_deadline = time.monotonic() + float(spec.get("deferred_stabilize_sec") or 4.0)
        while time.monotonic() < stab_deadline:
            if not is_live_pid(spid, sstart):
                try:
                    os.unlink(srv_pid_p)
                except OSError:
                    pass
                tail = pathlib.Path(srv_log_p).read_text(encoding="utf-8", errors="replace")[-600:] if os.path.isfile(srv_log_p) else ""
                raise RuntimeError(f"krea2 server exited before spawn stabilization: {tail}")
            ok_h, load_err = _probe_krea2_health(health_url, timeout=2.0)
            if load_err:
                terminate_pid_group(spid, sstart, wait_term=8.0)
                try:
                    os.unlink(srv_pid_p)
                except OSError:
                    pass
                raise RuntimeError(f"krea2 server load failed: {load_err}")
            if ok_h:
                break
            time.sleep(0.5)
    else:
        deadline = time.monotonic() + max(1.0, float(spec.get("startup_timeout_sec") or 1200.0))
        ready = False
        while time.monotonic() < deadline:
            if not is_live_pid(spid, sstart):
                try:
                    os.unlink(srv_pid_p)
                except OSError:
                    pass
                tail = pathlib.Path(srv_log_p).read_text(encoding="utf-8", errors="replace")[-600:] if os.path.isfile(srv_log_p) else ""
                raise RuntimeError(f"krea2 server exited before healthy: {tail}")
            ok_h, load_err = _probe_krea2_health(health_url, timeout=3.0)
            if load_err:
                terminate_pid_group(spid, sstart, wait_term=8.0)
                try:
                    os.unlink(srv_pid_p)
                except OSError:
                    pass
                raise RuntimeError(f"krea2 server load failed: {load_err}")
            if ok_h:
                ready = True
                break
            time.sleep(0.5)
        if not ready:
            terminate_pid_group(spid, sstart, wait_term=8.0)
            try:
                os.unlink(srv_pid_p)
            except OSError:
                pass
            tail = pathlib.Path(srv_log_p).read_text(encoding="utf-8", errors="replace")[-400:] if os.path.isfile(srv_log_p) else ""
            raise RuntimeError(f"krea2 server health timeout: {tail}")

t_cmd = str(spec.get("tunnel_cmd") or "").strip()
if t_cmd:
    t_pid_p = os.path.join(work_d, "tunnel.pid")
    t_spec_p = os.path.join(work_d, "tunnel.spec")
    t_err_p = os.path.join(work_d, "tunnel.err")
    t_fexit_p = os.path.join(work_d, "tunnel.first_exit")
    old_tpid, old_tstart = parse_pid_record(t_pid_p)
    old_spec = pathlib.Path(t_spec_p).read_text(encoding="utf-8").strip() if os.path.isfile(t_spec_p) else ""
    t_alive = is_live_tunnel_pid(old_tpid, old_tstart)
    if P.get("force") or not (t_alive and old_spec == t_cmd):
        if t_alive:
            terminate_pid_group(old_tpid, old_tstart, wait_term=1.0)
        try:
            os.unlink(t_fexit_p)
        except OSError:
            pass
        sup_env = dict(os.environ, KESTREL_TUNNEL_CMD=t_cmd, KESTREL_TUNNEL_ERR=t_err_p, KESTREL_TUNNEL_FIRST_EXIT=t_fexit_p)
        tpid, tstart = spawn_double_fork([sys.executable, "-c", TUNNEL_SUP_CODE], sup_env)
        for _ in range(10):
            time.sleep(0.05)
            if os.path.isfile(t_fexit_p) or not is_live_tunnel_pid(tpid, tstart):
                terminate_pid_group(tpid, tstart, wait_term=0.3)
                for fp in (t_pid_p, t_spec_p, t_fexit_p):
                    try:
                        os.unlink(fp)
                    except OSError:
                        pass
                err_txt = pathlib.Path(t_err_p).read_text(encoding="utf-8", errors="replace").strip() if os.path.isfile(t_err_p) else ""
                raise RuntimeError(f"reverse tunnel exited immediately: {err_txt[:240]}")
        awrite(t_pid_p, f"{tpid} {tstart}\n" if tstart else f"{tpid}\n")
        awrite(t_spec_p, t_cmd)

awrite(active_p, json.dumps(spec, ensure_ascii=False, indent=2) + "\n")
print(f"KREA2_READY:{spec['profile_id']}:{spec['model_id']}:{listen_port}")
"""

_REMOTE_ROLLBACK_BODY = r"""
import json
import os
import pathlib
import signal
import time

P = json.loads(P_JSON)
work_d = P["work_dir"]

def proc_stat_info(pid):
    if pid <= 1:
        return "", ""
    try:
        st_txt = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return "", ""
    rp = st_txt.rfind(")")
    if rp < 0:
        return "", ""
    fs = st_txt[rp + 2:].split()
    return (fs[0] if fs else ""), (fs[19] if len(fs) > 19 else "")

def parse_pid_record(pid_path):
    if not os.path.isfile(pid_path):
        return 0, ""
    try:
        ps = pathlib.Path(pid_path).read_text(encoding="utf-8").strip().split()
    except OSError:
        return 0, ""
    if not ps:
        return 0, ""
    try:
        return int(ps[0]), (ps[1] if len(ps) > 1 else "")
    except ValueError:
        return 0, ""

def is_live_pid(pid, exp_start=""):
    if pid <= 1 or not os.path.isfile(f"/proc/{pid}/cmdline"):
        return False
    state_ch, cur_start = proc_stat_info(pid)
    if not state_ch or state_ch == "Z":
        return False
    if exp_start and cur_start and cur_start != exp_start:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

def terminate_pid_group(pid, exp_start="", wait_term=2.0):
    for sig, wait_s in ((signal.SIGTERM, wait_term), (signal.SIGKILL, 1.5)):
        if not is_live_pid(pid, exp_start):
            return
        try:
            pgid = os.getpgid(pid)
        except OSError:
            pgid = 0
        if pgid > 1 and pgid != os.getpgrp():
            try:
                os.killpg(pgid, sig)
            except OSError:
                pass
        try:
            os.kill(pid, sig)
        except OSError:
            pass
        dl = time.monotonic() + wait_s
        while time.monotonic() < dl and is_live_pid(pid, exp_start):
            time.sleep(0.05)

for fn in ("server.pid", "tunnel.pid"):
    pid, st = parse_pid_record(os.path.join(work_d, fn))
    if pid > 1:
        terminate_pid_group(pid, st, wait_term=8.0 if fn == "server.pid" else 1.0)
    try:
        os.unlink(os.path.join(work_d, fn))
    except OSError:
        pass
for fn in ("tunnel.spec", "tunnel.first_exit", "active_spec.json"):
    try:
        os.unlink(os.path.join(work_d, fn))
    except OSError:
        pass
print("KREA2_ROLLBACK_DONE")
"""


def _build_cutover_code(spec: dict, force: bool) -> str:
    params = json.dumps({"work_dir": spec["work_dir"], "spec": spec, "force": bool(force)}, ensure_ascii=False)
    return f"P_JSON = {params!r}\nTUNNEL_SUP_CODE = {_TUNNEL_SUPERVISOR_CODE!r}\n" + _REMOTE_CUTOVER_BODY


def _build_rollback_code(work_dir: str) -> str:
    params = json.dumps({"work_dir": work_dir}, ensure_ascii=False)
    return f"P_JSON = {params!r}\n" + _REMOTE_ROLLBACK_BODY


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="image_server_hook.py",
        description="Krea 2 image-server deployment hook for Kestrel.",
    )
    parser.add_argument("runtime", help="Target Colab runtime resource name (e.g. runtimes/abc123).")
    parser.add_argument("--force", action="store_true", help="Force process and tunnel restart on an active runtime.")
    parser.add_argument("--account", default="", help="Account ID from profiles.json['accounts'].")
    parser.add_argument("--slot", default="", help="Slot identifier (e.g. pro-slot-02).")
    parser.add_argument("--spec-label", default="", help="Short hardware spec label (e.g. L4).")
    parser.add_argument("--local-port", type=int, default=18095, help="Allocated local tunnel port.")
    parser.add_argument("--log-file", default="", help="Optional slot log file path.")
    parser.add_argument("--profile", default="", help="Active workload profile ID.")
    parser.add_argument("--phase", choices=VALID_PHASES, default=None, help="Deployment phase.")
    return parser


def _host_env_value(key: str) -> str:
    """Read a host setting without logging it or executing dotenv contents."""
    value = str(os.environ.get(key) or "").strip()
    if value:
        return value
    try:
        with open(os.path.join(_llama.KA_DIR, ".env"), encoding="utf-8") as source:
            for line in source:
                name, sep, raw = re.sub(r"^export\s+", "", line.strip()).partition("=")
                if sep and name.strip() == key:
                    raw = raw.strip()
                    if not raw:
                        continue
                    quoted = raw.startswith(('"', "'"))
                    if not quoted:
                        raw = re.sub(r"\s+#.*$", "", raw).strip()
                        if raw.startswith("#") or re.search(r"(?<!\\)(?:\\\\)*;", raw):
                            continue
                    try:
                        parts = shlex.split(raw, comments=quoted)
                    except ValueError:
                        continue
                    if len(parts) == 1 and parts[0]:
                        return parts[0]
    except OSError:
        pass
    return ""


def resolve_krea2_auth_env(spec: dict) -> tuple[bool, str]:
    """Preserve profile auth, fill missing host settings, and fail closed."""
    env = spec.setdefault("env", {})
    for key in ("KREA2_MCP_TOKEN", "KREA2_ALLOW_NO_AUTH"):
        if not str(env.get(key) or "").strip():
            value = _host_env_value(key)
            if value:
                env[key] = value
    if not str(env.get("KREA2_MCP_TOKEN") or "").strip() and str(env.get("KREA2_ALLOW_NO_AUTH") or "").strip() != "1":
        return False, "krea2 requires KREA2_MCP_TOKEN (in profile krea2.env, host env, or .env) or explicit KREA2_ALLOW_NO_AUTH=1"
    return True, ""


def main(argv: list[str] | None = None) -> int:
    ns = build_cli_parser().parse_args(argv)
    active_pid, active_prof = _llama._resolve_active_profile(ns.profile)
    val_err = _llama._validate_cli_inputs(ns, active_pid)
    if val_err:
        print(f"ERROR: {val_err}", file=sys.stderr)
        return 2
    raw_ph = str(ns.phase or os.environ.get("KESTREL_DEPLOY_PHASE") or "full").strip().lower()
    phase = raw_ph if raw_ph in VALID_PHASES else "full"
    spec = extract_krea2_spec(active_pid, active_prof, local_port=int(ns.local_port), allow_empty_cmd=(phase == "rollback"))
    if phase in ("full", "cutover"):
        auth_ok, auth_error = resolve_krea2_auth_env(spec)
        if not auth_ok:
            _llama._emit_log(f"ERROR: {auth_error}", ns.log_file)
            return 2
    eff_acct = str(ns.account or "").strip() or _llama._resolve_default_account()
    token_file, quota_project, tier = _llama.resolve_account_credentials(eff_acct)
    acct_proxy = _llama._resolve_hook_account_proxy(eff_acct, token_file=token_file)
    mcp = _llama._load_colab_mcp_client(token_file, quota_project, proxy=acct_proxy)
    session = ""
    try:
        session = _llama.ensure_hook_session(mcp, str(ns.runtime), session_id=(os.environ.get("KESTREL_MCP_SESSION_ID") or (f"swap-{ns.slot}" if ns.slot else "kestrel-hook")))
        _llama._emit_log(
            f"STAGE=starting phase={phase} profile={active_pid} model={spec['model_id']} account={eff_acct}/{tier} slot={ns.slot or '-'} port={ns.local_port}",
            ns.log_file,
        )
        if phase in ("full", "prepull"):
            _llama._emit_log(f"STAGE=download_model profile={active_pid} model={spec['model_id']}", ns.log_file)
            _llama.run_remote_prepull(mcp, session, ns.slot, spec)
            if phase == "prepull":
                _llama._emit_log(f"STAGE=prepull_ok profile={active_pid} model={spec['model_id']}", ns.log_file)
                return 0
        if phase == "rollback":
            _llama._emit_log(f"STAGE=rollback profile={active_pid} model={spec['model_id']}", ns.log_file)
            _llama._mcp_exec_checked(mcp, session, _build_rollback_code(spec["work_dir"]))
            _llama._emit_log(f"STAGE=rollback_done profile={active_pid}", ns.log_file)
            return 0
        # cutover / full: upload server code, then start it.
        if spec.get("env", {}).get("HF_TOKEN") is None:
            hf = _llama._host_hf_token()
            if hf:
                spec["env"]["HF_TOKEN"] = hf
        _upload_server_code(mcp, session, spec["work_dir"])
        _llama._emit_log(f"STAGE=start_krea2_server phase={phase} profile={active_pid} model={spec['model_id']}", ns.log_file)
        out = _llama._mcp_exec_checked(mcp, session, _build_cutover_code(spec, force=bool(ns.force)))
        _llama._emit_log(f"STAGE=ready {out.strip()}", ns.log_file)
        return 0
    finally:
        _llama._safe_cleanup_hook_mcp(mcp, session, phase)


if __name__ == "__main__":
    raise SystemExit(main())
