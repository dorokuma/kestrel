#!/usr/bin/env python3
"""Native direct llama-server deployment and in-place hot-swap hook for Kestrel.

KESTREL_SUPPORTS_DEPLOY_PHASES = 1

Runs `llama-server` directly on `127.0.0.1:<listen_port>` (default `18080`) inside
the remote Google Colab container behind an auto-reconnecting reverse SSH tunnel
(`127.0.0.1:<LOCAL_PORT> -> 127.0.0.1:<listen_port>`), with zero proxy layer:

- `prepull`  — checks `.sha256` cache stamps before enforcing `min_free_gb`, rejects
               direct or symlinked `tmpfs`/`ramfs` paths via `/proc/mounts`, reuses
               any matching in-flight background download worker (`plan_sha256`),
               resumes `<path>.part` via HTTP `Range` with `HF_TOKEN` auth and 64 MiB
               `POSIX_FADV_DONTNEED` page-cache eviction, and long-polls remotely;
- `cutover`  — saves `active_spec.prev.json`, cleanly stops any previous `llama-server`
               or legacy `llama-swap` holding `:18080`, starts `llama-server` directly,
               verifies `127.0.0.1:<listen_port>/health` HTTP 200, and supervises
               `tunnel_cmd` (restarting on `--force` or tunnel spec change);
- `rollback` — restores `active_spec.prev.json` (or host fallback profile) and verifies
               local/remote `/health` HTTP 200 while keeping `bound/<slot>` intact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shlex
import sys
import time
import uuid

KESTREL_SUPPORTS_DEPLOY_PHASES = 1

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
_DEFAULT_KA_DIR = (os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or _REPO_ROOT).strip()
KA_DIR = _DEFAULT_KA_DIR
_DEFAULT_PROFILES_PATH = os.path.join(_DEFAULT_KA_DIR, "profiles.json")

_KC_DIR = os.path.join(_REPO_ROOT, "bin")
if _KC_DIR not in sys.path:
    sys.path.insert(0, _KC_DIR)
import kestrel_common  # noqa: E402  shared redaction/atomic-write helpers

_EXAMPLES_DIR = os.path.dirname(os.path.realpath(__file__))
if _EXAMPLES_DIR not in sys.path:
    sys.path.insert(0, _EXAMPLES_DIR)
import _hook_common  # noqa: E402  shared embedded remote code
PROFILES_PATH = _DEFAULT_PROFILES_PATH
SAFE_ID_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VALID_PHASES = ("full", "prepull", "cutover", "rollback")
FORBIDDEN_RAM_FS = {"tmpfs", "ramfs", "devtmpfs"}
DEFAULT_DIRECT_WORK_DIR = "/content/kestrel-direct"
LEGACY_SWAP_WORK_DIR = "/content/kestrel-swap"
DEFAULT_LISTEN_PORT = 18080

_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")

_TUNNEL_SUPERVISOR_CODE = _hook_common.TUNNEL_SUPERVISOR_CODE

_REMOTE_PREPULL_WORKER_BODY = _hook_common.prepull_worker_body(variant="server")

_REMOTE_PREPULL_INIT_BODY = _hook_common.prepull_init_body(variant="server")

_REMOTE_DIRECT_CUTOVER_BODY = r"""
import json
import os
import pathlib
import re
import signal
import sys
import tempfile
import time
import urllib.error
import urllib.request

P = json.loads(P_JSON)
work_d = P["work_dir"]
legacy_d = P["legacy_swap_dir"]
os.makedirs(work_d, exist_ok=True)

_MASK_RE = (
    (re.compile(r"\bhf_[A-Za-z0-9]{8,}\b"), "hf_***REDACTED***"),
    (re.compile(r"1//[A-Za-z0-9_-]{8,}"), "1//***REDACTED***"),
    (re.compile(r"ya29\.[A-Za-z0-9._-]+"), "ya29.***REDACTED***"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9._-]+)+"), "eyJ***REDACTED***"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1***REDACTED***"),
    (re.compile(r"(https?://)([^/@\s]+:[^/@\s]+)@"), r"\1***:***@"),
)


def redact_err(txt):
    s = str(txt or "")
    for pat, rep in _MASK_RE:
        s = pat.sub(rep, s)
    return s


def awrite(dst, txt, mode=0o600):
    parent = os.path.dirname(os.path.abspath(dst))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".direct.", dir=parent)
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
    fs = st_txt[rp + 2 :].split()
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
    if b"KESTREL_TUNNEL_SUPERVISOR" in cmd_b:
        return True
    argv = [a for a in cmd_b.split(b"\x00") if a]
    if not argv:
        return False
    server_names = (
        b"llama-swap", b"llama-server", b"kestrel_model_runner.py", b"run_llama_server.sh",
        b"flyx", b"flyx-server", b"run_flyx.sh", b"run_flyx_server.sh",
        b"vllm", b"sglang", b"basalt",
    )
    arg0 = os.path.basename(argv[0])
    if arg0 in server_names:
        return False
    if arg0.startswith(b"python") or arg0 in (b"sh", b"bash", b"dash"):
        return not any(os.path.basename(a) in server_names for a in argv[1:4])
    return True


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
    port_list = [int(port_num)] if isinstance(port_num, int) else [int(p) for p in port_num]
    hex_ports = {f"{p:04X}" for p in port_list}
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
    while time.monotonic() < dl and any(proc_stat_info(p)[0] not in ("", "Z") for p in owners):
        time.sleep(0.05)
    for pid in owners:
        if proc_stat_info(pid)[0] not in ("", "Z"):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


vram_grace_s = max(0.2, float(os.environ.get("KESTREL_VRAM_RELEASE_GRACE_SEC") or 8.0))


def _is_preserved_server_pid(pid, preserve_spid, preserve_pgid):
    if preserve_spid <= 0:
        return False
    if pid == preserve_spid:
        return True
    try:
        pgid = os.getpgid(pid)
    except OSError:
        pgid = 0
    if pgid and (pgid == preserve_spid or (preserve_pgid > 0 and pgid == preserve_pgid)):
        return True
    # Engines launched with setsid (e.g. the dual-Basalt wrapper) get a fresh pgid
    # but remain descendants of the preserved server pid: walk the ppid ancestor
    # chain upward so retire never SIGTERMs the live serving tree. Loop- and
    # depth-bounded against cyclic/reused pids.
    proc_root = os.environ.get("KESTREL_PROC_ROOT") or "/proc"
    cur = pid
    seen = {pid}
    for _ in range(32):
        ppid = _proc_ppid(proc_root, cur)
        if ppid <= 1:
            return False
        if ppid == preserve_spid:
            return True
        if ppid in seen:
            return False
        seen.add(ppid)
        cur = ppid
    return False


def _proc_ppid(proc_root, pid):
    try:
        with open(f"{proc_root}/{pid}/stat", "rb") as fh:
            data = fh.read()
        rp = data.rfind(b")")
        if rp < 0:
            return 0
        return int(data[rp + 2:].split()[1])
    except (OSError, ValueError, IndexError):
        return 0


def retire_legacy_llama_swap(target_legacy_d, preserve_spid=0):
    preserve_pgid = 0
    if preserve_spid > 0:
        try:
            preserve_pgid = os.getpgid(preserve_spid)
        except OSError:
            preserve_pgid = preserve_spid
    if target_legacy_d and os.path.isdir(target_legacy_d):
        for fn in ("llama-swap.pid",):
            fp = os.path.join(target_legacy_d, fn)
            lpid, lst = parse_pid_record(fp)
            if lpid > 1 and not _is_preserved_server_pid(lpid, preserve_spid, preserve_pgid):
                terminate_pid_group(lpid, lst, wait_term=3.0)
            try:
                os.unlink(fp)
            except OSError:
                pass
        if os.path.abspath(target_legacy_d) != os.path.abspath(work_d):
            lt_pid_p = os.path.join(target_legacy_d, "tunnel.pid")
            lt_pid, lt_st = parse_pid_record(lt_pid_p)
            if lt_pid > 1:
                terminate_pid_group(lt_pid, lt_st, wait_term=1.5)
            for fn in ("tunnel.pid", "tunnel.spec"):
                try:
                    os.unlink(os.path.join(target_legacy_d, fn))
                except OSError:
                    pass
    if os.environ.get("KESTREL_SKIP_PROC_RETIRE") == "1":
        return
    proc_root = os.environ.get("KESTREL_PROC_ROOT") or "/proc"
    if not os.path.isdir(proc_root):
        return
    ancestors = {os.getpid()}
    cur_p = os.getpid()
    for _ in range(64):
        try:
            st_txt = pathlib.Path(f"{proc_root}/{cur_p}/stat").read_text(encoding="utf-8", errors="replace")
            rp = st_txt.rfind(")")
            if rp < 0:
                break
            ppid = int(st_txt[rp + 2:].split()[1])
        except Exception:
            break
        if ppid <= 1 or ppid in ancestors:
            break
        ancestors.add(ppid)
        cur_p = ppid

    def _matches_legacy_server(cmd_bytes):
        argv = [a for a in cmd_bytes.split(b"\x00") if a]
        if not argv:
            return False
        arg0 = os.path.basename(argv[0])
        if arg0 in (b"llama-swap", b"llama-server", b"flyx", b"flyx-server", b"run_flyx.sh", b"run_flyx_server.sh", b"vllm", b"sglang", b"basalt"):
            return True
        if arg0.startswith(b"python") or arg0 in (b"sh", b"bash", b"dash"):
            return any(os.path.basename(a) in (b"llama-swap", b"llama-server", b"kestrel_model_runner.py", b"run_llama_server.sh", b"flyx", b"flyx-server", b"run_flyx.sh", b"run_flyx_server.sh", b"vllm", b"sglang", b"basalt") for a in argv[1:4])
        return False

    victims = []
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid <= 1 or pid in ancestors or _is_preserved_server_pid(pid, preserve_spid, preserve_pgid) or not is_live_pid(pid):
            continue
        try:
            cmd_b = pathlib.Path(f"{proc_root}/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        if b"KESTREL_TUNNEL_SUPERVISOR" in cmd_b or b"KESTREL_PREPULL_WORKER" in cmd_b:
            continue
        if _matches_legacy_server(cmd_b):
            victims.append(pid)
    # Oracle S1: a victim may share a pgid with a LIVE preserved-tree process
    # (e.g. a worker orphaned inside a setsid'd dual engine's group). killpg on
    # that pgid would take the serving engine down with the victim, so remember
    # every pgid owned by a living preserved process; victims inside those
    # groups get a single-PID signal only.
    protected_pgids = set()
    if preserve_pgid > 0:
        protected_pgids.add(preserve_pgid)
    if preserve_spid > 0:
        try:
            protected_pgids.add(os.getpgid(preserve_spid))
        except OSError:
            pass
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid <= 1 or not is_live_pid(pid):
            continue
        if _is_preserved_server_pid(pid, preserve_spid, preserve_pgid):
            try:
                protected_pgids.add(os.getpgid(pid))
            except OSError:
                pass

    def _signal_victim(pid, sig):
        try:
            vpgid = os.getpgid(pid)
        except OSError:
            vpgid = 0
        if vpgid > 1 and vpgid != os.getpgrp() and vpgid not in protected_pgids:
            try:
                os.killpg(vpgid, sig)
            except OSError:
                pass
        try:
            os.kill(pid, sig)
        except OSError:
            pass

    for pid in victims:
        _signal_victim(pid, signal.SIGTERM)
    dl = time.monotonic() + vram_grace_s
    while victims and time.monotonic() < dl and any(is_live_pid(p) for p in victims):
        time.sleep(0.05)
    for pid in victims:
        if is_live_pid(pid):
            _signal_victim(pid, signal.SIGKILL)
    dl_kill = time.monotonic() + 1.5
    while victims and time.monotonic() < dl_kill and any(is_live_pid(p) for p in victims):
        time.sleep(0.05)


def build_shell_exec_cmd(cmd_s):
    s = cmd_s.strip()
    if not any(ch in s for ch in "|&;\n()`") and not s.startswith("exec "):
        first_tok = s.split(None, 1)[0] if s else ""
        if first_tok and "=" not in first_tok and first_tok not in ("if", "for", "while", "until", "case", "{", "!"):
            return "exec " + s
    return s


def probe_http_200(url, timeout=3.0):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=timeout) as resp:
            if int(resp.status) != 200:
                return False
            body = resp.read(65536)
    except urllib.error.HTTPError as he:
        he.close()
        return False
    except Exception:
        return False
    # A 200 whose JSON body reports {"loaded": false} means the engine is still
    # loading the model behind the health endpoint; only loaded:true counts as
    # ready. Empty or non-JSON bodies stay compatible: plain 200 == ready.
    try:
        parsed = json.loads(body.decode("utf-8", errors="replace"))
    except Exception:
        return True
    if isinstance(parsed, dict) and "loaded" in parsed:
        return parsed.get("loaded") is True
    return True


def _norm_spec_listen_ports(raw):
    out = []
    if isinstance(raw, (list, tuple)):
        for item in raw:
            try:
                p = int(item)
            except (TypeError, ValueError):
                continue
            if p > 0 and p not in out:
                out.append(p)
    return sorted(out)


active_p = os.path.join(work_d, "active_spec.json")
prev_p = os.path.join(work_d, "active_spec.prev.json")
srv_pid_p = os.path.join(work_d, "server.pid")
srv_log_p = os.path.join(work_d, "llama-server.log")

cur_active_spec = {}
cur_spec_txt = ""
if os.path.isfile(active_p):
    cur_spec_txt = pathlib.Path(active_p).read_text(encoding="utf-8")
    try:
        parsed_cur = json.loads(cur_spec_txt)
        if isinstance(parsed_cur, dict):
            cur_active_spec = parsed_cur
    except Exception:
        cur_active_spec = {}

spec = P["spec"]
if P["restore"]:
    if os.path.isfile(prev_p):
        loaded_prev = json.loads(pathlib.Path(prev_p).read_text(encoding="utf-8"))
        if isinstance(loaded_prev, dict) and loaded_prev.get("rendered_cmd"):
            spec = loaded_prev
    if not spec or not spec.get("rendered_cmd"):
        raise RuntimeError("rollback target missing in active_spec.prev.json and host fallback")
elif cur_spec_txt:
    awrite(prev_p, cur_spec_txt)

eff_legacy_d = str(spec.get("legacy_swap_dir") or legacy_d or "/content/kestrel-swap").strip() or "/content/kestrel-swap"
listen_port = int(spec["listen_port"])
health_url = f"http://127.0.0.1:{listen_port}{spec['check_endpoint']}"
old_spid, old_sstart = parse_pid_record(srv_pid_p)
force_srv_restart = str(os.environ.get("KESTREL_FORCE_SERVER_RESTART") or "").strip() == "1"
same_server_spec = (
    not force_srv_restart
    and old_spid > 1
    and is_live_pid(old_spid, old_sstart)
    and str(cur_active_spec.get("rendered_cmd") or "") == str(spec.get("rendered_cmd") or "")
    and dict(cur_active_spec.get("env") or {}) == dict(spec.get("env") or {})
    and int(cur_active_spec.get("listen_port") or 0) == listen_port
    and _norm_spec_listen_ports(cur_active_spec.get("extra_listen_ports")) == _norm_spec_listen_ports(spec.get("extra_listen_ports"))
    and all(
        probe_http_200(f"http://127.0.0.1:{p}{spec['check_endpoint']}", timeout=3.0)
        for p in [listen_port] + _norm_spec_listen_ports(spec.get("extra_listen_ports"))
    )
)

if same_server_spec:
    retire_legacy_llama_swap(eff_legacy_d, preserve_spid=old_spid)
else:
    if old_spid > 1:
        terminate_pid_group(old_spid, old_sstart, wait_term=vram_grace_s)
    try:
        os.unlink(srv_pid_p)
    except OSError:
        pass
    retire_legacy_llama_swap(eff_legacy_d, preserve_spid=0)
    clear_stray_listen_port([listen_port] + [int(p) for p in (spec.get("extra_listen_ports") or [])])

    child_env = dict(os.environ)
    for ek, ev in (spec.get("env") or {}).items():
        child_env[str(ek)] = str(ev)

    exec_cmd = build_shell_exec_cmd(str(spec["rendered_cmd"]))
    spid, sstart = spawn_double_fork(["/bin/sh", "-c", exec_cmd], child_env, stdout_path=srv_log_p, stderr_path=srv_log_p, trunc_out=True)
    awrite(srv_pid_p, f"{spid} {sstart}\n" if sstart else f"{spid}\n")

    deferred_health = bool(spec.get("deferred_health"))
    deadline = time.monotonic() + max(1.0, float(spec.get("startup_timeout_sec") or 240.0))
    ready = False
    last_h_err = ""
    if deferred_health:
        # Spawn-and-return mode for slow engines (e.g. vLLM FP8 loads > 300 s,
        # beyond the Colab execute_code ceiling). The host-side hot_swap keeps
        # polling /health through the tunnel via KESTREL_SWAP_HEALTH_TIMEOUT.
        time.sleep(4.0)
        if not is_live_pid(spid, sstart):
            try:
                os.unlink(srv_pid_p)
            except OSError:
                pass
            tail_txt = pathlib.Path(srv_log_p).read_text(encoding="utf-8", errors="replace")[-600:].strip() if os.path.isfile(srv_log_p) else ""
            raise RuntimeError(f"deferred-health server exited before spawn stabilization: {redact_err(tail_txt) or 'process exited'}")
        ready = True
    else:
        check_ports = [listen_port] + [p for p in _norm_spec_listen_ports(spec.get("extra_listen_ports")) if p != listen_port]
        while time.monotonic() < deadline:
            if not is_live_pid(spid, sstart):
                try:
                    os.unlink(srv_pid_p)
                except OSError:
                    pass
                tail_txt = pathlib.Path(srv_log_p).read_text(encoding="utf-8", errors="replace")[-600:].strip() if os.path.isfile(srv_log_p) else ""
                raise RuntimeError(f"llama-server exited before healthy: {redact_err(tail_txt) or 'process exited'}")
            unready_port = 0
            for cp in check_ports:
                if not probe_http_200(f"http://127.0.0.1:{cp}{spec['check_endpoint']}", timeout=3.0):
                    unready_port = cp
                    break
            if unready_port == 0:
                ready = True
                break
            last_h_err = f"port {unready_port} not ready"
            time.sleep(0.25)

        if not ready:
            terminate_pid_group(spid, sstart, wait_term=vram_grace_s)
            try:
                os.unlink(srv_pid_p)
            except OSError:
                pass
            tail_txt = pathlib.Path(srv_log_p).read_text(encoding="utf-8", errors="replace")[-400:].strip() if os.path.isfile(srv_log_p) else ""
            raise RuntimeError(f"llama-server health timeout ({last_h_err}): {redact_err(tail_txt)}")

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
        sup_env = dict(
            os.environ,
            KESTREL_TUNNEL_CMD=t_cmd,
            KESTREL_TUNNEL_ERR=t_err_p,
            KESTREL_TUNNEL_FIRST_EXIT=t_fexit_p,
        )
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
                raise RuntimeError(f"reverse tunnel exited immediately: {redact_err(err_txt)[:240] or 'exit before ready'}")
        awrite(t_pid_p, f"{tpid} {tstart}\n" if tstart else f"{tpid}\n")
        awrite(t_spec_p, t_cmd)

awrite(active_p, json.dumps(spec, ensure_ascii=False, indent=2) + "\n")
print(f"LLAMA_SERVER_READY:{spec['profile_id']}:{spec['model_id']}:{listen_port}")
"""


def redact_secrets(text: object) -> str:
    """Mask HuggingFace tokens, Bearer tokens, URL credentials, and query tokens.

    Delegates to the shared bin/kestrel_common.py rule set.
    """
    return re.sub(r"hf_[A-Za-z0-9]+", "hf_***", kestrel_common.redact_secrets_text(text))


def sanitize_colab_session_id(raw: object) -> str:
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


def _unescape_mount_path(raw: str) -> str:
    return _OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


def _candidate_mount_paths(raw_mount: str) -> list[str]:
    norm_mp = os.path.normpath(_unescape_mount_path(raw_mount))
    out = [norm_mp]
    if os.path.exists(norm_mp) or os.path.islink(norm_mp):
        real_mp = os.path.normpath(os.path.realpath(norm_mp))
        if real_mp not in out:
            out.append(real_mp)
    return out


def find_longest_mount_fstype(target_path: str, proc_mounts_text: str) -> tuple[str, str]:
    real_target = os.path.normpath(os.path.realpath(os.path.abspath(target_path)))
    best_mp, best_fs = "", ""
    for line in (proc_mounts_text or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        fs = parts[2].strip().lower()
        for mp in _candidate_mount_paths(parts[1]):
            matches = (mp == "/") or (real_target == mp) or real_target.startswith(mp.rstrip("/") + "/")
            if matches and len(mp) >= len(best_mp):
                best_mp, best_fs = mp, fs
    return best_mp, best_fs


def validate_weight_storage_target(
    target_path: str,
    proc_mounts_text: str,
    free_bytes: int,
    min_free_bytes: int = 0,
    is_cached: bool = False,
) -> None:
    raw = str(target_path or "").strip()
    if not raw or not raw.startswith("/") or any(c in raw for c in "\n\r\0"):
        raise ValueError(f"weight path must be a clean absolute path: {target_path!r}")
    mp, fstype = find_longest_mount_fstype(raw, proc_mounts_text)
    if fstype in FORBIDDEN_RAM_FS:
        raise ValueError(
            f"refusing to store model weights on {fstype} mount {mp!r} ({raw}); use disk storage such as /content/models"
        )
    if not is_cached and min_free_bytes > 0 and free_bytes < min_free_bytes:
        need_gib = min_free_bytes / float(1024**3)
        have_gib = free_bytes / float(1024**3)
        raise ValueError(f"insufficient disk space for {raw}: {have_gib:.2f} GiB free < {need_gib:.2f} GiB required")


def _normalize_weights_list(raw_weights: object) -> list[dict]:
    if not isinstance(raw_weights, list):
        return []
    out: list[dict] = []
    for item in raw_weights:
        if not isinstance(item, dict):
            continue
        p = str(item.get("path") or "").strip()
        if p:
            out.append(
                {
                    "path": p,
                    "url": str(item.get("url") or "").strip(),
                    "sha256": str(item.get("sha256") or "").strip().lower(),
                }
            )
    return out


def _normalize_env_entry(out: dict[str, str], item: object) -> None:
    s = str(item or "").strip()
    if "=" in s:
        k, v = s.split("=", 1)
        if k.strip():
            out[k.strip()] = v


def _normalize_env_map(raw_env: object) -> dict[str, str]:
    if isinstance(raw_env, dict):
        return {str(k).strip(): str(v) for k, v in raw_env.items() if str(k).strip() and v is not None}
    if not isinstance(raw_env, list):
        return {}
    out: dict[str, str] = {}
    for item in raw_env:
        _normalize_env_entry(out, item)
    return out


def _pick_block_value(block: dict, parent: dict, key: str, default: object) -> object:
    if key in block and block[key] is not None:
        return block[key]
    if key in parent and parent[key] is not None:
        return parent[key]
    return default


def _normalize_check_endpoint(raw_ep: object) -> str:
    ep = str(raw_ep or "/health").strip() or "/health"
    return ep if ep.startswith("/") else f"/{ep}"


def _validate_listen_port(raw_port: object, profile_id: str) -> int:
    port = int(raw_port or DEFAULT_LISTEN_PORT)
    if port < 1024 or port > 65535 or port in (22, 1022):
        raise ValueError(f"invalid listen_port {port!r} in profile {profile_id!r}")
    return port


def _select_raw_server_block(prof: dict) -> tuple[dict, dict]:
    ls = prof.get("llama_server")
    if isinstance(ls, dict) and ls:
        return ls, ls
    sw = prof.get("llama_swap")
    if not isinstance(sw, dict):
        return {}, {}
    nested = sw.get("models")
    if isinstance(nested, dict) and nested:
        first_k = sorted(nested)[0]
        first_v = nested.get(first_k)
        if isinstance(first_v, dict):
            merged = dict(first_v)
            merged.setdefault("model_id", first_k)
            return merged, sw
    return sw, sw


def _render_direct_server_cmd(raw_cmd: str, listen_port: int) -> str:
    cmd_s = raw_cmd.strip()
    if not cmd_s:
        return ""
    if "${PORT}" in cmd_s:
        return cmd_s.replace("${PORT}", str(listen_port))
    if re.search(r"(?:^|\s)--port(?:\s|=)", cmd_s):
        return cmd_s
    return f"{cmd_s} --port {listen_port}"


def _render_tunnel_cmd(raw_tunnel: str, local_port: int, listen_port: int) -> str:
    if local_port <= 0 or not raw_tunnel:
        return ""
    rendered = raw_tunnel
    for tok in ("${LOCAL_PORT}", "{LOCAL_PORT}", "{local_port}"):
        rendered = rendered.replace(tok, str(local_port))
    for tok in ("${REMOTE_PORT}", "{REMOTE_PORT}", "{remote_port}", "${LISTEN_PORT}", "{LISTEN_PORT}", "{listen_port}"):
        rendered = rendered.replace(tok, str(listen_port))
    return rendered


def extract_direct_server_spec(
    profile_id: str,
    prof: dict,
    local_port: int = 18090,
    allow_empty_cmd: bool = False,
) -> dict:
    block, parent = _select_raw_server_block(prof)
    raw_cmd = str(block.get("cmd") or "").strip()
    if not raw_cmd and not allow_empty_cmd:
        raise ValueError(f"profile {profile_id!r} missing llama_server.cmd (or fallback llama_swap.cmd)")
    listen_port = _validate_listen_port(_pick_block_value(block, parent, "listen_port", DEFAULT_LISTEN_PORT), profile_id)
    extra_listen_ports: list[int] = []
    raw_extra_lps = _pick_block_value(block, parent, "extra_listen_ports", [])
    if isinstance(raw_extra_lps, (list, tuple)):
        for item in raw_extra_lps:
            try:
                extra_p = int(item)
            except (TypeError, ValueError):
                continue
            if 1024 <= extra_p <= 65535 and extra_p != listen_port and extra_p not in extra_listen_ports:
                extra_listen_ports.append(extra_p)
    model_id = str(block.get("model_id") or profile_id).strip() or profile_id
    check_ep = _normalize_check_endpoint(_pick_block_value(block, parent, "check_endpoint", "/health"))
    work_dir = str(_pick_block_value(block, parent, "work_dir", DEFAULT_DIRECT_WORK_DIR)).strip() or DEFAULT_DIRECT_WORK_DIR
    legacy_swap_dir = str(_pick_block_value(block, parent, "legacy_swap_dir", LEGACY_SWAP_WORK_DIR)).strip() or LEGACY_SWAP_WORK_DIR
    weights = _normalize_weights_list(_pick_block_value(block, parent, "weights", []))
    prepull_cmd = _hook_common.resolve_prepull_cmd(
        str(_pick_block_value(block, parent, "prepull_cmd", "")),
        str(_pick_block_value(block, parent, "prepull_cmd_file", "")),
        KA_DIR,
        _REPO_ROOT,
    )
    min_free_gb = float(_pick_block_value(block, parent, "min_free_gb", 0.0) or 0.0)
    startup_fb = _pick_block_value(block, parent, "health_check_timeout", 240.0)
    startup_to = float(_pick_block_value(block, parent, "startup_timeout_sec", startup_fb) or 240.0)
    prepull_to = float(_pick_block_value(block, parent, "prepull_timeout_sec", 1800.0) or 1800.0)
    env_map = {**_normalize_env_map(parent.get("env")), **_normalize_env_map(block.get("env"))}
    raw_tunnel = str(_pick_block_value(block, parent, "tunnel_cmd", os.environ.get("KESTREL_TUNNEL_CMD", ""))).strip()
    deferred_health = bool(_pick_block_value(block, parent, "deferred_health", False))
    return {
        "profile_id": profile_id,
        "model_id": model_id,
        "work_dir": work_dir,
        "legacy_swap_dir": legacy_swap_dir,
        "listen_port": listen_port,
        "extra_listen_ports": extra_listen_ports,
        "raw_cmd": raw_cmd,
        "rendered_cmd": _render_direct_server_cmd(raw_cmd, listen_port),
        "check_endpoint": check_ep,
        "weights": weights,
        "prepull_cmd": prepull_cmd,
        "min_free_gb": max(0.0, min_free_gb),
        "startup_timeout_sec": startup_to,
        "prepull_timeout_sec": prepull_to,
        "deferred_health": deferred_health,
        "env": env_map,
        "tunnel_cmd": _render_tunnel_cmd(raw_tunnel, int(local_port), listen_port),
    }


def _compute_prepull_plan_sha(weights: list[dict], steps: list[list[str]]) -> str:
    canonical = json.dumps({"weights": weights, "steps": steps}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def _build_remote_prepull_start_code(
    slot: str,
    weights: list[dict],
    prepull_cmd: str,
    min_free_gb: float,
    run_id: str = "",
    work_dir: str = DEFAULT_DIRECT_WORK_DIR,
    mounts_override: str | None = None,
    model_id: str = "",
    env_map: dict[str, str] | None = None,
) -> str:
    safe_slot = sanitize_colab_session_id(slot or "slot")
    rid = re.sub(r"[^a-z0-9]+", "", str(run_id or uuid.uuid4().hex[:12]).lower())[:16] or "run0"
    eff_work = str(work_dir or DEFAULT_DIRECT_WORK_DIR).strip() or DEFAULT_DIRECT_WORK_DIR
    eff_mid = str(model_id or safe_slot).strip()
    steps = [[eff_mid, prepull_cmd]] if prepull_cmd else []
    env_clean = dict(env_map or {})
    hf_tok = str(env_clean.get("HF_TOKEN") or os.environ.get("HF_TOKEN") or "").strip()
    payload = {
        "slot": safe_slot,
        "model_id": eff_mid,
        "work_dir": eff_work,
        "run_id": rid,
        "plan_sha256": _compute_prepull_plan_sha(weights, steps),
        "status_file": os.path.join(eff_work, f"kestrel_prepull_{safe_slot}_{rid}.json"),
        "pid_file": os.path.join(eff_work, f"kestrel_prepull_{safe_slot}.pid"),
        "meta_file": os.path.join(eff_work, f"kestrel_prepull_{safe_slot}.meta.json"),
        "weights": weights,
        "prepull_cmd": prepull_cmd,
        "prepull_steps": steps,
        "min_free_bytes": int(max(0.0, float(min_free_gb)) * (1024**3)),
        "mounts_override": mounts_override,
        "env": env_clean,
        "hf_token": hf_tok,
    }
    cfg_json = json.dumps(payload, ensure_ascii=False)
    return f"CFG_JSON = {cfg_json!r}\nWORKER_CODE = {_REMOTE_PREPULL_WORKER_BODY!r}\n" + _REMOTE_PREPULL_INIT_BODY


def _build_remote_prepull_poll_code(st_file: str, pid_file: str = "", hold_sec: float | None = None) -> str:
    eff_hold = (
        max(0.0, min(120.0, float(os.environ.get("KESTREL_PREPULL_LONGPOLL_SEC", "45.0") or 45.0)))
        if hold_sec is None
        else max(0.0, min(120.0, float(hold_sec)))
    )
    return (
        "import json, os, pathlib, time\n"
        f"st_p = {str(st_file)!r}\n"
        f"pid_p = {str(pid_file)!r}\n"
        f"hold_s = {eff_hold!r}\n"
        "dl = time.monotonic() + hold_s\n"
        "step_s = min(0.5, max(0.02, hold_s / 4.0)) if hold_s > 0 else 0.0\n"
        "while True:\n"
        "    obj = json.loads(pathlib.Path(st_p).read_text(encoding='utf-8'))\n"
        "    if obj.get('state') == 'running' and pid_p and os.path.isfile(pid_p):\n"
        "        ps = pathlib.Path(pid_p).read_text(encoding='utf-8').strip().split()\n"
        "        wpid = int(ps[0]) if (ps and ps[0].isdigit()) else 0\n"
        "        exp_st = ps[1] if len(ps) > 1 else ''\n"
        "        alive = False\n"
        "        if wpid > 1 and os.path.isfile(f'/proc/{wpid}/stat') and os.path.isfile(f'/proc/{wpid}/cmdline'):\n"
        "            try:\n"
        "                st_t = pathlib.Path(f'/proc/{wpid}/stat').read_text(encoding='utf-8', errors='ignore')\n"
        "                rp = st_t.rfind(')')\n"
        "                fs = st_t[rp + 2:].split() if rp >= 0 else []\n"
        "                cmd_b = pathlib.Path(f'/proc/{wpid}/cmdline').read_bytes()\n"
        "                st_ok = (not exp_st) or (len(fs) > 19 and fs[19] == exp_st)\n"
        "                alive = bool(fs and fs[0] != 'Z' and st_ok and b'KESTREL_PREPULL_WORKER' in cmd_b)\n"
        "            except OSError:\n"
        "                alive = False\n"
        "        if not alive:\n"
        "            obj = json.loads(pathlib.Path(st_p).read_text(encoding='utf-8'))\n"
        "            if obj.get('state') == 'running':\n"
        "                obj = {'state': 'error', 'run_id': obj.get('run_id', ''), 'error': f'prepull worker (pid={wpid}) exited unexpectedly'}\n"
        "    if obj.get('state') != 'running' or time.monotonic() >= dl:\n"
        "        print(json.dumps(obj, ensure_ascii=False))\n"
        "        break\n"
        "    time.sleep(step_s)\n"
    )


def _extract_prepull_status_path(out: str) -> str:
    for ln in out.splitlines():
        if ln.startswith("PREPULL_INIT_OK:"):
            return ln.split(":", 1)[1].strip()
    return ""


def _mcp_exec_checked(mcp: object, session: str, code: str) -> str:
    res = mcp.call_reattaching(  # type: ignore[attr-defined]
        "execute_code",
        {"session": session, "code": code, "executionId": str(uuid.uuid4())},
    )
    if res.get("executionError"):
        raise RuntimeError(f"Colab executionError: {redact_secrets(res['executionError'])}")
    return str(res.get("stdout") or "")


def _poll_remote_prepull_done(mcp: object, session: str, st_file: str, timeout_sec: float, pid_file: str = "") -> None:
    poll_code = _build_remote_prepull_poll_code(st_file, pid_file=pid_file)
    host_pause = max(0.01, float(os.environ.get("KESTREL_PREPULL_HOST_PAUSE_SEC", "0.5") or 0.5))
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        raw_st = _mcp_exec_checked(mcp, session, poll_code).strip()
        st_obj = json.loads(raw_st.splitlines()[-1]) if raw_st else {}
        state = st_obj.get("state")
        if state == "done":
            return
        if state == "error":
            raise RuntimeError(f"remote prepull failed: {redact_secrets(st_obj.get('error'))}")
        time.sleep(host_pause)
    raise RuntimeError("remote prepull timed out")


def _host_hf_token() -> str:
    """Read the host credential at runtime; never serialize it into profiles."""
    token = str(os.environ.get("HF_TOKEN") or "").strip()
    if token:
        return token
    try:
        with open(os.path.join(KA_DIR, ".env"), encoding="utf-8") as source:
            for line in source:
                key, sep, value = line.strip().removeprefix("export ").partition("=")
                if sep and key.strip() == "HF_TOKEN":
                    try:
                        parts = shlex.split(value, comments=True)
                    except ValueError:
                        continue
                    if len(parts) == 1 and parts[0]:
                        return parts[0]
    except OSError:
        pass
    token_candidates: list[pathlib.Path] = []
    env_token_path = str(os.environ.get("HF_TOKEN_PATH") or "").strip()
    if env_token_path:
        token_candidates.append(pathlib.Path(env_token_path))
    hf_home = str(os.environ.get("HF_HOME") or "").strip()
    if hf_home:
        token_candidates.append(pathlib.Path(hf_home) / "token")
    token_candidates.append(pathlib.Path.home() / ".cache" / "huggingface" / "token")
    for token_path in token_candidates:
        try:
            return token_path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
    return ""


def run_remote_prepull(mcp: object, session: str, slot: str, spec: dict) -> None:
    safe_slot = sanitize_colab_session_id(slot or "slot")
    env_map = dict(spec.get("env") or {})
    if "HF_TOKEN" not in env_map:
        token = _host_hf_token()
        if token:
            env_map["HF_TOKEN"] = token
    work_dir = str(spec.get("work_dir") or DEFAULT_DIRECT_WORK_DIR).strip() or DEFAULT_DIRECT_WORK_DIR
    pid_file = os.path.join(work_dir, f"kestrel_prepull_{safe_slot}.pid")
    start_code = _build_remote_prepull_start_code(
        slot,
        list(spec.get("weights") or []),
        str(spec.get("prepull_cmd") or ""),
        float(spec.get("min_free_gb") or 0.0),
        work_dir=work_dir,
        model_id=str(spec.get("model_id") or ""),
        env_map=env_map,
    )
    out = _mcp_exec_checked(mcp, session, start_code)
    st_file = _extract_prepull_status_path(out)
    if not st_file:
        raise RuntimeError(f"prepull init did not report status file: {redact_secrets(out)[:200]!r}")
    _poll_remote_prepull_done(mcp, session, st_file, float(spec.get("prepull_timeout_sec") or 1800.0), pid_file=pid_file)


def _build_remote_direct_cutover_code(
    spec: dict,
    restore_prev: bool = False,
    force: bool = False,
    work_dir: str = "",
    legacy_swap_dir: str = "",
) -> str:
    eff_work = str(work_dir or spec.get("work_dir") or DEFAULT_DIRECT_WORK_DIR).strip() or DEFAULT_DIRECT_WORK_DIR
    eff_legacy = str(legacy_swap_dir or spec.get("legacy_swap_dir") or LEGACY_SWAP_WORK_DIR).strip() or LEGACY_SWAP_WORK_DIR
    params_json = json.dumps(
        {
            "work_dir": eff_work,
            "legacy_swap_dir": eff_legacy,
            "spec": spec,
            "restore": bool(restore_prev),
            "force": bool(force),
        },
        ensure_ascii=False,
    )
    return (
        f"P_JSON = {params_json!r}\n"
        f"TUNNEL_SUP_CODE = {_TUNNEL_SUPERVISOR_CODE!r}\n"
        + _REMOTE_DIRECT_CUTOVER_BODY
    )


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


def _load_profiles_file(profiles_path: str | None = None) -> dict:
    p = _effective_profiles_path(profiles_path)
    if not p or not os.path.isfile(p):
        return {}
    data = json.loads(pathlib.Path(p).read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _resolve_default_account(profiles_path: str | None = None) -> str:
    env_acct = os.environ.get("COLAB_ACCOUNT", "").strip()
    if env_acct:
        return env_acct
    raw = _load_profiles_file(profiles_path)
    accts = raw.get("accounts")
    if isinstance(accts, dict) and accts:
        top_def = str(raw.get("default_account") or "").strip()
        return top_def if (top_def and top_def in accts) else str(next(iter(accts))).strip()
    return ""


def _explicit_ka_dir() -> str:
    if KA_DIR != _DEFAULT_KA_DIR:
        raw = str(KA_DIR or "").strip()
    else:
        raw = (os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or "").strip()
    return os.path.abspath(os.path.expanduser(raw)) if raw else ""


def _resolve_account_token_path(p: str | None, acct: str, entry: dict) -> str:
    base_dir = _explicit_ka_dir() or (os.path.dirname(os.path.abspath(p)) if p else _effective_ka_dir())
    explicit = str(entry.get("token_file") or "").strip()
    if explicit:
        exp = os.path.expanduser(explicit)
        return exp if os.path.isabs(exp) else os.path.abspath(os.path.join(base_dir, exp))
    return os.path.abspath(os.path.expanduser(os.path.join(base_dir, "accounts", acct, ".config", "colab-cli", "token.json")))


def resolve_account_credentials(account: str, profiles_path: str | None = None) -> tuple[str, str, str]:
    p = _effective_profiles_path(profiles_path)
    acct = str(account or "").strip() or _resolve_default_account(p)
    if not SAFE_ID_RE.match(acct):
        raise RuntimeError(f"invalid account id: {account!r}")
    accts = _load_profiles_file(p).get("accounts")
    entry = accts.get(acct) if isinstance(accts, dict) else None
    if not isinstance(entry, dict):
        raise RuntimeError(f"unknown account in profiles.json: {acct!r}")
    tf = _resolve_account_token_path(p, acct, entry)
    qp = str(entry.get("quota_project") or "").strip()
    if not tf or not qp:
        raise RuntimeError(f"account {acct!r} missing token_file or quota_project")
    return tf, qp, str(entry.get("tier") or acct).strip()


def _resolve_active_profile(profile_arg: str) -> tuple[str, dict]:
    raw = _load_profiles_file()
    raw_p = raw.get("profiles")
    all_profs = {str(k): dict(v) for k, v in raw_p.items() if isinstance(v, dict)} if isinstance(raw_p, dict) else {}
    pid = str(profile_arg or os.environ.get("KESTREL_PROFILE_ID") or raw.get("default") or "").strip()
    env_raw = os.environ.get("KESTREL_PROFILE_JSON", "").strip()
    env_prof = json.loads(env_raw) if env_raw else None
    active_prof = dict(env_prof) if isinstance(env_prof, dict) else dict(all_profs.get(pid, {}))
    if not pid:
        pid = str(active_prof.get("id") or "").strip()
    return pid, active_prof


def ensure_hook_session(mcp: object, runtime: str, session_id: str) -> str:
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


def _resolve_hook_account_proxy(
    account: str = "",
    token_file: str = "",
    profiles_path: str | None = None,
    proxy: str | None = None,
) -> str:
    if proxy is not None:
        return kestrel_common.validate_account_proxy(proxy)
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


def _load_colab_mcp_client(token_file: str, quota_project: str, proxy: str | None = None):
    bin_dir = os.path.join(_REPO_ROOT, "bin")
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    from colab_mcp import ColabMCP  # type: ignore

    eff_proxy = _resolve_hook_account_proxy(token_file=token_file, proxy=proxy)
    return ColabMCP(timeout=320.0, token_file=token_file, quota_project=quota_project, proxy=eff_proxy)


def _safe_cleanup_hook_mcp(mcp: object, session: str, phase: str) -> None:
    if session and phase == "full" and os.environ.get("KESTREL_HOT_SWAP", "").strip() != "1":
        try:
            mcp.call("delete_session", {"name": session})  # type: ignore[attr-defined]
        except (Exception, StopIteration):
            pass
    close_fn = getattr(mcp, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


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


def _is_valid_hook_port(port: int) -> bool:
    return port == 0 or (1024 <= port <= 65535 and port not in (22, 1022))


def _validate_cli_inputs(ns: argparse.Namespace, active_pid: str) -> str:
    runtime = str(ns.runtime or "").strip()
    if not runtime.startswith("runtimes/"):
        return f"invalid runtime resource name: {runtime!r}"
    slot = str(ns.slot or "").strip()
    if slot and not SAFE_ID_RE.match(slot):
        return f"invalid slot id: {slot!r}"
    if not active_pid or not SAFE_ID_RE.match(active_pid):
        return f"invalid profile id: {active_pid!r}"
    if not _is_valid_hook_port(int(ns.local_port)):
        return f"invalid local_port: {ns.local_port!r}"
    return ""


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llama_server_hook.py",
        description="Native direct llama-server deployment and in-place hot-swap hook for Kestrel.",
    )
    parser.add_argument("runtime", help="Target Colab runtime resource name (e.g. runtimes/abc123).")
    parser.add_argument("--force", action="store_true", help="Force process and tunnel restart on an active runtime.")
    parser.add_argument("--account", default="", help="Account ID from profiles.json['accounts'].")
    parser.add_argument("--slot", default="", help="Slot identifier (e.g. pro-slot-01).")
    parser.add_argument("--spec-label", default="", help="Short hardware spec label (e.g. L4, G4, A100).")
    parser.add_argument("--local-port", type=int, default=18090, help="Allocated local tunnel port (0 or 1024..65535).")
    parser.add_argument("--log-file", default="", help="Optional slot log file path.")
    parser.add_argument("--profile", default="", help="Active workload profile ID.")
    parser.add_argument("--phase", choices=VALID_PHASES, default=None, help="Deployment phase.")
    return parser


def main(argv: list[str] | None = None) -> int:
    ns = build_cli_parser().parse_args(argv)
    active_pid, active_prof = _resolve_active_profile(ns.profile)
    val_err = _validate_cli_inputs(ns, active_pid)
    if val_err:
        print(f"ERROR: {val_err}", file=sys.stderr)
        return 2

    raw_ph = str(ns.phase or os.environ.get("KESTREL_DEPLOY_PHASE") or "full").strip().lower()
    phase = raw_ph if raw_ph in VALID_PHASES else "full"
    spec = extract_direct_server_spec(active_pid, active_prof, local_port=int(ns.local_port), allow_empty_cmd=(phase == "rollback"))
    eff_acct = str(ns.account or "").strip() or _resolve_default_account()
    token_file, quota_project, tier = resolve_account_credentials(eff_acct)
    acct_proxy = _resolve_hook_account_proxy(eff_acct, token_file=token_file)
    mcp = _load_colab_mcp_client(token_file, quota_project, proxy=acct_proxy)
    session = ""
    try:
        runtime = str(ns.runtime).strip()
        raw_sid = os.environ.get("KESTREL_MCP_SESSION_ID") or (f"swap-{ns.slot}" if ns.slot else "kestrel-hook")
        session = ensure_hook_session(mcp, runtime, session_id=raw_sid)
        _emit_log(
            f"STAGE=starting phase={phase} profile={active_pid} model={spec['model_id']} account={eff_acct}/{tier} slot={ns.slot or '-'} port={ns.local_port}",
            ns.log_file,
        )
        if phase in ("full", "prepull"):
            _emit_log(f"STAGE=download_model profile={active_pid} model={spec['model_id']}", ns.log_file)
            run_remote_prepull(mcp, session, ns.slot, spec)
            if phase == "prepull":
                _emit_log(f"STAGE=prepull_ok profile={active_pid} model={spec['model_id']}", ns.log_file)
                return 0
        _emit_log(f"STAGE=start_llama_server phase={phase} profile={active_pid} model={spec['model_id']}", ns.log_file)
        cut_code = _build_remote_direct_cutover_code(spec, restore_prev=(phase == "rollback"), force=bool(ns.force))
        out = _mcp_exec_checked(mcp, session, cut_code)
        _emit_log(f"STAGE=ready {out.strip()}", ns.log_file)
        return 0
    finally:
        _safe_cleanup_hook_mcp(mcp, session, phase)


if __name__ == "__main__":
    raise SystemExit(main())
