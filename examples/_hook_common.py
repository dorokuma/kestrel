#!/usr/bin/env python3
"""Shared embedded remote code for the Kestrel llama deploy hooks.

llama_server_hook.py and llama_swap_hook.py historically duplicated these
large embedded remote scripts byte-for-byte (or near-identically). They live
here once; each hook requests its variant:

- TUNNEL_SUPERVISOR_CODE: identical in both hooks.
- prepull_worker_body / prepull_init_body: the canonical server variant by
  default; the swap variant applies the documented, byte-exact replacements
  (_WORKER_SWAP_REPLACEMENTS / _INIT_SWAP_REPLACEMENTS) so both remote behaviours
  are preserved 100%.
"""

from __future__ import annotations

TUNNEL_SUPERVISOR_CODE = r"""# KESTREL_TUNNEL_SUPERVISOR
import ctypes
import os
import pathlib
import signal
import subprocess
import sys
import time

t_cmd = os.environ["KESTREL_TUNNEL_CMD"]
err_p = os.environ["KESTREL_TUNNEL_ERR"]
first_exit_p = os.environ.get("KESTREL_TUNNEL_FIRST_EXIT", "")
restart_s = max(0.05, float(os.environ.get("KESTREL_TUNNEL_RESTART_SEC") or 3.0))
grace_s = max(0.05, float(os.environ.get("KESTREL_TUNNEL_INIT_GRACE_SEC") or 0.45))
stop_flag = False
child_pgid = 0
cur_child = None


def _set_pdeathsig_only():
    try:
        libc = ctypes.CDLL("libc.so.6")
        libc.prctl(1, int(signal.SIGTERM), 0, 0, 0)
    except Exception:
        pass


def _on_term(_signum, _frame):
    global stop_flag
    stop_flag = True
    pgid = child_pgid
    if pgid > 1:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            pass


for _sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
    signal.signal(_sig, _on_term)

_sh_hdr = 'trap \'trap "" TERM INT HUP; kill -TERM -$$ 2>/dev/null || true; exit 143\' TERM INT HUP'
_wrapped_t_cmd = _sh_hdr + "\n(\n" + t_cmd + "\n) &\n_k_tp=$!\n_k_rc=0\nwait $_k_tp || _k_rc=$?\nexit $_k_rc\n"

first_run = True
while not stop_flag:
    t0 = time.monotonic()
    err_fd = os.open(err_p, os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if first_run else os.O_APPEND), 0o600)
    try:
        cur_child = subprocess.Popen(
            ["/bin/sh", "-c", _wrapped_t_cmd],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=err_fd,
            start_new_session=True,
            preexec_fn=_set_pdeathsig_only,
        )
        child_pgid = int(cur_child.pid)
    finally:
        os.close(err_fd)
    if stop_flag:
        break
    rc = 0
    while not stop_flag:
        try:
            wpid, wst = os.waitpid(child_pgid, os.WNOHANG)
        except ChildProcessError:
            rc = 0
            break
        except InterruptedError:
            continue
        if wpid == child_pgid:
            rc = os.waitstatus_to_exitcode(wst)
            break
        time.sleep(0.05)
    if stop_flag:
        break
    child_pgid = 0
    if first_run and (time.monotonic() - t0) < grace_s:
        if first_exit_p:
            pathlib.Path(first_exit_p).write_text(str(rc), encoding="utf-8")
        sys.exit(rc or 1)
    first_run = False
    end_sleep = time.monotonic() + restart_s
    while not stop_flag and time.monotonic() < end_sleep:
        time.sleep(min(0.05, max(0.01, end_sleep - time.monotonic())))

pgid = child_pgid
if pgid > 1:
    try:
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        pass
    dl = time.monotonic() + 0.6
    while time.monotonic() < dl:
        try:
            os.waitpid(pgid, os.WNOHANG)
        except ChildProcessError:
            pass
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            pgid = 0
            break
        except PermissionError:
            pass
        time.sleep(0.02)
    if pgid > 1:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
        try:
            os.waitpid(pgid, 0)
        except ChildProcessError:
            pass
if cur_child is not None:
    cur_child.returncode = 0
"""

_WORKER_BODY_CANONICAL = r"""# KESTREL_PREPULL_WORKER
import fcntl
import hashlib
import json
import os
import pathlib
import re
import signal
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

_OCT_RE = re.compile(r"\\([0-7]{3})")
_FLUSH_STEP = 64 * 1024 * 1024
_MASK_PATS = (
    (re.compile(r"\bhf_[A-Za-z0-9]{8,}\b"), "hf_***REDACTED***"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1***REDACTED***"),
    (re.compile(r"(https?://)([^/@\s]+:[^/@\s]+)@"), r"\1***:***@"),
    (re.compile(r"(?i)([?&](?:token|access_token|api_key|key|sig|signature|auth)=)[^&\s'\"]+"), r"\1***REDACTED***"),
)


class _PrepullInterrupted(BaseException):
    def __init__(self, signum):
        super().__init__(f"interrupted by signal {signum}")
        self.signum = int(signum)


class _TransientDownloadError(RuntimeError):
    pass


def _redact(msg):
    s = str(msg or "")
    for pat, rep in _MASK_PATS:
        s = pat.sub(rep, s)
    return s


def _safe_slug(raw):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw or "").strip()).strip("_")[:48] or "model"


def _awrite_text(dst, txt):
    parent = os.path.dirname(os.path.abspath(dst))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".prepull.", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            fd = -1  # fdopen took ownership; never double-close in except
            wf.write(txt)
        os.replace(tmp, dst)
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


def _awrite_json(dst, payload):
    _awrite_text(dst, json.dumps(payload, ensure_ascii=False))


def _evict_page_cache(fd, do_sync=True):
    if do_sync:
        try:
            os.fdatasync(fd)
        except OSError:
            pass
    fadv = getattr(os, "posix_fadvise", None)
    dontneed = getattr(os, "POSIX_FADV_DONTNEED", None)
    if callable(fadv) and dontneed is not None:
        try:
            fadv(fd, 0, 0, dontneed)
        except OSError:
            pass


def _mount_cands(raw_tok):
    raw_mp = os.path.normpath(_OCT_RE.sub(lambda m: chr(int(m.group(1), 8)), raw_tok))
    cands = [raw_mp]
    if os.path.exists(raw_mp) or os.path.islink(raw_mp):
        rmp = os.path.normpath(os.path.realpath(raw_mp))
        if rmp not in cands:
            cands.append(rmp)
    return cands


def _check_not_ramfs(target_path, mounts_txt):
    real_dst = os.path.normpath(os.path.realpath(os.path.abspath(target_path)))
    best_mp, best_fs = "", ""
    for ln in (mounts_txt or "").splitlines():
        ps = ln.split()
        if len(ps) < 3:
            continue
        for mp in _mount_cands(ps[1]):
            if (mp == "/" or real_dst == mp or real_dst.startswith(mp.rstrip("/") + "/")) and len(mp) >= len(best_mp):
                best_mp, best_fs = mp, ps[2].strip().lower()
    if best_fs in ("tmpfs", "ramfs", "devtmpfs"):
        raise RuntimeError(f"refusing {best_fs} destination {target_path} (-> {real_dst} on {best_mp})")


def _update_hash_from_file(path, hasher, max_bytes=None):
    read_b = 0
    since_evict = 0
    with open(path, "rb") as rf:
        fd = rf.fileno()
        while True:
            want_n = 4 * 1024 * 1024
            if max_bytes is not None:
                rem = max_bytes - read_b
                if rem <= 0:
                    break
                want_n = min(want_n, rem)
            chunk = rf.read(want_n)
            if not chunk:
                break
            hasher.update(chunk)
            read_b += len(chunk)
            since_evict += len(chunk)
            if since_evict >= _FLUSH_STEP:
                _evict_page_cache(fd, do_sync=False)
                since_evict = 0
        _evict_page_cache(fd, do_sync=False)
    return read_b


def _hash_file(path):
    h = hashlib.sha256()
    _update_hash_from_file(path, h)
    return h.hexdigest()


def _stamp_meta_matches(stamp_p, st_size, st_mtime_ns, want_h):
    try:
        meta = json.loads(pathlib.Path(stamp_p).read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(meta, dict):
        return False
    if int(meta.get("size", -1)) != st_size or int(meta.get("mtime_ns", -1)) != st_mtime_ns:
        return False
    return (not want_h) or (str(meta.get("sha256") or "").lower() == want_h)


def _is_stamp_valid(path, want_h):
    if not os.path.isfile(path):
        return False
    st = os.stat(path)
    stamp_p = path + ".sha256"
    if os.path.isfile(stamp_p):
        if _stamp_meta_matches(stamp_p, st.st_size, st.st_mtime_ns, want_h):
            return True
    elif not want_h and st.st_size > 0:
        _awrite_json(stamp_p, {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": ""})
        return True
    if want_h and _hash_file(path) == want_h:
        _awrite_json(stamp_p, {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": want_h})
        return True
    return False


def _expected_cl(headers):
    if headers is None or "chunked" in str(headers.get("Transfer-Encoding") or "").lower():
        return 0
    raw = str(headers.get("Content-Length") or "").strip()
    return int(raw) if raw.isdigit() and int(raw) > 0 else 0


def _sweep_legacy_random_parts(dst_path):
    parent = os.path.dirname(dst_path)
    keep_name = os.path.basename(dst_path) + ".part"
    prefix = os.path.basename(dst_path) + "."
    if not os.path.isdir(parent):
        return
    for fn in os.listdir(parent):
        if fn != keep_name and fn.startswith(prefix) and fn.endswith(".part"):
            try:
                os.unlink(os.path.join(parent, fn))
            except OSError:
                pass


def _with_flock(lock_p, fn):
    os.makedirs(os.path.dirname(os.path.abspath(lock_p)), exist_ok=True)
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


def _should_attach_hf_token(u, hf_tok):
    if not hf_tok:
        return False
    parts = urllib.parse.urlsplit(str(u or "").strip())
    if parts.scheme not in ("https", "http") or parts.username or parts.password or "@" in (parts.netloc or ""):
        return False
    host = (parts.hostname or "").strip().lower()
    is_hf = parts.scheme == "https" and (
        host in ("huggingface.co", "hf.co") or host.endswith(".huggingface.co") or host.endswith(".hf.co")
    )
    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    if not (is_hf or is_loopback):
        return False
    q_keys = {k.strip().lower() for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)}
    if q_keys & {"x-amz-signature", "signature", "sig", "x-goog-signature"}:
        return False
    return True


class _SafeAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, hf_tok):
        super().__init__()
        self._hf_tok = hf_tok

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and not _should_attach_hf_token(newurl, self._hf_tok):
            for hk in ("Authorization", "authorization"):
                new_req.headers.pop(hk, None)
                new_req.unredirected_hdrs.pop(hk, None)
        return new_req


def _build_dl_headers(u, offset, hf_tok):
    hdrs = {}
    if _should_attach_hf_token(u, hf_tok):
        hdrs["Authorization"] = f"Bearer {hf_tok}"
    if offset > 0 and u.startswith(("http://", "https://")):
        hdrs["Range"] = f"bytes={offset}-"
    return hdrs


def _is_valid_206_resume(resp, offset):
    st_code = int(getattr(resp, "status", None) or resp.getcode() or 200)
    if st_code != 206 or offset <= 0:
        return False
    cr = str(resp.headers.get("Content-Range") or "").strip().lower()
    return bool(cr) and cr.startswith(f"bytes {offset}-")


def _stream_once_to_part(u, part_p, label, hf_tok, want_h=""):
    offset = os.path.getsize(part_p) if os.path.isfile(part_p) else 0
    req = urllib.request.Request(u, headers=_build_dl_headers(u, offset, hf_tok))
    opener = urllib.request.build_opener(_SafeAuthRedirectHandler(hf_tok))
    hasher = hashlib.sha256()
    got_new = 0
    exp_len = 0
    try:
        with opener.open(req, timeout=60) as resp:
            st_code = int(getattr(resp, "status", None) or resp.getcode() or 200)
            resuming = _is_valid_206_resume(resp, offset)
            if st_code == 206 and not resuming:
                if os.path.exists(part_p):
                    try:
                        os.unlink(part_p)
                    except OSError:
                        pass
                raise _TransientDownloadError(f"invalid 206 Content-Range for {label}")
            exp_len = _expected_cl(resp.headers)
            if resuming:
                _update_hash_from_file(part_p, hasher, max_bytes=offset)
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            else:
                flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            fd = os.open(part_p, flags, 0o600)
            since_flush = 0
            with os.fdopen(fd, "wb") as wf:
                raw_fd = wf.fileno()
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    wf.write(chunk)
                    hasher.update(chunk)
                    got_new += len(chunk)
                    since_flush += len(chunk)
                    if since_flush >= _FLUSH_STEP:
                        wf.flush()
                        _evict_page_cache(raw_fd)
                        since_flush = 0
                wf.flush()
                _evict_page_cache(raw_fd)
    except urllib.error.HTTPError as he:
        hc = int(he.code)
        he.close()
        if hc == 416 and offset > 0 and os.path.isfile(part_p):
            if want_h and _hash_file(part_p) == want_h:
                return want_h
            try:
                os.unlink(part_p)
            except OSError:
                pass
            raise _TransientDownloadError(f"HTTP 416 reset for {label}") from None
        if hc in (408, 429, 500, 502, 503, 504):
            raise _TransientDownloadError(f"download HTTP {hc} for {label}") from None
        raise RuntimeError(f"download HTTP {hc} for {label}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as net_exc:
        raise _TransientDownloadError(f"download stream interrupted for {label}: {net_exc}") from None
    if exp_len > 0 and got_new != exp_len:
        raise _TransientDownloadError(f"truncated download for {label}: got {got_new} of {exp_len} bytes")
    return hasher.hexdigest()


def _stream_url_with_resume(u, part_p, label, hf_tok, want_h=""):
    retry_pause = max(0.01, float(os.environ.get("KESTREL_DL_RETRY_DELAY_SEC") or 1.0))
    last_err = None
    for attempt in range(1, 4):
        try:
            return _stream_once_to_part(u, part_p, label, hf_tok, want_h=want_h)
        except _TransientDownloadError as exc:
            last_err = exc
            if attempt < 3:
                time.sleep(min(5.0, retry_pause * attempt))
    raise RuntimeError(str(last_err or f"download failed for {label}"))


def _download_weight_locked(p, u, want_h, mounts_txt, hf_tok):
    if _is_stamp_valid(p, want_h):
        return
    if not u:
        raise RuntimeError(f"missing weight file and no download url configured: {p}")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    _check_not_ramfs(p, mounts_txt)
    _sweep_legacy_random_parts(p)
    part_p = p + ".part"
    got_h = _stream_url_with_resume(u, part_p, os.path.basename(p), hf_tok, want_h=want_h)
    if want_h and got_h != want_h:
        if os.path.exists(part_p):
            try:
                os.unlink(part_p)
            except OSError:
                pass
        raise RuntimeError("sha256 mismatch: " + p)
    os.replace(part_p, p)
    st = os.stat(p)
    _awrite_json(p + ".sha256", {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": got_h})


def _download_one_weight(locks_d, w, mounts_txt, hf_tok):
    p = os.path.abspath(str(w["path"]))
    u = str(w.get("url") or "")
    h = str(w.get("sha256") or "").strip().lower()
    _check_not_ramfs(p, mounts_txt)
    if _is_stamp_valid(p, h):
        return
    real_p = os.path.normpath(os.path.realpath(p))
    w_lock = os.path.join(locks_d, f"w_{hashlib.sha256(real_p.encode('utf-8')).hexdigest()[:16]}.lock")
    _with_flock(w_lock, lambda: _download_weight_locked(p, u, h, mounts_txt, hf_tok))


def _terminate_pgrp(proc):
    for sig, wait_s in ((signal.SIGTERM, 0.5), (signal.SIGKILL, 1.0)):
        if proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            try:
                proc.send_signal(sig)
            except OSError:
                pass
        try:
            proc.wait(timeout=wait_s)
            return
        except subprocess.TimeoutExpired:
            continue


def _run_one_prepull_step(work_dir, step_mid, cmd_s, extra_env):
    if not cmd_s:
        return
    stamp_p = ""
    if step_mid:
        dg = hashlib.sha256(f"{step_mid}\0{cmd_s}".encode("utf-8")).hexdigest()[:16]
        stamp_p = os.path.join(work_dir, "stamps", f"prepull_{_safe_slug(step_mid)}_{dg}.done")
        if os.path.isfile(stamp_p):
            return
    proc = subprocess.Popen(cmd_s, shell=True, start_new_session=True, stdin=subprocess.DEVNULL, env=extra_env)
    try:
        rc = int(proc.wait())
    finally:
        if proc.poll() is None:
            _terminate_pgrp(proc)
    if rc != 0:
        raise RuntimeError(f"prepull_cmd failed with exit code {rc}")
    if stamp_p:
        _awrite_text(stamp_p, "ok\n")


def _resolve_prepull_steps(cfg):
    raw_steps = cfg.get("prepull_steps")
    if isinstance(raw_steps, list) and raw_steps:
        return [(str(x[0] or "").strip(), str(x[1] or "").strip()) for x in raw_steps if isinstance(x, (list, tuple)) and len(x) == 2]
    cmd = str(cfg.get("prepull_cmd") or "").strip()
    return [(str(cfg.get("model_id") or "").strip(), cmd)] if cmd else []


def _install_worker_signals():
    sigs = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)

    def _on_sig(signum, _frame):
        for s in sigs:
            signal.signal(s, signal.SIG_IGN)
        raise _PrepullInterrupted(signum)

    for s in sigs:
        signal.signal(s, _on_sig)


_install_worker_signals()
cfg = json.loads(os.environ["KESTREL_PREPULL_CFG"])
state_file = str(cfg.get("status_file") or "")
work_dir = str(cfg.get("work_dir") or (os.path.dirname(os.path.abspath(state_file)) if state_file else "") or "/content/kestrel-direct")
mid = str(cfg.get("model_id") or cfg.get("slot") or "model")
locks_d = os.path.join(work_dir, "locks")
lock_p = os.path.join(locks_d, f"{_safe_slug(mid)}.lock")
env_map = dict(os.environ)
if isinstance(cfg.get("env"), dict):
    for ek, ev in cfg["env"].items():
        env_map[str(ek)] = str(ev)
hf_tok = str(cfg.get("hf_token") or env_map.get("HF_TOKEN") or "").strip()


def _worker_locked_body():
    mounts_now = (
        cfg.get("mounts_override")
        if cfg.get("mounts_override") is not None
        else (
            os.environ["KESTREL_MOUNTS_OVERRIDE"]
            if "KESTREL_MOUNTS_OVERRIDE" in os.environ
            else (pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else "")
        )
    )
    for w in cfg["weights"]:
        _download_one_weight(locks_d, w, mounts_now, hf_tok)
    for step_mid, cmd_s in _resolve_prepull_steps(cfg):
        _run_one_prepull_step(work_dir, step_mid, cmd_s, env_map)
    _awrite_json(state_file, {"state": "done", "run_id": cfg["run_id"]})


try:
    _with_flock(lock_p, _worker_locked_body)
except _PrepullInterrupted as sig_exc:
    _awrite_json(state_file, {"state": "error", "run_id": cfg["run_id"], "error": f"interrupted by signal {sig_exc.signum}"})
    raise SystemExit(128 + sig_exc.signum)
except Exception as exc:
    _awrite_json(state_file, {"state": "error", "run_id": cfg["run_id"], "error": _redact(exc)})
"""
_INIT_BODY_CANONICAL = r"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import sys
import tempfile
import time

_OCT_RE = re.compile(r"\\([0-7]{3})")
CFG = json.loads(CFG_JSON)


def _awrite(dst, txt):
    parent = os.path.dirname(os.path.abspath(dst))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".prepull.", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            fd = -1  # fdopen took ownership; never double-close in except
            wf.write(txt)
        os.replace(tmp, dst)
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


def _proc_stat_info(pid):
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


def _parse_pid_file(pid_file):
    if not os.path.isfile(pid_file):
        return 0, ""
    try:
        ps = pathlib.Path(pid_file).read_text(encoding="utf-8").strip().split()
    except OSError:
        return 0, ""
    if not ps:
        return 0, ""
    try:
        return int(ps[0]), (ps[1] if len(ps) > 1 else "")
    except ValueError:
        return 0, ""


def _is_prepull_worker(pid, exp_start=""):
    if pid <= 1 or not os.path.isfile(f"/proc/{pid}/cmdline"):
        return False
    state_ch, cur_start = _proc_stat_info(pid)
    if not state_ch or state_ch == "Z":
        return False
    if exp_start and cur_start and cur_start != exp_start:
        return False
    try:
        raw = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return b"KESTREL_PREPULL_WORKER" in raw


def _stop_prev_worker(pid_file):
    old_pid, exp_start = _parse_pid_file(pid_file)
    if _is_prepull_worker(old_pid, exp_start):
        for sig, wait_s in ((signal.SIGTERM, 0.5), (signal.SIGKILL, 0.1)):
            if not _is_prepull_worker(old_pid, exp_start):
                break
            try:
                os.killpg(old_pid, sig)
            except OSError:
                try:
                    os.kill(old_pid, sig)
                except OSError:
                    pass
            deadline = time.monotonic() + wait_s
            while time.monotonic() < deadline and _is_prepull_worker(old_pid, exp_start):
                time.sleep(0.05)
    try:
        os.unlink(pid_file)
    except OSError:
        pass


def _close_inherited_fds():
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


def _spawn_double_fork_worker(argv, child_env):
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
            for tfd in (0, 1, 2):
                os.dup2(null_fd, tfd)
            if null_fd > 2:
                os.close(null_fd)
            _close_inherited_fds()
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
    _, st_tok = _proc_stat_info(gpid)
    return gpid, st_tok


def _is_fast_cached_weight(path, want_h):
    if not os.path.isfile(path):
        return False
    try:
        st = os.stat(path)
    except OSError:
        return False
    stamp_p = path + ".sha256"
    if os.path.isfile(stamp_p):
        try:
            meta = json.loads(pathlib.Path(stamp_p).read_text(encoding="utf-8"))
        except Exception:
            return False
        if not isinstance(meta, dict):
            return False
        if int(meta.get("size", -1)) != st.st_size or int(meta.get("mtime_ns", -1)) != st.st_mtime_ns:
            return False
        return (not want_h) or (str(meta.get("sha256") or "").lower() == want_h)
    return (not want_h) and st.st_size > 0


def _are_all_prepull_steps_stamped(work_dir, steps):
    for step_mid, cmd_s in steps:
        if not cmd_s:
            continue
        if not step_mid:
            return False
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", str(step_mid).strip()).strip("_")[:48] or "model"
        dg = hashlib.sha256(f"{step_mid}\0{cmd_s}".encode("utf-8")).hexdigest()[:16]
        if not os.path.isfile(os.path.join(work_dir, "stamps", f"prepull_{slug}_{dg}.done")):
            return False
    return True


def _try_reuse_live_plan_worker(meta_file, plan_sha):
    if not meta_file or not os.path.isfile(meta_file):
        return ""
    try:
        meta = json.loads(pathlib.Path(meta_file).read_text(encoding="utf-8"))
    except Exception:
        return ""
    if not isinstance(meta, dict) or meta.get("plan_sha256") != plan_sha:
        return ""
    st_p = str(meta.get("status_file") or "")
    wpid = int(meta.get("pid") or 0)
    wst = str(meta.get("starttime") or "")
    if st_p and os.path.isfile(st_p) and _is_prepull_worker(wpid, wst):
        return st_p
    return ""


mounts = (
    CFG["mounts_override"]
    if CFG.get("mounts_override") is not None
    else (
        os.environ["KESTREL_MOUNTS_OVERRIDE"]
        if "KESTREL_MOUNTS_OVERRIDE" in os.environ
        else (pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else "")
    )
)
uncached_dirs = []
for w in CFG["weights"]:
    raw_dst = str(w.get("path") or "").strip()
    want_h = str(w.get("sha256") or "").strip().lower()
    if not raw_dst.startswith("/") or any(c in raw_dst for c in "\n\r\0"):
        raise RuntimeError(f"invalid weight path: {raw_dst!r}")
    real_dst = os.path.normpath(os.path.realpath(os.path.abspath(raw_dst)))
    best_mp, best_fs = "", ""
    for ln in mounts.splitlines():
        ps = ln.split()
        if len(ps) < 3:
            continue
        raw_mp = os.path.normpath(_OCT_RE.sub(lambda m: chr(int(m.group(1), 8)), ps[1]))
        cands = [raw_mp]
        if os.path.exists(raw_mp) or os.path.islink(raw_mp):
            rmp = os.path.normpath(os.path.realpath(raw_mp))
            if rmp not in cands:
                cands.append(rmp)
        for mp in cands:
            if (mp == "/" or real_dst == mp or real_dst.startswith(mp.rstrip("/") + "/")) and len(mp) >= len(best_mp):
                best_mp, best_fs = mp, ps[2].strip().lower()
    if best_fs in ("tmpfs", "ramfs", "devtmpfs"):
        raise RuntimeError(f"refusing tmpfs/ramfs destination {raw_dst} (-> {real_dst} on {best_mp})")
    if not _is_fast_cached_weight(raw_dst, want_h):
        probe_dir = real_dst if os.path.isdir(real_dst) else (os.path.dirname(real_dst) or "/")
        part_bytes = os.path.getsize(raw_dst + ".part") if os.path.isfile(raw_dst + ".part") else 0
        uncached_dirs.append((probe_dir, part_bytes))

for probe_dir, part_bytes in uncached_dirs:
    os.makedirs(probe_dir, exist_ok=True)
    if CFG["min_free_bytes"] > 0 and (shutil.disk_usage(probe_dir).free + part_bytes) < CFG["min_free_bytes"]:
        raise RuntimeError(f"insufficient free disk space under {probe_dir}")

reused_st = _try_reuse_live_plan_worker(CFG.get("meta_file", ""), CFG.get("plan_sha256", ""))
if reused_st:
    print("PREPULL_INIT_OK:" + reused_st)
else:
    _stop_prev_worker(CFG["pid_file"])
    st_f = CFG["status_file"]
    steps = CFG.get("prepull_steps") or []
    if not uncached_dirs and _are_all_prepull_steps_stamped(CFG["work_dir"], steps):
        _awrite(st_f, json.dumps({"state": "done", "run_id": CFG["run_id"]}))
    else:
        _awrite(st_f, json.dumps({"state": "running", "run_id": CFG["run_id"]}))
        child_env = dict(os.environ, KESTREL_PREPULL_CFG=CFG_JSON)
        wpid, wstart = _spawn_double_fork_worker([sys.executable, "-c", WORKER_CODE], child_env)
        rec = f"{wpid} {wstart}\n" if wstart else f"{wpid}\n"
        _awrite(CFG["pid_file"], rec)
        if CFG.get("meta_file"):
            _awrite(
                CFG["meta_file"],
                json.dumps(
                    {
                        "pid": wpid,
                        "starttime": wstart,
                        "run_id": CFG["run_id"],
                        "plan_sha256": CFG.get("plan_sha256", ""),
                        "status_file": st_f,
                    }
                ),
            )
    print("PREPULL_INIT_OK:" + st_f)
"""

# swap-hook variants: (canonical_fragment, swap_fragment) pairs, applied in order.
# Generated from the historical per-hook sources; each fragment occurs exactly
# once in the canonical body (enforced at build time).
_WORKER_SWAP_REPLACEMENTS = (
    ('    try:\n        os.fchmod(fd, 0o600)\n        with os.fdopen(fd, "w", encoding="utf-8") as wf:\n            fd = -1  # fdopen took ownership; never double-close in except\n            wf.write(txt)\n        os.replace(tmp, dst)\n    except BaseException:\n        if fd >= 0:\n            try:\n                os.close(fd)\n            except OSError:\n                pass\n        try:\n            os.unlink(tmp)\n        except OSError:\n            pass\n        raise\n',
         '    os.fchmod(fd, 0o600)\n    with os.fdopen(fd, "w", encoding="utf-8") as wf:\n        wf.write(txt)\n    os.replace(tmp, dst)\n'),
    ('work_dir = str(cfg.get("work_dir") or (os.path.dirname(os.path.abspath(state_file)) if state_file else "") or "/content/kestrel-direct")\n',
         'work_dir = str(\n    cfg.get("work_dir")\n    or cfg.get("swap_root")\n    or (os.path.dirname(os.path.abspath(state_file)) if state_file else "")\n    or "/content/kestrel-swap"\n)\n'),
    ('        else (\n            os.environ["KESTREL_MOUNTS_OVERRIDE"]\n            if "KESTREL_MOUNTS_OVERRIDE" in os.environ\n            else (pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else "")\n        )\n',
         '        else (pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else "")\n'),
)
_INIT_SWAP_REPLACEMENTS = (
    ('    else (\n        os.environ["KESTREL_MOUNTS_OVERRIDE"]\n        if "KESTREL_MOUNTS_OVERRIDE" in os.environ\n        else (pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else "")\n    )\n',
         '    else (pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else "")\n'),
)


def _apply_replacements(body: str, replacements: tuple) -> str:
    for old, new in replacements:
        if body.count(old) != 1:
            raise RuntimeError("shared hook body drift: fragment not unique")
        body = body.replace(old, new, 1)
    return body


def prepull_worker_body(variant: str = "server") -> str:
    if variant == "server":
        return _WORKER_BODY_CANONICAL
    if variant == "swap":
        return _apply_replacements(_WORKER_BODY_CANONICAL, _WORKER_SWAP_REPLACEMENTS)
    raise ValueError(f"unknown hook body variant: {variant!r}")


def prepull_init_body(variant: str = "server") -> str:
    if variant == "server":
        return _INIT_BODY_CANONICAL
    if variant == "swap":
        return _apply_replacements(_INIT_BODY_CANONICAL, _INIT_SWAP_REPLACEMENTS)
    raise ValueError(f"unknown hook body variant: {variant!r}")


def resolve_prepull_cmd(
    raw_cmd: str,
    raw_file: str,
    ka_dir: str,
    repo_root: str,
) -> str:
    """Return inline prepull_cmd if present, else load prepull_cmd_file safely from allowed roots."""
    inline = str(raw_cmd or "").strip()
    if inline:
        return inline
    rel = str(raw_file or "").strip()
    if not rel:
        return ""
    import os

    roots = [os.path.realpath(r) for r in (ka_dir, repo_root) if r]
    cands = [rel] if os.path.isabs(rel) else [os.path.join(r, rel) for r in (ka_dir, repo_root) if r]
    for cand in cands:
        real = os.path.realpath(cand)
        if not any(real == rt or real.startswith(rt.rstrip(os.sep) + os.sep) for rt in roots):
            continue
        if os.path.isfile(real):
            with open(real, "r", encoding="utf-8") as fh:
                return fh.read().strip()
    raise RuntimeError(f"prepull_cmd_file not found or outside allowed roots: {rel}")
