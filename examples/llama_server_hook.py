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
import sys
import time
import uuid

KESTREL_SUPPORTS_DEPLOY_PHASES = 1

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT_KA_DIR = (os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or _REPO_ROOT).strip()
KA_DIR = _DEFAULT_KA_DIR
_DEFAULT_PROFILES_PATH = os.path.join(_DEFAULT_KA_DIR, "profiles.json")
PROFILES_PATH = _DEFAULT_PROFILES_PATH
SAFE_ID_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
VALID_PHASES = ("full", "prepull", "cutover", "rollback")
FORBIDDEN_RAM_FS = {"tmpfs", "ramfs", "devtmpfs"}
DEFAULT_DIRECT_WORK_DIR = "/content/kestrel-direct"
LEGACY_SWAP_WORK_DIR = "/content/kestrel-swap"
DEFAULT_LISTEN_PORT = 18080

_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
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

_TUNNEL_SUPERVISOR_CODE = r"""# KESTREL_TUNNEL_SUPERVISOR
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

_REMOTE_PREPULL_WORKER_BODY = r"""# KESTREL_PREPULL_WORKER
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

_REMOTE_PREPULL_INIT_BODY = r"""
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
    return bool(cmd_b) and b"llama-server" not in cmd_b and b"llama-swap" not in cmd_b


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
    hex_port = f"{int(port_num):04X}"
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
            if len(cols) >= 10 and cols[3] == "0A" and cols[1].upper().endswith(":" + hex_port) and cols[9] != "0":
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
        return False
    return pgid == preserve_spid or (preserve_pgid > 0 and pgid == preserve_pgid)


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
    if not os.path.isdir("/proc"):
        return
    my_pid = os.getpid()
    victims = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid <= 1 or pid == my_pid or _is_preserved_server_pid(pid, preserve_spid, preserve_pgid) or not is_live_pid(pid):
            continue
        try:
            cmd_b = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        if b"KESTREL_TUNNEL_SUPERVISOR" in cmd_b or b"KESTREL_PREPULL_WORKER" in cmd_b:
            continue
        if b"llama-swap" in cmd_b or b"kestrel_model_runner.py" in cmd_b or b"llama-server" in cmd_b:
            victims.append(pid)
            _signal_pid_and_group(pid, signal.SIGTERM)
    dl = time.monotonic() + vram_grace_s
    while victims and time.monotonic() < dl and any(is_live_pid(p) for p in victims):
        time.sleep(0.05)
    for pid in victims:
        if is_live_pid(pid):
            _signal_pid_and_group(pid, signal.SIGKILL)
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
            return int(resp.status) == 200
    except urllib.error.HTTPError as he:
        he.close()
        return False
    except Exception:
        return False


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
    and probe_http_200(health_url, timeout=3.0)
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
    clear_stray_listen_port(listen_port)

    child_env = dict(os.environ)
    for ek, ev in (spec.get("env") or {}).items():
        child_env[str(ek)] = str(ev)

    exec_cmd = build_shell_exec_cmd(str(spec["rendered_cmd"]))
    spid, sstart = spawn_double_fork(["/bin/sh", "-c", exec_cmd], child_env, stdout_path=srv_log_p, stderr_path=srv_log_p, trunc_out=True)
    awrite(srv_pid_p, f"{spid} {sstart}\n" if sstart else f"{spid}\n")

    deadline = time.monotonic() + max(1.0, float(spec.get("startup_timeout_sec") or 240.0))
    ready = False
    last_h_err = ""
    while time.monotonic() < deadline:
        if not is_live_pid(spid, sstart):
            try:
                os.unlink(srv_pid_p)
            except OSError:
                pass
            tail_txt = pathlib.Path(srv_log_p).read_text(encoding="utf-8", errors="replace")[-600:].strip() if os.path.isfile(srv_log_p) else ""
            raise RuntimeError(f"llama-server exited before healthy: {redact_err(tail_txt) or 'process exited'}")
        try:
            with urllib.request.urlopen(urllib.request.Request(health_url, method="GET"), timeout=3.0) as resp:
                if int(resp.status) == 200:
                    ready = True
                    break
                last_h_err = f"HTTP {resp.status}"
        except urllib.error.HTTPError as he:
            last_h_err = f"HTTP {he.code}"
            he.close()
        except Exception as exc:
            last_h_err = str(exc)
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
    """Mask HuggingFace tokens, Bearer tokens, URL credentials, and query tokens."""
    out = str(text or "")
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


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
    model_id = str(block.get("model_id") or profile_id).strip() or profile_id
    check_ep = _normalize_check_endpoint(_pick_block_value(block, parent, "check_endpoint", "/health"))
    work_dir = str(_pick_block_value(block, parent, "work_dir", DEFAULT_DIRECT_WORK_DIR)).strip() or DEFAULT_DIRECT_WORK_DIR
    legacy_swap_dir = str(_pick_block_value(block, parent, "legacy_swap_dir", LEGACY_SWAP_WORK_DIR)).strip() or LEGACY_SWAP_WORK_DIR
    weights = _normalize_weights_list(_pick_block_value(block, parent, "weights", []))
    prepull_cmd = str(_pick_block_value(block, parent, "prepull_cmd", "")).strip()
    min_free_gb = float(_pick_block_value(block, parent, "min_free_gb", 0.0) or 0.0)
    startup_fb = _pick_block_value(block, parent, "health_check_timeout", 240.0)
    startup_to = float(_pick_block_value(block, parent, "startup_timeout_sec", startup_fb) or 240.0)
    prepull_to = float(_pick_block_value(block, parent, "prepull_timeout_sec", 1800.0) or 1800.0)
    env_map = {**_normalize_env_map(parent.get("env")), **_normalize_env_map(block.get("env"))}
    raw_tunnel = str(_pick_block_value(block, parent, "tunnel_cmd", os.environ.get("KESTREL_TUNNEL_CMD", ""))).strip()
    return {
        "profile_id": profile_id,
        "model_id": model_id,
        "work_dir": work_dir,
        "legacy_swap_dir": legacy_swap_dir,
        "listen_port": listen_port,
        "raw_cmd": raw_cmd,
        "rendered_cmd": _render_direct_server_cmd(raw_cmd, listen_port),
        "check_endpoint": check_ep,
        "weights": weights,
        "prepull_cmd": prepull_cmd,
        "min_free_gb": max(0.0, min_free_gb),
        "startup_timeout_sec": startup_to,
        "prepull_timeout_sec": prepull_to,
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


def run_remote_prepull(mcp: object, session: str, slot: str, spec: dict) -> None:
    safe_slot = sanitize_colab_session_id(slot or "slot")
    work_dir = str(spec.get("work_dir") or DEFAULT_DIRECT_WORK_DIR).strip() or DEFAULT_DIRECT_WORK_DIR
    pid_file = os.path.join(work_dir, f"kestrel_prepull_{safe_slot}.pid")
    start_code = _build_remote_prepull_start_code(
        slot,
        list(spec.get("weights") or []),
        str(spec.get("prepull_cmd") or ""),
        float(spec.get("min_free_gb") or 0.0),
        work_dir=work_dir,
        model_id=str(spec.get("model_id") or ""),
        env_map=dict(spec.get("env") or {}),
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


def _resolve_account_token_path(p: str | None, acct: str, entry: dict) -> str:
    base_dir = os.path.dirname(os.path.abspath(p)) if p else _effective_ka_dir()
    explicit = str(entry.get("token_file") or "").strip()
    if explicit:
        exp = os.path.expanduser(explicit)
        return exp if os.path.isabs(exp) else os.path.abspath(os.path.join(base_dir, exp))
    return os.path.expanduser(os.path.join(base_dir, "accounts", acct, ".config", "colab-cli", "token.json"))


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


def _load_colab_mcp_client(token_file: str, quota_project: str):
    bin_dir = os.path.join(_REPO_ROOT, "bin")
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    from colab_mcp import ColabMCP  # type: ignore

    return ColabMCP(timeout=320.0, token_file=token_file, quota_project=quota_project)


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
    mcp = _load_colab_mcp_client(token_file, quota_project)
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
