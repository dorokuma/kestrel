#!/usr/bin/env python3
"""Zero-error queued model switching hook for Kestrel using mostlygeek/llama-swap.

KESTREL_SUPPORTS_DEPLOY_PHASES = 1

Runs `llama-swap` (`v280`) on `127.0.0.1:18080` inside the remote Google Colab
container behind a persistent reverse tunnel (`127.0.0.1:<LOCAL_PORT> -> 127.0.0.1:18080`)
and coordinates both manual `/switch` profile hot-swaps and direct API `"model": "<id>"`
auto-switching (warm or cold-start):

- `prepull`  — resolves `os.path.realpath` against `/proc/mounts` (rejecting direct or
               symlinked `tmpfs`/`ramfs` paths such as `/dev/shm` and `/var/run -> /run`)
               and free disk space, then downloads weights via a `run_id`-isolated detached
               worker under per-model `flock`, writing `<path>.sha256` (`size`, `mtime_ns`,
               `sha256`) and `prepull_cmd` `.done` stamps;
- `cutover`  — materializes `bin/kestrel_model_runner.py` + `model_specs.json` for models
               with `weights` or `prepull_cmd` (enabling `<50ms` warm `execvp` handoff or
               on-demand cold download with `127.0.0.1:${PORT}/health` `HTTP 503` progress
               keepalives when an API client requests an uncached model directly), avoids
               rewriting `config.yaml` when unchanged, switches `PUT /api/profiles/active`
               (`{"name": "<profile_id>"}`) + `GET /upstream/<model>/health`, and manages
               the reverse tunnel via `tunnel.pid` + `tunnel.spec`;
- `rollback` — ensures the previous profile exists in `config.yaml`, switches
               `PUT /api/profiles/active` back to `{"name": "<prev_profile_id>"}`, and
               verifies the previous upstream model's `/health`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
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
REMOTE_SWAP_ROOT = "/content/kestrel-swap"
REMOTE_SWAP_ADDR = "127.0.0.1:18080"
DEFAULT_LLAMA_SWAP_VERSION = "v280"
DEFAULT_LLAMA_SWAP_URL = (
    "https://github.com/mostlygeek/llama-swap/releases/download/v280/llama-swap_280_linux_amd64.tar.gz"
)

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

_KESTREL_MODEL_RUNNER_SCRIPT = r'''#!/usr/bin/env python3
"""On-demand weight puller + llama-swap progress heartbeat wrapper for Kestrel."""

from __future__ import annotations

import json
import os
import shlex
import sys

_SAFE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
_SHELL_META = frozenset("|&;<>()$`\n*?[{~")
_COMPOUND_META = frozenset("|&;\n()`")
_SHELL_KW = frozenset({"if", "for", "while", "until", "case", "{", "!", "exec"})


class _RunnerInterrupted(BaseException):
    def __init__(self, signum: int) -> None:
        super().__init__(f"interrupted by signal {signum}")
        self.signum = int(signum)


def _safe_slug(raw: str) -> str:
    out: list[str] = []
    prev_u = False
    for ch in str(raw or "").strip():
        if ch in _SAFE_CHARS:
            out.append(ch)
            prev_u = False
        elif not prev_u:
            out.append("_")
            prev_u = True
    return "".join(out).strip("_")[:48] or "model"


def _parse_cli_kv(args: list[str]) -> dict[str, str]:
    kv: dict[str, str] = {}
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in ("-h", "--help"):
            kv["--help"] = "1"
            idx += 1
        elif tok.startswith("--") and "=" in tok:
            k, v = tok.split("=", 1)
            kv[k] = v
            idx += 1
        elif tok in ("--spec-file", "--model-id", "--port", "--spec-rev") and idx + 1 < len(args):
            kv[tok] = args[idx + 1]
            idx += 2
        else:
            raise ValueError(f"unrecognized or incomplete argument: {tok}")
    return kv


def _parse_runner_args(argv: list[str] | None) -> tuple[int, str, str, int, str]:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    try:
        kv = _parse_cli_kv(raw_args)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2, "", "", 0, ""
    if "--help" in kv:
        print("usage: kestrel_model_runner.py --spec-file FILE --model-id ID --port PORT [--spec-rev REV]")
        return 0, "", "", 0, ""
    for req in ("--spec-file", "--model-id", "--port"):
        if not kv.get(req):
            print(f"ERROR: missing required argument {req}", file=sys.stderr)
            return 2, "", "", 0, ""
    try:
        port_val = int(kv["--port"])
    except ValueError:
        print(f"ERROR: invalid --port: {kv['--port']!r}", file=sys.stderr)
        return 2, "", "", 0, ""
    return -1, kv["--spec-file"], kv["--model-id"], port_val, kv.get("--spec-rev", "").strip()


def _read_json_dict(path: str) -> dict | None:
    try:
        with open(path, "r", encoding="utf-8") as rf:
            data = json.load(rf)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _resolve_model_spec(manifest: dict | None, model_id: str, spec_rev: str) -> dict | None:
    if not isinstance(manifest, dict):
        return None
    if spec_rev:
        ver_entry = manifest.get(f"{model_id}@{spec_rev}")
        if isinstance(ver_entry, dict):
            return ver_entry
    base_entry = manifest.get(model_id)
    return base_entry if isinstance(base_entry, dict) else None


def _prepull_stamp_path(work_dir: str, model_id: str, prepull_cmd: str) -> str:
    import hashlib

    digest = hashlib.sha256(f"{model_id}\0{prepull_cmd}".encode("utf-8")).hexdigest()[:16]
    return os.path.join(work_dir, "stamps", f"prepull_{_safe_slug(model_id)}_{digest}.done")


def _stamp_matches_stat(stamp_p: str, st_size: int, st_mtime_ns: int, want_h: str) -> bool:
    if not os.path.isfile(stamp_p):
        return False
    meta = _read_json_dict(stamp_p)
    if meta is None:
        return False
    if int(meta.get("size", -1)) != st_size or int(meta.get("mtime_ns", -1)) != st_mtime_ns:
        return False
    return (not want_h) or (str(meta.get("sha256") or "").lower() == want_h)


def _is_weight_ready(w: dict) -> bool:
    p = os.path.abspath(str(w.get("path") or ""))
    if not p or not os.path.isfile(p):
        return False
    want_h = str(w.get("sha256") or "").strip().lower()
    try:
        st = os.stat(p)
    except OSError:
        return False
    stamp_p = f"{p}.sha256"
    if _stamp_matches_stat(stamp_p, st.st_size, st.st_mtime_ns, want_h):
        return True
    return (not want_h) and (not os.path.exists(stamp_p)) and st.st_size > 0


def _are_artifacts_ready(work_dir: str, model_id: str, weights: list[dict], prepull_cmd: str) -> bool:
    if not all(_is_weight_ready(w) for w in weights):
        return False
    if prepull_cmd and not os.path.isfile(_prepull_stamp_path(work_dir, model_id, prepull_cmd)):
        return False
    return True


def _run_supervised_shell(cmd_s: str) -> None:
    import signal
    import subprocess

    child = subprocess.Popen(["/bin/sh", "-c", cmd_s], start_new_session=True)

    def _forward(signum: int, _frame: object) -> None:
        try:
            os.killpg(child.pid, signum)
        except OSError:
            try:
                child.send_signal(signum)
            except OSError:
                pass

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, _forward)
    while True:
        try:
            raise SystemExit(int(child.wait()))
        except InterruptedError:
            continue


def _exec_rendered_cmd(rendered_cmd: str) -> None:
    cmd_s = rendered_cmd.strip()
    if not any(ch in cmd_s for ch in _SHELL_META):
        argv = shlex.split(cmd_s)
        if argv and "=" not in os.path.basename(argv[0]):
            os.execvp(argv[0], argv)
    if not any(ch in cmd_s for ch in _COMPOUND_META):
        first_tok = cmd_s.split(None, 1)[0] if cmd_s else ""
        if first_tok == "exec":
            os.execvp("/bin/sh", ["/bin/sh", "-c", cmd_s])
        if first_tok and "=" not in first_tok and first_tok not in _SHELL_KW:
            os.execvp("/bin/sh", ["/bin/sh", "-c", "exec " + cmd_s])
    _run_supervised_shell(cmd_s)


def _redact(msg: object) -> str:
    import re

    s = str(msg or "")
    pats = (
        (re.compile(r"\bhf_[A-Za-z0-9]{8,}\b"), "hf_***REDACTED***"),
        (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1***REDACTED***"),
        (re.compile(r"(https?://)([^/@\s]+:[^/@\s]+)@"), r"\1***:***@"),
        (re.compile(r"(?i)([?&](?:token|access_token|api_key|key|sig|signature|auth)=)[^&\s'\"]+"), r"\1***REDACTED***"),
    )
    for pat, rep in pats:
        s = pat.sub(rep, s)
    return s


def _awrite_text(dst: str, content: str, mode: int = 0o600) -> None:
    import tempfile

    parent = os.path.dirname(os.path.abspath(dst))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".krunner.", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            fd = -1  # fdopen took ownership; never double-close in except
            wf.write(content)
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


def _mount_candidates(raw_mp_token: str) -> list[str]:
    import re

    unesc = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw_mp_token)
    raw_mp = os.path.normpath(unesc)
    cands = [raw_mp]
    if os.path.exists(raw_mp) or os.path.islink(raw_mp):
        rmp = os.path.normpath(os.path.realpath(raw_mp))
        if rmp not in cands:
            cands.append(rmp)
    return cands


def _find_real_fstype(real_dst: str, mounts_txt: str) -> tuple[str, str]:
    best_mp, best_fs = "", ""
    for ln in (mounts_txt or "").splitlines():
        ps = ln.split()
        if len(ps) < 3:
            continue
        for mp in _mount_candidates(ps[1]):
            if (mp == "/" or real_dst == mp or real_dst.startswith(mp.rstrip("/") + "/")) and len(mp) >= len(best_mp):
                best_mp, best_fs = mp, ps[2].strip().lower()
    return best_mp, best_fs


def _check_storage_target(target_path: str, mounts_txt: str, min_free_bytes: int) -> None:
    import shutil

    if not target_path.startswith("/") or any(c in target_path for c in "\n\r\0"):
        raise RuntimeError(f"invalid weight path: {target_path!r}")
    real_dst = os.path.normpath(os.path.realpath(os.path.abspath(target_path)))
    best_mp, best_fs = _find_real_fstype(real_dst, mounts_txt)
    if best_fs in ("tmpfs", "ramfs", "devtmpfs"):
        raise RuntimeError(f"refusing {best_fs} destination {target_path} (-> {real_dst} on {best_mp})")
    probe_dir = real_dst if os.path.isdir(real_dst) else (os.path.dirname(real_dst) or "/")
    os.makedirs(probe_dir, exist_ok=True)
    if min_free_bytes > 0 and shutil.disk_usage(probe_dir).free < min_free_bytes:
        raise RuntimeError(f"insufficient free disk space under {probe_dir}")


def _write_sha256_stamp(path: str, digest_hex: str) -> None:
    st = os.stat(path)
    _awrite_text(
        f"{path}.sha256",
        json.dumps({"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": digest_hex.lower()}),
    )


def _evict_runner_cache(fd: int, do_sync: bool = True) -> None:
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


def _hash_existing_file(path: str) -> str:
    import hashlib

    h = hashlib.sha256()
    since_evict = 0
    with open(path, "rb") as rf:
        fd = rf.fileno()
        while True:
            chunk = rf.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            since_evict += len(chunk)
            if since_evict >= 64 * 1024 * 1024:
                _evict_runner_cache(fd, do_sync=False)
                since_evict = 0
        _evict_runner_cache(fd, do_sync=False)
    return h.hexdigest()


def _try_reuse_cached_weight(p: str, w: dict, want_h: str) -> bool:
    if _is_weight_ready(w):
        if os.path.isfile(p) and not os.path.isfile(f"{p}.sha256"):
            _write_sha256_stamp(p, want_h)
        return True
    if os.path.isfile(p) and want_h and _hash_existing_file(p) == want_h:
        _write_sha256_stamp(p, want_h)
        return True
    return False


def _expected_content_length(headers: object) -> int:
    if headers is None:
        return 0
    get_fn = getattr(headers, "get", None)
    if not callable(get_fn):
        return 0
    if "chunked" in str(get_fn("Transfer-Encoding") or "").lower():
        return 0
    raw_cl = str(get_fn("Content-Length") or "").strip()
    if not raw_cl.isdigit():
        return 0
    val = int(raw_cl)
    return val if val > 0 else 0


def _update_dl_progress(
    prog: dict, prog_lock: object, label: str, downloaded: int, total_len: int, span_start: float, base_span: float
) -> None:
    with prog_lock:  # type: ignore[attr-defined]
        if total_len > 0:
            cand = min(0.90, round(span_start + base_span * min(1.0, downloaded / float(total_len)), 6))
            if cand > float(prog["progress"]):
                prog["progress"] = cand
        prog["message"] = f"downloading {label} ({downloaded // (1024 * 1024)} MiB)"


def _should_attach_runner_hf_token(url: str, hf_tok: str) -> bool:
    import urllib.parse

    if not hf_tok:
        return False
    parts = urllib.parse.urlsplit(str(url or "").strip())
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
    return not bool(q_keys & {"x-amz-signature", "signature", "sig", "x-goog-signature"})


def _download_url_to_part(
    url: str, part_p: str, label: str, span_start: float, base_span: float, prog: dict, prog_lock: object
) -> str:
    import hashlib
    import urllib.error
    import urllib.request

    class _RunnerAuthRedirect(urllib.request.HTTPRedirectHandler):
        def __init__(self, tok: str) -> None:
            super().__init__()
            self._tok = tok

        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
            nreq = super().redirect_request(req, fp, code, msg, headers, newurl)
            if nreq is not None and not _should_attach_runner_hf_token(newurl, self._tok):
                for hk in ("Authorization", "authorization"):
                    nreq.headers.pop(hk, None)
                    nreq.unredirected_hdrs.pop(hk, None)
            return nreq

    h = hashlib.sha256()
    downloaded = 0
    total_len = 0
    hf_tok = os.environ.get("HF_TOKEN", "").strip()
    hdrs = {"Authorization": f"Bearer {hf_tok}"} if _should_attach_runner_hf_token(url, hf_tok) else {}
    opener = urllib.request.build_opener(_RunnerAuthRedirect(hf_tok))
    try:
        with opener.open(urllib.request.Request(url, headers=hdrs), timeout=60) as resp:
            total_len = _expected_content_length(resp.headers)
            fd = os.open(part_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            since_flush = 0
            with os.fdopen(fd, "wb") as wf:
                raw_fd = wf.fileno()
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    wf.write(chunk)
                    h.update(chunk)
                    downloaded += len(chunk)
                    since_flush += len(chunk)
                    if since_flush >= 64 * 1024 * 1024:
                        wf.flush()
                        _evict_runner_cache(raw_fd)
                        since_flush = 0
                    _update_dl_progress(prog, prog_lock, label, downloaded, total_len, span_start, base_span)
                wf.flush()
                _evict_runner_cache(raw_fd)
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        raise RuntimeError(f"download HTTP {code} for {label}") from None
    if total_len > 0 and downloaded != total_len:
        raise RuntimeError(f"truncated download for {label}: got {downloaded} of {total_len} bytes")
    return h.hexdigest()


def _sweep_stale_parts(dst_path: str) -> None:
    parent = os.path.dirname(dst_path)
    prefix = os.path.basename(dst_path) + "."
    if not os.path.isdir(parent):
        return
    for fn in os.listdir(parent):
        if fn.startswith(prefix) and fn.endswith(".part"):
            try:
                os.unlink(os.path.join(parent, fn))
            except OSError:
                pass


def _with_exclusive_lock(lock_p: str, fn: object) -> object:
    import fcntl

    os.makedirs(os.path.dirname(os.path.abspath(lock_p)), exist_ok=True)
    with open(lock_p, "a+", encoding="utf-8") as lf:
        try:
            os.chmod(lock_p, 0o600)
        except OSError:
            pass
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            return fn()  # type: ignore[operator]
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def _weight_lock_path(work_dir: str, dst_path: str) -> str:
    import hashlib

    real_p = os.path.normpath(os.path.realpath(os.path.abspath(dst_path)))
    digest = hashlib.sha256(real_p.encode("utf-8")).hexdigest()[:16]
    return os.path.join(work_dir, "locks", f"w_{digest}.lock")


def _download_weight_locked(
    p: str,
    u: str,
    want_h: str,
    w: dict,
    idx: int,
    total_w: int,
    mounts_txt: str,
    min_free_bytes: int,
    prog: dict,
    prog_lock: object,
) -> None:
    if _try_reuse_cached_weight(p, w, want_h):
        return
    if not u:
        raise RuntimeError(f"missing weight file and no download url configured: {p}")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    _check_storage_target(p, mounts_txt, min_free_bytes)
    _sweep_stale_parts(p)
    part_p = f"{p}.{os.getpid()}.part"
    base_span = 0.88 / max(1, total_w)
    try:
        got_h = _download_url_to_part(u, part_p, os.path.basename(p), 0.02 + idx * base_span, base_span, prog, prog_lock)
        if want_h and got_h != want_h:
            raise RuntimeError(f"sha256 mismatch for {p}")
        os.replace(part_p, p)
        _write_sha256_stamp(p, got_h)
    except BaseException:
        if os.path.exists(part_p):
            try:
                os.unlink(part_p)
            except OSError:
                pass
        raise


def _stream_download_weight(
    work_dir: str,
    w: dict,
    idx: int,
    total_w: int,
    mounts_txt: str,
    min_free_bytes: int,
    prog: dict,
    prog_lock: object,
) -> None:
    p = os.path.abspath(str(w["path"]))
    u = str(w.get("url") or "").strip()
    want_h = str(w.get("sha256") or "").strip().lower()
    _check_storage_target(p, mounts_txt, 0)
    if _try_reuse_cached_weight(p, w, want_h):
        return
    _check_storage_target(p, mounts_txt, min_free_bytes)
    wlock_p = _weight_lock_path(work_dir, p)
    _with_exclusive_lock(
        wlock_p,
        lambda: _download_weight_locked(p, u, want_h, w, idx, total_w, mounts_txt, min_free_bytes, prog, prog_lock),
    )


def _terminate_proc_group(proc: object) -> None:
    import signal
    import subprocess

    p = proc  # type: ignore[assignment]
    for sig, wait_s in ((signal.SIGTERM, 0.5), (signal.SIGKILL, 1.0)):
        if p.poll() is not None:
            return
        try:
            os.killpg(p.pid, sig)
        except OSError:
            try:
                p.send_signal(sig)
            except OSError:
                pass
        try:
            p.wait(timeout=wait_s)
            return
        except subprocess.TimeoutExpired:
            continue


def _run_prepull_cmd_supervised(prepull_cmd: str) -> None:
    import subprocess

    proc = subprocess.Popen(prepull_cmd, shell=True, start_new_session=True, stdin=subprocess.DEVNULL)
    try:
        rc = int(proc.wait())
    finally:
        if proc.poll() is None:
            _terminate_proc_group(proc)
    if rc != 0:
        raise RuntimeError(f"prepull_cmd failed with exit code {rc}")


def _start_progress_server(port: int, prog: dict, prog_lock: object):
    import http.server
    import socketserver
    import threading

    class _ReuseHTTPServer(socketserver.TCPServer):
        allow_reuse_address = True

    class _Handler(http.server.BaseHTTPRequestHandler):
        timeout = 2.0

        def do_GET(self) -> None:
            self.close_connection = True
            with prog_lock:  # type: ignore[attr-defined]
                body = json.dumps(
                    {
                        "status": "loading",
                        "progress": float(prog["progress"]),
                        "message": str(prog["message"]),
                    }
                ).encode("utf-8")
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_a: object) -> None:
            return

    httpd = _ReuseHTTPServer(("127.0.0.1", port), _Handler)
    stop_evt = threading.Event()

    def _tick() -> None:
        while not stop_evt.wait(1.0):
            with prog_lock:  # type: ignore[attr-defined]
                cur = float(prog["progress"])
                if cur < 0.99:
                    step = max(1e-6, (0.99 - cur) * 0.0005)
                    prog["progress"] = min(0.99, round(cur + step, 6))

    srv_t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    tick_t = threading.Thread(target=_tick, daemon=True)
    srv_t.start()
    tick_t.start()
    return httpd, stop_evt, srv_t


def _read_mounts_text() -> str:
    override = os.environ.get("KESTREL_MOUNTS_OVERRIDE")
    if override is not None:
        return override
    if not os.path.isfile("/proc/mounts"):
        return ""
    with open("/proc/mounts", "r", encoding="utf-8") as rf:
        return rf.read()


def _pull_missing_under_lock(
    work_dir: str,
    model_id: str,
    weights: list[dict],
    prepull_cmd: str,
    min_free_bytes: int,
    prog: dict,
    prog_lock: object,
) -> None:
    if _are_artifacts_ready(work_dir, model_id, weights, prepull_cmd):
        return
    mounts_txt = _read_mounts_text()
    for idx, w in enumerate(weights):
        _stream_download_weight(work_dir, w, idx, len(weights), mounts_txt, min_free_bytes, prog, prog_lock)
    if not prepull_cmd:
        return
    stamp_p = _prepull_stamp_path(work_dir, model_id, prepull_cmd)
    if os.path.isfile(stamp_p):
        return
    with prog_lock:  # type: ignore[attr-defined]
        prog["progress"] = max(float(prog["progress"]), 0.90)
        prog["message"] = f"running prepull_cmd for {model_id}"
    _run_prepull_cmd_supervised(prepull_cmd)
    _awrite_text(stamp_p, "ok\n")


def _install_cold_signals() -> tuple[int, ...]:
    import signal

    sigs = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)

    def _on_sig(signum: int, _frame: object) -> None:
        for s in sigs:
            signal.signal(s, signal.SIG_IGN)
        raise _RunnerInterrupted(signum)

    for s in sigs:
        signal.signal(s, _on_sig)
    return sigs


def _restore_default_signals(sigs: tuple[int, ...]) -> None:
    import signal

    for s in sigs:
        signal.signal(s, signal.SIG_DFL)


def _cold_pull_artifacts(
    work_dir: str,
    model_id: str,
    port: int,
    weights: list[dict],
    prepull_cmd: str,
    min_free_bytes: int,
) -> int:
    import threading

    sigs = _install_cold_signals()
    prog_lock = threading.Lock()
    prog: dict[str, object] = {"progress": 0.01, "message": f"preparing {model_id}"}
    model_lock_p = os.path.join(work_dir, "locks", f"{_safe_slug(model_id)}.lock")
    httpd, stop_evt, srv_t = _start_progress_server(port, prog, prog_lock)
    try:
        _with_exclusive_lock(
            model_lock_p,
            lambda: _pull_missing_under_lock(work_dir, model_id, weights, prepull_cmd, min_free_bytes, prog, prog_lock),
        )
        return 0
    except _RunnerInterrupted as sig_exc:
        return 128 + sig_exc.signum
    except Exception as exc:
        print(f"ERROR: {_redact(exc)}", file=sys.stderr, flush=True)
        return 1
    finally:
        stop_evt.set()
        httpd.shutdown()
        srv_t.join(timeout=2.0)
        httpd.server_close()
        _restore_default_signals(sigs)


def main(argv: list[str] | None = None) -> int:
    early_rc, spec_file, model_id, port, spec_rev = _parse_runner_args(argv)
    if early_rc >= 0:
        return early_rc

    work_dir = os.path.dirname(os.path.abspath(spec_file))
    spec = _resolve_model_spec(_read_json_dict(spec_file), model_id, spec_rev)
    if spec is None:
        print(f"ERROR: model {model_id!r} missing in {spec_file}", file=sys.stderr)
        return 2

    rendered_cmd = str(spec.get("raw_cmd") or "").strip().replace("${PORT}", str(port))
    weights = [w for w in (spec.get("weights") or []) if isinstance(w, dict) and w.get("path")]
    prepull_cmd = str(spec.get("prepull_cmd") or "").strip()
    min_free_bytes = int(spec.get("min_free_bytes") or 0)

    if _are_artifacts_ready(work_dir, model_id, weights, prepull_cmd):
        _exec_rendered_cmd(rendered_cmd)

    pull_rc = _cold_pull_artifacts(work_dir, model_id, port, weights, prepull_cmd, min_free_bytes)
    if pull_rc != 0:
        return pull_rc
    _exec_rendered_cmd(rendered_cmd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''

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
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        wf.write(txt)
    os.replace(tmp, dst)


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
work_dir = str(
    cfg.get("work_dir")
    or cfg.get("swap_root")
    or (os.path.dirname(os.path.abspath(state_file)) if state_file else "")
    or "/content/kestrel-swap"
)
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
        else (pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else "")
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
    else (pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else "")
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

_REMOTE_CUTOVER_BODY = r"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

P = json.loads(P_JSON)
root_d = P["root_dir"]
bin_d = os.path.join(root_d, "bin")
cfg_p = os.path.join(root_d, "config.yaml")
bak_p = cfg_p + ".prev"
os.makedirs(bin_d, exist_ok=True)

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
    fd, tmp = tempfile.mkstemp(prefix=".cfg.", dir=parent)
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


def sync_file_if_changed(dst, txt, mode=0o600):
    cur = pathlib.Path(dst).read_text(encoding="utf-8") if os.path.isfile(dst) else None
    if cur != txt:
        awrite(dst, txt, mode=mode)
    elif (os.stat(dst).st_mode & 0o777) != mode:
        os.chmod(dst, mode)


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


def spawn_double_fork(argv, stdout_path="", stderr_path="", trunc_stderr=False, child_env=None):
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
            out_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600) if stdout_path else null_fd
            if stderr_path and stderr_path == stdout_path:
                err_fd = out_fd
            elif stderr_path:
                flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if trunc_stderr else os.O_APPEND)
                err_fd = os.open(stderr_path, flags, 0o600)
            else:
                err_fd = null_fd
            os.dup2(null_fd, 0)
            os.dup2(out_fd, 1)
            os.dup2(err_fd, 2)
            for fd_c in {null_fd, out_fd, err_fd}:
                if fd_c > 2:
                    os.close(fd_c)
            close_inherited_fds()
            if child_env is not None:
                os.execve(argv[0], argv, child_env)
            os.execv(argv[0], argv)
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


def http_req(url, method="GET", body_obj=None, timeout=15.0):
    raw = json.dumps(body_obj).encode("utf-8") if body_obj is not None else None
    hdrs = {"Content-Type": "application/json"} if raw is not None else {}
    req = urllib.request.Request(url, data=raw, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return int(r.status), r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        try:
            txt = e.read().decode("utf-8", errors="replace") if e.fp else str(e)
            return int(e.code), txt
        finally:
            e.close()


def parse_yaml_sections(yaml_txt):
    sections = {"models": {}, "profiles": {}}
    sec, cur_k = "", ""
    for raw_ln in (yaml_txt or "").splitlines():
        s_ln = raw_ln.strip()
        if not s_ln or s_ln.startswith("#"):
            continue
        if not raw_ln.startswith(" "):
            sec = s_ln[:-1] if s_ln in ("models:", "profiles:") else ""
            cur_k = ""
        elif sec and raw_ln.startswith("  ") and not raw_ln.startswith("   ") and s_ln.endswith(":"):
            rk = s_ln[:-1].strip()
            cur_k = json.loads(rk) if rk.startswith('"') else rk
            sections[sec][cur_k] = [raw_ln.rstrip()]
        elif sec and cur_k and raw_ln.startswith("    "):
            sections[sec][cur_k].append(raw_ln.rstrip())
    return (
        {k: "\n".join(v) for k, v in sections["models"].items()},
        {k: "\n".join(v) for k, v in sections["profiles"].items()},
    )


def parse_kestrel_pins_comment(yaml_txt):
    for ln in (yaml_txt or "").splitlines():
        s = ln.strip()
        if s.startswith("# kestrel-pins:"):
            try:
                obj = json.loads(s.split(":", 1)[1].strip())
                if isinstance(obj, dict):
                    return {str(k): str(v) for k, v in obj.items() if k and v}
            except Exception:
                pass
    return {}


def config_defines_profile(yaml_txt, pid):
    prof_hdr = f"  {json.dumps(pid, ensure_ascii=False)}:"
    if any(ln.rstrip() == prof_hdr for ln in (yaml_txt or "").splitlines()):
        return True
    return pid in parse_kestrel_pins_comment(yaml_txt)


def extract_pinned_default_model(yaml_txt, pid):
    _, profs_sec = parse_yaml_sections(yaml_txt)
    blk = profs_sec.get(pid) or ""
    for ln in blk.splitlines():
        s = ln.strip()
        if s.startswith('"default":') or s.startswith("default:"):
            rhs = s.split(":", 1)[1].strip()
            return json.loads(rhs) if rhs.startswith('"') else rhs
    return parse_kestrel_pins_comment(yaml_txt).get(pid, "")


def top_yaml_scalars(yaml_txt):
    return [
        ln.strip()
        for ln in (yaml_txt or "").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#") and not ln.startswith(" ") and ln.strip() not in ("models:", "profiles:")
    ]


def is_rollback_equiv(cur_txt, rb_txt, pid, mid):
    c_m, c_p = parse_yaml_sections(cur_txt)
    r_m, r_p = parse_yaml_sections(rb_txt)
    if top_yaml_scalars(cur_txt) != top_yaml_scalars(rb_txt) or mid not in c_m or c_m.get(mid) != r_m.get(mid):
        return False
    if r_p:
        return pid in c_p and c_p.get(pid) == r_p.get(pid)
    return (not c_p) and extract_pinned_default_model(cur_txt, pid) == extract_pinned_default_model(rb_txt, pid)


def parse_api_profiles(raw_txt):
    try:
        obj = json.loads(raw_txt)
    except Exception:
        return False, set(), "", False
    if isinstance(obj, dict):
        has_act = "active" in obj
        ra = obj.get("active")
        act = ra.strip() if isinstance(ra, str) else (str(ra) if ra else "")
        src = obj.get("profiles", obj if not has_act else {})
    elif isinstance(obj, list):
        has_act, act, src = False, "", obj
    else:
        return False, set(), "", False
    if isinstance(src, dict):
        pids = {str(k) for k in src.keys()}
    elif isinstance(src, list):
        pids = {str(x["name"]) for x in src if isinstance(x, dict) and x.get("name")} | {
            str(x) for x in src if isinstance(x, str) and x
        }
    else:
        pids = set()
    return True, pids, act, has_act


def arm_reload_barrier(root_url):
    try:
        st, body = http_req(root_url + "/api/profiles", timeout=2.0)
    except Exception:
        return False
    if st != 200:
        return False
    ok, old_pids, cur_act, has_act = parse_api_profiles(body)
    if not ok:
        return False
    if cur_act:
        return True
    if not has_act or not old_pids:
        return False
    p0 = sorted(old_pids)[0]
    try:
        st_put, _ = http_req(root_url + "/api/profiles/active", method="PUT", body_obj={"name": p0}, timeout=5.0)
        if st_put not in (200, 204):
            return False
        st2, body2 = http_req(root_url + "/api/profiles", timeout=2.0)
        ok2, _, cur_act2, _ = parse_api_profiles(body2) if st2 == 200 else (False, set(), "", False)
        return bool(ok2 and cur_act2)
    except Exception:
        return False


def wait_reload_barrier(root_url, desired_yaml, want_pid, armed_active, timeout_s=10.0, eff_model="", had_prev_profiles=False):
    exp_pids = set(parse_yaml_sections(desired_yaml)[1].keys())
    dl = time.monotonic() + max(0.5, min(10.0, float(timeout_s)))
    if not exp_pids:
        while time.monotonic() < dl:
            try:
                if had_prev_profiles:
                    st_p, body_p = http_req(root_url + "/api/profiles", timeout=2.0)
                    if st_p == 404:
                        return
                    if st_p == 200:
                        ok_p, got_p, _, _ = parse_api_profiles(body_p)
                        if ok_p and not got_p:
                            return
                else:
                    st_m, body_m = http_req(root_url + "/v1/models", timeout=2.0)
                    if st_m != 200:
                        return
                    m_obj = json.loads(body_m)
                    if not isinstance(m_obj, dict) or not isinstance(m_obj.get("data"), list):
                        return
                    mids = {str(x.get("id") or "") for x in m_obj["data"] if isinstance(x, dict)}
                    if not eff_model or eff_model in mids:
                        return
            except Exception:
                return
            time.sleep(0.08)
        return
    while time.monotonic() < dl:
        try:
            st_ls, body_ls = http_req(root_url + "/api/profiles", timeout=2.0)
            if st_ls == 404:
                return
            if st_ls == 200:
                ok, got_pids, cur_act, _ = parse_api_profiles(body_ls)
                if ok and got_pids == exp_pids and (not armed_active or not cur_act):
                    return
        except Exception:
            pass
        time.sleep(0.08)
    raise RuntimeError("timed out waiting for llama-swap config reload")


def is_live_tunnel_pid(pid, exp_start=""):
    if pid <= 1 or not os.path.isfile(f"/proc/{pid}/cmdline"):
        return False
    state_ch, cur_start = proc_stat_info(pid)
    if not state_ch or state_ch == "Z":
        return False
    if exp_start and cur_start and cur_start != exp_start:
        return False
    try:
        os.kill(pid, 0)
        cmd_b = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return bool(cmd_b) and b"llama-swap" not in cmd_b


def terminate_pid_group(pid, exp_start=""):
    for sig, wait_s in ((signal.SIGTERM, 1.0), (signal.SIGKILL, 0.1)):
        if not is_live_tunnel_pid(pid, exp_start):
            return
        try:
            os.killpg(pid, sig)
        except OSError:
            try:
                os.kill(pid, sig)
            except OSError:
                return
        dl = time.monotonic() + wait_s
        while time.monotonic() < dl and is_live_tunnel_pid(pid, exp_start):
            time.sleep(0.05)


def clear_stray_listen_port(listen_addr):
    if ":" not in str(listen_addr):
        return
    try:
        port_num = int(str(listen_addr).rsplit(":", 1)[1])
    except ValueError:
        return
    hex_port = f"{port_num:04X}"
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
            if len(cols) >= 10 and cols[3] == "0A" and cols[1].upper().endswith(":" + hex_port):
                if cols[9] != "0":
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
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fn in fds:
            try:
                if os.readlink(f"{fd_dir}/{fn}") in inodes:
                    owners.append(pid)
                    break
            except OSError:
                continue
    for pid in owners:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            continue
    dl = time.monotonic() + 1.0
    while time.monotonic() < dl and any(proc_stat_info(p)[0] not in ("", "Z") for p in owners):
        time.sleep(0.05)
    for pid in owners:
        if proc_stat_info(pid)[0] not in ("", "Z"):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def download_llama_swap_binary(dl_url, swap_bin, root_dir):
    tgz_part = os.path.join(root_dir, f".llama-swap.{os.getpid()}.tgz.part")
    tmp_bin = f"{swap_bin}.{os.getpid()}.part"
    want_sha = str(P.get("llama_swap_sha256") or os.environ.get("LLAMA_SWAP_SHA256") or "").strip().lower()
    try:
        got_b = 0
        exp_b = 0
        with urllib.request.urlopen(urllib.request.Request(dl_url), timeout=60) as resp:
            te = str(resp.headers.get("Transfer-Encoding") or "").lower()
            cl = str(resp.headers.get("Content-Length") or "").strip()
            if "chunked" not in te and cl.isdigit() and int(cl) > 0:
                exp_b = int(cl)
            fd = os.open(tgz_part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as wf:
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    wf.write(chunk)
                    got_b += len(chunk)
        if exp_b > 0 and got_b != exp_b:
            raise RuntimeError(f"truncated llama-swap tarball download ({got_b}/{exp_b} bytes)")
        with tarfile.open(tgz_part, "r:gz") as tf:
            member = next((x for x in tf.getmembers() if os.path.basename(x.name) == "llama-swap"), None)
            if member is None:
                raise RuntimeError("llama-swap binary missing in release tarball")
            extracted = tf.extractfile(member)
            if extracted is None:
                raise RuntimeError("llama-swap entry in tarball is not a regular file")
            with extracted as src:
                fd_b = os.open(tmp_bin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755)
                with os.fdopen(fd_b, "wb") as bf:
                    shutil.copyfileobj(src, bf)
        if not os.path.isfile(tmp_bin) or os.path.getsize(tmp_bin) <= 0:
            raise RuntimeError("extracted llama-swap binary is empty")
        if want_sha:
            h = hashlib.sha256()
            with open(tmp_bin, "rb") as bf:
                while True:
                    chunk = bf.read(256 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
            if h.hexdigest().lower() != want_sha:
                raise RuntimeError("llama-swap binary sha256 mismatch; refusing to install (LLAMA_SWAP_SHA256)")
        os.chmod(tmp_bin, 0o755)
        os.replace(tmp_bin, swap_bin)
    finally:
        for fp in (tgz_part, tmp_bin):
            if os.path.exists(fp):
                try:
                    os.unlink(fp)
                except OSError:
                    pass


def merge_versioned_specs(cur_txt, new_txt):
    if not cur_txt:
        return new_txt
    try:
        cur_obj = json.loads(cur_txt)
        new_obj = json.loads(new_txt)
    except Exception:
        return new_txt
    if not isinstance(cur_obj, dict) or not isinstance(new_obj, dict):
        return new_txt
    hist = [(k, v) for k, v in cur_obj.items() if "@" in str(k) and k not in new_obj and isinstance(v, dict)]
    for k, v in hist[-64:]:
        new_obj[k] = v
    return json.dumps(new_obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def sync_model_specs(specs_p, specs_bak_p, specs_txt, restore):
    if restore:
        if os.path.isfile(specs_bak_p):
            sync_file_if_changed(specs_p, pathlib.Path(specs_bak_p).read_text(encoding="utf-8"), mode=0o600)
        elif specs_txt:
            sync_file_if_changed(specs_p, specs_txt, mode=0o600)
        return
    if not specs_txt:
        if os.path.isfile(specs_p):
            awrite(specs_bak_p, pathlib.Path(specs_p).read_text(encoding="utf-8"), mode=0o600)
        return
    cur_specs = pathlib.Path(specs_p).read_text(encoding="utf-8") if os.path.isfile(specs_p) else None
    merged_txt = merge_versioned_specs(cur_specs, specs_txt)
    if cur_specs is not None and cur_specs != merged_txt:
        awrite(specs_bak_p, cur_specs, mode=0o600)
    sync_file_if_changed(specs_p, merged_txt, mode=0o600)


specs_p = os.path.join(root_d, "model_specs.json")
specs_bak_p = specs_p + ".prev"
specs_txt = str(P.get("specs_json") or "")
if specs_txt or (P["restore"] and os.path.isfile(specs_bak_p)):
    sync_file_if_changed(os.path.join(bin_d, "kestrel_model_runner.py"), RUNNER_CODE, mode=0o755)
sync_model_specs(specs_p, specs_bak_p, specs_txt, bool(P["restore"]))

swap_bin = os.environ.get("LLAMA_SWAP_BIN") or shutil.which("llama-swap") or os.path.join(bin_d, "llama-swap")
if not (os.path.isfile(swap_bin) and os.path.getsize(swap_bin) > 0 and os.access(swap_bin, os.X_OK)):
    download_llama_swap_binary(P["download_url"], swap_bin, root_d)

base = "http://" + P["listen"]
was_alive = False
try:
    st_run, _ = http_req(base + "/running", timeout=2.0)
    was_alive = st_run == 200
except Exception:
    was_alive = False

cur_txt = pathlib.Path(cfg_p).read_text(encoding="utf-8") if os.path.isfile(cfg_p) else None
rb_target = P["yaml"]
if P["restore"]:
    if os.path.isfile(bak_p):
        prev_txt = pathlib.Path(bak_p).read_text(encoding="utf-8")
        if config_defines_profile(prev_txt, P["profile"]):
            rb_target = prev_txt
    if not rb_target and cur_txt and config_defines_profile(cur_txt, P["profile"]):
        rb_target = cur_txt
    if not rb_target:
        raise RuntimeError(f"rollback profile {P['profile']!r} missing in remote config.yaml.prev and host config")

eff_model = P["model"]
if P["restore"]:
    pinned_mid = extract_pinned_default_model(rb_target, P["profile"])
    if pinned_mid:
        eff_model = pinned_mid

if P["restore"] and cur_txt is not None and is_rollback_equiv(cur_txt, rb_target, P["profile"], eff_model):
    desired_yaml = cur_txt
else:
    desired_yaml = rb_target if P["restore"] else P["yaml"]

if P["restore"]:
    pinned_desired = extract_pinned_default_model(desired_yaml, P["profile"])
    if pinned_desired:
        eff_model = pinned_desired

has_yaml_profiles = bool(parse_yaml_sections(desired_yaml)[1])
had_prev_profiles = bool(parse_yaml_sections(cur_txt or "")[1])
cfg_changed = cur_txt != desired_yaml
armed_active = arm_reload_barrier(base) if (was_alive and cfg_changed and has_yaml_profiles) else False
if cfg_changed:
    if not P["restore"] and cur_txt is not None:
        awrite(bak_p, cur_txt)
    awrite(cfg_p, desired_yaml)

def is_live_any_pid(pid, exp_start=""):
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


def _signal_any_pid_and_group(pid, sig):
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


def terminate_any_pid_group(pid, exp_start="", wait_term=2.0):
    for sig, wait_s in ((signal.SIGTERM, wait_term), (signal.SIGKILL, 1.5)):
        if not is_live_any_pid(pid, exp_start):
            return
        _signal_any_pid_and_group(pid, sig)
        dl = time.monotonic() + wait_s
        while time.monotonic() < dl and is_live_any_pid(pid, exp_start):
            time.sleep(0.05)


def retire_legacy_direct_server(direct_d):
    vram_grace_s = max(0.2, float(os.environ.get("KESTREL_VRAM_RELEASE_GRACE_SEC") or 8.0))
    if direct_d and os.path.isdir(direct_d) and os.path.abspath(direct_d) != os.path.abspath(root_d):
        spid, sst = parse_pid_record(os.path.join(direct_d, "server.pid"))
        if spid > 1:
            terminate_any_pid_group(spid, sst, wait_term=vram_grace_s)
        tpid, tst = parse_pid_record(os.path.join(direct_d, "tunnel.pid"))
        if tpid > 1:
            terminate_any_pid_group(tpid, tst, wait_term=1.5)
        for fn in ("server.pid", "tunnel.pid", "tunnel.spec"):
            try:
                os.unlink(os.path.join(direct_d, fn))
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
        if pid <= 1 or pid == my_pid or not is_live_any_pid(pid):
            continue
        try:
            cmd_b = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        if b"KESTREL_TUNNEL_SUPERVISOR" in cmd_b or b"KESTREL_PREPULL_WORKER" in cmd_b:
            continue
        if b"llama-server" in cmd_b:
            victims.append(pid)
            _signal_any_pid_and_group(pid, signal.SIGTERM)
    dl = time.monotonic() + vram_grace_s
    while victims and time.monotonic() < dl and any(is_live_any_pid(p) for p in victims):
        time.sleep(0.05)
    for pid in victims:
        if is_live_any_pid(pid):
            _signal_any_pid_and_group(pid, signal.SIGKILL)
    dl_kill = time.monotonic() + 1.5
    while victims and time.monotonic() < dl_kill and any(is_live_any_pid(p) for p in victims):
        time.sleep(0.05)


direct_d = str(P.get("legacy_direct_dir") or "/content/kestrel-direct").strip() or "/content/kestrel-direct"
if not was_alive:
    retire_legacy_direct_server(direct_d)
    clear_stray_listen_port(P["listen"])
    swap_log = os.path.join(root_d, "llama-swap.log")
    sw_pid, sw_st = spawn_double_fork([swap_bin, "-config", cfg_p, "-listen", P["listen"], "-watch-config"], stdout_path=swap_log, stderr_path=swap_log)
    awrite(os.path.join(root_d, "llama-swap.pid"), f"{sw_pid} {sw_st}\n" if sw_st else f"{sw_pid}\n")
    alive = False
    for _ in range(40):
        try:
            st_r, _ = http_req(base + "/running", timeout=2.0)
            if st_r == 200:
                alive = True
                break
        except Exception:
            pass
        time.sleep(0.25)
    if not alive:
        raise RuntimeError("llama-swap failed to listen on " + P["listen"])
elif cfg_changed:
    wait_reload_barrier(base, desired_yaml, P["profile"], armed_active, 10.0, eff_model=eff_model, had_prev_profiles=had_prev_profiles)

if has_yaml_profiles:
    st_act, body_act = http_req(
        base + "/api/profiles/active",
        method="PUT",
        body_obj={"name": P["profile"]},
        timeout=15.0,
    )
    if st_act not in (200, 204):
        raise RuntimeError(f"PUT /api/profiles/active HTTP {st_act}: {redact_err(body_act)[:200]}")

up_url = base + "/upstream/" + urllib.parse.quote(eff_model, safe="") + "/health"
st_up, body_up = http_req(up_url, method="GET", timeout=240.0)
if st_up != 200:
    raise RuntimeError(f"upstream health HTTP {st_up}: {redact_err(body_up)[:200]}")

t_cmd = str(P.get("tunnel_cmd") or "").strip()
if t_cmd:
    t_pid_p = os.path.join(root_d, "tunnel.pid")
    t_spec_p = os.path.join(root_d, "tunnel.spec")
    t_err_p = os.path.join(root_d, "tunnel.err")
    t_fexit_p = os.path.join(root_d, "tunnel.first_exit")
    old_tpid, old_tstart = parse_pid_record(t_pid_p)
    old_spec = pathlib.Path(t_spec_p).read_text(encoding="utf-8").strip() if os.path.isfile(t_spec_p) else ""
    t_alive = is_live_tunnel_pid(old_tpid, old_tstart)
    if P.get("force") or not (t_alive and old_spec == t_cmd):
        if t_alive:
            terminate_pid_group(old_tpid, old_tstart)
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
        tpid, tstart = spawn_double_fork([sys.executable, "-c", TUNNEL_SUP_CODE], child_env=sup_env)
        for _ in range(10):
            time.sleep(0.05)
            if os.path.isfile(t_fexit_p) or not is_live_tunnel_pid(tpid, tstart):
                terminate_pid_group(tpid, tstart)
                for fp in (t_pid_p, t_spec_p, t_fexit_p):
                    if os.path.exists(fp):
                        try:
                            os.unlink(fp)
                        except OSError:
                            pass
                err_txt = pathlib.Path(t_err_p).read_text(encoding="utf-8", errors="replace").strip() if os.path.isfile(t_err_p) else ""
                raise RuntimeError(f"reverse tunnel exited immediately: {redact_err(err_txt)[:240] or 'exit before ready'}")
        rec_t = f"{tpid} {tstart}\n" if tstart else f"{tpid}\n"
        awrite(t_pid_p, rec_t)
        awrite(t_spec_p, t_cmd)

print("LLAMA_SWAP_READY:" + P["profile"] + ":" + eff_model)
"""


def _yaml_q(val: object) -> str:
    """Serialize any string as a JSON double-quoted YAML 1.2 scalar (zero YAML injection)."""
    return json.dumps(str(val), ensure_ascii=False)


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
    """Return (mount_point, fstype) matching realpath(target_path) by longest prefix in /proc/mounts."""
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
) -> None:
    """Reject direct or symlinked tmpfs/ramfs destinations and insufficient disk space."""
    raw = str(target_path or "").strip()
    if not raw or not raw.startswith("/") or any(c in raw for c in "\n\r\0"):
        raise ValueError(f"weight path must be a clean absolute path: {target_path!r}")
    mp, fstype = find_longest_mount_fstype(raw, proc_mounts_text)
    if fstype in FORBIDDEN_RAM_FS:
        raise ValueError(
            f"refusing to store model weights on {fstype} mount {mp!r} ({raw}); use disk storage such as /content/models"
        )
    if min_free_bytes > 0 and free_bytes < min_free_bytes:
        need_gib = min_free_bytes / float(1024**3)
        have_gib = free_bytes / float(1024**3)
        raise ValueError(f"insufficient disk space for {raw}: {have_gib:.2f} GiB free < {need_gib:.2f} GiB required")


def _clean_str_list(raw_items: object, exclude: str = "") -> list[str]:
    if not isinstance(raw_items, list):
        return []
    out: list[str] = []
    for item in raw_items:
        val = str(item).strip()
        if val and val != exclude:
            out.append(val)
    return out


def _normalize_weights_list(raw_weights: object) -> list[dict]:
    if not isinstance(raw_weights, list):
        return []
    out: list[dict] = []
    for item in raw_weights:
        if not isinstance(item, dict):
            continue
        p = str(item.get("path") or "").strip()
        if not p:
            continue
        out.append(
            {
                "path": p,
                "url": str(item.get("url") or "").strip(),
                "sha256": str(item.get("sha256") or "").strip().lower(),
            }
        )
    return out


def _pick_spec_attr(spec: dict, parent_sw: dict | None, key: str, default: object) -> object:
    if key in spec:
        return spec[key]
    if isinstance(parent_sw, dict) and key in parent_sw:
        return parent_sw[key]
    return default


def _normalize_single_model_spec(fallback_id: str, spec: dict, parent_sw: dict | None = None) -> dict:
    model_id = str(spec.get("model_id") or fallback_id).strip()
    raw_cmd = str(spec.get("cmd") or "").strip()
    if not model_id or not raw_cmd:
        raise ValueError(f"llama_swap entry {fallback_id!r} requires non-empty model_id and cmd")
    if "${PORT}" not in raw_cmd:
        raw_cmd = f"{raw_cmd} --port ${{PORT}}"
    check_ep = str(spec.get("check_endpoint") or "").strip() or "/health"
    weights = _normalize_weights_list(_pick_spec_attr(spec, parent_sw, "weights", None))
    prepull_cmd = str(_pick_spec_attr(spec, parent_sw, "prepull_cmd", "") or "").strip()
    min_free_gb = float(_pick_spec_attr(spec, parent_sw, "min_free_gb", 0.0) or 0.0)
    min_free_bytes = int(max(0.0, min_free_gb) * (1024**3))
    return {
        "model_id": model_id,
        "cmd": raw_cmd,
        "raw_cmd": raw_cmd,
        "check_endpoint": check_ep,
        "use_model_name": str(spec.get("use_model_name") or "").strip(),
        "aliases": _clean_str_list(spec.get("aliases"), exclude=model_id),
        "env": _clean_str_list(spec.get("env")),
        "weights": weights,
        "prepull_cmd": prepull_cmd,
        "min_free_bytes": min_free_bytes,
        "needs_runner": bool(weights or prepull_cmd),
    }


def extract_profile_swap_models(profile_id: str, prof: dict) -> list[dict]:
    sw = prof.get("llama_swap")
    if not isinstance(sw, dict):
        return []
    nested = sw.get("models")
    if isinstance(nested, dict) and nested:
        return [
            _normalize_single_model_spec(str(mid).strip(), mcfg, parent_sw=sw)
            for mid, mcfg in sorted(nested.items())
            if isinstance(mcfg, dict)
        ]
    if sw.get("cmd"):
        return [_normalize_single_model_spec(profile_id, sw, parent_sw=None)]
    return []


def _to_runner_manifest_entry(m: dict) -> dict:
    return {
        "raw_cmd": m["raw_cmd"],
        "check_endpoint": m["check_endpoint"],
        "weights": m["weights"],
        "prepull_cmd": m["prepull_cmd"],
        "min_free_bytes": m["min_free_bytes"],
    }


def _compute_spec_rev(entry: dict) -> str:
    payload = json.dumps(entry, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:12]


def build_model_specs_manifest(profiles_map: dict[str, dict], active_profile_id: str = "") -> dict[str, dict]:
    """Return deterministic {model_id & model_id@rev12: spec_dict} for models requiring lazy pull/prepull."""
    manifest: dict[str, dict] = {}
    for pid in sorted(profiles_map):
        prof = profiles_map.get(pid)
        if not isinstance(prof, dict):
            continue
        for item in extract_profile_swap_models(pid, prof):
            if not item["needs_runner"]:
                continue
            entry = _to_runner_manifest_entry(item)
            rev = _compute_spec_rev(entry)
            mid = item["model_id"]
            if pid == active_profile_id:
                manifest[mid] = entry
                manifest[f"{mid}@{rev}"] = entry
            else:
                manifest.setdefault(mid, entry)
                manifest.setdefault(f"{mid}@{rev}", entry)
    return manifest


def _effective_model_cmd(m: dict, work_dir: str, python_bin: str) -> str:
    if not m.get("needs_runner"):
        return str(m["raw_cmd"])
    rev = _compute_spec_rev(_to_runner_manifest_entry(m))
    runner_p = os.path.join(work_dir, "bin", "kestrel_model_runner.py")
    specs_p = os.path.join(work_dir, "model_specs.json")
    return (
        f"{python_bin} {json.dumps(runner_p)} --spec-file {json.dumps(specs_p)} "
        f"--model-id {json.dumps(m['model_id'])} --spec-rev {rev} --port ${{PORT}}"
    )


def _render_model_yaml_block(m: dict, work_dir: str = REMOTE_SWAP_ROOT, python_bin: str = "python3") -> list[str]:
    eff_cmd = _effective_model_cmd(m, work_dir, python_bin)
    lines = [
        f"  {_yaml_q(m['model_id'])}:",
        f"    cmd: {_yaml_q(eff_cmd)}",
        f"    checkEndpoint: {_yaml_q(m['check_endpoint'])}",
        "    ttl: 0",
        "    disableKeepAlives: true",
    ]
    if m["use_model_name"]:
        lines.append(f"    useModelName: {_yaml_q(m['use_model_name'])}")
    if m["aliases"]:
        lines.append("    aliases:")
        lines.extend(f"      - {_yaml_q(al)}" for al in m["aliases"])
    if m["env"]:
        lines.append("    env:")
        lines.extend(f"      - {_yaml_q(ev)}" for ev in m["env"])
    return lines


def _resolve_swap_yaml_flags(
    active_prof: dict | None,
    expose_all_compatible_models: bool | None,
    include_aliases_in_list: bool | None,
) -> tuple[bool, bool]:
    raw_sw = active_prof.get("llama_swap") if isinstance(active_prof, dict) else None
    sw = raw_sw if isinstance(raw_sw, dict) else {}
    expose_all = (
        bool(sw.get("expose_all_compatible_models", False))
        if expose_all_compatible_models is None
        else bool(expose_all_compatible_models)
    )
    inc_aliases = (
        bool(sw.get("include_aliases_in_list", False))
        if include_aliases_in_list is None
        else bool(include_aliases_in_list)
    )
    return expose_all, inc_aliases


def _collect_swap_config_models(
    active_profile_id: str, profiles_map: dict[str, dict], expose_all: bool
) -> tuple[dict[str, dict], dict[str, str]]:
    models_by_id: dict[str, dict] = {}
    profile_primary_model: dict[str, str] = {}
    cand_pids = sorted(profiles_map) if expose_all else ([active_profile_id] if active_profile_id in profiles_map else [])
    for pid in cand_pids:
        prof = profiles_map.get(pid)
        if not isinstance(prof, dict):
            continue
        extracted = extract_profile_swap_models(pid, prof)
        if not extracted:
            continue
        profile_primary_model[pid] = extracted[0]["model_id"]
        for item in extracted:
            if pid == active_profile_id:
                models_by_id[item["model_id"]] = item
            else:
                models_by_id.setdefault(item["model_id"], item)
    return models_by_id, profile_primary_model


def generate_llama_swap_config(
    active_profile_id: str,
    profiles_map: dict[str, dict],
    start_port: int = 18081,
    health_timeout: int = 300,
    work_dir: str = REMOTE_SWAP_ROOT,
    python_bin: str = "python3",
    expose_all_compatible_models: bool | None = None,
    include_aliases_in_list: bool | None = None,
) -> tuple[str, str]:
    """Build a deterministic llama-swap v280 YAML config (single-model by default, or multi-model router when opted in)."""
    expose_all, inc_aliases = _resolve_swap_yaml_flags(
        profiles_map.get(active_profile_id), expose_all_compatible_models, include_aliases_in_list
    )
    models_by_id, profile_primary_model = _collect_swap_config_models(active_profile_id, profiles_map, expose_all)
    if active_profile_id not in profile_primary_model:
        raise ValueError(f"active profile {active_profile_id!r} does not define a valid llama_swap.cmd or llama_swap.models")

    active_model_id = profile_primary_model[active_profile_id]
    pins_comment = json.dumps(profile_primary_model, sort_keys=True, ensure_ascii=False)
    lines = [
        f"# kestrel-pins: {pins_comment}",
        f"healthCheckTimeout: {int(health_timeout)}",
        "globalTTL: 0",
        "sendLoadingState: true",
        f"includeAliasesInList: {'true' if inc_aliases else 'false'}",
        f"startPort: {int(start_port)}",
        "models:",
    ]
    for mid in sorted(models_by_id):
        lines.extend(_render_model_yaml_block(models_by_id[mid], work_dir=work_dir, python_bin=python_bin))

    if expose_all:
        lines.append("profiles:")
        for pid in sorted(profile_primary_model):
            lines.extend(
                [
                    f"  {_yaml_q(pid)}:",
                    "    pins:",
                    f'      "default": {_yaml_q(profile_primary_model[pid])}',
                ]
            )
    return "\n".join(lines) + "\n", active_model_id


def _atomic_write_text(path: str, content: str, mode: int = 0o600) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".swapcfg.", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            fd = -1  # fdopen took ownership; never double-close in except
            wf.write(content)
        os.replace(tmp, path)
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


def _sync_file_if_changed(path: str, content: str, mode: int = 0o600) -> bool:
    cur = pathlib.Path(path).read_text(encoding="utf-8") if os.path.isfile(path) else None
    if cur == content:
        if (os.stat(path).st_mode & 0o777) != mode:
            os.chmod(path, mode)
        return False
    _atomic_write_text(path, content, mode=mode)
    return True


def _merge_versioned_manifest_text(cur_txt: str | None, new_txt: str) -> str:
    if not cur_txt:
        return new_txt
    try:
        cur_obj = json.loads(cur_txt)
        new_obj = json.loads(new_txt)
    except Exception:
        return new_txt
    if not isinstance(cur_obj, dict) or not isinstance(new_obj, dict):
        return new_txt
    hist = [(k, v) for k, v in cur_obj.items() if "@" in str(k) and k not in new_obj and isinstance(v, dict)]
    for k, v in hist[-64:]:
        new_obj[k] = v
    return json.dumps(new_obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def _sync_local_model_specs_file(specs_p: str, specs_txt: str, restore_prev_backup: bool) -> None:
    specs_bak_p = f"{specs_p}.prev"
    if restore_prev_backup:
        if os.path.isfile(specs_bak_p):
            _sync_file_if_changed(specs_p, pathlib.Path(specs_bak_p).read_text(encoding="utf-8"), mode=0o600)
        elif specs_txt:
            _sync_file_if_changed(specs_p, specs_txt, mode=0o600)
        return
    if not specs_txt:
        if os.path.isfile(specs_p):
            _atomic_write_text(specs_bak_p, pathlib.Path(specs_p).read_text(encoding="utf-8"), mode=0o600)
        return
    cur_specs = pathlib.Path(specs_p).read_text(encoding="utf-8") if os.path.isfile(specs_p) else None
    merged_txt = _merge_versioned_manifest_text(cur_specs, specs_txt)
    if cur_specs is not None and cur_specs != merged_txt:
        _atomic_write_text(specs_bak_p, cur_specs, mode=0o600)
    _sync_file_if_changed(specs_p, merged_txt, mode=0o600)


def materialize_swap_runner_assets(
    work_dir: str,
    profiles_map: dict[str, dict],
    restore_prev_backup: bool = False,
    active_profile_id: str = "",
) -> tuple[str, str, dict[str, dict]]:
    """Materialize bin/kestrel_model_runner.py (0755) and model_specs.json (0600) with .prev rollback support."""
    runner_p = os.path.join(work_dir, "bin", "kestrel_model_runner.py")
    specs_p = os.path.join(work_dir, "model_specs.json")
    manifest = build_model_specs_manifest(profiles_map, active_profile_id=active_profile_id)
    specs_txt = json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False) + "\n" if manifest else ""
    if manifest or (restore_prev_backup and os.path.isfile(f"{specs_p}.prev")):
        _sync_file_if_changed(runner_p, _KESTREL_MODEL_RUNNER_SCRIPT, mode=0o755)
    _sync_local_model_specs_file(specs_p, specs_txt, restore_prev_backup)
    return runner_p, specs_p, manifest


def _http_call(url: str, method: str = "GET", json_body: dict | None = None, timeout: float = 30.0) -> tuple[int, str]:
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
            return int(exc.code), body
        finally:
            exc.close()


def _decode_pins_json(raw: str) -> dict[str, str]:
    try:
        obj = json.loads(raw)
    except Exception:
        return {}
    if not isinstance(obj, dict):
        return {}
    return {str(k): str(v) for k, v in obj.items() if k and v}


def _parse_kestrel_pins_comment(yaml_content: str) -> dict[str, str]:
    for ln in (yaml_content or "").splitlines():
        s = ln.strip()
        if not s.startswith("# kestrel-pins:"):
            continue
        parsed = _decode_pins_json(s.split(":", 1)[1].strip())
        if parsed:
            return parsed
    return {}


def _config_defines_profile(yaml_content: str, profile_id: str) -> bool:
    header = f"  {_yaml_q(profile_id)}:"
    if any(ln.rstrip() == header for ln in (yaml_content or "").splitlines()):
        return True
    return profile_id in _parse_kestrel_pins_comment(yaml_content)


def _decode_yaml_header_key(stripped_line: str) -> str:
    raw_k = stripped_line[:-1].strip()
    return str(json.loads(raw_k)) if raw_k.startswith('"') else raw_k


def _classify_yaml_line(raw_ln: str) -> tuple[str, str]:
    s_ln = raw_ln.strip()
    if not s_ln or s_ln.startswith("#"):
        return "skip", ""
    if not raw_ln.startswith(" "):
        return "sec", (s_ln[:-1] if s_ln in ("models:", "profiles:") else "")
    if raw_ln.startswith("    "):
        return "body", raw_ln.rstrip()
    if raw_ln.startswith("  ") and not raw_ln.startswith("   ") and s_ln.endswith(":"):
        return "key", _decode_yaml_header_key(s_ln)
    return "other", ""


def _parse_yaml_sections(yaml_content: str) -> tuple[dict[str, str], dict[str, str]]:
    """Return ({model_id: block_str}, {profile_id: block_str}) from a llama-swap YAML text."""
    sections: dict[str, dict[str, list[str]]] = {"models": {}, "profiles": {}}
    sec, cur_k = "", ""
    for raw_ln in (yaml_content or "").splitlines():
        kind, val = _classify_yaml_line(raw_ln)
        if kind == "sec":
            sec, cur_k = val, ""
        elif kind == "key" and sec:
            cur_k = val
            sections[sec][cur_k] = [raw_ln.rstrip()]
        elif kind == "body" and sec and cur_k:
            sections[sec][cur_k].append(val)
    return (
        {k: "\n".join(v) for k, v in sections["models"].items()},
        {k: "\n".join(v) for k, v in sections["profiles"].items()},
    )


def _top_yaml_scalars(yaml_content: str) -> list[str]:
    return [
        ln.strip()
        for ln in (yaml_content or "").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#") and not ln.startswith(" ") and ln.strip() not in ("models:", "profiles:")
    ]


def _is_rollback_target_equivalent(cur_txt: str, rb_txt: str, active_pid: str, active_mid: str) -> bool:
    cur_m, cur_p = _parse_yaml_sections(cur_txt)
    rb_m, rb_p = _parse_yaml_sections(rb_txt)
    if _top_yaml_scalars(cur_txt) != _top_yaml_scalars(rb_txt) or active_mid not in cur_m or cur_m.get(active_mid) != rb_m.get(active_mid):
        return False
    if rb_p:
        return active_pid in cur_p and cur_p.get(active_pid) == rb_p.get(active_pid)
    return (not cur_p) and _extract_pinned_default_model(cur_txt, active_pid) == _extract_pinned_default_model(rb_txt, active_pid)


def _extract_pinned_default_model(yaml_content: str, profile_id: str) -> str:
    _, profs = _parse_yaml_sections(yaml_content)
    block = profs.get(profile_id) or ""
    for ln in block.splitlines():
        s = ln.strip()
        if s.startswith('"default":') or s.startswith("default:"):
            rhs = s.split(":", 1)[1].strip()
            return str(json.loads(rhs)) if rhs.startswith('"') else rhs
    return _parse_kestrel_pins_comment(yaml_content).get(profile_id, "")


def _resolve_rollback_yaml_source(config_path: str, cur_txt: str | None, active_profile_id: str, yaml_text: str) -> str:
    backup_path = f"{config_path}.prev"
    if os.path.isfile(backup_path):
        prev_txt = pathlib.Path(backup_path).read_text(encoding="utf-8")
        if _config_defines_profile(prev_txt, active_profile_id):
            return prev_txt
    if yaml_text and _config_defines_profile(yaml_text, active_profile_id):
        return yaml_text
    if cur_txt and _config_defines_profile(cur_txt, active_profile_id):
        return cur_txt
    raise RuntimeError(f"rollback profile {active_profile_id!r} missing in config.yaml.prev and host config")


def _plan_swap_config_sync(
    config_path: str,
    yaml_text: str,
    active_profile_id: str,
    active_model_id: str,
    restore_prev_backup: bool,
) -> tuple[str, str | None, bool, str]:
    cur_txt = pathlib.Path(config_path).read_text(encoding="utf-8") if os.path.isfile(config_path) else None
    if not restore_prev_backup:
        return yaml_text, cur_txt, (cur_txt != yaml_text), active_model_id

    rb_target = _resolve_rollback_yaml_source(config_path, cur_txt, active_profile_id, yaml_text)
    eff_mid = _extract_pinned_default_model(rb_target, active_profile_id) or active_model_id
    keep_cur = cur_txt is not None and _is_rollback_target_equivalent(cur_txt, rb_target, active_profile_id, eff_mid)
    desired = cur_txt if (keep_cur and cur_txt is not None) else rb_target
    eff_mid = _extract_pinned_default_model(desired, active_profile_id) or eff_mid
    return desired, cur_txt, (cur_txt != desired), eff_mid


def _commit_swap_config_write(config_path: str, desired: str, cur_txt: str | None, restore_prev_backup: bool) -> None:
    if not restore_prev_backup and cur_txt is not None:
        _atomic_write_text(f"{config_path}.prev", cur_txt)
    _atomic_write_text(config_path, desired)


def _extract_profile_ids(src: object) -> set[str]:
    if isinstance(src, dict):
        return {str(k) for k in src.keys()}
    if isinstance(src, list):
        named = {str(x["name"]) for x in src if isinstance(x, dict) and x.get("name")}
        plain = {str(x) for x in src if isinstance(x, str) and x}
        return named | plain
    return set()


def _parse_api_profiles_state(body: str) -> tuple[bool, set[str], str, bool]:
    try:
        parsed = json.loads(body)
    except Exception:
        return False, set(), "", False
    if isinstance(parsed, dict):
        has_act = "active" in parsed
        raw_act = parsed.get("active")
        act = raw_act.strip() if isinstance(raw_act, str) else (str(raw_act) if raw_act else "")
        src = parsed.get("profiles", parsed if not has_act else {})
        return True, _extract_profile_ids(src), act, has_act
    if isinstance(parsed, list):
        return True, _extract_profile_ids(parsed), "", False
    return False, set(), "", False


def _arm_reload_barrier(root_url: str) -> bool:
    """Ensure active profile is non-empty before writing config.yaml so reload-to-null is observable."""
    try:
        st, body = _http_call(f"{root_url}/api/profiles", method="GET", timeout=2.0)
    except Exception:
        return False
    if st != 200:
        return False
    ok, old_pids, cur_act, has_act = _parse_api_profiles_state(body)
    if not ok:
        return False
    if cur_act:
        return True
    if not has_act or not old_pids:
        return False
    p0 = sorted(old_pids)[0]
    try:
        st_put, _ = _http_call(f"{root_url}/api/profiles/active", method="PUT", json_body={"name": p0}, timeout=5.0)
        if st_put not in (200, 204):
            return False
        st2, body2 = _http_call(f"{root_url}/api/profiles", method="GET", timeout=2.0)
        ok2, _, cur_act2, _ = _parse_api_profiles_state(body2) if st2 == 200 else (False, set(), "", False)
        return bool(ok2 and cur_act2)
    except Exception:
        return False


def _is_reload_barrier_satisfied(body: str, expected_pids: set[str], armed_active: bool) -> bool:
    ok, got_pids, cur_act, _ = _parse_api_profiles_state(body)
    return bool(ok and got_pids == expected_pids and (not armed_active or not cur_act))


def _wait_config_reload_barrier(
    root_url: str,
    desired_yaml: str,
    active_profile_id: str,
    armed_active: bool,
    timeout: float,
) -> None:
    expected_pids = set(_parse_yaml_sections(desired_yaml)[1].keys()) or {active_profile_id}
    deadline = time.monotonic() + min(10.0, max(0.5, timeout))
    while time.monotonic() < deadline:
        try:
            st, body = _http_call(f"{root_url}/api/profiles", method="GET", timeout=2.0)
            if st == 404 or (st == 200 and _is_reload_barrier_satisfied(body, expected_pids, armed_active)):
                return
        except Exception:
            pass
        time.sleep(0.08)
    raise RuntimeError("timed out waiting for llama-swap config reload")


def _are_swap_profiles_cleared(root_url: str) -> bool:
    st, body = _http_call(f"{root_url}/api/profiles", method="GET", timeout=2.0)
    if st == 404:
        return True
    if st != 200:
        return False
    ok, got_pids, _, _ = _parse_api_profiles_state(body)
    return bool(ok and not got_pids)


def _is_single_model_reload_ready(root_url: str, eff_model_id: str, had_prev_profiles: bool) -> bool:
    if had_prev_profiles:
        return _are_swap_profiles_cleared(root_url)
    st_m, body_m = _http_call(f"{root_url}/v1/models", method="GET", timeout=2.0)
    if st_m != 200:
        return True
    try:
        m_obj = json.loads(body_m)
    except Exception:
        return True
    if not isinstance(m_obj, dict) or not isinstance(m_obj.get("data"), list):
        return True
    mids = {str(x.get("id") or "") for x in m_obj["data"] if isinstance(x, dict)}
    return (not eff_model_id) or (eff_model_id in mids)


def _wait_single_model_reload(root_url: str, eff_model_id: str, had_prev_profiles: bool, timeout: float) -> None:
    deadline = time.monotonic() + min(10.0, max(0.5, timeout))
    while time.monotonic() < deadline:
        try:
            if _is_single_model_reload_ready(root_url, eff_model_id, had_prev_profiles):
                return
        except Exception:
            return
        time.sleep(0.08)


def switch_local_llama_swap(
    base_url: str,
    config_path: str,
    yaml_text: str,
    active_profile_id: str,
    active_model_id: str,
    timeout: float = 180.0,
    restore_prev_backup: bool = False,
    profiles_map: dict[str, dict] | None = None,
) -> None:
    """Sync runner assets + config.yaml with reload barrier, activate profile when configured, and verify /health."""
    if profiles_map is not None:
        materialize_swap_runner_assets(
            os.path.dirname(os.path.abspath(config_path)),
            profiles_map,
            restore_prev_backup=restore_prev_backup,
            active_profile_id=active_profile_id,
        )
    root = base_url.rstrip("/")
    desired, cur_txt, cfg_changed, eff_model_id = _plan_swap_config_sync(
        config_path, yaml_text, active_profile_id, active_model_id, restore_prev_backup
    )
    has_yaml_profiles = bool(_parse_yaml_sections(desired)[1])
    had_prev_profiles = bool(_parse_yaml_sections(cur_txt or "")[1])
    if cfg_changed:
        armed_active = _arm_reload_barrier(root) if has_yaml_profiles else False
        _commit_swap_config_write(config_path, desired, cur_txt, restore_prev_backup)
        if has_yaml_profiles:
            _wait_config_reload_barrier(root, desired, active_profile_id, armed_active, timeout)
        else:
            _wait_single_model_reload(root, eff_model_id, had_prev_profiles, timeout)

    if has_yaml_profiles:
        st_prof, body_prof = _http_call(
            f"{root}/api/profiles/active",
            method="PUT",
            json_body={"name": active_profile_id},
            timeout=min(15.0, timeout),
        )
        if st_prof not in (200, 204):
            raise RuntimeError(f"PUT /api/profiles/active failed (HTTP {st_prof}): {redact_secrets(body_prof)[:200]}")

    enc_model = urllib.parse.quote(eff_model_id, safe="")
    st_up, body_up = _http_call(f"{root}/upstream/{enc_model}/health", method="GET", timeout=timeout)
    if st_up != 200:
        raise RuntimeError(f"GET /upstream/{eff_model_id}/health failed (HTTP {st_up}): {redact_secrets(body_up)[:200]}")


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
        if top_def and top_def in accts:
            return top_def
        return str(next(iter(accts))).strip()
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


def _load_env_json_dict(env_key: str) -> dict | None:
    raw = os.environ.get(env_key, "").strip()
    if not raw:
        return None
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else None


def _extract_all_profiles(raw: dict) -> dict[str, dict]:
    raw_p = raw.get("profiles")
    if not isinstance(raw_p, dict):
        return {}
    return {str(k): dict(v) for k, v in raw_p.items() if isinstance(v, dict)}


def _infer_target_spec_id(raw: dict, spec_label: str) -> str:
    env_sid = os.environ.get("KESTREL_SPEC_ID", "").strip().lower()
    if env_sid:
        return env_sid
    q = str(spec_label or "").strip().lower()
    if not q:
        return ""
    cat = raw.get("hardware_catalog")
    if isinstance(cat, dict):
        if q in cat:
            return q
        for sid, scfg in cat.items():
            if isinstance(scfg, dict) and str(scfg.get("short_label") or "").strip().lower() == q:
                return str(sid).strip().lower()
    return q


def _profile_matches_spec(prof: dict, spec_id: str) -> bool:
    if not spec_id:
        return True
    raw_cs = prof.get("compatible_specs")
    if isinstance(raw_cs, (list, tuple, set)):
        comp = [str(x).strip().lower() for x in raw_cs if str(x).strip()]
    elif isinstance(raw_cs, str) and raw_cs.strip():
        comp = [x.strip().lower() for x in raw_cs.split(",") if x.strip()]
    else:
        comp = []
    return (not comp) or (spec_id in comp)


def _resolve_active_and_compat_profiles(profile_arg: str, spec_label: str = "") -> tuple[str, dict, dict[str, dict]]:
    raw = _load_profiles_file()
    all_profs = _extract_all_profiles(raw)
    pid = str(profile_arg or os.environ.get("KESTREL_PROFILE_ID") or raw.get("default") or "").strip()
    env_active = _load_env_json_dict("KESTREL_PROFILE_JSON")
    active_prof = env_active if env_active is not None else dict(all_profs.get(pid, {}))
    env_compat = _load_env_json_dict("KESTREL_COMPATIBLE_PROFILES_JSON")
    if env_compat is not None:
        compat_map = dict(env_compat)
    else:
        target_sid = _infer_target_spec_id(raw, spec_label)
        compat_map = {k: v for k, v in all_profs.items() if _profile_matches_spec(v, target_sid)}
    if not pid:
        pid = str(active_prof.get("id", ""))
    if pid and active_prof:
        compat_map[pid] = active_prof
    return pid, active_prof, compat_map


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


def _mcp_exec_checked(mcp: object, session: str, code: str) -> str:
    res = mcp.call_reattaching(  # type: ignore[attr-defined]
        "execute_code",
        {"session": session, "code": code, "executionId": str(uuid.uuid4())},
    )
    if res.get("executionError"):
        raise RuntimeError(f"Colab executionError: {redact_secrets(res['executionError'])}")
    return str(res.get("stdout") or "")


def _resolve_llama_swap_download_url() -> str:
    explicit = os.environ.get("LLAMA_SWAP_URL", "").strip()
    if explicit:
        return explicit
    ver = (os.environ.get("LLAMA_SWAP_VERSION") or DEFAULT_LLAMA_SWAP_VERSION).strip() or DEFAULT_LLAMA_SWAP_VERSION
    num = ver.lstrip("vV") or "280"
    if ver == DEFAULT_LLAMA_SWAP_VERSION:
        return DEFAULT_LLAMA_SWAP_URL
    return f"https://github.com/mostlygeek/llama-swap/releases/download/v{num}/llama-swap_{num}_linux_amd64.tar.gz"


def _extract_swap_env_map(raw_env: object) -> dict[str, str]:
    if isinstance(raw_env, dict):
        return {str(k).strip(): str(v) for k, v in raw_env.items() if str(k).strip() and v is not None}
    if not isinstance(raw_env, list):
        return {}
    out: dict[str, str] = {}
    for item in raw_env:
        s = str(item or "").strip()
        if "=" in s:
            k, v = s.split("=", 1)
            if k.strip():
                out[k.strip()] = v
    return out


def _normalize_prepull_steps(
    prepull_steps: list[tuple[str, str]] | None, eff_mid: str, prepull_cmd: str
) -> list[list[str]]:
    if prepull_steps:
        return [[m, c] for m, c in prepull_steps if c]
    return [[eff_mid, prepull_cmd]] if prepull_cmd else []


def _resolve_prepull_hf_token(env_clean: dict[str, str]) -> str:
    tok = env_clean.get("HF_TOKEN")
    if not tok:
        tok = os.environ.get("HF_TOKEN")
    return str(tok or "").strip()


def _build_remote_prepull_start_code(
    slot: str,
    weights: list[dict],
    prepull_cmd: str,
    min_free_gb: float,
    run_id: str = "",
    work_dir: str = REMOTE_SWAP_ROOT,
    mounts_override: str | None = None,
    model_id: str = "",
    swap_root: str = "",
    prepull_steps: list[tuple[str, str]] | None = None,
    env_map: dict[str, str] | None = None,
) -> str:
    safe_slot = sanitize_colab_session_id(slot if slot else "slot")
    raw_rid = run_id if run_id else uuid.uuid4().hex[:12]
    rid = re.sub(r"[^a-z0-9]+", "", str(raw_rid).lower())[:16] or "run0"
    remote_work_dir = str(swap_root or work_dir).strip() or REMOTE_SWAP_ROOT
    eff_mid = str(model_id).strip() if model_id else ""
    clean_steps = _normalize_prepull_steps(prepull_steps, eff_mid, prepull_cmd)
    plan_sha = hashlib.sha256(
        json.dumps({"weights": weights, "steps": clean_steps}, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:24]
    env_clean = dict(env_map) if env_map else {}
    hf_tok = _resolve_prepull_hf_token(env_clean)
    payload = {
        "slot": safe_slot,
        "model_id": eff_mid,
        "work_dir": remote_work_dir,
        "swap_root": remote_work_dir,
        "run_id": rid,
        "plan_sha256": plan_sha,
        "status_file": os.path.join(remote_work_dir, f"kestrel_prepull_{safe_slot}_{rid}.json"),
        "pid_file": os.path.join(remote_work_dir, f"kestrel_prepull_{safe_slot}.pid"),
        "meta_file": os.path.join(remote_work_dir, f"kestrel_prepull_{safe_slot}.meta.json"),
        "weights": weights,
        "prepull_cmd": prepull_cmd,
        "prepull_steps": clean_steps,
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


def _poll_remote_prepull_done(
    mcp: object, session: str, st_file: str, timeout_sec: float, pid_file: str = ""
) -> None:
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


def _collect_extracted_prepull_items(extracted: list[dict]) -> tuple[list[dict], list[str], list[tuple[str, str]], int]:
    weights: list[dict] = []
    seen_w: set[tuple[str, str, str]] = set()
    cmds: list[str] = []
    steps: list[tuple[str, str]] = []
    max_free_b = 0
    for item in extracted:
        max_free_b = max(max_free_b, int(item.get("min_free_bytes") or 0))
        for w in item.get("weights") or []:
            sig = (str(w.get("path") or ""), str(w.get("url") or ""), str(w.get("sha256") or ""))
            if sig not in seen_w:
                seen_w.add(sig)
                weights.append(w)
        cmd = str(item.get("prepull_cmd") or "").strip()
        if cmd:
            steps.append((str(item["model_id"]), cmd))
            if cmd not in cmds:
                cmds.append(cmd)
    return weights, cmds, steps, max_free_b


def _fallback_single_prepull_plan(
    active_prof: dict, sw: dict, active_mid: str, timeout_sec: float
) -> tuple[list[dict], str, float, float, str, list[tuple[str, str]]]:
    weights = _normalize_weights_list(sw.get("weights"))
    prepull_cmd = str(sw.get("prepull_cmd", "")).strip()
    min_free_gb = float(sw.get("min_free_gb") or 0.0)
    raw_mid = sw.get("model_id") or active_prof.get("id", "")
    eff_mid = active_mid if active_mid else str(raw_mid).strip()
    steps = [(eff_mid, prepull_cmd)] if prepull_cmd else []
    return weights, prepull_cmd, min_free_gb, timeout_sec, eff_mid, steps


def _extract_prepull_plan(
    active_prof: dict, active_mid: str
) -> tuple[list[dict], str, float, float, str, list[tuple[str, str]]]:
    raw_sw = active_prof.get("llama_swap")
    sw = raw_sw if isinstance(raw_sw, dict) else {}
    timeout_sec = float(sw.get("prepull_timeout_sec") or 1800.0)
    pid_hint = str(active_prof.get("id") or active_mid).strip() or "profile"
    extracted = extract_profile_swap_models(pid_hint, active_prof)
    if not extracted:
        return _fallback_single_prepull_plan(active_prof, sw, active_mid, timeout_sec)

    weights, cmds, steps, max_free_b = _collect_extracted_prepull_items(extracted)
    known_mids = [str(m["model_id"]) for m in extracted]
    eff_mid = active_mid if active_mid in known_mids else known_mids[0]
    min_free_gb = max(float(sw.get("min_free_gb") or 0.0), max_free_b / float(1024**3))
    return weights, " && ".join(cmds), min_free_gb, timeout_sec, eff_mid, steps


def _extract_prepull_spec(active_prof: dict, active_mid: str) -> tuple[list[dict], str, float, float, str]:
    weights, prepull_cmd, min_free_gb, timeout_sec, eff_mid, _ = _extract_prepull_plan(active_prof, active_mid)
    return weights, prepull_cmd, min_free_gb, timeout_sec, eff_mid


def run_remote_prepull(
    mcp: object,
    session: str,
    slot: str,
    active_prof: dict,
    active_mid: str = "",
    work_dir: str = REMOTE_SWAP_ROOT,
) -> None:
    weights, prepull_cmd, min_free_gb, timeout_sec, eff_mid, steps = _extract_prepull_plan(active_prof, active_mid)
    raw_sw = active_prof.get("llama_swap")
    env_map = _extract_swap_env_map(raw_sw.get("env") if isinstance(raw_sw, dict) else None)
    safe_slot = sanitize_colab_session_id(slot or "slot")
    eff_work_dir = str(work_dir or REMOTE_SWAP_ROOT).strip() or REMOTE_SWAP_ROOT
    pid_file = os.path.join(eff_work_dir, f"kestrel_prepull_{safe_slot}.pid")
    start_code = _build_remote_prepull_start_code(
        slot,
        weights,
        prepull_cmd,
        min_free_gb,
        work_dir=eff_work_dir,
        model_id=eff_mid,
        prepull_steps=steps,
        env_map=env_map,
    )
    out = _mcp_exec_checked(mcp, session, start_code)
    st_file = _extract_prepull_status_path(out)
    if not st_file:
        raise RuntimeError(f"prepull init did not report status file: {redact_secrets(out)[:200]!r}")
    _poll_remote_prepull_done(mcp, session, st_file, timeout_sec, pid_file=pid_file)


def _build_remote_cutover_code(
    yaml_text: str,
    active_pid: str,
    active_mid: str,
    restore_prev: bool,
    tunnel_cmd: str,
    root_dir: str = REMOTE_SWAP_ROOT,
    listen_addr: str = REMOTE_SWAP_ADDR,
    download_url: str = "",
    specs_manifest: dict[str, dict] | None = None,
    force: bool = False,
    legacy_direct_dir: str = "/content/kestrel-direct",
) -> str:
    specs_json = (
        json.dumps(specs_manifest, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
        if specs_manifest
        else ""
    )
    params_json = json.dumps(
        {
            "root_dir": root_dir,
            "legacy_direct_dir": str(legacy_direct_dir or "/content/kestrel-direct").strip() or "/content/kestrel-direct",
            "listen": listen_addr,
            "yaml": yaml_text,
            "profile": active_pid,
            "model": active_mid,
            "restore": bool(restore_prev),
            "force": bool(force),
            "tunnel_cmd": tunnel_cmd,
            "download_url": download_url or _resolve_llama_swap_download_url(),
            "specs_json": specs_json,
            "llama_swap_sha256": os.environ.get("LLAMA_SWAP_SHA256", "").strip(),
        },
        ensure_ascii=False,
    )
    return (
        f"P_JSON = {params_json!r}\n"
        f"RUNNER_CODE = {_KESTREL_MODEL_RUNNER_SCRIPT!r}\n"
        f"TUNNEL_SUP_CODE = {_TUNNEL_SUPERVISOR_CODE!r}\n"
        + _REMOTE_CUTOVER_BODY
    )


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


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llama_swap_hook.py",
        description="Zero-error queued model switching hook for Kestrel using llama-swap over Colab MCP.",
    )
    parser.add_argument("runtime", help="Target Colab runtime resource name (e.g. runtimes/abc123).")
    parser.add_argument("--force", action="store_true", help="Force hot-reload on an active runtime.")
    parser.add_argument("--account", default="", help="Account ID from profiles.json['accounts'].")
    parser.add_argument("--slot", default="", help="Slot identifier (e.g. pro-slot-01).")
    parser.add_argument("--spec-label", default="", help="Short hardware spec label (e.g. L4, G4, A100).")
    parser.add_argument("--local-port", type=int, default=18090, help="Allocated local tunnel port (0 or 1024..65535).")
    parser.add_argument("--log-file", default="", help="Optional slot log file path.")
    parser.add_argument("--profile", default="", help="Active workload profile ID.")
    parser.add_argument("--phase", choices=VALID_PHASES, default=None, help="Deployment phase.")
    return parser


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


def _resolve_phase_and_tunnel(ns: argparse.Namespace, active_prof: dict) -> tuple[str, str]:
    raw_ph = str(ns.phase or os.environ.get("KESTREL_DEPLOY_PHASE") or "full").strip().lower()
    phase = raw_ph if raw_ph in VALID_PHASES else "full"
    raw_sw = active_prof.get("llama_swap")
    sw = raw_sw if isinstance(raw_sw, dict) else {}
    tunnel_cmd = str(sw.get("tunnel_cmd") or os.environ.get("KESTREL_TUNNEL_CMD") or "").strip()
    rendered_tunnel = tunnel_cmd.replace("{LOCAL_PORT}", str(ns.local_port)) if int(ns.local_port) > 0 else ""
    return phase, rendered_tunnel


def _prepare_swap_yaml_and_manifest(
    active_pid: str, compat_map: dict[str, dict], phase: str
) -> tuple[str, str, dict[str, dict]]:
    specs_manifest = build_model_specs_manifest(compat_map, active_profile_id=active_pid)
    try:
        yaml_text, active_mid = generate_llama_swap_config(active_pid, compat_map)
        return yaml_text, active_mid, specs_manifest
    except ValueError:
        if phase != "rollback":
            raise
        return "", "", specs_manifest


def _resolve_legacy_direct_dir(active_prof: dict) -> str:
    raw_sw = active_prof.get("llama_swap")
    sw_d = raw_sw if isinstance(raw_sw, dict) else {}
    val = sw_d.get("legacy_direct_dir") or active_prof.get("legacy_direct_dir")
    return str(val or "/content/kestrel-direct").strip() or "/content/kestrel-direct"


def _resolve_hook_session_id(slot: str) -> str:
    env_sid = os.environ.get("KESTREL_MCP_SESSION_ID")
    if env_sid:
        return env_sid
    return f"swap-{slot}" if slot else "kestrel-hook"


def main(argv: list[str] | None = None) -> int:
    ns = build_cli_parser().parse_args(argv)
    active_pid, active_prof, compat_map = _resolve_active_and_compat_profiles(ns.profile, ns.spec_label)
    val_err = _validate_cli_inputs(ns, active_pid)
    if val_err:
        print(f"ERROR: {val_err}", file=sys.stderr)
        return 2

    eff_acct = str(ns.account or "").strip() or _resolve_default_account()
    phase, tunnel_cmd = _resolve_phase_and_tunnel(ns, active_prof)
    yaml_text, active_mid, specs_manifest = _prepare_swap_yaml_and_manifest(active_pid, compat_map, phase)

    token_file, quota_project, tier = resolve_account_credentials(eff_acct)
    mcp = _load_colab_mcp_client(token_file, quota_project)
    session = ""
    try:
        session = ensure_hook_session(mcp, str(ns.runtime).strip(), session_id=_resolve_hook_session_id(ns.slot))

        _emit_log(
            f"STAGE=starting phase={phase} profile={active_pid} model={active_mid or '-'} account={eff_acct}/{tier} slot={ns.slot or '-'} port={ns.local_port}",
            ns.log_file,
        )
        if phase in ("full", "prepull"):
            _emit_log(f"STAGE=download_model profile={active_pid} model={active_mid}", ns.log_file)
            run_remote_prepull(mcp, session, ns.slot, active_prof, active_mid=active_mid)
            if phase == "prepull":
                _emit_log(f"STAGE=prepull_ok profile={active_pid} model={active_mid}", ns.log_file)
                return 0

        _emit_log(f"STAGE=start_llama_server phase={phase} profile={active_pid} model={active_mid or '-'}", ns.log_file)
        cut_code = _build_remote_cutover_code(
            yaml_text,
            active_pid,
            active_mid,
            phase == "rollback",
            tunnel_cmd,
            specs_manifest=specs_manifest,
            force=bool(ns.force),
            legacy_direct_dir=_resolve_legacy_direct_dir(active_prof),
        )
        out = _mcp_exec_checked(mcp, session, cut_code)
        _emit_log(f"STAGE=ready {out.strip()}", ns.log_file)
        return 0
    finally:
        _safe_cleanup_hook_mcp(mcp, session, phase)


if __name__ == "__main__":
    raise SystemExit(main())
