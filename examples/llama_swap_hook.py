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
               with `weights` or `prepull_cmd` (enabling `<2ms` warm `execvp` handoff or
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
KA_DIR = (os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or _REPO_ROOT).strip()
PROFILES_PATH = os.path.join(KA_DIR, "profiles.json")
SAFE_ID_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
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

import argparse
import fcntl
import hashlib
import http.server
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

_OCT_RE = re.compile(r"\\([0-7]{3})")
_MASK_PATS = (
    (re.compile(r"\bhf_[A-Za-z0-9]{8,}\b"), "hf_***REDACTED***"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1***REDACTED***"),
    (re.compile(r"(https?://)([^/@\s]+:[^/@\s]+)@"), r"\1***:***@"),
    (re.compile(r"(?i)([?&](?:token|access_token|api_key|key|sig|signature|auth)=)[^&\s'\"]+"), r"\1***REDACTED***"),
)
_SHELL_META = set("|&;<>()$`\n*?[{~")
_COMPOUND_META = set("|&;\n()`")
_SHELL_KW = {"if", "for", "while", "until", "case", "{", "!", "exec"}


def _redact(msg: object) -> str:
    s = str(msg or "")
    for pat, rep in _MASK_PATS:
        s = pat.sub(rep, s)
    return s


def _safe_slug(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw or "").strip()).strip("_")[:48] or "model"


def _awrite_text(dst: str, content: str, mode: int = 0o600) -> None:
    parent = os.path.dirname(os.path.abspath(dst))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".krunner.", dir=parent)
    os.fchmod(fd, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        wf.write(content)
    os.replace(tmp, dst)


def _prepull_stamp_path(work_dir: str, model_id: str, prepull_cmd: str) -> str:
    digest = hashlib.sha256(f"{model_id}\0{prepull_cmd}".encode("utf-8")).hexdigest()[:16]
    return os.path.join(work_dir, "stamps", f"prepull_{_safe_slug(model_id)}_{digest}.done")


def _stamp_matches_stat(stamp_p: str, st_size: int, st_mtime_ns: int, want_h: str) -> bool:
    if not os.path.isfile(stamp_p):
        return False
    try:
        meta = json.loads(pathlib.Path(stamp_p).read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(meta, dict):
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
    if _stamp_matches_stat(f"{p}.sha256", st.st_size, st.st_mtime_ns, want_h):
        return True
    return (not want_h) and st.st_size > 0


def _are_artifacts_ready(work_dir: str, model_id: str, weights: list[dict], prepull_cmd: str) -> bool:
    if not all(_is_weight_ready(w) for w in weights):
        return False
    if prepull_cmd and not os.path.isfile(_prepull_stamp_path(work_dir, model_id, prepull_cmd)):
        return False
    return True


def _mount_candidates(raw_mp_token: str) -> list[str]:
    raw_mp = os.path.normpath(_OCT_RE.sub(lambda m: chr(int(m.group(1), 8)), raw_mp_token))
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


def _hash_existing_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as rf:
        while True:
            chunk = rf.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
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


def _update_dl_progress(
    prog: dict, prog_lock: threading.Lock, label: str, downloaded: int, total_len: int, span_start: float, base_span: float
) -> None:
    with prog_lock:
        if total_len > 0:
            cand = round(span_start + base_span * min(1.0, downloaded / float(total_len)), 4)
            prog["progress"] = max(float(prog["progress"]), min(0.95, cand))
        prog["message"] = f"downloading {label} ({downloaded // (1024 * 1024)} MiB)"


def _download_url_to_part(
    url: str, part_p: str, label: str, span_start: float, base_span: float, prog: dict, prog_lock: threading.Lock
) -> str:
    h = hashlib.sha256()
    downloaded = 0
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=60) as resp:
            total_len = int(resp.headers.get("Content-Length") or 0)
            fd = os.open(part_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as wf:
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    wf.write(chunk)
                    h.update(chunk)
                    downloaded += len(chunk)
                    _update_dl_progress(prog, prog_lock, label, downloaded, total_len, span_start, base_span)
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        raise RuntimeError(f"download HTTP {code} for {label}") from None
    return h.hexdigest()


def _stream_download_weight(
    w: dict, idx: int, total_w: int, mounts_txt: str, min_free_bytes: int, prog: dict, prog_lock: threading.Lock
) -> None:
    p = os.path.abspath(str(w["path"]))
    u = str(w.get("url") or "").strip()
    want_h = str(w.get("sha256") or "").strip().lower()
    _check_storage_target(p, mounts_txt, min_free_bytes)
    if _try_reuse_cached_weight(p, w, want_h):
        return
    if not u:
        raise RuntimeError(f"missing weight file and no download url configured: {p}")

    os.makedirs(os.path.dirname(p), exist_ok=True)
    _check_storage_target(p, mounts_txt, min_free_bytes)
    part_p = f"{p}.{os.getpid()}.part"
    base_span = 0.90 / max(1, total_w)
    try:
        got_h = _download_url_to_part(u, part_p, os.path.basename(p), 0.03 + idx * base_span, base_span, prog, prog_lock)
        if want_h and got_h != want_h:
            raise RuntimeError(f"sha256 mismatch for {p}")
        os.replace(part_p, p)
        _write_sha256_stamp(p, got_h)
    except Exception:
        if os.path.exists(part_p):
            try:
                os.unlink(part_p)
            except OSError:
                pass
        raise


class _ReuseHTTPServer(socketserver.TCPServer):
    allow_reuse_address = True


def _start_progress_server(port: int, prog: dict, prog_lock: threading.Lock):
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.close_connection = True
            with prog_lock:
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
        while not stop_evt.wait(0.25):
            with prog_lock:
                cur = float(prog["progress"])
                if cur < 0.99:
                    prog["progress"] = round(min(0.99, cur + 0.002), 4)

    srv_t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    tick_t = threading.Thread(target=_tick, daemon=True)
    srv_t.start()
    tick_t.start()
    return httpd, stop_evt, srv_t


def _run_supervised_shell(cmd_s: str) -> None:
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


def _read_mounts_text() -> str:
    override = os.environ.get("KESTREL_MOUNTS_OVERRIDE")
    if override is not None:
        return override
    return pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else ""


def _pull_missing_under_lock(
    work_dir: str,
    model_id: str,
    weights: list[dict],
    prepull_cmd: str,
    min_free_bytes: int,
    prog: dict,
    prog_lock: threading.Lock,
) -> None:
    if _are_artifacts_ready(work_dir, model_id, weights, prepull_cmd):
        return
    mounts_txt = _read_mounts_text()
    for idx, w in enumerate(weights):
        _stream_download_weight(w, idx, len(weights), mounts_txt, min_free_bytes, prog, prog_lock)
    if not prepull_cmd:
        return
    stamp_p = _prepull_stamp_path(work_dir, model_id, prepull_cmd)
    if os.path.isfile(stamp_p):
        return
    with prog_lock:
        prog["progress"] = max(float(prog["progress"]), 0.96)
        prog["message"] = f"running prepull_cmd for {model_id}"
    subprocess.run(prepull_cmd, shell=True, check=True, stdin=subprocess.DEVNULL)
    _awrite_text(stamp_p, "ok\n")


def _acquire_and_pull_artifacts(
    work_dir: str,
    model_id: str,
    weights: list[dict],
    prepull_cmd: str,
    min_free_bytes: int,
    prog: dict,
    prog_lock: threading.Lock,
) -> None:
    locks_dir = os.path.join(work_dir, "locks")
    os.makedirs(locks_dir, exist_ok=True)
    lock_p = os.path.join(locks_dir, f"{_safe_slug(model_id)}.lock")
    with open(lock_p, "a+", encoding="utf-8") as lf:
        try:
            os.chmod(lock_p, 0o600)
        except OSError:
            pass
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            _pull_missing_under_lock(work_dir, model_id, weights, prepull_cmd, min_free_bytes, prog, prog_lock)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kestrel_model_runner.py")
    ap.add_argument("--spec-file", required=True)
    ap.add_argument("--model-id", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--spec-rev", default="")
    ns = ap.parse_args(argv)

    work_dir = os.path.dirname(os.path.abspath(ns.spec_file))
    manifest = json.loads(pathlib.Path(ns.spec_file).read_text(encoding="utf-8"))
    spec = manifest.get(ns.model_id) if isinstance(manifest, dict) else None
    if not isinstance(spec, dict):
        print(f"ERROR: model {ns.model_id!r} missing in {ns.spec_file}", file=sys.stderr)
        return 2

    rendered_cmd = str(spec.get("raw_cmd") or "").strip().replace("${PORT}", str(ns.port))
    weights = [w for w in (spec.get("weights") or []) if isinstance(w, dict) and w.get("path")]
    prepull_cmd = str(spec.get("prepull_cmd") or "").strip()
    min_free_bytes = int(spec.get("min_free_bytes") or 0)

    if _are_artifacts_ready(work_dir, ns.model_id, weights, prepull_cmd):
        _exec_rendered_cmd(rendered_cmd)

    prog_lock = threading.Lock()
    prog: dict[str, object] = {"progress": 0.01, "message": f"preparing {ns.model_id}"}
    httpd, stop_evt, srv_t = _start_progress_server(int(ns.port), prog, prog_lock)
    try:
        _acquire_and_pull_artifacts(work_dir, ns.model_id, weights, prepull_cmd, min_free_bytes, prog, prog_lock)
    except Exception as exc:
        print(f"ERROR: {_redact(exc)}", file=sys.stderr, flush=True)
        return 1
    finally:
        stop_evt.set()
        httpd.shutdown()
        srv_t.join(timeout=2.0)
        httpd.server_close()

    _exec_rendered_cmd(rendered_cmd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''

_REMOTE_PREPULL_WORKER_BODY = r"""# KESTREL_PREPULL_WORKER
import fcntl
import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import urllib.error
import urllib.request

_OCT_RE = re.compile(r"\\([0-7]{3})")
_MASK_PATS = (
    (re.compile(r"\bhf_[A-Za-z0-9]{8,}\b"), "hf_***REDACTED***"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1***REDACTED***"),
    (re.compile(r"(https?://)([^/@\s]+:[^/@\s]+)@"), r"\1***:***@"),
    (re.compile(r"(?i)([?&](?:token|access_token|api_key|key|sig|signature|auth)=)[^&\s'\"]+"), r"\1***REDACTED***"),
)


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


def _check_not_ramfs(target_path, mounts_txt):
    real_dst = os.path.normpath(os.path.realpath(os.path.abspath(target_path)))
    best_mp, best_fs = "", ""
    for ln in (mounts_txt or "").splitlines():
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
        raise RuntimeError(f"refusing {best_fs} destination {target_path} (-> {real_dst} on {best_mp})")


def _hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as rf:
        while True:
            chunk = rf.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _is_stamp_valid(path, want_h):
    if not os.path.isfile(path):
        return False
    st = os.stat(path)
    stamp_p = path + ".sha256"
    if os.path.isfile(stamp_p):
        try:
            meta = json.loads(pathlib.Path(stamp_p).read_text(encoding="utf-8"))
            if (
                isinstance(meta, dict)
                and int(meta.get("size", -1)) == st.st_size
                and int(meta.get("mtime_ns", -1)) == st.st_mtime_ns
                and (not want_h or str(meta.get("sha256") or "").lower() == want_h)
            ):
                return True
        except Exception:
            pass
    if not want_h and st.st_size > 0:
        _awrite_json(stamp_p, {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": ""})
        return True
    if want_h and _hash_file(path) == want_h:
        _awrite_json(stamp_p, {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": want_h})
        return True
    return False


cfg = json.loads(os.environ["KESTREL_PREPULL_CFG"])
swap_root = str(cfg.get("swap_root") or "/content/kestrel-swap")
mid = str(cfg.get("model_id") or cfg.get("slot") or "model")
locks_d = os.path.join(swap_root, "locks")
os.makedirs(locks_d, exist_ok=True)
lock_p = os.path.join(locks_d, f"{_safe_slug(mid)}.lock")
cur_part = ""
try:
    with open(lock_p, "a+", encoding="utf-8") as lf:
        try:
            os.chmod(lock_p, 0o600)
        except OSError:
            pass
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            mounts_now = (
                cfg.get("mounts_override")
                if cfg.get("mounts_override") is not None
                else (pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else "")
            )
            for w in cfg["weights"]:
                p = os.path.abspath(str(w["path"]))
                u = str(w.get("url") or "")
                h = str(w.get("sha256") or "").strip().lower()
                _check_not_ramfs(p, mounts_now)
                if _is_stamp_valid(p, h):
                    continue
                os.makedirs(os.path.dirname(p), exist_ok=True)
                _check_not_ramfs(p, mounts_now)
                cur_part = f"{p}.{cfg['run_id']}.part"
                hasher = hashlib.sha256()
                try:
                    with urllib.request.urlopen(urllib.request.Request(u), timeout=60) as resp:
                        fd = os.open(cur_part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                        with os.fdopen(fd, "wb") as wf:
                            while True:
                                chunk = resp.read(256 * 1024)
                                if not chunk:
                                    break
                                wf.write(chunk)
                                hasher.update(chunk)
                except urllib.error.HTTPError as he:
                    hc = he.code
                    he.close()
                    raise RuntimeError(f"download HTTP {hc} for {os.path.basename(p)}") from None
                got_h = hasher.hexdigest()
                if h and got_h != h:
                    raise RuntimeError("sha256 mismatch: " + p)
                os.replace(cur_part, p)
                cur_part = ""
                st = os.stat(p)
                _awrite_json(p + ".sha256", {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": got_h})
            if cfg["prepull_cmd"]:
                subprocess.run(cfg["prepull_cmd"], shell=True, check=True, stdin=subprocess.DEVNULL)
                if cfg.get("model_id"):
                    dg = hashlib.sha256(f"{cfg['model_id']}\0{cfg['prepull_cmd']}".encode("utf-8")).hexdigest()[:16]
                    _awrite_text(os.path.join(swap_root, "stamps", f"prepull_{_safe_slug(cfg['model_id'])}_{dg}.done"), "ok\n")
            _awrite_json(cfg["status_file"], {"state": "done", "run_id": cfg["run_id"]})
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
except Exception as exc:
    if cur_part:
        try:
            os.unlink(cur_part)
        except OSError:
            pass
    _awrite_json(cfg["status_file"], {"state": "error", "run_id": cfg["run_id"], "error": _redact(exc)})
"""

_REMOTE_PREPULL_INIT_BODY = r"""
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

_OCT_RE = re.compile(r"\\([0-7]{3})")
CFG = json.loads(CFG_JSON)


def _awrite(dst, txt):
    parent = os.path.dirname(os.path.abspath(dst))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".prepull.", dir=parent)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        wf.write(txt)
    os.replace(tmp, dst)


def _is_prepull_worker(pid):
    if pid <= 1 or not os.path.isfile(f"/proc/{pid}/cmdline"):
        return False
    try:
        raw = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
        st = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    if ") Z " in st:
        return False
    return b"KESTREL_PREPULL_WORKER" in raw


def _stop_prev_worker(pid_file):
    if not os.path.isfile(pid_file):
        return
    try:
        old_pid = int(pathlib.Path(pid_file).read_text(encoding="utf-8").strip() or "0")
    except (OSError, ValueError):
        old_pid = 0
    if _is_prepull_worker(old_pid):
        for sig, wait_s in ((signal.SIGTERM, 0.5), (signal.SIGKILL, 0.05)):
            if not _is_prepull_worker(old_pid):
                break
            try:
                os.killpg(old_pid, sig)
            except OSError:
                try:
                    os.kill(old_pid, sig)
                except OSError:
                    pass
            deadline = time.monotonic() + wait_s
            while time.monotonic() < deadline and _is_prepull_worker(old_pid):
                time.sleep(0.05)
    try:
        os.unlink(pid_file)
    except OSError:
        pass


mounts = (
    CFG["mounts_override"]
    if CFG.get("mounts_override") is not None
    else (pathlib.Path("/proc/mounts").read_text(encoding="utf-8") if os.path.isfile("/proc/mounts") else "")
)
for w in CFG["weights"]:
    raw_dst = str(w.get("path") or "").strip()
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
    probe_dir = real_dst if os.path.isdir(real_dst) else (os.path.dirname(real_dst) or "/")
    os.makedirs(probe_dir, exist_ok=True)
    if CFG["min_free_bytes"] > 0 and shutil.disk_usage(probe_dir).free < CFG["min_free_bytes"]:
        raise RuntimeError(f"insufficient free disk space under {probe_dir}")

_stop_prev_worker(CFG["pid_file"])
st_f = CFG["status_file"]
if not CFG["weights"] and not CFG["prepull_cmd"]:
    _awrite(st_f, json.dumps({"state": "done", "run_id": CFG["run_id"]}))
else:
    _awrite(st_f, json.dumps({"state": "running", "run_id": CFG["run_id"]}))
    child_env = dict(os.environ, KESTREL_PREPULL_CFG=CFG_JSON)
    proc = subprocess.Popen(
        [sys.executable, "-c", WORKER_CODE],
        env=child_env,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _awrite(CFG["pid_file"], f"{proc.pid}\n")
print("PREPULL_INIT_OK:" + st_f)
"""

_REMOTE_CUTOVER_BODY = r"""
import json
import os
import pathlib
import shutil
import signal
import subprocess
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


def awrite(dst, txt, mode=0o600):
    parent = os.path.dirname(os.path.abspath(dst))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".cfg.", dir=parent)
    os.fchmod(fd, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        wf.write(txt)
    os.replace(tmp, dst)


def sync_file_if_changed(dst, txt, mode=0o600):
    cur = pathlib.Path(dst).read_text(encoding="utf-8") if os.path.isfile(dst) else None
    if cur != txt:
        awrite(dst, txt, mode=mode)
    elif (os.stat(dst).st_mode & 0o777) != mode:
        os.chmod(dst, mode)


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


def top_yaml_scalars(yaml_txt):
    return [
        ln.strip()
        for ln in (yaml_txt or "").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#") and not ln.startswith(" ") and ln.strip() not in ("models:", "profiles:")
    ]


def is_rollback_equiv(cur_txt, rb_txt, pid, mid):
    c_m, c_p = parse_yaml_sections(cur_txt)
    r_m, r_p = parse_yaml_sections(rb_txt)
    return (
        top_yaml_scalars(cur_txt) == top_yaml_scalars(rb_txt)
        and pid in c_p
        and c_p.get(pid) == r_p.get(pid)
        and mid in c_m
        and c_m.get(mid) == r_m.get(mid)
    )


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


def wait_reload_barrier(root_url, desired_yaml, want_pid, armed_active, timeout_s=10.0):
    exp_pids = set(parse_yaml_sections(desired_yaml)[1].keys()) or {want_pid}
    dl = time.monotonic() + max(0.5, min(10.0, float(timeout_s)))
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


def is_live_tunnel_pid(pid):
    if pid <= 1 or not os.path.isfile(f"/proc/{pid}/cmdline"):
        return False
    try:
        os.kill(pid, 0)
        cmd_b = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
        st = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    if ") Z " in st or not cmd_b:
        return False
    return b"llama-swap" not in cmd_b


def terminate_pid_group(pid):
    for sig, wait_s in ((signal.SIGTERM, 1.0), (signal.SIGKILL, 0.1)):
        if not is_live_tunnel_pid(pid):
            return
        try:
            os.killpg(pid, sig)
        except OSError:
            try:
                os.kill(pid, sig)
            except OSError:
                return
        dl = time.monotonic() + wait_s
        while time.monotonic() < dl and is_live_tunnel_pid(pid):
            time.sleep(0.05)


specs_txt = str(P.get("specs_json") or "")
if specs_txt:
    sync_file_if_changed(os.path.join(bin_d, "kestrel_model_runner.py"), RUNNER_CODE, mode=0o755)
    sync_file_if_changed(os.path.join(root_d, "model_specs.json"), specs_txt, mode=0o600)

swap_bin = os.environ.get("LLAMA_SWAP_BIN") or shutil.which("llama-swap") or os.path.join(bin_d, "llama-swap")
if not os.path.isfile(swap_bin):
    tgz = os.path.join(root_d, "llama-swap.tgz")
    urllib.request.urlretrieve(P["download_url"], tgz)
    tmp_bin = swap_bin + ".part"
    with tarfile.open(tgz, "r:gz") as tf:
        m = next(x for x in tf.getmembers() if os.path.basename(x.name) == "llama-swap")
        extracted = tf.extractfile(m)
        if extracted is None:
            raise RuntimeError("llama-swap binary missing in release tarball")
        with extracted as src:
            pathlib.Path(tmp_bin).write_bytes(src.read())
    os.chmod(tmp_bin, 0o755)
    os.replace(tmp_bin, swap_bin)

base = "http://" + P["listen"]
was_alive = False
try:
    st_run, _ = http_req(base + "/running", timeout=2.0)
    was_alive = st_run == 200
except Exception:
    was_alive = False

prof_hdr = f"  {json.dumps(P['profile'], ensure_ascii=False)}:"
cur_txt = pathlib.Path(cfg_p).read_text(encoding="utf-8") if os.path.isfile(cfg_p) else None
rb_target = P["yaml"]
if P["restore"] and os.path.isfile(bak_p):
    prev_txt = pathlib.Path(bak_p).read_text(encoding="utf-8")
    if any(ln.rstrip() == prof_hdr for ln in prev_txt.splitlines()):
        rb_target = prev_txt

if P["restore"] and cur_txt is not None and is_rollback_equiv(cur_txt, rb_target, P["profile"], P["model"]):
    desired_yaml = cur_txt
else:
    desired_yaml = rb_target if P["restore"] else P["yaml"]

cfg_changed = cur_txt != desired_yaml
armed_active = arm_reload_barrier(base) if (was_alive and cfg_changed) else False
if cfg_changed:
    if not P["restore"] and cur_txt is not None:
        awrite(bak_p, cur_txt)
    awrite(cfg_p, desired_yaml)

if not was_alive:
    with open(os.path.join(root_d, "llama-swap.log"), "a", encoding="utf-8") as log_f:
        subprocess.Popen(
            [swap_bin, "-config", cfg_p, "-listen", P["listen"], "-watch-config"],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=log_f,
            stderr=log_f,
        )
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
    wait_reload_barrier(base, desired_yaml, P["profile"], armed_active, 10.0)

st_act, body_act = http_req(
    base + "/api/profiles/active",
    method="PUT",
    body_obj={"name": P["profile"]},
    timeout=15.0,
)
if st_act not in (200, 204):
    raise RuntimeError(f"PUT /api/profiles/active HTTP {st_act}: {body_act[:200]}")

up_url = base + "/upstream/" + urllib.parse.quote(P["model"], safe="") + "/health"
st_up, body_up = http_req(up_url, method="GET", timeout=240.0)
if st_up != 200:
    raise RuntimeError(f"upstream health HTTP {st_up}: {body_up[:200]}")

t_cmd = str(P.get("tunnel_cmd") or "").strip()
if t_cmd:
    t_pid_p = os.path.join(root_d, "tunnel.pid")
    t_spec_p = os.path.join(root_d, "tunnel.spec")
    try:
        old_tpid = int(pathlib.Path(t_pid_p).read_text(encoding="utf-8").strip()) if os.path.isfile(t_pid_p) else 0
    except (OSError, ValueError):
        old_tpid = 0
    old_spec = pathlib.Path(t_spec_p).read_text(encoding="utf-8").strip() if os.path.isfile(t_spec_p) else ""
    t_alive = is_live_tunnel_pid(old_tpid)
    if not (t_alive and old_spec == t_cmd):
        if t_alive:
            terminate_pid_group(old_tpid)
        tp = subprocess.Popen(
            t_cmd,
            shell=True,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        awrite(t_pid_p, f"{tp.pid}\n")
        awrite(t_spec_p, t_cmd)

print("LLAMA_SWAP_READY:" + P["profile"] + ":" + P["model"])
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


def build_model_specs_manifest(profiles_map: dict[str, dict]) -> dict[str, dict]:
    """Return deterministic {model_id: spec_dict} for all compatible models requiring lazy pull/prepull."""
    manifest: dict[str, dict] = {}
    for pid in sorted(profiles_map):
        prof = profiles_map.get(pid)
        if not isinstance(prof, dict):
            continue
        for item in extract_profile_swap_models(pid, prof):
            if item["needs_runner"] and item["model_id"] not in manifest:
                manifest[item["model_id"]] = _to_runner_manifest_entry(item)
    return manifest


def _effective_model_cmd(m: dict, work_dir: str, python_bin: str) -> str:
    if not m.get("needs_runner"):
        return str(m["raw_cmd"])
    entry = _to_runner_manifest_entry(m)
    rev = hashlib.sha256(json.dumps(entry, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:12]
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


def generate_llama_swap_config(
    active_profile_id: str,
    profiles_map: dict[str, dict],
    start_port: int = 18081,
    health_timeout: int = 300,
    work_dir: str = REMOTE_SWAP_ROOT,
    python_bin: str = "python3",
) -> tuple[str, str]:
    """Build a deterministic static llama-swap v280 YAML routing table and return (yaml_text, active_model_id)."""
    models_by_id: dict[str, dict] = {}
    profile_primary_model: dict[str, str] = {}

    for pid in sorted(profiles_map):
        prof = profiles_map.get(pid)
        if not isinstance(prof, dict):
            continue
        extracted = extract_profile_swap_models(pid, prof)
        if not extracted:
            continue
        profile_primary_model[pid] = extracted[0]["model_id"]
        for item in extracted:
            models_by_id.setdefault(item["model_id"], item)

    if active_profile_id not in profile_primary_model:
        raise ValueError(f"active profile {active_profile_id!r} does not define a valid llama_swap.cmd or llama_swap.models")

    active_model_id = profile_primary_model[active_profile_id]
    lines = [
        f"healthCheckTimeout: {int(health_timeout)}",
        "globalTTL: 0",
        "sendLoadingState: true",
        "includeAliasesInList: true",
        f"startPort: {int(start_port)}",
        "models:",
    ]
    for mid in sorted(models_by_id):
        lines.extend(_render_model_yaml_block(models_by_id[mid], work_dir=work_dir, python_bin=python_bin))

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
    os.fchmod(fd, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        wf.write(content)
    os.replace(tmp, path)


def _sync_file_if_changed(path: str, content: str, mode: int = 0o600) -> bool:
    cur = pathlib.Path(path).read_text(encoding="utf-8") if os.path.isfile(path) else None
    if cur == content:
        if (os.stat(path).st_mode & 0o777) != mode:
            os.chmod(path, mode)
        return False
    _atomic_write_text(path, content, mode=mode)
    return True


def materialize_swap_runner_assets(work_dir: str, profiles_map: dict[str, dict]) -> tuple[str, str, dict[str, dict]]:
    """Materialize bin/kestrel_model_runner.py (0755) and model_specs.json (0600) without redundant disk writes."""
    runner_p = os.path.join(work_dir, "bin", "kestrel_model_runner.py")
    specs_p = os.path.join(work_dir, "model_specs.json")
    manifest = build_model_specs_manifest(profiles_map)
    if manifest:
        _sync_file_if_changed(runner_p, _KESTREL_MODEL_RUNNER_SCRIPT, mode=0o755)
        specs_txt = json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
        _sync_file_if_changed(specs_p, specs_txt, mode=0o600)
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


def _config_defines_profile(yaml_content: str, profile_id: str) -> bool:
    header = f"  {_yaml_q(profile_id)}:"
    return any(ln.rstrip() == header for ln in (yaml_content or "").splitlines())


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
    return (
        _top_yaml_scalars(cur_txt) == _top_yaml_scalars(rb_txt)
        and active_pid in cur_p
        and cur_p.get(active_pid) == rb_p.get(active_pid)
        and active_mid in cur_m
        and cur_m.get(active_mid) == rb_m.get(active_mid)
    )


def _plan_swap_config_sync(
    config_path: str,
    yaml_text: str,
    active_profile_id: str,
    active_model_id: str,
    restore_prev_backup: bool,
) -> tuple[str, str | None, bool]:
    backup_path = f"{config_path}.prev"
    cur_txt = pathlib.Path(config_path).read_text(encoding="utf-8") if os.path.isfile(config_path) else None
    rb_target = yaml_text
    if restore_prev_backup and os.path.isfile(backup_path):
        prev_txt = pathlib.Path(backup_path).read_text(encoding="utf-8")
        if _config_defines_profile(prev_txt, active_profile_id):
            rb_target = prev_txt

    if restore_prev_backup and cur_txt is not None and _is_rollback_target_equivalent(
        cur_txt, rb_target, active_profile_id, active_model_id
    ):
        desired = cur_txt
    else:
        desired = rb_target if restore_prev_backup else yaml_text
    return desired, cur_txt, (cur_txt != desired)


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
    """Sync runner assets + config.yaml with reload barrier, PUT /api/profiles/active {"name": ...}, and verify /health."""
    if profiles_map is not None:
        materialize_swap_runner_assets(os.path.dirname(os.path.abspath(config_path)), profiles_map)
    root = base_url.rstrip("/")
    desired, cur_txt, cfg_changed = _plan_swap_config_sync(
        config_path, yaml_text, active_profile_id, active_model_id, restore_prev_backup
    )
    if cfg_changed:
        armed_active = _arm_reload_barrier(root)
        _commit_swap_config_write(config_path, desired, cur_txt, restore_prev_backup)
        _wait_config_reload_barrier(root, desired, active_profile_id, armed_active, timeout)

    st_prof, body_prof = _http_call(
        f"{root}/api/profiles/active",
        method="PUT",
        json_body={"name": active_profile_id},
        timeout=min(15.0, timeout),
    )
    if st_prof not in (200, 204):
        raise RuntimeError(f"PUT /api/profiles/active failed (HTTP {st_prof}): {redact_secrets(body_prof)[:200]}")

    enc_model = urllib.parse.quote(active_model_id, safe="")
    st_up, body_up = _http_call(f"{root}/upstream/{enc_model}/health", method="GET", timeout=timeout)
    if st_up != 200:
        raise RuntimeError(f"GET /upstream/{active_model_id}/health failed (HTTP {st_up}): {redact_secrets(body_up)[:200]}")


def _load_profiles_file(profiles_path: str | None = None) -> dict:
    p = profiles_path or PROFILES_PATH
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
    explicit = str(entry.get("token_file") or "").strip()
    if explicit:
        return os.path.expanduser(explicit)
    base_dir = os.path.dirname(os.path.abspath(p)) if p else KA_DIR
    return os.path.expanduser(os.path.join(base_dir, "accounts", acct, ".config", "colab-cli", "token.json"))


def resolve_account_credentials(account: str, profiles_path: str | None = None) -> tuple[str, str, str]:
    p = profiles_path or PROFILES_PATH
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


def _resolve_active_and_compat_profiles(profile_arg: str) -> tuple[str, dict, dict[str, dict]]:
    raw = _load_profiles_file(PROFILES_PATH)
    all_profs = _extract_all_profiles(raw)
    pid = str(profile_arg or os.environ.get("KESTREL_PROFILE_ID") or raw.get("default") or "").strip()
    env_active = _load_env_json_dict("KESTREL_PROFILE_JSON")
    active_prof = env_active if env_active is not None else dict(all_profs.get(pid, {}))
    env_compat = _load_env_json_dict("KESTREL_COMPATIBLE_PROFILES_JSON")
    compat_map = env_compat if env_compat is not None else all_profs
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


def _build_remote_prepull_start_code(
    slot: str,
    weights: list[dict],
    prepull_cmd: str,
    min_free_gb: float,
    run_id: str = "",
    work_dir: str = "/tmp",
    mounts_override: str | None = None,
    model_id: str = "",
    swap_root: str = REMOTE_SWAP_ROOT,
) -> str:
    safe_slot = sanitize_colab_session_id(slot or "slot")
    rid = re.sub(r"[^a-z0-9]+", "", str(run_id or uuid.uuid4().hex[:12]).lower())[:16] or "run0"
    payload = {
        "slot": safe_slot,
        "model_id": str(model_id or "").strip(),
        "swap_root": swap_root,
        "run_id": rid,
        "status_file": os.path.join(work_dir, f"kestrel_prepull_{safe_slot}_{rid}.json"),
        "pid_file": os.path.join(work_dir, f"kestrel_prepull_{safe_slot}.pid"),
        "weights": weights,
        "prepull_cmd": prepull_cmd,
        "min_free_bytes": int(max(0.0, float(min_free_gb)) * (1024**3)),
        "mounts_override": mounts_override,
    }
    cfg_json = json.dumps(payload, ensure_ascii=False)
    return f"CFG_JSON = {cfg_json!r}\nWORKER_CODE = {_REMOTE_PREPULL_WORKER_BODY!r}\n" + _REMOTE_PREPULL_INIT_BODY


def _build_remote_prepull_poll_code(st_file: str) -> str:
    return f"import pathlib\nprint(pathlib.Path({str(st_file)!r}).read_text(encoding='utf-8'))\n"


def _extract_prepull_status_path(out: str) -> str:
    for ln in out.splitlines():
        if ln.startswith("PREPULL_INIT_OK:"):
            return ln.split(":", 1)[1].strip()
    return ""


def _poll_remote_prepull_done(mcp: object, session: str, st_file: str, timeout_sec: float) -> None:
    poll_code = _build_remote_prepull_poll_code(st_file)
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        raw_st = _mcp_exec_checked(mcp, session, poll_code).strip()
        st_obj = json.loads(raw_st.splitlines()[-1]) if raw_st else {}
        state = st_obj.get("state")
        if state == "done":
            return
        if state == "error":
            raise RuntimeError(f"remote prepull failed: {redact_secrets(st_obj.get('error'))}")
        time.sleep(2.0)
    raise RuntimeError("remote prepull timed out")


def _extract_prepull_spec(active_prof: dict, active_mid: str) -> tuple[list[dict], str, float, float, str]:
    raw_sw = active_prof.get("llama_swap")
    sw = raw_sw if isinstance(raw_sw, dict) else {}
    weights = _normalize_weights_list(sw.get("weights"))
    prepull_cmd = str(sw.get("prepull_cmd") or "").strip()
    min_free_gb = float(sw.get("min_free_gb") or 0.0)
    timeout_sec = float(sw.get("prepull_timeout_sec") or 1800.0)
    eff_mid = active_mid or str(sw.get("model_id") or active_prof.get("id") or "").strip()
    return weights, prepull_cmd, min_free_gb, timeout_sec, eff_mid


def run_remote_prepull(mcp: object, session: str, slot: str, active_prof: dict, active_mid: str = "") -> None:
    weights, prepull_cmd, min_free_gb, timeout_sec, eff_mid = _extract_prepull_spec(active_prof, active_mid)
    start_code = _build_remote_prepull_start_code(slot, weights, prepull_cmd, min_free_gb, model_id=eff_mid)
    out = _mcp_exec_checked(mcp, session, start_code)
    st_file = _extract_prepull_status_path(out)
    if not st_file:
        raise RuntimeError(f"prepull init did not report status file: {redact_secrets(out)[:200]!r}")
    _poll_remote_prepull_done(mcp, session, st_file, timeout_sec)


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
) -> str:
    specs_json = (
        json.dumps(specs_manifest, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
        if specs_manifest
        else ""
    )
    params_json = json.dumps(
        {
            "root_dir": root_dir,
            "listen": listen_addr,
            "yaml": yaml_text,
            "profile": active_pid,
            "model": active_mid,
            "restore": bool(restore_prev),
            "tunnel_cmd": tunnel_cmd,
            "download_url": download_url or _resolve_llama_swap_download_url(),
            "specs_json": specs_json,
        },
        ensure_ascii=False,
    )
    return f"P_JSON = {params_json!r}\nRUNNER_CODE = {_KESTREL_MODEL_RUNNER_SCRIPT!r}\n" + _REMOTE_CUTOVER_BODY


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
    parser.add_argument("--phase", choices=("full", "prepull", "cutover", "rollback"), default="full", help="Deployment phase.")
    return parser


def _load_colab_mcp_client(token_file: str, quota_project: str):
    bin_dir = os.path.join(_REPO_ROOT, "bin")
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    from colab_mcp import ColabMCP  # type: ignore

    return ColabMCP(timeout=320.0, token_file=token_file, quota_project=quota_project)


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
    phase = ns.phase if ns.phase != "full" else str(os.environ.get("KESTREL_DEPLOY_PHASE") or "full").strip().lower()
    raw_sw = active_prof.get("llama_swap")
    sw = raw_sw if isinstance(raw_sw, dict) else {}
    tunnel_cmd = str(sw.get("tunnel_cmd") or os.environ.get("KESTREL_TUNNEL_CMD") or "").strip()
    rendered_tunnel = tunnel_cmd.replace("{LOCAL_PORT}", str(ns.local_port)) if int(ns.local_port) > 0 else ""
    return phase, rendered_tunnel


def main(argv: list[str] | None = None) -> int:
    ns = build_cli_parser().parse_args(argv)
    active_pid, active_prof, compat_map = _resolve_active_and_compat_profiles(ns.profile)
    val_err = _validate_cli_inputs(ns, active_pid)
    if val_err:
        print(f"ERROR: {val_err}", file=sys.stderr)
        return 2

    eff_acct = str(ns.account or "").strip() or _resolve_default_account(PROFILES_PATH)
    phase, tunnel_cmd = _resolve_phase_and_tunnel(ns, active_prof)
    yaml_text, active_mid = generate_llama_swap_config(active_pid, compat_map)
    specs_manifest = build_model_specs_manifest(compat_map)

    token_file, quota_project, tier = resolve_account_credentials(eff_acct, PROFILES_PATH)
    mcp = _load_colab_mcp_client(token_file, quota_project)
    runtime = str(ns.runtime).strip()
    raw_sid = os.environ.get("KESTREL_MCP_SESSION_ID") or (f"swap-{ns.slot}" if ns.slot else "kestrel-hook")
    session = ensure_hook_session(mcp, runtime, session_id=raw_sid)

    _emit_log(
        f"STAGE=starting phase={phase} profile={active_pid} model={active_mid} account={eff_acct}/{tier} slot={ns.slot or '-'} port={ns.local_port}",
        ns.log_file,
    )
    if phase in ("full", "prepull"):
        _emit_log(f"STAGE=download_model profile={active_pid} model={active_mid}", ns.log_file)
        run_remote_prepull(mcp, session, ns.slot, active_prof, active_mid=active_mid)
        if phase == "prepull":
            _emit_log(f"STAGE=prepull_ok profile={active_pid} model={active_mid}", ns.log_file)
            return 0

    _emit_log(f"STAGE=start_llama_server phase={phase} profile={active_pid} model={active_mid}", ns.log_file)
    cut_code = _build_remote_cutover_code(
        yaml_text, active_pid, active_mid, phase == "rollback", tunnel_cmd, specs_manifest=specs_manifest
    )
    out = _mcp_exec_checked(mcp, session, cut_code)
    _emit_log(f"STAGE=ready {out.strip()}", ns.log_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
