#!/usr/bin/env python3
"""Zero-error queued model switching hook for Kestrel using mostlygeek/llama-swap.

KESTREL_SUPPORTS_DEPLOY_PHASES = 1

Runs `llama-swap` on `127.0.0.1:18080` inside the remote Google Colab container
behind a fixed reverse tunnel (`127.0.0.1:<LOCAL_PORT> -> 127.0.0.1:18080`) and
registers all hardware-compatible `llama_swap` profiles into one YAML config:

- `prepull`  — checks `/proc/mounts` (rejecting `tmpfs`/`ramfs` such as `/dev/shm`
               and `/run` to protect Colab's 51 GiB cgroup memory ceiling) and free
               disk space, then downloads weights via a detached background worker
               polled in `<30s` intervals so Colab MCP's `~300s` stream ceiling
               never interrupts downloads;
- `cutover`  — ensures `llama-swap` is running with `-watch-config`, backs up
               `config.yaml.prev`, atomically writes the quoted YAML config, calls
               `PUT /api/profiles/active` and `GET /upstream/<model>/health` so
               in-flight requests queue in FIFO order with zero HTTP 502/refused;
- `rollback` — restores `config.yaml.prev`, switches `/api/profiles/active` back to
               the previous profile, and verifies the previous model's `/health`.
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


def _yaml_q(val: object) -> str:
    """Serialize any string as a JSON double-quoted YAML 1.2 scalar (zero YAML injection)."""
    return json.dumps(str(val), ensure_ascii=False)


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
    return raw.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def find_longest_mount_fstype(target_path: str, proc_mounts_text: str) -> tuple[str, str]:
    """Return (mount_point, fstype) matching target_path by longest path-prefix in /proc/mounts."""
    norm = os.path.normpath(os.path.abspath(target_path))
    best_mp, best_fs = "", ""
    for line in (proc_mounts_text or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        mp = os.path.normpath(_unescape_mount_path(parts[1]))
        fs = parts[2].strip().lower()
        matches = (mp == "/") or (norm == mp) or norm.startswith(mp.rstrip("/") + "/")
        if matches and len(mp) >= len(best_mp):
            best_mp, best_fs = mp, fs
    return best_mp, best_fs


def validate_weight_storage_target(
    target_path: str,
    proc_mounts_text: str,
    free_bytes: int,
    min_free_bytes: int = 0,
) -> None:
    """Reject tmpfs/ramfs destinations (protecting cgroup RAM) and insufficient disk space."""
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


def _normalize_single_model_spec(fallback_id: str, spec: dict) -> dict:
    model_id = str(spec.get("model_id") or fallback_id).strip()
    cmd = str(spec.get("cmd") or "").strip()
    if not model_id or not cmd:
        raise ValueError(f"llama_swap entry {fallback_id!r} requires non-empty model_id and cmd")
    if "${PORT}" not in cmd:
        cmd = f"{cmd} --port ${{PORT}}"
    check_ep = str(spec.get("check_endpoint") or "").strip() or "/health"
    return {
        "model_id": model_id,
        "cmd": cmd,
        "check_endpoint": check_ep,
        "use_model_name": str(spec.get("use_model_name") or "").strip(),
        "aliases": _clean_str_list(spec.get("aliases"), exclude=model_id),
        "env": _clean_str_list(spec.get("env")),
    }


def extract_profile_swap_models(profile_id: str, prof: dict) -> list[dict]:
    sw = prof.get("llama_swap")
    if not isinstance(sw, dict):
        return []
    nested = sw.get("models")
    if isinstance(nested, dict) and nested:
        return [_normalize_single_model_spec(str(mid).strip(), mcfg) for mid, mcfg in nested.items() if isinstance(mcfg, dict)]
    if sw.get("cmd"):
        return [_normalize_single_model_spec(profile_id, sw)]
    return []


def _render_model_yaml_block(m: dict) -> list[str]:
    lines = [
        f"  {_yaml_q(m['model_id'])}:",
        f"    cmd: {_yaml_q(m['cmd'])}",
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
) -> tuple[str, str]:
    """Build a valid llama-swap v280 YAML config and return (yaml_text, active_model_id)."""
    models_by_id: dict[str, dict] = {}
    profile_primary_model: dict[str, str] = {}

    ordered_pids = ([active_profile_id] if active_profile_id in profiles_map else []) + [
        p for p in profiles_map if p != active_profile_id
    ]
    for pid in ordered_pids:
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
    for m in models_by_id.values():
        lines.extend(_render_model_yaml_block(m))

    lines.append("profiles:")
    for pid, primary_mid in profile_primary_model.items():
        lines.extend(
            [
                f"  {_yaml_q(pid)}:",
                "    pins:",
                f'      "default": {_yaml_q(primary_mid)}',
            ]
        )
    lines.extend(
        [
            "hooks:",
            "  on_startup:",
            f"    profile: {_yaml_q(active_profile_id)}",
            "    preload:",
            f"      - {_yaml_q(active_model_id)}",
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


def switch_local_llama_swap(
    base_url: str,
    config_path: str,
    yaml_text: str,
    active_profile_id: str,
    active_model_id: str,
    timeout: float = 180.0,
    restore_prev_backup: bool = False,
) -> None:
    """Atomically update config.yaml (or restore .prev), switch active profile, and verify upstream /health."""
    backup_path = f"{config_path}.prev"
    if restore_prev_backup and os.path.isfile(backup_path):
        prev_txt = pathlib.Path(backup_path).read_text(encoding="utf-8")
        _atomic_write_text(config_path, prev_txt)
    else:
        if os.path.isfile(config_path):
            old_txt = pathlib.Path(config_path).read_text(encoding="utf-8")
            _atomic_write_text(backup_path, old_txt)
        _atomic_write_text(config_path, yaml_text)

    root = base_url.rstrip("/")
    st_prof, body_prof = _http_call(
        f"{root}/api/profiles/active",
        method="PUT",
        json_body={"profile": active_profile_id},
        timeout=min(15.0, timeout),
    )
    if st_prof not in (200, 204, 404):
        raise RuntimeError(f"PUT /api/profiles/active failed (HTTP {st_prof}): {body_prof[:200]}")

    enc_model = urllib.parse.quote(active_model_id, safe="")
    st_up, body_up = _http_call(f"{root}/upstream/{enc_model}/health", method="GET", timeout=timeout)
    if st_up != 200:
        raise RuntimeError(f"GET /upstream/{active_model_id}/health failed (HTTP {st_up}): {body_up[:200]}")


def _load_profiles_file(profiles_path: str | None = None) -> dict:
    p = profiles_path or PROFILES_PATH
    if not p or not os.path.isfile(p):
        return {}
    data = json.loads(pathlib.Path(p).read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def resolve_account_credentials(account: str, profiles_path: str | None = None) -> tuple[str, str, str]:
    acct = str(account or "").strip()
    if not SAFE_ID_RE.match(acct):
        raise RuntimeError(f"invalid account id: {account!r}")
    p = profiles_path or PROFILES_PATH
    raw = _load_profiles_file(p)
    accts = raw.get("accounts")
    if not isinstance(accts, dict) or not isinstance(accts.get(acct), dict):
        raise RuntimeError(f"unknown account in profiles.json: {acct!r}")
    entry = accts[acct]
    base_dir = os.path.dirname(os.path.abspath(p)) if p else KA_DIR
    tf = os.path.expanduser(
        str(entry.get("token_file") or os.path.join(base_dir, "accounts", acct, ".config", "colab-cli", "token.json")).strip()
    )
    qp = str(entry.get("quota_project") or "").strip()
    tier = str(entry.get("tier") or acct).strip()
    if not tf or not qp:
        raise RuntimeError(f"account {acct!r} missing token_file or quota_project")
    return tf, qp, tier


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
        raise RuntimeError(f"Colab executionError: {res['executionError']}")
    return str(res.get("stdout") or "")


def _build_remote_prepull_start_code(slot: str, weights: list[dict], prepull_cmd: str, min_free_gb: float) -> str:
    payload_json = json.dumps(
        {
            "status_file": f"/tmp/kestrel_prepull_{sanitize_colab_session_id(slot or 'slot')}.json",
            "weights": weights,
            "prepull_cmd": prepull_cmd,
            "min_free_bytes": int(max(0.0, float(min_free_gb)) * (1024**3)),
        }
    )
    return (
        "import hashlib, json, os, pathlib, shutil, subprocess\n"
        f"CFG = json.loads({payload_json!r})\n"
        "mounts = pathlib.Path('/proc/mounts').read_text(encoding='utf-8') if os.path.isfile('/proc/mounts') else ''\n"
        "for w in CFG['weights']:\n"
        "    dst = os.path.abspath(str(w.get('path') or ''))\n"
        "    if not dst.startswith('/'): raise RuntimeError(f'invalid path: {dst}')\n"
        "    best_mp, best_fs = '', ''\n"
        "    for ln in mounts.splitlines():\n"
        "        ps = ln.split()\n"
        "        if len(ps) >= 3:\n"
        "            mp = os.path.normpath(ps[1])\n"
        "            if (mp == '/' or dst == mp or dst.startswith(mp.rstrip('/') + '/')) and len(mp) >= len(best_mp):\n"
        "                best_mp, best_fs = mp, ps[2].lower()\n"
        "    if best_fs in ('tmpfs', 'ramfs', 'devtmpfs'):\n"
        "        raise RuntimeError(f'refusing tmpfs/ramfs destination {dst} on {best_mp}')\n"
        "    probe_dir = dst if os.path.isdir(dst) else (os.path.dirname(dst) or '/')\n"
        "    os.makedirs(probe_dir, exist_ok=True)\n"
        "    if CFG['min_free_bytes'] > 0 and shutil.disk_usage(probe_dir).free < CFG['min_free_bytes']:\n"
        "        raise RuntimeError(f'insufficient free disk space under {probe_dir}')\n"
        "st_f = CFG['status_file']\n"
        "if not CFG['weights'] and not CFG['prepull_cmd']:\n"
        "    pathlib.Path(st_f).write_text(json.dumps({'state': 'done'}), encoding='utf-8')\n"
        "else:\n"
        "    pathlib.Path(st_f).write_text(json.dumps({'state': 'running'}), encoding='utf-8')\n"
        "    worker = (\n"
        "        'import hashlib, json, os, pathlib, subprocess, urllib.request\\n'\n"
        "        f'cfg = json.loads({payload_json!r})\\n'\n"
        "        'try:\\n'\n"
        "        '    for w in cfg[\"weights\"]:\\n'\n"
        "        '        p, u, h = w[\"path\"], w.get(\"url\", \"\"), w.get(\"sha256\", \"\").lower()\\n'\n"
        "        '        if os.path.isfile(p) and (not h or hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest() == h): continue\\n'\n"
        "        '        os.makedirs(os.path.dirname(p), exist_ok=True)\\n'\n"
        "        '        tmp = p + \".part\"\\n'\n"
        "        '        urllib.request.urlretrieve(u, tmp)\\n'\n"
        "        '        if h and hashlib.sha256(pathlib.Path(tmp).read_bytes()).hexdigest() != h: raise RuntimeError(\"sha256 mismatch: \" + p)\\n'\n"
        "        '        os.replace(tmp, p)\\n'\n"
        "        '    if cfg[\"prepull_cmd\"]: subprocess.run(cfg[\"prepull_cmd\"], shell=True, check=True)\\n'\n"
        "        '    pathlib.Path(cfg[\"status_file\"]).write_text(json.dumps({\"state\": \"done\"}), encoding=\"utf-8\")\\n'\n"
        "        'except Exception as e:\\n'\n"
        "        '    pathlib.Path(cfg[\"status_file\"]).write_text(json.dumps({\"state\": \"error\", \"error\": str(e)}), encoding=\"utf-8\")\\n'\n"
        "    )\n"
        "    subprocess.Popen(['python3', '-c', worker], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "print('PREPULL_INIT_OK:' + st_f)\n"
    )


def _extract_prepull_status_path(out: str) -> str:
    for ln in out.splitlines():
        if ln.startswith("PREPULL_INIT_OK:"):
            return ln.split(":", 1)[1].strip()
    return ""


def _poll_remote_prepull_done(mcp: object, session: str, st_file: str, timeout_sec: float) -> None:
    poll_code = f"import pathlib; print(pathlib.Path({st_file!r}).read_text(encoding='utf-8'))"
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        raw_st = _mcp_exec_checked(mcp, session, poll_code).strip()
        st_obj = json.loads(raw_st.splitlines()[-1]) if raw_st else {}
        state = st_obj.get("state")
        if state == "done":
            return
        if state == "error":
            raise RuntimeError(f"remote prepull failed: {st_obj.get('error')}")
        time.sleep(2.0)
    raise RuntimeError("remote prepull timed out")


def run_remote_prepull(mcp: object, session: str, slot: str, active_prof: dict) -> None:
    raw_sw = active_prof.get("llama_swap")
    sw = raw_sw if isinstance(raw_sw, dict) else {}
    weights = [w for w in (sw.get("weights") or []) if isinstance(w, dict) and w.get("path")]
    prepull_cmd = str(sw.get("prepull_cmd") or "").strip()
    min_free_gb = float(sw.get("min_free_gb") or 0.0)
    out = _mcp_exec_checked(mcp, session, _build_remote_prepull_start_code(slot, weights, prepull_cmd, min_free_gb))
    st_file = _extract_prepull_status_path(out)
    if not st_file:
        raise RuntimeError(f"prepull init did not report status file: {out[:200]!r}")
    _poll_remote_prepull_done(mcp, session, st_file, float(sw.get("prepull_timeout_sec") or 1800.0))


def _build_remote_cutover_code(
    yaml_text: str,
    active_pid: str,
    active_mid: str,
    restore_prev: bool,
    tunnel_cmd: str,
) -> str:
    params = json.dumps(
        {
            "root_dir": REMOTE_SWAP_ROOT,
            "listen": REMOTE_SWAP_ADDR,
            "yaml": yaml_text,
            "profile": active_pid,
            "model": active_mid,
            "restore": restore_prev,
            "tunnel_cmd": tunnel_cmd,
        }
    )
    return (
        "import json, os, pathlib, shutil, subprocess, tarfile, tempfile, time, urllib.error, urllib.parse, urllib.request\n"
        f"P = json.loads({params!r})\n"
        "root_d = P['root_dir']; bin_d = os.path.join(root_d, 'bin'); cfg_p = os.path.join(root_d, 'config.yaml')\n"
        "os.makedirs(bin_d, exist_ok=True)\n"
        "swap_bin = os.environ.get('LLAMA_SWAP_BIN') or shutil.which('llama-swap') or os.path.join(bin_d, 'llama-swap')\n"
        "if not os.path.isfile(swap_bin):\n"
        "    api = 'https://api.github.com/repos/mostlygeek/llama-swap/releases/latest'\n"
        "    with urllib.request.urlopen(api, timeout=20) as r: rel = json.loads(r.read().decode('utf-8'))\n"
        "    dl = next(a['browser_download_url'] for a in rel.get('assets', []) if 'linux_amd64.tar.gz' in a.get('name', ''))\n"
        "    tgz = os.path.join(root_d, 'llama-swap.tgz')\n"
        "    urllib.request.urlretrieve(dl, tgz)\n"
        "    with tarfile.open(tgz, 'r:gz') as tf:\n"
        "        m = next(x for x in tf.getmembers() if os.path.basename(x.name) == 'llama-swap')\n"
        "        with tf.extractfile(m) as src: pathlib.Path(swap_bin).write_bytes(src.read())\n"
        "    os.chmod(swap_bin, 0o755)\n"
        "bak_p = cfg_p + '.prev'\n"
        "def awrite(dst, txt):\n"
        "    fd, tmp = tempfile.mkstemp(prefix='.cfg.', dir=root_d); os.fchmod(fd, 0o600)\n"
        "    with os.fdopen(fd, 'w', encoding='utf-8') as wf: wf.write(txt)\n"
        "    os.replace(tmp, dst)\n"
        "if P['restore'] and os.path.isfile(bak_p): awrite(cfg_p, pathlib.Path(bak_p).read_text(encoding='utf-8'))\n"
        "else:\n"
        "    if os.path.isfile(cfg_p): awrite(bak_p, pathlib.Path(cfg_p).read_text(encoding='utf-8'))\n"
        "    awrite(cfg_p, P['yaml'])\n"
        "base = 'http://' + P['listen']\n"
        "alive = False\n"
        "try:\n"
        "    with urllib.request.urlopen(base + '/running', timeout=2) as r: alive = (r.status == 200)\n"
        "except urllib.error.HTTPError as e: e.close(); alive = False\n"
        "except Exception: alive = False\n"
        "if not alive:\n"
        "    with open(os.path.join(root_d, 'llama-swap.log'), 'a', encoding='utf-8') as log_f:\n"
        "        subprocess.Popen([swap_bin, '-config', cfg_p, '-listen', P['listen'], '-watch-config'], start_new_session=True, stdout=log_f, stderr=log_f)\n"
        "    for _ in range(40):\n"
        "        try:\n"
        "            with urllib.request.urlopen(base + '/running', timeout=2) as r:\n"
        "                if r.status == 200: alive = True; break\n"
        "        except urllib.error.HTTPError as e: e.close(); time.sleep(0.25)\n"
        "        except Exception: time.sleep(0.25)\n"
        "if not alive: raise RuntimeError('llama-swap failed to listen on ' + P['listen'])\n"
        "req = urllib.request.Request(base + '/api/profiles/active', data=json.dumps({'profile': P['profile']}).encode('utf-8'), headers={'Content-Type': 'application/json'}, method='PUT')\n"
        "try:\n"
        "    with urllib.request.urlopen(req, timeout=15) as r: _ = r.read()\n"
        "except urllib.error.HTTPError as e:\n"
        "    code = e.code; e.close()\n"
        "    if code != 404: raise RuntimeError(f'PUT /api/profiles/active HTTP {code}')\n"
        "up_url = base + '/upstream/' + urllib.parse.quote(P['model'], safe='') + '/health'\n"
        "with urllib.request.urlopen(up_url, timeout=240) as r:\n"
        "    if r.status != 200: raise RuntimeError(f'upstream health HTTP {r.status}')\n"
        "if P['tunnel_cmd'] and subprocess.run(['pgrep', '-f', '127.0.0.1:18080'], capture_output=True).returncode != 0:\n"
        "    subprocess.Popen(P['tunnel_cmd'], shell=True, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "print('LLAMA_SWAP_READY:' + P['profile'] + ':' + P['model'])\n"
    )


def _emit_log(msg: str, log_file: str = "") -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    line = f"[{ts}] [deploy] {msg}"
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
    parser.add_argument("--local-port", type=int, default=18090, help="Allocated local tunnel port (1024..65535).")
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


def _resolve_phase_and_tunnel(ns: argparse.Namespace, active_prof: dict) -> tuple[str, str]:
    phase = ns.phase if ns.phase != "full" else str(os.environ.get("KESTREL_DEPLOY_PHASE") or "full").strip().lower()
    raw_sw = active_prof.get("llama_swap")
    sw = raw_sw if isinstance(raw_sw, dict) else {}
    tunnel_cmd = str(sw.get("tunnel_cmd") or os.environ.get("KESTREL_TUNNEL_CMD") or "").strip()
    return phase, tunnel_cmd.replace("{LOCAL_PORT}", str(ns.local_port))


def main(argv: list[str] | None = None) -> int:
    ns = build_cli_parser().parse_args(argv)
    runtime = str(ns.runtime or "").strip()
    if not runtime.startswith("runtimes/"):
        print(f"ERROR: invalid runtime resource name: {runtime!r}", file=sys.stderr)
        return 2
    active_pid, active_prof, compat_map = _resolve_active_and_compat_profiles(ns.profile)
    phase, tunnel_cmd = _resolve_phase_and_tunnel(ns, active_prof)
    yaml_text, active_mid = generate_llama_swap_config(active_pid, compat_map)

    token_file, quota_project, tier = resolve_account_credentials(ns.account, PROFILES_PATH)
    mcp = _load_colab_mcp_client(token_file, quota_project)
    raw_sid = os.environ.get("KESTREL_MCP_SESSION_ID") or (f"swap-{ns.slot}" if ns.slot else "kestrel-hook")
    session = ensure_hook_session(mcp, runtime, session_id=raw_sid)

    _emit_log(
        f"STAGE=starting phase={phase} profile={active_pid} model={active_mid} account={ns.account}/{tier} slot={ns.slot or '-'} port={ns.local_port}",
        ns.log_file,
    )
    if phase in ("full", "prepull"):
        _emit_log(f"STAGE=download_model profile={active_pid} model={active_mid}", ns.log_file)
        run_remote_prepull(mcp, session, ns.slot, active_prof)
        if phase == "prepull":
            _emit_log(f"STAGE=prepull_ok profile={active_pid} model={active_mid}", ns.log_file)
            return 0

    _emit_log(f"STAGE=start_llama_server phase={phase} profile={active_pid} model={active_mid}", ns.log_file)
    out = _mcp_exec_checked(mcp, session, _build_remote_cutover_code(yaml_text, active_pid, active_mid, phase == "rollback", tunnel_cmd))
    _emit_log(f"STAGE=ready {out.strip()}", ns.log_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
