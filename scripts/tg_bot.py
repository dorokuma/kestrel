#!/usr/bin/env python3
"""Kestrel multi-account, multi-slot Telegram control plane for Google Colab runtimes."""

from __future__ import annotations

import argparse
import atexit
import concurrent.futures
import contextlib
import copy
import errno
import fcntl
import hashlib
import html
import inspect
import json
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
import requests

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_KC_DIR = os.path.join(_REPO_ROOT, "bin")
if _KC_DIR not in sys.path:
    sys.path.insert(0, _KC_DIR)
import kestrel_common  # noqa: E402

_DEFAULT_KA_DIR = (os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or _REPO_ROOT).strip()
KA_DIR = _DEFAULT_KA_DIR
PROFILES_FILE = f"{KA_DIR}/profiles.json"
PROFILE_STATE_FILE = f"{KA_DIR}/state/tg_bot_profile"
ACCOUNT_STATE_FILE = f"{KA_DIR}/state/tg_bot_account"
SPEC_STATE_FILE = f"{KA_DIR}/state/tg_bot_spec"


def _resolve_ka_file(explicit: str | None, current_const: str, rel_suffix: str) -> str:
    if explicit:
        return explicit
    if current_const != f"{_DEFAULT_KA_DIR}/{rel_suffix}":
        return current_const
    return f"{KA_DIR}/{rel_suffix}"


def _resolve_repo_tool(current_const: str, rel_suffix: str) -> str:
    if current_const != f"{_DEFAULT_KA_DIR}/{rel_suffix}":
        return current_const
    ka_cand = f"{KA_DIR}/{rel_suffix}"
    if os.path.exists(ka_cand):
        return ka_cand
    repo_cand = os.path.join(_REPO_ROOT, rel_suffix)
    if os.path.exists(repo_cand):
        return repo_cand
    return ka_cand


def _resolve_default_colab_bin(ka_dir: str = KA_DIR) -> str:
    for env_k in ("KESTREL_COLAB_BIN", "COLAB_BIN"):
        v = os.environ.get(env_k, "").strip()
        if v:
            return v
    for rel in (".venv/bin/colab", "venv/bin/colab"):
        cand = os.path.join(ka_dir, rel)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("colab") or os.path.expanduser("~/.local/bin/colab")


ENV_FILE = os.environ.get("TG_ENV_FILE", "").strip() or f"{KA_DIR}/.env"
MCP_ACCT = f"{KA_DIR}/bin/mcp_acct.sh"
SNIPE_SCRIPT = f"{KA_DIR}/scripts/snipe.sh"
HOT_SWAP_SCRIPT = f"{KA_DIR}/scripts/hot_swap.py"
COLAB_BIN = _resolve_default_colab_bin()
KEEPALIVE_SERVICE = os.environ.get("KESTREL_KEEPALIVE_UNIT", "kestrel-keepalive.service").strip() or "kestrel-keepalive.service"
SNIPER_UNIT_PREFIX = os.environ.get("KESTREL_SNIPER_UNIT_PREFIX", "kestrel-sniper@").strip() or "kestrel-sniper@"
MAX_MSG_LEN = 3800

LOG_PREFIX_RE = re.compile(
    r"^\[(?:\d{4}-\d{2}-\d{2}\s+)?(\d{2}:\d{2}:\d{2})(?:\s+[A-Z]{2,5})?\]\s*(?:\[[^\]]+\]\s*)*"
)
TIMELINE_TAIL_LINES = 250
TIMELINE_MAX_EVENTS = 10
DEBUG_DETAIL_LINES = 8
LOG_NOISE_RE = re.compile(
    r"(?:"
    r"\[deploy\]\[hw\]"
    r"|===\s*(?:free\s+-h|df\s+-h|nvidia-smi)\b"
    r"|\b(?:Mem|Swap):"
    r"|\bFilesystem\b.*\bMounted on\b"
    r"|\boverlay\b\s+\S+\s+\S+\s+\S+\s+\d+%"
    r"|\btotal\s+used\b"
    r"|\|---|\+---|\|==="
    r"|%\s*Total\b|\bDload\s+Upload\b|--:--:--"
    r"|\bFetching\b"
    r"|\bWARNING:"
    r"|\bFound llama-server\b"
    r"|\brelay key\b"
    r"|\blaunched /tmp\b"
    r"|\bReusing existing\b"
    r"|\bllama_server:\s*initializing\b"
    r"|\bcommon_param:\s*common_params_print_info\b"
    r"|\bserver_setup:\s*security:"
    r"|\boperator\(\):\s*cleaning up"
    r")",
    re.I,
)
BODY_NOISE_RE = re.compile(
    r"^(?:"
    r"\|"
    r"|total\s+\d+[KMGT]?\b"
    r"|Filesystem\b"
    r"|overlay\b"
    r"|drwxr|-[rwxs-]{9}|lrwxr"
    r"|/content/models/.*:$"
    r"|(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d+"
    r")",
    re.I,
)
SNIPE_STARTED_RE = re.compile(r"\b(?:snipe_\S*|kestrel[-_]sniper)\s+started\b(?:.*?\binterval=(\d+s))?", re.I)
ACQUIRED_RE = re.compile(r"\b(?:ACQUIRED\b|found existing\b.*\bruntime\b|keepalive armed:\s*bound/|bound/\S+=)")
PROBE_OK_RE = re.compile(
    r"(?:/v1/chat/completions probe OK|/health OK|health 已返回 ok|deployment completed and verified|health 正常，跳过重复)"
)
ERROR_LINE_RE = re.compile(r"(?:^|\s)(?:FATAL(?:\s*\([^)]*\))?:|ERROR:)")
SAFE_ID_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_RAW_SLOT_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SNIPER_BUSY_STATES = ("active", "activating", "reloading", "deactivating")
SNIPER_STOPPED_STATES = ("inactive", "failed", "not-found", "none")
INFLIGHT_RESWEEP_DELAYS = (2.5, 2.5)
INFLIGHT_REAPER_POLL_SEC = 10.0
SLOT_TRANSIENT_STATE_FILES = (
    "stop-pending",
    "identity-alert",
    "unknown-alert",
    "exec-alert",
    "exec-fails",
    "tunnel-fails",
    "tunnel-loading-since",
    "tunnel-heal.cooldown",
    "idle_guard.json",
)
_INFLIGHT_REAPERS_LOCK = threading.Lock()
_ACTIVE_INFLIGHT_REAPERS: dict[str, str] = {}
_ACTIVE_SWAP_PROCS_LOCK = threading.Lock()
_ACTIVE_SWAP_PROCS: dict[str, subprocess.Popen] = {}
_ACTIVE_SNIPER_PROCS_LOCK = threading.Lock()
_ACTIVE_SNIPER_PROCS: dict[str, subprocess.Popen] = {}
_SNIPER_SLOT_LOCKS_GUARD = threading.Lock()
_SNIPER_SLOT_LOCKS: dict[str, threading.Lock] = {}


def _get_sniper_slot_lock(slot: str) -> threading.Lock:
    with _SNIPER_SLOT_LOCKS_GUARD:
        return _SNIPER_SLOT_LOCKS.setdefault(slot, threading.Lock())
_THREAD_HTTP_LOCAL = threading.local()
_THREAD_HTTP_SESSIONS_LOCK = threading.Lock()
_THREAD_HTTP_SESSIONS: list[requests.Session] = []


def _close_thread_http_sessions() -> None:
    with _THREAD_HTTP_SESSIONS_LOCK:
        sessions = list(_THREAD_HTTP_SESSIONS)
        _THREAD_HTTP_SESSIONS.clear()
    for sess in sessions:
        with contextlib.suppress(Exception):
            sess.close()


atexit.register(_close_thread_http_sessions)

# --- lightweight thread-safe TTL cache for slow read-only collections ---
# Protects the MCP/colab-cli backend from short burst /hw taps. Set
# KESTREL_READ_CACHE_TTL_SEC=0 to disable; any completed write op clears it.
READ_CACHE_TTL_ENV = "KESTREL_READ_CACHE_TTL_SEC"
READ_CACHE_TTL_DEFAULT = 5.0
_READ_CACHE_LOCK = threading.Lock()
_READ_CACHE: dict[tuple[str, ...], tuple[float, object]] = {}
# Monotonic cache generation: bumped by every invalidate so a slow read-only
# collection that finishes AFTER a write op never back-fills stale data.
_READ_CACHE_GEN = 0
# Bounded concurrency for fire-and-forget read-only workers (/hw, /status, ...):
# keeps rapid /hw taps from spawning an unbounded thread storm.
_READONLY_WORKER_SEM = threading.Semaphore(4)


def _read_cache_ttl_sec() -> float:
    raw = os.environ.get(READ_CACHE_TTL_ENV, "").strip()
    if not raw:
        return READ_CACHE_TTL_DEFAULT
    try:
        val = float(raw)
    except ValueError:
        return READ_CACHE_TTL_DEFAULT
    return val if val > 0 else 0.0


def _read_cache_gen() -> int:
    with _READ_CACHE_LOCK:
        return _READ_CACHE_GEN


def _read_cache_get(key: tuple[str, ...]) -> object:
    ttl = _read_cache_ttl_sec()
    if ttl <= 0:
        return None
    now = time.time()
    with _READ_CACHE_LOCK:
        ent = _READ_CACHE.get(key)
        if ent is None:
            return None
        expires_at, val = ent
        if expires_at <= now:
            del _READ_CACHE[key]
            return None
        return copy.deepcopy(val)


def _read_cache_set(key: tuple[str, ...], value: object, expected_gen: int | None = None) -> None:
    ttl = _read_cache_ttl_sec()
    if ttl <= 0:
        return
    with _READ_CACHE_LOCK:
        # expected_gen is the generation observed BEFORE the slow collection
        # started; a mismatch means a write op invalidated the cache mid-flight.
        if expected_gen is not None and expected_gen != _READ_CACHE_GEN:
            return
        _READ_CACHE[key] = (time.time() + ttl, copy.deepcopy(value))
        while len(_READ_CACHE) > 256:
            oldest = min(_READ_CACHE, key=lambda k: _READ_CACHE[k][0])
            del _READ_CACHE[oldest]


def invalidate_read_cache() -> None:
    global _READ_CACHE_GEN
    with _READ_CACHE_LOCK:
        _READ_CACHE.clear()
        _READ_CACHE_GEN += 1


ACTION_RE = re.compile(r"\bACTION=([A-Za-z0-9_]+)\b")
TRAIL_PARENS_RE = re.compile(r"\s*\([^)]*\)\s*$")
CTX_LEN_RE = re.compile(r"\b(\d+[KkMm])\b")
ATTEMPT_RE = re.compile(r"\battempt=(\d+)\b")
STAGE_RE = re.compile(r"\bSTAGE=([A-Za-z0-9_]+)\b")

ACCOUNT_TIER_MAP: dict[str, str] = {}
DEFAULT_SPEC_ID = "l4"
DEFAULT_MAX_SLOTS_PER_ACCOUNT = 4
DEFAULT_PORT_POOL = (18090, 18091, 18092, 18093, 18094, 18095, 18096, 18097, 18098, 18099)
RUNTIME_SPECS_CACHE_TTL = 1800
TIER_WEIGHTS: dict[str, int] = {
    "free": 0,
    "subscription_tier_free": 0,
    "subscription_tier_unspecified": 0,
    "pro": 1,
    "ai pro": 1,
    "subscription_tier_pro": 1,
    "ultra": 2,
    "ai ultra": 2,
    "pro+": 2,
    "pro_plus": 2,
    "subscription_tier_pro_plus": 2,
}
DEFAULT_ACCOUNTS: dict[str, dict[str, str]] = {}
DEFAULT_HARDWARE_CATALOG: dict[str, dict] = {
    "l4": {"label": "NVIDIA L4 (24GB)", "short_label": "L4", "variant": "VARIANT_GPU", "accelerator": "L4", "shape": "SHAPE_STANDARD", "min_tier": "Pro"},
    "g4": {"label": "NVIDIA G4 / RTX PRO 6000 (96GB)", "short_label": "G4", "variant": "VARIANT_GPU", "accelerator": "G4", "shape": "SHAPE_STANDARD", "min_tier": "Pro"},
    "a100": {"label": "NVIDIA A100 (40GB · Standard)", "short_label": "A100", "variant": "VARIANT_GPU", "accelerator": "A100", "shape": "SHAPE_STANDARD", "min_tier": "Pro"},
    "a100-hm": {"label": "NVIDIA A100 (80GB · High-RAM)", "short_label": "A100-80G", "variant": "VARIANT_GPU", "accelerator": "A100", "shape": "SHAPE_HIGHMEM", "min_tier": "Pro"},
    "h100": {"label": "NVIDIA H100 (80GB)", "short_label": "H100", "variant": "VARIANT_GPU", "accelerator": "H100", "shape": "SHAPE_STANDARD", "min_tier": "Ultra"},
    "t4": {"label": "NVIDIA T4 (16GB · Standard)", "short_label": "T4", "variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD", "min_tier": "Free"},
    "t4-hm": {"label": "NVIDIA T4 (16GB · High-RAM)", "short_label": "T4-HM", "variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_HIGHMEM", "min_tier": "Pro"},
    "v6e1": {"label": "TPU v6e-1 (Trillium)", "short_label": "TPU-v6e1", "variant": "VARIANT_TPU", "accelerator": "V6E1", "shape": "SHAPE_STANDARD", "min_tier": "Pro"},
    "v5e1": {"label": "TPU v5e-1", "short_label": "TPU-v5e1", "variant": "VARIANT_TPU", "accelerator": "V5E1", "shape": "SHAPE_STANDARD", "min_tier": "Pro"},
    "cpu-hm": {"label": "CPU (High-RAM)", "short_label": "CPU-HM", "variant": "VARIANT_CPU", "accelerator": "NONE", "shape": "SHAPE_HIGHMEM", "min_tier": "Pro"},
    "cpu": {"label": "CPU (Standard)", "short_label": "CPU", "variant": "VARIANT_CPU", "accelerator": "NONE", "shape": "SHAPE_STANDARD", "min_tier": "Free"},
}
RACE_WINNER_RE = re.compile(r"\bRACE_WINNER=([^\s]+)")
KEEPALIVE_READY_RE = re.compile(r"keepalive-only runtime ready \(([^)]+)\)")
QUOTA_CAPPED_RE = re.compile(r"\bQUOTA_CAPPED\b")
ENTITLEMENT_ERR_RE = re.compile(r"\bENTITLEMENT_ERROR\b")
STAGE_LABELS = {
    "starting": "正在初始化部署环境",
    "prepull": "正在后台预拉取新模型",
    "prepull_ok": "模型预拉取完成",
    "cutover": "正在在线切换模型服务",
    "rollback": "切换服务异常，正在自动回滚",
    "download_llama": "正在准备推理引擎",
    "download_model": "正在下载模型",
    "start_llama_server": "正在启动推理服务",
    "start_reverse_tunnel": "正在建立推理隧道",
    "wait_health": "等待推理服务就绪",
    "ready": "部署就绪，等待端口健康",
}
TIMELINE_STAGE_MAP = {
    "prepull": "⬇️ 后台预拉取模型权重",
    "cutover": "🔄 在线切换模型",
    "rollback": "↩️ 自动回滚恢复原模型",
    "download_llama": "📦 准备推理引擎",
    "download_model": "⬇️ 校验 / 下载模型权重",
    "start_llama_server": "⚙️ 启动模型加载显存",
    "wait_health": "⚙️ 启动模型加载显存",
    "ready": "🚀 服务已就绪",
}
SWAP_PHASE_LABELS = {
    "prepull": "预拉取中",
    "cutover": "切换服务中",
    "rollback": "回滚中",
}
ERROR_SUMMARY_RULES = (
    ("error_llama_exited", "推理进程意外退出"),
    ("error_health_timeout", "健康检查超时"),
    ("error_no_llama_server", "未找到推理引擎"),
    ("couldn't bind", "推理端口被占用"),
    ("http 502", "Colab 接口 502 波动"),
    ("http 503", "Colab 接口 503 波动"),
    ("http 504", "Colab 接口网关超时"),
    ("timed out", "部署请求超时"),
    ("timeout", "部署请求超时"),
    ("deployment script failed", "部署脚本执行失败"),
)

SLOT_ID_HINT = "实例标识可在「📊 硬件与日志 → 技术详情」查看"

BOT_COMMANDS = [
    {"command": "panel", "description": "发送多实例控制面板卡片"},
    {"command": "up", "description": "使用默认账号与默认卡型启动 1 个实例"},
    {"command": "race", "description": "多账号并发启动同一规格实例（首个成功者保留）"},
    {"command": "down", "description": "停止实例（/down 停止全部，或 /down <实例标识> 停止单个）"},
    {"command": "status", "description": "查看全部实例运行状态与 CU 余额"},
    {"command": "hw", "description": "并发查看全部在线实例硬件占用"},
    {"command": "logs", "description": "查看多实例归并运行记录与时间线"},
    {"command": "spec", "description": "查看或切换默认目标硬件规格"},
    {"command": "switch", "description": "在线切换模型（保留实例）"},
    {"command": "redeploy", "description": "重新部署服务或恢复连接"},
    {"command": "account", "description": "查看或切换默认 Colab 账号"},
    {"command": "help", "description": "查看指令说明"},
]

BOTTOM_KEYBOARD = {
    "keyboard": [
        [{"text": "🎛️ 控制台"}, {"text": "🔄 查状态"}],
        [{"text": "🚀 启动实例"}, {"text": "🛑 停止实例"}],
    ],
    "resize_keyboard": True,
    "is_persistent": True,
}


def load_telegram_env(path: str | None = None) -> tuple[str, str]:
    eff_path = path if path is not None else _resolve_ka_file(None, ENV_FILE, ".env")
    vals: dict[str, str] = {}
    if os.path.isfile(eff_path):
        with open(eff_path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                if k.startswith("export "):
                    k = k[7:].strip()
                v = v.strip()
                if len(v) >= 2 and ((v[0] == v[-1] == '"') or (v[0] == v[-1] == "'")):
                    v = v[1:-1]
                vals[k] = v
    elif path is not None:
        raise RuntimeError(f"missing telegram env file: {eff_path}")
    else:
        tok_e = os.environ.get("TG_BOT_TOKEN", "").strip()
        cid_e = os.environ.get("TG_CHAT_ID", "").strip()
        if tok_e and cid_e:
            return tok_e, cid_e
        raise RuntimeError(f"missing telegram env file: {eff_path}")
    token = (vals.get("TG_BOT_TOKEN") or os.environ.get("TG_BOT_TOKEN") or "").strip()
    chat_id = (vals.get("TG_CHAT_ID") or os.environ.get("TG_CHAT_ID") or "").strip()
    if not token or not chat_id:
        raise RuntimeError("TG_BOT_TOKEN or TG_CHAT_ID missing in .env")
    return token, chat_id


_TG_HTML_TAGS = (
    "blockquote", "tg-spoiler", "tg-emoji", "strong", "strike",
    "code", "span", "ins", "del", "pre", "em", "b", "i", "u", "s", "a",
)
_TG_TAG_ALT = "|".join(_TG_HTML_TAGS)
_HTML_TOKEN_RE = re.compile(
    rf"(<(?:{_TG_TAG_ALT})(?:\s[^<>]*)?>|</(?:{_TG_TAG_ALT})\s*>|&(?:#[0-9]+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);)",
    re.I | re.S,
)
_HTML_ONLY_TAG_RE = re.compile(rf"<(?:{_TG_TAG_ALT})(?:\s[^<>]*)?>|</(?:{_TG_TAG_ALT})\s*>", re.I | re.S)
_HTML_TAG_NAME_RE = re.compile(rf"^<(/?)({_TG_TAG_ALT})\b", re.I)
_NUMERIC_ENTITY_RE = r"&#(?:[0-9]+|x[0-9a-fA-F]+);"


def _mask_chat_id_preserving_entities(s: str, chat_id: str) -> str:
    pat = re.compile(f"({_NUMERIC_ENTITY_RE})|{re.escape(chat_id)}")
    return pat.sub(lambda m: m.group(1) or "***", s)


def _apply_html_tag_to_stack(token_s: str, stack: list[str]) -> None:
    if not token_s.startswith("<"):
        return
    m = _HTML_TAG_NAME_RE.match(token_s)
    if not m:
        return
    is_close, name = bool(m.group(1)), m.group(2).lower()
    if not is_close:
        stack.append(name)
        return
    for idx in range(len(stack) - 1, -1, -1):
        if stack[idx] == name:
            del stack[idx:]
            return


def _escape_bare_html_lt(s: str) -> str:
    if "<" not in s:
        return s
    out: list[str] = []
    pos = 0
    for m in _HTML_TOKEN_RE.finditer(s):
        if m.start() > pos:
            out.append(s[pos : m.start()].replace("<", "&lt;"))
        out.append(m.group(0))
        pos = m.end()
    if pos < len(s):
        out.append(s[pos:].replace("<", "&lt;"))
    return "".join(out)


def _iter_atomic_html_units(s: str):
    pos = 0
    for m in _HTML_TOKEN_RE.finditer(s):
        if m.start() > pos:
            yield from s[pos : m.start()]
        yield m.group(0)
        pos = m.end()
    if pos < len(s):
        yield from s[pos:]


def _strip_dangling_html_tail(raw_prefix: str, was_sliced: bool = True) -> str:
    if not was_sliced:
        return raw_prefix
    lt = raw_prefix.rfind("<")
    if lt >= 0 and ">" not in raw_prefix[lt:] and (len(raw_prefix) - lt) <= 256:
        if re.match(r"^<(?:/?[A-Za-z][A-Za-z0-9-]*(?:\s[^<>]*)?)?$", raw_prefix[lt:], re.S):
            raw_prefix = raw_prefix[:lt]
    amp = raw_prefix.rfind("&")
    if amp >= 0 and ";" not in raw_prefix[amp:] and (len(raw_prefix) - amp) <= 16:
        if re.match(r"^&(?:#[0-9]*|#x[0-9a-fA-F]*|[A-Za-z][A-Za-z0-9]*)?$", raw_prefix[amp:]):
            raw_prefix = raw_prefix[:amp]
    return raw_prefix


def _accumulate_html_units(bounded: str, limit: int, suffix: str) -> str:
    out: list[str] = []
    stack: list[str] = []
    cur_len = 0
    for unit in _iter_atomic_html_units(bounded):
        trial_stack = list(stack)
        _apply_html_tag_to_stack(unit, trial_stack)
        close_cost = sum(len(t) + 3 for t in trial_stack)
        if cur_len + len(unit) + close_cost + len(suffix) > limit:
            break
        out.append(unit)
        cur_len += len(unit)
        stack = trial_stack
    closing = "".join(f"</{t}>" for t in reversed(stack))
    return "".join(out) + closing + suffix


def truncate_telegram_html(s: str, limit: int = MAX_MSG_LEN) -> str:
    if limit <= 0:
        return ""
    if len(s) <= limit:
        esc_full = _escape_bare_html_lt(s)
        stack_chk: list[str] = []
        for m in _HTML_TOKEN_RE.finditer(esc_full):
            _apply_html_tag_to_stack(m.group(0), stack_chk)
        if not stack_chk and len(esc_full) <= limit:
            return esc_full
    suffix = "\n...(已截断)"
    if limit <= len(suffix):
        cap = min(len(s), limit + 128)
        raw_short = _strip_dangling_html_tail(s[:cap], cap < len(s))
        tagless = _escape_bare_html_lt(_HTML_ONLY_TAG_RE.sub("", raw_short))
        return _accumulate_html_units(tagless, limit, "")
    scan_cap = min(len(s), limit + 512)
    bounded = _escape_bare_html_lt(_strip_dangling_html_tail(s[:scan_cap], scan_cap < len(s)))
    eff_suffix = suffix if len(s) > limit or len(bounded) > limit else ""
    return _accumulate_html_units(bounded, limit, eff_suffix)


def _truncate_plain_text(s: str, limit: int = MAX_MSG_LEN) -> str:
    if limit <= 0:
        return ""
    if len(s) <= limit:
        return s
    suffix = "\n...(已截断)"
    if limit <= len(suffix):
        return s[:limit]
    return s[: limit - len(suffix)] + suffix


def sanitize(
    text: str,
    token: str = "",
    chat_id: str = "",
    limit: int = MAX_MSG_LEN,
    plain_text: bool = False,
) -> str:
    s = str(text)
    if token:
        s = s.replace(token, "***")
    if chat_id:
        s = s.replace(chat_id, "***") if plain_text else _mask_chat_id_preserving_entities(s, chat_id)
    # Credential masking is shared with colab_mcp.py / hooks via kestrel_common;
    # tg_bot keeps its extra token/chat_id masking and HTML truncation layers.
    s = kestrel_common.redact_secrets_text(s)
    if plain_text:
        return _truncate_plain_text(s, limit=limit)
    if len(s) > limit or "<" in s:
        s = truncate_telegram_html(s, limit=limit)
    return s


def log(msg: str, token: str = "", chat_id: str = "") -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    print(f"[{ts}] {sanitize(msg, token, chat_id, limit=2000, plain_text=True)}", flush=True)


def _read_text_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def _read_json_file(path: str) -> object:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_profiles_config(path: str | None = None) -> tuple[str, dict[str, dict]]:
    cfg_path = _resolve_ka_file(path, PROFILES_FILE, "profiles.json")
    if not os.path.isfile(cfg_path):
        raise RuntimeError(f"missing profiles config: {cfg_path}")
    with open(cfg_path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    if not isinstance(raw, dict):
        raise RuntimeError("profiles.json root must be a JSON object")
    raw_profiles = raw.get("profiles")
    if raw_profiles is None or (isinstance(raw_profiles, dict) and not raw_profiles):
        raw_profiles = {
            "keepalive-only": {
                "name": "Kestrel · Colab 算力控制台",
                "deploy_script": "",
            }
        }
    elif not isinstance(raw_profiles, dict):
        raise RuntimeError("profiles.json 'profiles' field must be a JSON object")
    profiles: dict[str, dict] = {}
    for pid, cfg in raw_profiles.items():
        if not isinstance(cfg, dict):
            continue
        pid_str = str(pid).strip()
        if not pid_str or not SAFE_ID_RE.match(pid_str):
            continue
        item = dict(cfg)
        item["id"] = pid_str
        raw_accts = raw.get("accounts") if isinstance(raw.get("accounts"), dict) and raw.get("accounts") else None
        top_def_a = str(raw.get("default_account") or "").strip()
        fb_acct = (top_def_a if (raw_accts and top_def_a in raw_accts) else next(iter(raw_accts))) if raw_accts else "default"
        cand_a = str(item.get("default_account") or item.get("account") or "").strip()
        eff_a = cand_a if (not raw_accts or cand_a in raw_accts) else fb_acct
        fb_slot = str(((raw_accts or {}).get(eff_a) or {}).get("slot") or (f"{((raw_accts or {}).get(eff_a) or {}).get('slot_prefix') or eff_a + '-slot'}-01" if raw_accts else "default-slot-01"))
        item.setdefault("name", pid_str)
        item.setdefault("account", eff_a or fb_acct)
        item.setdefault("slot", fb_slot)
        item.setdefault("gpu", "L4")
        item.setdefault("shape", "SHAPE_STANDARD")
        item.setdefault("local_port", 18090)
        item.setdefault("deploy_script", "")
        raw_cs = item.get("compatible_specs")
        if isinstance(raw_cs, list):
            item["compatible_specs"] = [str(x).strip().lower() for x in raw_cs if str(x).strip()]
        elif isinstance(raw_cs, str) and raw_cs.strip():
            item["compatible_specs"] = [x.strip().lower() for x in raw_cs.split(",") if x.strip()]
        else:
            item["compatible_specs"] = []
        item.setdefault("sniper_service", "")
        item.setdefault("log_file", "")
        item.setdefault("desc", "")
        profiles[pid_str] = item
    if not profiles:
        raise RuntimeError("no valid profiles in profiles.json")
    default_id = str(raw.get("default") or "").strip()
    if default_id not in profiles:
        default_id = next(iter(profiles))
    return default_id, profiles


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


def _normalize_full_slot_stem(raw: object, prefix: str = "s-") -> str:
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
    """Normalize slot/slot_prefix to lowercase [a-z][a-z0-9-]* (<= 32 chars)."""
    return _normalize_full_slot_stem(raw, prefix)[:32].rstrip("-")


def _disambiguate_slot_prefix(raw_pf: str, pf_map: dict[str, str]) -> str:
    full = _normalize_full_slot_stem(raw_pf) or "s-slot"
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


def _resolve_entry_slot_prefix(eff_raw_pref: str, pf_map: dict[str, str] | None) -> str:
    if pf_map is not None:
        return _disambiguate_slot_prefix(eff_raw_pref, pf_map)
    return normalize_slot_id(eff_raw_pref)[:28].rstrip("-")


def _ka_base_from_profiles_arg(path: str | None, resolved_cfg_path: str = "") -> str:
    if path is not None:
        return os.path.dirname(os.path.abspath(resolved_cfg_path or path))
    return KA_DIR


def _normalize_account_token_file(acct_id: str, raw_tf: object = "", base_dir: str | None = None) -> str:
    ka = base_dir if base_dir is not None else KA_DIR
    s = str(raw_tf or "").strip()
    if not s:
        return os.path.abspath(os.path.join(ka, "accounts", acct_id, ".config", "colab-cli", "token.json"))
    exp = os.path.expanduser(s)
    return os.path.abspath(exp) if os.path.isabs(exp) else os.path.abspath(os.path.join(ka, exp))


def _build_account_entry(
    acct_id: str,
    cfg: dict | None = None,
    pf_map: dict[str, str] | None = None,
    base_dir: str | None = None,
) -> dict[str, str]:
    if not SAFE_ID_RE.match(acct_id):
        raise RuntimeError(f"invalid account id: {acct_id!r}")
    base = DEFAULT_ACCOUNTS.get(acct_id, {})
    src = cfg if isinstance(cfg, dict) else {}
    tier = str(src.get("tier") or base.get("tier") or ACCOUNT_TIER_MAP.get(acct_id, acct_id)).strip()
    def_pref = f"{acct_id}-slot"
    raw_pref = str(src.get("slot_prefix") or base.get("slot_prefix") or "").strip()
    raw_slot = str(src.get("slot") or base.get("slot") or "").strip()
    if (raw_slot and not SAFE_RAW_SLOT_RE.match(raw_slot)) or (raw_pref and not SAFE_RAW_SLOT_RE.match(raw_pref)):
        raise RuntimeError(f"invalid slot/slot_prefix for {acct_id}: {raw_slot!r}/{raw_pref!r}")
    eff_raw_pref = raw_pref or (re.sub(r"-[0-9]{2}$", "", raw_slot) if re.search(r"-[0-9]{2}$", raw_slot) else def_pref)
    slot_pref = _resolve_entry_slot_prefix(eff_raw_pref, pf_map)
    slot = normalize_slot_id(raw_slot) if raw_slot else (f"{slot_pref}-01" if slot_pref else "")
    qp = str(src.get("quota_project") or base.get("quota_project") or "").strip()
    tf = _normalize_account_token_file(acct_id, src.get("token_file"), base_dir=base_dir)
    if not slot or not slot_pref or not SAFE_ID_RE.match(slot) or not SAFE_ID_RE.match(slot_pref):
        raise RuntimeError(f"invalid slot/slot_prefix for {acct_id}: {slot!r}/{slot_pref!r}")
    if not qp:
        raise RuntimeError(f"account '{acct_id}' missing quota_project")
    try:
        ms = int(src.get("max_slots") or base.get("max_slots") or DEFAULT_MAX_SLOTS_PER_ACCOUNT)
        ms = ms if 1 <= ms <= 16 else DEFAULT_MAX_SLOTS_PER_ACCOUNT
    except (TypeError, ValueError):
        ms = DEFAULT_MAX_SLOTS_PER_ACCOUNT
    raw_proxy = src.get("proxy") if "proxy" in src else base.get("proxy")
    try:
        proxy = kestrel_common.validate_account_proxy(raw_proxy)
    except ValueError as exc:
        raise ValueError(f"account '{acct_id}' invalid proxy: {kestrel_common.redact_secrets_text(exc)}") from exc
    return {
        "id": acct_id,
        "tier": tier,
        "slot_prefix": slot_pref,
        "slot": slot,
        "raw_slot_prefix": eff_raw_pref,
        "raw_slot": raw_slot,
        "quota_project": qp,
        "token_file": tf,
        "proxy": proxy,
        "max_slots": ms,
    }


def load_pool_settings(path: str | None = None) -> tuple[int, list[int]]:
    cfg_path = _resolve_ka_file(path, PROFILES_FILE, "profiles.json")
    max_slots, ports = DEFAULT_MAX_SLOTS_PER_ACCOUNT, list(DEFAULT_PORT_POOL)
    if os.path.isfile(cfg_path):
        try:
            raw = _read_json_file(cfg_path)
            if isinstance(raw, dict):
                ms = int(raw.get("max_slots_per_account") or max_slots)
                if 1 <= ms <= 16:
                    max_slots = ms
                pp = raw.get("port_pool")
                if isinstance(pp, list) and pp:
                    vp = [int(x) for x in pp if 1024 <= int(x) <= 65535 and int(x) not in (22, 1022)]
                    if vp:
                        ports = vp
        except Exception:
            pass
    return max_slots, ports


def tier_rank(tier_name: object) -> int:
    return TIER_WEIGHTS.get(str(tier_name or "").strip().lower(), 1)


def is_tier_static_eligible(acct_tier: object, min_tier: object) -> bool:
    return tier_rank(acct_tier) >= tier_rank(min_tier or "Pro")


def _normalize_spec_triple(variant: object, accelerator: object, shape: object) -> tuple[str, str, str]:
    var = str(variant or "VARIANT_GPU").strip().upper()
    acc = str(accelerator or "").strip().upper()
    if var == "VARIANT_CPU" and acc in ("", "ACCELERATOR_NONE"):
        acc = "NONE"
    shp = str(shape or "SHAPE_STANDARD").strip().upper() or "SHAPE_STANDARD"
    return var, acc, shp


def load_accounts_config(path: str | None = None) -> tuple[str, dict[str, dict]]:
    cfg_path = _resolve_ka_file(path, PROFILES_FILE, "profiles.json")
    if not os.path.isfile(cfg_path):
        raise RuntimeError(f"missing profiles config: {cfg_path}")
    ka_base = _ka_base_from_profiles_arg(path, cfg_path)
    with open(cfg_path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    if not isinstance(raw, dict):
        raise RuntimeError("profiles.json root must be a JSON object")
    accounts: dict[str, dict] = {}
    raw_accts = raw.get("accounts")
    if isinstance(raw_accts, dict) and raw_accts:
        used_prim: set[str] = set()
        pf_map: dict[str, str] = {}
        for aid, cfg in raw_accts.items():
            k = str(aid).strip()
            if k and isinstance(cfg, dict):
                built = _build_account_entry(k, cfg, pf_map=pf_map, base_dir=ka_base)
                has_explicit_slot = bool(str(cfg.get("slot") or "").strip())
                if not has_explicit_slot and built["slot"] in used_prim:
                    for idx in range(1, max(int(built["max_slots"]), len(raw_accts) + 2)):
                        cand_s = f"{built['slot_prefix']}-{idx:02d}"
                        if cand_s not in used_prim:
                            built["slot"] = cand_s
                            break
                used_prim.add(built["slot"])
                accounts[k] = built
    if not accounts:
        for aid in DEFAULT_ACCOUNTS:
            accounts[aid] = _build_account_entry(aid, base_dir=ka_base)
        for pcfg in (raw.get("profiles") or {}).values() if isinstance(raw.get("profiles"), dict) else ():
            if isinstance(pcfg, dict):
                pa = str(pcfg.get("account") or pcfg.get("default_account") or "").strip()
                qp = str(pcfg.get("quota_project") or "").strip()
                if pa and qp and SAFE_ID_RE.match(pa) and pa not in accounts:
                    accounts[pa] = _build_account_entry(pa, {"slot": pcfg.get("slot"), "quota_project": qp}, base_dir=ka_base)
    if not accounts:
        return "", {}
    def_acct = str(raw.get("default_account") or "").strip()
    if def_acct not in accounts:
        def_acct = next(iter(accounts), "")
    return def_acct, accounts


def resolve_account_alias(raw: str, accounts: dict[str, dict]) -> str:
    key = str(raw or "").strip()
    if not key:
        return ""
    if key in accounts:
        return key
    low = key.lower()
    for aid, cfg in accounts.items():
        if aid.lower() == low or str(cfg.get("tier") or "").strip().lower() == low:
            return aid
    return ""


def _write_state_atomic(st_path: str, val: str, mode: int = 0o600) -> None:
    kestrel_common.atomic_write_text(st_path, val + "\n", mode=mode)


def get_active_account(
    profiles_path: str | None = None,
    account_state_path: str | None = None,
    fallback_account: str = "",
) -> tuple[str, dict, dict[str, dict]]:
    def_acct, accounts = load_accounts_config(profiles_path)
    if not accounts:
        return "", {}, {}
    st_path = _resolve_ka_file(account_state_path, ACCOUNT_STATE_FILE, "state/tg_bot_account")
    sel = ""
    if os.path.isfile(st_path):
        try:
            with open(st_path, "r", encoding="utf-8") as f:
                sel = resolve_account_alias(f.read().strip(), accounts)
        except OSError:
            sel = ""
    if sel not in accounts:
        fb = resolve_account_alias(fallback_account, accounts) if fallback_account else ""
        sel = fb if fb in accounts else def_acct
    return sel, dict(accounts[sel]), accounts


def set_active_account(
    account_id: str,
    profiles_path: str | None = None,
    account_state_path: str | None = None,
) -> dict:
    _, accounts = load_accounts_config(profiles_path)
    res = resolve_account_alias(account_id, accounts)
    if not res or res not in accounts:
        raise KeyError(f"unknown account id: {account_id}")
    _write_state_atomic(_resolve_ka_file(account_state_path, ACCOUNT_STATE_FILE, "state/tg_bot_account"), res)
    return dict(accounts[res])


def load_hardware_catalog(path: str | None = None) -> tuple[str, dict[str, dict]]:
    cfg_path = _resolve_ka_file(path, PROFILES_FILE, "profiles.json")
    raw_cat, def_spec = None, DEFAULT_SPEC_ID
    if os.path.isfile(cfg_path):
        try:
            raw = _read_json_file(cfg_path)
            if isinstance(raw, dict):
                def_spec = str(raw.get("default_spec") or DEFAULT_SPEC_ID).strip().lower()
                if isinstance(raw.get("hardware_catalog"), dict) and raw.get("hardware_catalog"):
                    raw_cat = raw["hardware_catalog"]
        except Exception:
            raw_cat = None
    catalog: dict[str, dict] = {}
    for sid, scfg in (raw_cat or DEFAULT_HARDWARE_CATALOG).items():
        k = str(sid or "").strip().lower()
        if not k or not SAFE_ID_RE.match(k) or not isinstance(scfg, dict):
            continue
        entry = dict(DEFAULT_HARDWARE_CATALOG.get(k, {}))
        entry.update(scfg)
        entry["id"] = k
        entry.setdefault("short_label", k.upper())
        entry.setdefault("label", entry["short_label"])
        entry.setdefault("variant", "VARIANT_GPU")
        entry.setdefault("accelerator", entry["short_label"].upper())
        entry.setdefault("shape", "SHAPE_STANDARD")
        entry.setdefault("min_tier", "Pro")
        entry.pop("supports_deploy", None)
        catalog[k] = entry
    if not catalog:
        catalog = {k: dict(v, id=k) for k, v in DEFAULT_HARDWARE_CATALOG.items()}
    if def_spec not in catalog:
        def_spec = DEFAULT_SPEC_ID if DEFAULT_SPEC_ID in catalog else next(iter(catalog))
    return def_spec, catalog


def resolve_spec_alias(raw: object, catalog: dict[str, dict] | None = None) -> str:
    _, cat = load_hardware_catalog() if catalog is None else (DEFAULT_SPEC_ID, catalog)
    q = str(raw or "").strip().lower()
    if not q:
        return ""
    if q in cat:
        return q
    for sid, scfg in cat.items():
        if str(scfg.get("short_label") or "").strip().lower() == q:
            return sid
        if str(scfg.get("accelerator") or "").strip().lower() == q and scfg.get("shape") == "SHAPE_STANDARD":
            return sid
    return ""


def parse_runtime_specs_payload(payload: object, catalog: dict[str, dict] | None = None) -> list[str] | None:
    if not isinstance(payload, dict):
        return None
    items = next((payload[k] for k in ("runtimeSpecs", "specs", "items") if isinstance(payload.get(k), list)), None)
    if items is None:
        return None
    _, cat = load_hardware_catalog() if catalog is None else (DEFAULT_SPEC_ID, catalog)
    tmap = {_normalize_spec_triple(c.get("variant"), c.get("accelerator"), c.get("shape")): sid for sid, c in cat.items()}
    elig: set[str] = set()
    for item in items:
        if not isinstance(item, dict) or item.get("eligible") is not True:
            continue
        sp = item["key"] if isinstance(item.get("key"), dict) else (item["runtimeSpec"] if isinstance(item.get("runtimeSpec"), dict) else item)
        mid = tmap.get(_normalize_spec_triple(sp.get("variant"), sp.get("accelerator"), sp.get("shape")))
        if mid:
            elig.add(mid)
    return [sid for sid in cat if sid in elig]


def _read_cached_runtime_specs(acct: str, catalog: dict[str, dict], ttl: int = RUNTIME_SPECS_CACHE_TTL) -> list[str] | None:
    a = str(acct or "").strip()
    cpath = f"{KA_DIR}/state/runtime_specs_{a}.json"
    if not a or not SAFE_ID_RE.match(a) or not os.path.isfile(cpath):
        return None
    try:
        data = _read_json_file(cpath)
        specs = data.get("eligible_specs")
        if (time.time() - float(data.get("fetched_at") or 0)) <= float(ttl) and isinstance(specs, list) and specs:
            valid = [str(s) for s in specs if str(s) in catalog]
            return valid or None
    except Exception:
        return None
    return None


def refresh_account_runtime_specs(acct: str, catalog: dict[str, dict] | None = None) -> list[str] | None:
    a = str(acct or "").strip()
    mcp_bin = _resolve_repo_tool(MCP_ACCT, "bin/mcp_acct.sh")
    if not a or not SAFE_ID_RE.match(a) or not os.path.isfile(mcp_bin):
        return None
    _, cat = load_hardware_catalog() if catalog is None else (DEFAULT_SPEC_ID, catalog)
    rc, out = run_cmd([mcp_bin, a, "list_runtime_specs"], timeout=20)
    if rc != 0 or not out:
        return None
    try:
        parsed = parse_runtime_specs_payload(json.loads(out), cat)
    except Exception:
        return None
    if not parsed:
        return None
    try:
        _write_state_atomic(f"{KA_DIR}/state/runtime_specs_{a}.json", json.dumps({"fetched_at": time.time(), "account": a, "eligible_specs": parsed}, ensure_ascii=False))
    except OSError:
        pass
    return parsed


def get_account_eligible_specs(acct: str, acct_cfg: dict | None = None, catalog: dict[str, dict] | None = None) -> list[str]:
    _, cat = load_hardware_catalog() if catalog is None else (DEFAULT_SPEC_ID, catalog)
    cached = _read_cached_runtime_specs(acct, cat)
    if cached is not None:
        return [sid for sid in cat if sid in cached]
    tier = str((acct_cfg or {}).get("tier") or ACCOUNT_TIER_MAP.get(acct, "Pro"))
    return [sid for sid, scfg in cat.items() if is_tier_static_eligible(tier, scfg.get("min_tier"))]


def compute_visible_specs(account_ids: list[str], accounts: dict[str, dict], catalog: dict[str, dict] | None = None) -> list[str]:
    _, cat = load_hardware_catalog() if catalog is None else (DEFAULT_SPEC_ID, catalog)
    if not account_ids:
        return list(cat.keys())
    common: set[str] | None = None
    for aid in account_ids:
        elig = set(get_account_eligible_specs(aid, accounts.get(aid) or {}, cat))
        common = elig if common is None else (common & elig)
    return [sid for sid in cat if common is not None and sid in common]


def get_active_spec(profiles_path: str | None = None, spec_state_path: str | None = None) -> tuple[str, dict, dict[str, dict]]:
    def_spec, catalog = load_hardware_catalog(profiles_path)
    st_path = _resolve_ka_file(spec_state_path, SPEC_STATE_FILE, "state/tg_bot_spec")
    sel = ""
    if os.path.isfile(st_path):
        try:
            sel = resolve_spec_alias(_read_text_file(st_path).strip(), catalog)
        except OSError:
            sel = ""
    if sel not in catalog:
        sel = def_spec
    return sel, dict(catalog[sel]), catalog


def set_active_spec(spec_id: str, profiles_path: str | None = None, spec_state_path: str | None = None) -> dict:
    _, catalog = load_hardware_catalog(profiles_path)
    res = resolve_spec_alias(spec_id, catalog)
    if not res or res not in catalog:
        raise KeyError(f"unknown spec id: {spec_id}")
    _write_state_atomic(_resolve_ka_file(spec_state_path, SPEC_STATE_FILE, "state/tg_bot_spec"), res)
    return dict(catalog[res])


def _ensure_compatible_spec_for_accounts(account_ids: list[str], all_accounts: dict[str, dict]) -> tuple[str, dict, str]:
    cur_sid, cur_scfg, catalog = get_active_spec()
    visible = compute_visible_specs(account_ids, all_accounts, catalog)
    if not visible or cur_sid in visible:
        return cur_sid, cur_scfg, ""
    fb_sid = DEFAULT_SPEC_ID if DEFAULT_SPEC_ID in visible else visible[0]
    new_scfg = set_active_spec(fb_sid)
    old_lbl = str(cur_scfg.get("short_label") or cur_sid.upper())
    new_lbl = str(new_scfg.get("short_label") or fb_sid.upper())
    return fb_sid, new_scfg, f"默认卡型 {old_lbl} 超出当前账号可见范围，已自动切回 {new_lbl}"


def _deploy_script_within_allowed_roots(real_cand: str) -> bool:
    return kestrel_common.within_allowed_roots(real_cand, KA_DIR, _REPO_ROOT)


def _deploy_script_path_allowed(raw_script: str) -> bool:
    """Strict deploy_script validation: resolved path must stay inside
    realpath(KA_DIR) or realpath(repo root) and be a regular file when present."""
    return kestrel_common.deploy_script_path_allowed(raw_script, KA_DIR, _REPO_ROOT)


def profile_supports_spec_deploy(profile: dict | None, spec_id: str, profiles_path: str | None = None) -> bool:
    if not isinstance(profile, dict):
        return False
    p_src = profile
    if "deploy_script" not in p_src and p_src.get("id"):
        try:
            _, loaded_p = load_profiles_config(profiles_path)
            if str(p_src["id"]) in loaded_p:
                p_src = loaded_p[str(p_src["id"])]
        except Exception:
            pass
    d_script = str(p_src.get("deploy_script") or "").strip()
    if not d_script:
        return False
    # Reject existing escapes now (symlink or absolute path pointing outside the
    # allowed roots); not-yet-existing paths stay lenient here and are strictly
    # blocked at launch time by _resolve_profile_deploy_script / snipe.sh.
    for _cand in ([d_script] if os.path.isabs(d_script) else [os.path.join(KA_DIR, d_script), os.path.join(_REPO_ROOT, d_script)]):
        _real = os.path.realpath(_cand)
        if os.path.exists(_real) and not _deploy_script_within_allowed_roots(_real):
            return False
    raw_cs = p_src.get("compatible_specs")
    if isinstance(raw_cs, (list, tuple, set)):
        comp = [str(x).strip().lower() for x in raw_cs if str(x).strip()]
    elif isinstance(raw_cs, str) and raw_cs.strip():
        comp = [x.strip().lower() for x in raw_cs.split(",") if x.strip()]
    else:
        comp = []
    sid = str(spec_id or "").strip().lower()
    return (not comp) or (sid in comp)


def _raw_profile_for(profile: dict | None, profiles_path: str | None = None) -> dict:
    """Return the on-disk profile entry (bound profiles have gpu/spec overwritten by the active spec)."""
    if not isinstance(profile, dict):
        return {}
    pid = str(profile.get("id") or "").strip()
    if pid:
        try:
            _, loaded_p = load_profiles_config(profiles_path)
            if pid in loaded_p:
                return dict(loaded_p[pid])
        except Exception:
            pass
    return dict(profile)


def _profile_compatible_specs(profile: dict | None) -> list[str]:
    if not isinstance(profile, dict):
        return []
    raw_cs = profile.get("compatible_specs")
    if isinstance(raw_cs, (list, tuple, set)):
        return [str(x).strip().lower() for x in raw_cs if str(x).strip()]
    if isinstance(raw_cs, str) and raw_cs.strip():
        return [x.strip().lower() for x in raw_cs.split(",") if x.strip()]
    return []


def profile_spec_candidates(
    raw_profile: dict, acct: str, acct_cfg: dict | None, catalog: dict[str, dict]
) -> list[str]:
    """Compatible specs of a deployable profile, preferred spec (its own `gpu`) first,
    filtered by the account's eligible specs when an account is known."""
    comp = [sid for sid in _profile_compatible_specs(raw_profile) if sid in catalog]
    if not comp:
        return []
    pref = resolve_spec_alias(raw_profile.get("gpu"), catalog)
    order = ([pref] if pref in comp else []) + [sid for sid in comp if sid != pref]
    if acct:
        elig = set(get_account_eligible_specs(acct, acct_cfg or {}, catalog))
        order = [sid for sid in order if sid in elig]
    return order


def _spec_short(catalog: dict[str, dict], sid: str) -> str:
    return str((catalog.get(sid) or {}).get("short_label") or str(sid).upper())


def _sync_spec_for_profile(
    raw_profile: dict, acct: str, acct_cfg: dict | None, profiles_path: str | None = None
) -> str:
    """When the active default spec is incompatible with a deployable profile, switch it to the
    profile's own (or first compatible, account-eligible) spec. Returns a user-facing note."""
    comp = _profile_compatible_specs(raw_profile)
    if not comp or not str(raw_profile.get("deploy_script") or "").strip():
        return ""
    cur_sid, _, catalog = get_active_spec(profiles_path=profiles_path)
    if cur_sid in comp:
        return ""
    cands = profile_spec_candidates(raw_profile, acct, acct_cfg, catalog)
    comp_lbl = "/".join(_spec_short(catalog, sid) for sid in comp)
    if not cands:
        return f"⚠️ 当前账号无权使用该模型支持的卡型（{comp_lbl}），启动实例将被拦截，请先切换账号"
    try:
        set_active_spec(cands[0], profiles_path=profiles_path)
    except KeyError:
        return ""
    return f"默认卡型 {_spec_short(catalog, cur_sid)} 不兼容该模型，已自动切到 {_spec_short(catalog, cands[0])}"


def check_profile_spec_mismatch(profile: dict | None, spec_id: str) -> dict[str, object] | None:
    """Guard for one-click launch: a deployable profile on an incompatible spec would silently
    degrade to keepalive_only. Returns an error result (msg/toast/markup) or None when OK."""
    raw = _raw_profile_for(profile)
    comp = _profile_compatible_specs(raw)
    sid = str(spec_id or "").strip().lower()
    if not comp or not str(raw.get("deploy_script") or "").strip() or sid in comp:
        return None
    _, catalog = load_hardware_catalog()
    all_accts = _safe_load_accounts(profile)
    acct = str((profile or {}).get("account") or "").strip()
    acct = acct if acct in all_accts else ""
    cands = profile_spec_candidates(raw, acct, all_accts.get(acct) or {}, catalog)
    name = str(raw.get("short_name") or raw.get("name") or raw.get("id") or "当前模型")
    cur = _spec_short(catalog, sid)
    comp_lbl = "/".join(_spec_short(catalog, s) for s in comp)
    msg = (
        f"⛔ 已拦截启动：模型 <b>{esc(name)}</b> 仅支持 <b>{esc(comp_lbl)}</b>，"
        f"当前默认卡型为 <b>{esc(cur)}</b>，继续启动只会仅保活、不会部署模型。"
    )
    markup = None
    if cands:
        msg += "\n请先切换默认卡型后再启动实例（或发送 " + " / ".join(f"<code>/spec {esc(s)}</code>" for s in cands) + "）。"
        markup = {"inline_keyboard": [[{"text": f"🎛 切换默认卡型为 {_spec_short(catalog, s)}", "callback_data": f"spec:{s}"}] for s in cands]}
    else:
        msg += "\n当前账号无权使用这些卡型，请先切换到有权限的账号。"
    return {"ok": False, "msg": msg, "toast": f"⛔ {name} 不支持 {cur}，已拦截启动", "markup": markup}


def _profile_launch_spec(profile: dict) -> str:
    return str(profile.get("spec_id") or resolve_spec_alias(profile.get("gpu")) or DEFAULT_SPEC_ID).strip()


def _send_up_result(profile: dict, token: str, chat_id: str) -> None:
    mm = check_profile_spec_mismatch(profile, _profile_launch_spec(profile))
    if mm is not None:
        mk = mm.get("markup")
        send_message(token, chat_id, str(mm["msg"]), reply_markup=mk, with_keyboard=not mk)  # type: ignore[arg-type]
        return
    send_message(token, chat_id, start_sniper_for_profile(profile, token, chat_id)[0], with_keyboard=True)


def bind_profile_account(profile: dict, acct_cfg: dict, profiles_path: str | None = None) -> dict:
    item = dict(profile)
    spec_id, spec_cfg, _ = get_active_spec(profiles_path=profiles_path)
    if not acct_cfg and not str(item.get("quota_project") or "").strip():
        sl = str(item.get("slot") or "default-slot-01").strip() or "default-slot-01"
        item.update({
            "account": "", "tier": "未配置账号", "slot_prefix": "default-slot", "slot": sl,
            "quota_project": "", "token_file": "", "proxy": "",
            "sniper_service": str(item.get("sniper_service") or ""),
            "log_file": str(item.get("log_file") or f"{KA_DIR}/logs/sniper_{sl}.log"),
            "spec_id": spec_id, "spec_short": str(spec_cfg.get("short_label") or "L4"),
            "spec_label": str(spec_cfg.get("label") or "L4"), "variant": str(spec_cfg.get("variant") or "VARIANT_GPU"),
            "gpu": str(spec_cfg.get("short_label") or item.get("gpu") or "L4"),
            "accelerator": str(spec_cfg.get("accelerator") or "L4"),
            "shape": str(spec_cfg.get("shape") or item.get("shape") or "SHAPE_STANDARD"),
            "supports_deploy": profile_supports_spec_deploy(item, spec_id, profiles_path=profiles_path),
        })
        return item
    aid = str(acct_cfg.get("id") or acct_cfg.get("account") or item.get("account") or "default").strip()
    b = _build_account_entry(aid, acct_cfg or item, base_dir=_ka_base_from_profiles_arg(profiles_path))
    cur_svc = str(item.get("sniper_service") or "").strip()
    if not cur_svc or cur_svc.startswith(SNIPER_UNIT_PREFIX):
        cur_svc = f"{SNIPER_UNIT_PREFIX}{b['slot']}.service"
    cur_log = str(item.get("log_file") or "").strip()
    if not cur_log or os.path.basename(cur_log).startswith("sniper_"):
        cur_log = f"{KA_DIR}/logs/sniper_{b['slot']}.log"
    item.update({
        "account": aid, "tier": b["tier"], "slot_prefix": b["slot_prefix"], "slot": b["slot"],
        "quota_project": b["quota_project"], "token_file": b["token_file"], "proxy": b.get("proxy", ""),
        "sniper_service": cur_svc, "log_file": cur_log,
        "spec_id": spec_id, "spec_short": str(spec_cfg.get("short_label") or "L4"),
        "spec_label": str(spec_cfg.get("label") or "L4"), "variant": str(spec_cfg.get("variant") or "VARIANT_GPU"),
        "gpu": str(spec_cfg.get("short_label") or item.get("gpu") or "L4"),
        "accelerator": str(spec_cfg.get("accelerator") or "L4"),
        "shape": str(spec_cfg.get("shape") or item.get("shape") or "SHAPE_STANDARD"),
        "supports_deploy": profile_supports_spec_deploy(item, spec_id, profiles_path=profiles_path),
    })
    return item


def get_active_profile(
    profiles_path: str | None = None,
    state_path: str | None = None,
    account_state_path: str | None = None,
) -> tuple[str, dict, dict[str, dict]]:
    default_id, profiles = load_profiles_config(profiles_path)
    st_path = _resolve_ka_file(state_path, PROFILE_STATE_FILE, "state/tg_bot_profile")
    sel = ""
    if os.path.isfile(st_path):
        try:
            with open(st_path, "r", encoding="utf-8") as f:
                sel = f.read().strip()
        except OSError:
            sel = ""
    if sel not in profiles:
        sel = default_id
    fb = str(profiles[sel].get("default_account") or profiles[sel].get("account") or "").strip()
    _, acct_cfg, _ = get_active_account(profiles_path, account_state_path, fb)
    bound = {pid: bind_profile_account(pr, acct_cfg, profiles_path=profiles_path) for pid, pr in profiles.items()}
    return sel, bound[sel], bound


def set_active_profile(
    profile_id: str,
    profiles_path: str | None = None,
    state_path: str | None = None,
    account_state_path: str | None = None,
) -> dict:
    _, profiles = load_profiles_config(profiles_path)
    if profile_id not in profiles:
        raise KeyError(f"unknown profile id: {profile_id}")
    _write_state_atomic(_resolve_ka_file(state_path, PROFILE_STATE_FILE, "state/tg_bot_profile"), profile_id)
    fb = str(profiles[profile_id].get("default_account") or profiles[profile_id].get("account") or "").strip()
    aid, acct_cfg, _ = get_active_account(profiles_path, account_state_path, fb)
    spec_note = _sync_spec_for_profile(profiles[profile_id], aid, acct_cfg, profiles_path=profiles_path)
    bound = bind_profile_account(profiles[profile_id], acct_cfg, profiles_path=profiles_path)
    if spec_note:
        bound["spec_sync_note"] = spec_note
    return bound


def _get_thread_http_session() -> requests.Session:
    sess = getattr(_THREAD_HTTP_LOCAL, "session", None)
    if sess is None:
        sess = requests.Session()
        _THREAD_HTTP_LOCAL.session = sess
        with _THREAD_HTTP_SESSIONS_LOCK:
            _THREAD_HTTP_SESSIONS.append(sess)
    return sess


def _close_response_quietly(resp: object) -> None:
    close_fn = getattr(resp, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


def tg_post(
    session: requests.Session | None,
    token: str,
    chat_id: str,
    method: str,
    payload: dict | None = None,
    timeout: float = 15.0,
) -> dict:
    url = f"https://api.telegram.org/bot{token}/{method}"
    eff_sess = session if session is not None else _get_thread_http_session()
    try:
        resp = eff_sess.post(url, json=payload or {}, timeout=timeout)
    except Exception as exc:
        raise RuntimeError(sanitize(f"TG {method} network error: {exc}", token, chat_id, 400, plain_text=True)) from None
    try:
        if resp.status_code != 200:
            raise RuntimeError(
                sanitize(f"TG {method} HTTP {resp.status_code}: {resp.text[:300]}", token, chat_id, 400, plain_text=True)
            )
        try:
            data = resp.json()
        except Exception as exc:
            raise RuntimeError(sanitize(f"TG {method} bad JSON: {exc}", token, chat_id, 400, plain_text=True)) from None
    finally:
        _close_response_quietly(resp)
    if not data.get("ok"):
        raise RuntimeError(
            sanitize(f"TG {method} API error: {data.get('description', 'unknown')}", token, chat_id, 400, plain_text=True)
        )
    return data


def esc(text: object) -> str:
    return html.escape(str(text), quote=False)


def send_message(
    token: str,
    chat_id: str,
    text: str,
    reply_markup: dict | None = None,
    with_keyboard: bool = False,
    session: requests.Session | None = None,
    parse_mode: str | None = "HTML",
) -> dict | None:
    clean = sanitize(text, token, chat_id, limit=MAX_MSG_LEN, plain_text=(not bool(parse_mode)))
    if not clean.strip():
        return None
    payload: dict[str, object] = {"chat_id": chat_id, "text": clean}
    if parse_mode:
        payload["parse_mode"] = parse_mode
    if reply_markup is not None:
        payload["reply_markup"] = reply_markup
    elif with_keyboard:
        payload["reply_markup"] = BOTTOM_KEYBOARD
    return tg_post(session, token, chat_id, "sendMessage", payload, timeout=15.0)


def edit_message_text(
    session: requests.Session | None,
    token: str,
    chat_id: str,
    message_id: int,
    text: str,
    reply_markup: dict | None = None,
    parse_mode: str | None = "HTML",
) -> bool:
    clean = sanitize(text, token, chat_id, limit=MAX_MSG_LEN, plain_text=(not bool(parse_mode)))
    if not clean.strip():
        return False
    payload: dict[str, object] = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": clean,
    }
    if parse_mode:
        payload["parse_mode"] = parse_mode
    if reply_markup is not None:
        payload["reply_markup"] = reply_markup
    try:
        tg_post(session, token, chat_id, "editMessageText", payload, timeout=15.0)
        return True
    except RuntimeError as exc:
        if "message is not modified" in str(exc).lower():
            return False
        raise


def answer_callback_query(
    session: requests.Session | None,
    token: str,
    chat_id: str,
    callback_query_id: str,
    text: str = "",
    show_alert: bool = False,
) -> None:
    if not callback_query_id:
        return
    clean = sanitize(text, token, chat_id, limit=190, plain_text=True)
    payload: dict[str, object] = {
        "callback_query_id": callback_query_id,
        "show_alert": bool(show_alert),
    }
    if clean:
        payload["text"] = clean
    try:
        tg_post(session, token, chat_id, "answerCallbackQuery", payload, timeout=10.0)
    except Exception as exc:
        log(f"answerCallbackQuery warning: {exc}", token, chat_id)


def _kill_timed_out_proc_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        with contextlib.suppress(OSError):
            proc.kill()
    with contextlib.suppress(Exception):
        proc.communicate(timeout=2)


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, timeout: int = 30) -> tuple[int, str]:
    proc: subprocess.Popen | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
            start_new_session=True,
        )
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode, (out or "").strip()
    except subprocess.TimeoutExpired:
        if proc is not None:
            _kill_timed_out_proc_group(proc)
        return 124, f"command timed out after {timeout}s"
    except Exception as exc:
        if proc is not None and proc.poll() is None:
            _kill_timed_out_proc_group(proc)
        return 1, f"{type(exc).__name__}: {exc}"


def _resolve_profile_health_path(profile: dict | None) -> str:
    return kestrel_common._profile_health_path(profile) or "/health"


def _resolve_slot_health_path(slot: str, profile: dict) -> str:
    td = read_slot_task(slot) if slot else {}
    pid = str(td.get("profile_id") or "").strip()
    snapshot = td.get("profile_snapshot")
    bound_profile = _safe_load_raw_profiles_map().get(pid) if pid else None
    return _resolve_profile_health_path(bound_profile or (snapshot if isinstance(snapshot, dict) else None) or profile)


def check_health(port: int, timeout: float = 3.0, path: str = "/health") -> tuple[bool, str]:
    path = str(path or "").strip() or "/health"
    if not path.startswith("/"):
        path = f"/{path}"
    url = f"http://127.0.0.1:{int(port)}{path}"
    try:
        r = requests.get(url, timeout=timeout)
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    try:
        body = r.text.strip()
        if r.status_code == 200:
            try:
                parsed = json.loads(body) if body else None
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                err = str(parsed.get("load_error") or "").strip()
                if err:
                    return False, f"load_error: {err[:120]}"
                if "loaded" in parsed and parsed.get("loaded") is not True:
                    return False, f"loading: {body[:120]}"
            return True, body
        return False, f"HTTP {r.status_code}: {body[:120]}"
    finally:
        _close_response_quietly(r)


def _slot_from_sniper_unit(unit: str) -> str:
    u = str(unit or "").strip()
    if u.startswith(SNIPER_UNIT_PREFIX) and u.endswith(".service"):
        sl = u[len(SNIPER_UNIT_PREFIX):-len(".service")]
        return sl if SAFE_ID_RE.match(sl) else ""
    return ""


def _is_proc_non_zombie(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        st_txt = _read_text_file(f"/proc/{pid}/stat")
    except OSError:
        return False
    rp = st_txt.rfind(")")
    if rp < 0:
        return False
    return not st_txt[rp + 1 :].lstrip().startswith("Z")


def _read_proc_cmdline_parts(pid: int) -> list[str] | None:
    for attempt in range(3):
        if not _is_proc_non_zombie(pid):
            return None
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as rf:
                raw = rf.read()
        except OSError:
            return None
        parts = [seg.decode("utf-8", errors="ignore") for seg in raw.split(b"\0") if seg]
        if parts:
            return parts
        if attempt < 2:
            time.sleep(0.01)
    return None


def _extract_last_slot_arg(parts: list[str]) -> tuple[bool, str | None]:
    has_slot_arg = False
    last_slot: str | None = None
    i = 0
    while i < len(parts):
        tok = parts[i]
        if tok == "--slot":
            has_slot_arg = True
            if i + 1 < len(parts):
                last_slot = parts[i + 1]
                i += 2
                continue
            last_slot = ""
        elif tok.startswith("--slot="):
            has_slot_arg = True
            last_slot = tok[7:]
        i += 1
    return has_slot_arg, last_slot


def _cmdline_has_slot_arg(parts: list[str], slot: str) -> bool:
    norm_target = slot.strip().lower()
    if not norm_target:
        return False
    _, last_slot = _extract_last_slot_arg(parts)
    return bool(last_slot is not None and last_slot.strip().lower() == norm_target)


def _is_verified_sniper_pid(pid: int, slot: str) -> bool:
    norm_target = slot.strip().lower()
    if pid <= 1 or not norm_target:
        return False
    parts = _read_proc_cmdline_parts(pid)
    if not parts:
        return False
    allowed = {"snipe.sh", os.path.basename(_resolve_repo_tool(SNIPE_SCRIPT, "scripts/snipe.sh"))}
    if not any(os.path.basename(p) in allowed for p in parts):
        return False
    has_slot_arg, last_slot = _extract_last_slot_arg(parts)
    # Explicit CLI --slot overrides COLAB_SLOT (last occurrence wins); only fall back when omitted.
    if has_slot_arg:
        return bool(last_slot is not None and last_slot.strip().lower() == norm_target)
    try:
        with open(f"/proc/{pid}/environ", "rb") as rf:
            raw_env = rf.read()
    except OSError:
        return False
    for seg in raw_env.split(b"\0"):
        kv = seg.decode("utf-8", errors="ignore")
        if kv.startswith("COLAB_SLOT=") and kv[11:].strip().lower() == norm_target:
            return True
    return False


def _is_verified_keepalive_pid(pid: int) -> bool:
    parts = _read_proc_cmdline_parts(pid)
    return bool(parts and any(os.path.basename(p) == "keepalive.sh" for p in parts))


def _read_pid_raw_and_tokens(pid_file: str) -> tuple[str, list[str]]:
    for attempt in range(2):
        raw = _read_text_file(pid_file).strip()
        toks = raw.split()
        if toks or attempt == 1:
            return raw, toks
        time.sleep(0.01)
    return "", []


def _remove_pid_file_if_matches_raw(pid_file: str, expected_raw: str) -> None:
    if not pid_file or not os.path.isfile(pid_file):
        return
    try:
        cur_raw = _read_text_file(pid_file).strip()
    except OSError:
        return
    if cur_raw == expected_raw:
        remove_file_if_exists(pid_file)


def _remove_pid_file_if_matches(pid_file: str, expected_pid: int) -> None:
    if expected_pid <= 1 or not pid_file or not os.path.isfile(pid_file):
        return
    try:
        toks = _read_text_file(pid_file).strip().split()
        cur = int(toks[0]) if toks else 0
    except (OSError, ValueError):
        return
    if cur == expected_pid:
        remove_file_if_exists(pid_file)


def _read_live_local_pid(pid_file: str) -> int:
    if not pid_file or not os.path.isfile(pid_file):
        return 0
    raw_seen = ""
    pid = 0
    try:
        raw_seen, toks = _read_pid_raw_and_tokens(pid_file)
        pid = int(toks[0]) if toks else 0
        if pid <= 1:
            _remove_pid_file_if_matches_raw(pid_file, raw_seen)
            return 0
        os.kill(pid, 0)
    except ValueError:
        _remove_pid_file_if_matches_raw(pid_file, raw_seen)
        return 0
    except ProcessLookupError:
        _remove_pid_file_if_matches(pid_file, pid)
        return 0
    except OSError:
        return 0
    if not _is_proc_non_zombie(pid):
        _remove_pid_file_if_matches(pid_file, pid)
        return 0
    return pid


def _get_live_tracked_sniper_pid(slot: str) -> int:
    with _ACTIVE_SNIPER_PROCS_LOCK:
        tracked = _ACTIVE_SNIPER_PROCS.get(slot)
    if tracked is not None and tracked.poll() is None and tracked.pid > 1:
        return tracked.pid
    return 0


def _read_verified_sniper_pid(slot: str) -> int:
    if not slot or not SAFE_ID_RE.match(slot):
        return 0
    tracked_pid = _get_live_tracked_sniper_pid(slot)
    if tracked_pid > 1:
        return tracked_pid
    pid_file = f"{KA_DIR}/state/{slot}/sniper.pid"
    pid = _read_live_local_pid(pid_file)
    if pid > 1 and _is_verified_sniper_pid(pid, slot):
        return pid
    if pid > 1:
        _remove_pid_file_if_matches(pid_file, pid)
    return 0


def _read_verified_keepalive_pid() -> int:
    for pid_file in (f"{KA_DIR}/state/keepalive.pid", f"{KA_DIR}/keepalive.pid"):
        pid = _read_live_local_pid(pid_file)
        if pid > 1 and _is_verified_keepalive_pid(pid):
            return pid
        if pid > 1:
            _remove_pid_file_if_matches(pid_file, pid)
    return 0


def _read_dotenv_value(key: str, path: str | None = None) -> str:
    eff_path = path if path is not None else _resolve_ka_file(None, ENV_FILE, ".env")
    if not os.path.isfile(eff_path):
        return ""
    try:
        with open(eff_path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                if k.startswith("export "):
                    k = k[7:].strip()
                if k != key:
                    continue
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                    v = v[1:-1]
                return v.strip()
    except OSError:
        return ""
    return ""


def resolve_systemd_scope() -> str:
    raw = os.environ.get("KESTREL_SYSTEMD_SCOPE", "").strip().lower()
    if not raw:
        raw = _read_dotenv_value("KESTREL_SYSTEMD_SCOPE").lower()
    if raw in ("user", "system"):
        return raw
    assume_uid = os.environ.get("KESTREL_ASSUME_UID", "").strip()
    eff_uid = int(assume_uid) if assume_uid.isdigit() else os.geteuid()
    if eff_uid != 0:
        xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "").strip() or os.path.expanduser("~/.config")
        user_dir = os.path.join(xdg_cfg, "systemd", "user")
        if os.path.isfile(os.path.join(user_dir, f"{SNIPER_UNIT_PREFIX}.service")) or os.path.isfile(
            os.path.join(user_dir, "kestrel-sniper@.service")
        ):
            return "user"
    return "system"


def _build_systemd_cmd_and_env(*args: str) -> tuple[list[str], dict[str, str] | None]:
    if resolve_systemd_scope() != "user":
        return ["systemctl", "--no-ask-password", *args], None
    env = os.environ.copy()
    assume_uid = env.get("KESTREL_ASSUME_UID", "").strip()
    eff_uid = int(assume_uid) if assume_uid.isdigit() else os.geteuid()
    xdg_rt = env.get("XDG_RUNTIME_DIR", "").strip()
    if not xdg_rt:
        cand_rt = env.get("KESTREL_RUN_USER_DIR", "").strip() or f"/run/user/{eff_uid}"
        if os.path.isdir(cand_rt):
            xdg_rt = cand_rt
            env["XDG_RUNTIME_DIR"] = xdg_rt
    if xdg_rt and not env.get("DBUS_SESSION_BUS_ADDRESS", "").strip():
        bus_sock = os.path.join(xdg_rt, "bus")
        if os.path.exists(bus_sock):
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus_sock}"
    return ["systemctl", "--user", "--no-ask-password", *args], env


def _run_systemctl(*args: str, timeout: int = 20) -> tuple[int, str]:
    cmd, env = _build_systemd_cmd_and_env(*args)
    if env is not None:
        return run_cmd(cmd, env=env, timeout=timeout)
    return run_cmd(cmd, timeout=timeout)


def _is_systemd_unavailable_error(rc: int, out: str) -> bool:
    if rc == 0:
        return False
    low = (out or "").lower()
    markers = (
        "not found",
        "not-found",
        "could not be found",
        "system has not been booted with systemd",
        "failed to connect to bus",
        "interactive authentication required",
        "authentication is required",
        "access denied",
        "permission denied",
        "operation not permitted",
        "filenotfounderror",
    )
    return any(m in low for m in markers)


def _resolve_target_pgid(pid: int) -> int:
    if pid <= 1:
        return 0
    try:
        return os.getpgid(pid)
    except OSError:
        return pid


def _is_pgid_alive(pgid: int) -> bool:
    if pgid <= 1 or pgid == os.getpgrp():
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _wait_for_sniper_execve_cmdline(proc: subprocess.Popen, slot: str, timeout: float = 1.0) -> None:
    deadline = time.monotonic() + timeout
    while proc.poll() is None and not _is_verified_sniper_pid(proc.pid, slot):
        if time.monotonic() >= deadline:
            break
        time.sleep(0.002)


def _spawn_local_sniper_proc(snipe_sh: str, slot: str, log_p: str, env: dict[str, str]) -> subprocess.Popen:
    log_fd = os.open(log_p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        proc = subprocess.Popen(
            ["bash", snipe_sh, "--slot", slot],
            cwd=KA_DIR if os.path.isdir(KA_DIR) else None,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log_fd,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    finally:
        with contextlib.suppress(OSError):
            os.close(log_fd)
    _wait_for_sniper_execve_cmdline(proc, slot)
    return proc


def _has_existing_verified_sniper_locked(slot: str, pid_file: str) -> bool:
    with _ACTIVE_SNIPER_PROCS_LOCK:
        tracked = _ACTIVE_SNIPER_PROCS.get(slot)
    if tracked is not None and tracked.poll() is None and tracked.pid > 1:
        return True
    pid = _read_live_local_pid(pid_file)
    if pid > 1 and _is_verified_sniper_pid(pid, slot):
        return True
    if pid > 1:
        _remove_pid_file_if_matches(pid_file, pid)
    return False


def _start_sniper_reaper_thread(slot: str, pid_file: str, proc: subprocess.Popen) -> None:
    def _reap() -> None:
        try:
            proc.wait()
        finally:
            with _ACTIVE_SNIPER_PROCS_LOCK:
                if _ACTIVE_SNIPER_PROCS.get(slot) is proc:
                    _ACTIVE_SNIPER_PROCS.pop(slot, None)
            _remove_pid_file_if_matches(pid_file, proc.pid)

    threading.Thread(target=_reap, name=f"sniper-reap-{slot}-{proc.pid}", daemon=True).start()


def _abort_failed_sniper_registration(slot: str, pid_file: str, proc: subprocess.Popen) -> None:
    with _ACTIVE_SNIPER_PROCS_LOCK:
        if _ACTIVE_SNIPER_PROCS.get(slot) is proc:
            _ACTIVE_SNIPER_PROCS.pop(slot, None)
    _signal_process_tree(proc.pid, signal.SIGKILL)
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=1.0)
    _remove_pid_file_if_matches(pid_file, proc.pid)


def _start_local_sniper_fallback(slot: str) -> tuple[bool, str]:
    snipe_sh = _resolve_repo_tool(SNIPE_SCRIPT, "scripts/snipe.sh")
    if not os.path.isfile(snipe_sh):
        return False, f"missing snipe script: {snipe_sh}"
    os.makedirs(f"{KA_DIR}/logs", exist_ok=True)
    os.makedirs(f"{KA_DIR}/state/{slot}", exist_ok=True)
    pid_file = f"{KA_DIR}/state/{slot}/sniper.pid"
    env = os.environ.copy()
    env["KESTREL_HOME"] = KA_DIR
    env["KA_DIR"] = KA_DIR
    # S1: hand the resolved scope to snipe.sh/kestrel_common.py so unit probes
    # use the same bus as tg_bot's own systemctl calls.
    env["KESTREL_RESOLVED_SYSTEMD_SCOPE"] = resolve_systemd_scope()
    log_p = slot_log_path(slot)
    try:
        with _get_sniper_slot_lock(slot):
            if _has_existing_verified_sniper_locked(slot, pid_file):
                return True, ""
            proc = _spawn_local_sniper_proc(snipe_sh, slot, log_p, env)
            if proc.pid <= 1:
                proc.wait()
                return False, f"invalid pid={proc.pid}"
            fast_rc = proc.poll()
            if fast_rc is not None:
                if fast_rc == 0:
                    return True, ""
                tail = "\n".join(read_tail_lines(log_p, 3)).strip()
                return False, (tail or f"rc={fast_rc}")
            with _ACTIVE_SNIPER_PROCS_LOCK:
                _ACTIVE_SNIPER_PROCS[slot] = proc
            _start_sniper_reaper_thread(slot, pid_file, proc)
            try:
                _write_state_atomic(pid_file, str(proc.pid))
            except BaseException:
                _abort_failed_sniper_registration(slot, pid_file, proc)
                raise
        return True, ""
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _record_sniper_pid_and_pgid(pid: int, pids: list[int], pgids: set[int], own_pgrp: int) -> None:
    if pid not in pids:
        pids.append(pid)
    pg = _resolve_target_pgid(pid)
    if pg > 1 and pg != own_pgrp:
        pgids.add(pg)


def _collect_local_sniper_stop_targets(
    slot: str, pid_file: str
) -> tuple[list[int], set[int], subprocess.Popen | None]:
    with _ACTIVE_SNIPER_PROCS_LOCK:
        tracked = _ACTIVE_SNIPER_PROCS.get(slot)
    pids: list[int] = []
    pgids: set[int] = set()
    own_pgrp = os.getpgrp()
    if tracked is not None and tracked.poll() is None and tracked.pid > 1:
        _record_sniper_pid_and_pgid(tracked.pid, pids, pgids, own_pgrp)
    file_pid = _read_live_local_pid(pid_file)
    if file_pid > 1:
        if file_pid in pids or _is_verified_sniper_pid(file_pid, slot):
            _record_sniper_pid_and_pgid(file_pid, pids, pgids, own_pgrp)
        else:
            _remove_pid_file_if_matches(pid_file, file_pid)
    return pids, pgids, tracked


def _signal_sniper_targets(pids: list[int], pgids: set[int], sig: int) -> None:
    own_pgrp = os.getpgrp()
    for pg in pgids:
        if pg > 1 and pg != own_pgrp:
            with contextlib.suppress(OSError):
                os.killpg(pg, sig)
    for pid in pids:
        _signal_process_tree(pid, sig)


def _are_sniper_targets_alive(
    slot: str, pids: list[int], pgids: set[int], tracked: subprocess.Popen | None
) -> bool:
    if tracked is not None:
        tracked.poll()
    if any(_is_pgid_alive(pg) for pg in pgids):
        return True
    for pid in pids:
        if tracked is not None and pid == tracked.pid:
            if tracked.poll() is None:
                return True
        elif _is_verified_sniper_pid(pid, slot):
            return True
    return False


def _retire_stopped_sniper_proc(slot: str, tracked: subprocess.Popen | None) -> None:
    if tracked is None:
        return
    with contextlib.suppress(subprocess.TimeoutExpired):
        tracked.wait(timeout=1.0)
    if tracked.poll() is not None:
        with _ACTIVE_SNIPER_PROCS_LOCK:
            if _ACTIVE_SNIPER_PROCS.get(slot) is tracked:
                _ACTIVE_SNIPER_PROCS.pop(slot, None)


def _wait_for_sniper_sigterm_grace(
    slot: str, pids: list[int], pgids: set[int], tracked: subprocess.Popen | None, grace: float = 2.0
) -> None:
    deadline = time.monotonic() + grace
    ticks = 0
    while time.monotonic() < deadline and _are_sniper_targets_alive(slot, pids, pgids, tracked):
        time.sleep(0.02)
        ticks += 1
        if ticks % 5 == 0:
            _signal_sniper_targets(pids, pgids, signal.SIGTERM)


def _drain_sniper_pgids(pgids: set[int], attempts: int = 50) -> None:
    for _ in range(attempts):
        if not any(_is_pgid_alive(pg) for pg in pgids):
            return
        time.sleep(0.01)


def _stop_local_sniper_fallback(slot: str) -> bool:
    if not slot or not SAFE_ID_RE.match(slot):
        return False
    pid_file = f"{KA_DIR}/state/{slot}/sniper.pid"
    pids, pgids, tracked = _collect_local_sniper_stop_targets(slot, pid_file)
    if not pids:
        return False
    _signal_sniper_targets(pids, pgids, signal.SIGTERM)
    _wait_for_sniper_sigterm_grace(slot, pids, pgids, tracked)
    if _are_sniper_targets_alive(slot, pids, pgids, tracked):
        _signal_sniper_targets(pids, pgids, signal.SIGKILL)
    _retire_stopped_sniper_proc(slot, tracked)
    _drain_sniper_pgids(pgids)
    for pid in pids:
        _remove_pid_file_if_matches(pid_file, pid)
    return True


def systemctl_is_active(unit: str) -> str:
    if not unit:
        return "none"
    if unit == KEEPALIVE_SERVICE and _read_verified_keepalive_pid() > 0:
        return "active"
    sl = _slot_from_sniper_unit(unit)
    if sl and _read_verified_sniper_pid(sl) > 0:
        return "active"
    rc, out = _run_systemctl("is-active", unit, timeout=10)
    if _is_systemd_unavailable_error(rc, out):
        return "not-found"
    return out.splitlines()[0].strip() if out else "unknown"


def read_tail_lines(log_file: str, n: int) -> list[str]:
    if not log_file or not os.path.isfile(log_file) or n <= 0:
        return []
    with open(log_file, "r", encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    return lines[-n:]


def is_noise_log_line(raw: str) -> bool:
    if not raw or not raw.strip():
        return True
    if LOG_NOISE_RE.search(raw):
        return True
    body = LOG_PREFIX_RE.sub("", raw).strip()
    if not body:
        return True
    return bool(BODY_NOISE_RE.match(body))


def collect_clean_log_lines(
    raw_lines: list[str],
    n: int = 12,
    token: str = "",
    chat_id: str = "",
    max_chars: int = 3200,
) -> list[str]:
    cleaned: list[str] = []
    for raw in raw_lines:
        if is_noise_log_line(raw):
            continue
        compact = LOG_PREFIX_RE.sub(r"\1 ", raw).strip()
        if not compact:
            continue
        masked = sanitize(compact, token, chat_id, limit=240, plain_text=True)
        if masked.strip():
            cleaned.append(masked)
    picked = cleaned[-n:] if n > 0 else []
    while len(picked) > 1 and len("\n".join(picked)) > max_chars:
        picked.pop(0)
    return picked


def format_log_lines(
    raw_lines: list[str],
    n: int = 12,
    token: str = "",
    chat_id: str = "",
    max_chars: int = 3200,
) -> str:
    picked = collect_clean_log_lines(raw_lines, n=n, token=token, chat_id=chat_id, max_chars=max_chars)
    joined = "\n".join(picked)
    if len(joined) > max_chars:
        joined = joined[-max_chars:]
    return esc(joined)


def tail_log(log_file: str, n: int, token: str = "", chat_id: str = "") -> str:
    return format_log_lines(read_tail_lines(log_file, max(n * 4, 40)), n=n, token=token, chat_id=chat_id)


SLOT_LOG_LINE_RE = re.compile(
    r"^\[(?:(\d{4}-\d{2}-\d{2})\s+)?(\d{2}:\d{2}:\d{2})(?:\s+[A-Z]{2,5})?\]\s*(?:\[([A-Za-z0-9][A-Za-z0-9._-]{0,28}-\d{2})\]\s*)?(.*)$"
)


class _TasksFileLock:
    _rlock = threading.RLock()
    _depth = 0
    _shared_fp = None

    @classmethod
    def _open_and_flock(cls) -> None:
        lock_p = f"{KA_DIR}/state/tasks.lock"
        os.makedirs(os.path.dirname(lock_p), exist_ok=True)
        fp = open(lock_p, "a+", encoding="utf-8")
        try:
            with contextlib.suppress(OSError):
                os.chmod(lock_p, 0o600)
            fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
        except BaseException:
            fp.close()
            raise
        cls._shared_fp = fp

    def __enter__(self) -> "_TasksFileLock":
        cls = type(self)
        cls._rlock.acquire()
        try:
            if cls._depth == 0:
                cls._open_and_flock()
            cls._depth += 1
        except BaseException:
            cls._rlock.release()
            raise
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        cls = type(self)
        try:
            cls._depth = max(0, cls._depth - 1)
            if cls._depth == 0 and cls._shared_fp is not None:
                fp = cls._shared_fp
                cls._shared_fp = None
                try:
                    fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
                finally:
                    fp.close()
        finally:
            cls._rlock.release()


def sniper_unit_for_slot(slot: str) -> str:
    return f"{SNIPER_UNIT_PREFIX}{slot}.service"


def slot_log_path(slot: str) -> str:
    return f"{KA_DIR}/logs/sniper_{slot}.log"


def _account_display_label(aid: str, all_accts: dict[str, dict]) -> str:
    acfg = all_accts.get(aid) or {}
    tier = str(acfg.get("tier") or ACCOUNT_TIER_MAP.get(aid, aid)).strip() or aid
    same_cnt = sum(
        1 for k, c in all_accts.items()
        if (str((c or {}).get("tier") or ACCOUNT_TIER_MAP.get(k, k)).strip() or k).lower() == tier.lower()
    )
    return f"{tier} ({aid})" if (same_cnt > 1 and tier != aid) else tier


SLOT_STATE_LABELS_ZH = {
    "online": "运行中",
    "sniping": "启动中",
    "deploying": "部署中",
    "deploy_failed": "部署失败",
    "tunnel_down": "连接断开",
    "dead": "已失效",
    "stopped": "已停止",
    "quota_capped": "并发已达上限",
    "entitlement_error": "无该规格权限",
}


def _slot_state_label_zh(state: object) -> str:
    """把内部状态枚举映射为面向用户的规范中文状态，避免日常文案吐出英文枚举。"""
    raw = str(state or "").strip()
    if not raw:
        return "状态未知"
    return SLOT_STATE_LABELS_ZH.get(raw, raw)


SERVICE_STATE_LABELS_ZH = {
    "active": "运行中",
    "activating": "启动中",
    "reloading": "重新加载中",
    "deactivating": "停止中",
    "inactive": "已停止",
    "failed": "异常",
    "not-found": "未安装",
    "none": "未安装",
    "unknown": "状态未知",
    "masked": "已禁用",
    "masked-runtime": "已禁用",
    "maintenance": "维护中",
    "refreshing": "重载中",
    "bad": "配置异常",
}


def _service_state_label_zh(state: object) -> str:
    """后台服务状态的中文展示（未知取值原样返回，由调用方做 HTML 转义）。"""
    raw = str(state or "").strip()
    if not raw:
        return "状态未知"
    return SERVICE_STATE_LABELS_ZH.get(raw, raw)


UNKNOWN_SLOT_LABEL = "未识别实例"


def _slot_account_for_display(slot: str, all_accts: dict[str, dict] | None = None) -> str:
    """展示层账号归属：仅当当前账号配置确实拥有该 slot 时返回账号 ID，否则返回空串。

    与 account_of_slot 的差别是绝不回落到「当前默认账号」，避免已移除账号的历史 slot
    被错归到默认账号 tier。
    """
    s = str(slot or "").strip()
    if not s:
        return ""
    accts = all_accts if all_accts is not None else _safe_load_accounts()
    td = read_slot_task(s)
    ta = str(td.get("account") or "").strip()
    sa = ""
    ap = f"{KA_DIR}/state/{s}/account"
    if os.path.isfile(ap):
        try:
            sa = _read_text_file(ap).strip()
        except OSError:
            sa = ""
    if accts:
        if ta and ta in accts:
            return ta
        if sa and sa in accts:
            return sa
    else:
        for cand in (ta, sa):
            if cand and SAFE_ID_RE.match(cand):
                return cand
    ns = normalize_slot_id(s)
    for aid, cfg in accts.items():
        c_slot = str(cfg.get("slot") or "").strip()
        r_slot = str(cfg.get("raw_slot") or "").strip()
        if s == c_slot or (r_slot and s == r_slot) or (ns and ns == c_slot):
            return aid
    pref_pairs: list[tuple[str, str]] = []
    for aid, cfg in accts.items():
        c_pref = str(cfg.get("slot_prefix") or "").strip()
        r_pref = str(cfg.get("raw_slot_prefix") or "").strip()
        if c_pref:
            pref_pairs.append((c_pref, aid))
        if r_pref and r_pref != c_pref:
            pref_pairs.append((r_pref, aid))
    for pref, aid in sorted(pref_pairs, key=lambda x: len(x[0]), reverse=True):
        if s.startswith(pref + "-") or (ns and ns.startswith(pref + "-")):
            return aid
    return ""


def _slot_display_base(acct: str, accts: dict[str, dict], fallback_tier: str = "") -> str:
    """展示名基座：已知账号用账号展示名；无账号配置时退回记录 tier；匹配不到用中性标签。"""
    if acct and acct in accts:
        return _account_display_label(acct, accts)
    if not accts:
        return str(fallback_tier or "").strip() or acct or UNKNOWN_SLOT_LABEL
    return UNKNOWN_SLOT_LABEL


def _slot_display_group_key(s: dict, all_accts: dict[str, dict] | None) -> str:
    accts = all_accts if all_accts is not None else _safe_load_accounts()
    acct = str(s.get("account") or "").strip()
    if acct and (not accts or acct in accts):
        return acct
    resolved = _slot_account_for_display(str(s.get("slot") or ""), accts)
    if resolved:
        return resolved
    return acct


def _build_slot_display_map(
    slots: list[dict], all_accts: dict[str, dict] | None = None, profile: dict | None = None
) -> dict[str, str]:
    """按账号分组生成用户侧实例展示名，隐藏内部 slot 代号与端口。

    单账号仅有 1 个活跃实例时不带序号（Ultra · G4）；
    同账号有 2 个及以上活跃实例时按顺序附加 #1、#2（Ultra #1 · G4）。
    """
    accts = all_accts if all_accts is not None else _safe_load_accounts(profile)
    grouped: dict[str, list[dict]] = {}
    for s in slots or []:
        if not isinstance(s, dict):
            continue
        grouped.setdefault(_slot_display_group_key(s, accts), []).append(s)
    out: dict[str, str] = {}
    for acct, items in grouped.items():
        base = _slot_display_base(acct, accts, str(items[0].get("tier") or ""))
        multi = len(items) > 1
        for idx, s in enumerate(items, start=1):
            slot = str(s.get("slot") or "").strip()
            if not slot:
                continue
            spec = str(s.get("spec_short") or s.get("spec_label") or "").strip() or "实例"
            out[slot] = f"{base} #{idx} · {spec}" if multi else f"{base} · {spec}"
    return out


def _slot_has_local_activity(slot: str) -> bool:
    """仅看本地状态文件判定实例是否处于活跃（不调用 systemctl，供展示层使用）。"""
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        return False
    if os.path.isfile(f"{KA_DIR}/want/{s}") or os.path.isfile(f"{KA_DIR}/state/{s}/stop-pending"):
        return True
    if _has_fresh_create_inflight(s):
        return True
    return _has_fresh_pending_task(s)


def _account_active_slot_names(acct: str, all_accts: dict[str, dict] | None = None) -> list[str]:
    accts = all_accts if all_accts is not None else _safe_load_accounts()
    if not acct:
        return []
    cfg = accts.get(acct) or {}
    out: list[str] = []
    for cand in account_slot_candidates(acct, cfg):
        if _slot_has_local_activity(cand):
            out.append(cand)
    for name in sorted(_iter_disk_slot_names()):
        if name in out:
            continue
        if _slot_has_local_activity(name) and _slot_account_for_display(name, accts) == acct:
            out.append(name)
    return out


def _format_slot_user_label(
    slot: str,
    tier: str = "",
    spec_short: str = "",
    slots: list[dict] | None = None,
    all_accts: dict[str, dict] | None = None,
    profile: dict | None = None,
) -> str:
    """单个实例的用户侧展示名（不含端口与内部 slot 代号）。

    slots 传入时与 _build_slot_display_map 完全同一口径；未传入时按同账号活跃展示槽位
    计数对齐同一判定，账号无法匹配时使用中性标签而非默认账号 tier。
    """
    s = str(slot or "").strip()
    accts = all_accts if all_accts is not None else _safe_load_accounts(profile)
    if isinstance(slots, list) and slots:
        mapped = _build_slot_display_map(slots, accts, profile).get(s)
        if mapped:
            return mapped
    acct = _slot_account_for_display(s, accts) if s else ""
    base = _slot_display_base(acct, accts, tier)
    actives = _account_active_slot_names(acct, accts) if (acct and acct in accts) else []
    if s and s not in actives:
        actives = actives + [s]
    idx_part = f" #{actives.index(s) + 1}" if (len(actives) > 1 and s in actives) else ""
    spec = str(spec_short or "").strip()
    if not spec and s:
        td = read_slot_task(s)
        spec = str(td.get("spec_label") or td.get("spec_id") or "").strip()
    return f"{base}{idx_part} · {spec}" if spec else f"{base}{idx_part}"


def _slot_model_label(slot: str, profile: dict | None = None) -> str:
    """实例当前承载的模型短名，仅保活实例统一显示「仅保活」。"""
    td = read_slot_task(slot)
    if str(td.get("deploy_mode") or "") == "keepalive_only" or str(td.get("profile_id") or "") == "keepalive-only":
        return "仅保活"
    profiles_map = _safe_load_raw_profiles_map()
    entry = profiles_map.get(str(td.get("profile_id") or "").strip())
    if isinstance(entry, dict):
        return get_model_short_name(entry)
    if isinstance(profile, dict) and profile:
        return get_model_short_name(profile)
    return "默认模型"


def _safe_load_accounts(profile: dict | None = None) -> dict[str, dict]:
    try:
        return load_accounts_config()[1]
    except Exception:
        if isinstance(profile, dict) and profile.get("account"):
            aid = str(profile["account"]).strip()
            raw_sl = str(profile.get("slot") or "").strip()
            pref = str(profile.get("slot_prefix") or (re.sub(r"-[0-9]{2}$", "", raw_sl) if re.search(r"-[0-9]{2}$", raw_sl) else f"{aid}-slot")).strip()
            sl = raw_sl or f"{pref}-01"
            return {
                aid: {
                    "id": aid,
                    "tier": str(profile.get("tier") or aid).strip(),
                    "slot_prefix": pref,
                    "slot": sl,
                    "quota_project": str(profile.get("quota_project") or "").strip(),
                    "token_file": _normalize_account_token_file(aid, profile.get("token_file")),
                    "max_slots": DEFAULT_MAX_SLOTS_PER_ACCOUNT,
                }
            }
        return {}


def account_slot_candidates(acct: str, acct_cfg: dict | None = None, max_slots: int | None = None) -> list[str]:
    src_cfg = acct_cfg if isinstance(acct_cfg, dict) and acct_cfg else (_safe_load_accounts().get(acct) or {})
    if src_cfg.get("slot_prefix") and src_cfg.get("slot"):
        pref, prim = str(src_cfg["slot_prefix"]).strip(), str(src_cfg["slot"]).strip()
    else:
        cfg = _build_account_entry(acct, dict(src_cfg, quota_project=src_cfg.get("quota_project") or "placeholder"))
        pref, prim = cfg["slot_prefix"], cfg["slot"]
    cfg_ms = src_cfg.get("max_slots")
    ms = int(cfg_ms) if (max_slots is None and isinstance(cfg_ms, int) and 1 <= cfg_ms <= 16) else (max_slots if max_slots is not None else load_pool_settings()[0])
    cands = [f"{pref}-{idx:02d}" for idx in range(1, ms + 1)]
    if prim and SAFE_ID_RE.match(prim) and prim not in cands:
        cands = ([prim] + cands)[:ms]
    return cands


def account_of_slot(slot: str, all_accounts: dict[str, dict] | None = None) -> str:
    s = str(slot or "").strip()
    accts = all_accounts if all_accounts is not None else _safe_load_accounts()
    td = read_slot_task(s)
    ta = str(td.get("account") or "").strip()
    sa = ""
    ap = f"{KA_DIR}/state/{s}/account"
    if os.path.isfile(ap):
        try:
            sa = _read_text_file(ap).strip()
        except OSError:
            sa = ""
    if accts:
        if ta and ta in accts:
            return ta
        if sa and sa in accts:
            return sa
    else:
        for cand in (ta, sa):
            if cand and SAFE_ID_RE.match(cand):
                return cand
    ns = normalize_slot_id(s)
    for aid, cfg in accts.items():
        c_slot = str(cfg.get("slot") or "").strip()
        r_slot = str(cfg.get("raw_slot") or "").strip()
        if s == c_slot or (r_slot and s == r_slot) or (ns and ns == c_slot):
            return aid
    pref_pairs: list[tuple[str, str]] = []
    for aid, cfg in accts.items():
        c_pref = str(cfg.get("slot_prefix") or "").strip()
        r_pref = str(cfg.get("raw_slot_prefix") or "").strip()
        if c_pref:
            pref_pairs.append((c_pref, aid))
        if r_pref and r_pref != c_pref:
            pref_pairs.append((r_pref, aid))
    for pref, aid in sorted(pref_pairs, key=lambda x: len(x[0]), reverse=True):
        if s.startswith(pref + "-") or (ns and ns.startswith(pref + "-")):
            return aid

    for cand in (ta, sa):
        if cand and SAFE_ID_RE.match(cand):
            return cand
    try:
        return load_accounts_config()[0] or "default"
    except Exception:
        return next(iter(accts), "default")


def read_slot_task(slot: str) -> dict:
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        return {}
    t_path = f"{KA_DIR}/state/tasks/{s}.json"
    if not os.path.isfile(t_path):
        return {}
    try:
        data = _read_json_file(t_path)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def write_slot_task(slot: str, payload: dict) -> dict:
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        raise ValueError(f"invalid slot: {slot!r}")
    with _TasksFileLock():
        t_dir = f"{KA_DIR}/state/tasks"
        os.makedirs(t_dir, exist_ok=True)
        data = dict(payload)
        data["slot"] = s
        data["updated_at"] = time.time()
        data.setdefault("created_at", data["updated_at"])
        _write_state_atomic(f"{t_dir}/{s}.json", json.dumps(data, ensure_ascii=False, indent=2))
        if data.get("account"):
            _write_state_atomic(f"{KA_DIR}/state/{s}/account", str(data["account"]))
    return data


def mark_slot_task_stopped(slot: str) -> None:
    with _TasksFileLock():
        cur = read_slot_task(slot)
        if cur:
            cur["status"] = "stopped"
            cur.pop("runtime_name", None)
            write_slot_task(slot, cur)


def _has_fresh_pending_task(slot: str, max_age_sec: float = 45.0) -> bool:
    if os.path.isfile(f"{KA_DIR}/dead/{slot}"):
        return False
    td = read_slot_task(slot)
    if str(td.get("status") or "") not in ("sniping", "deploying"):
        return False
    ts = float(td.get("updated_at") or td.get("created_at") or 0.0)
    return ts > 0 and (time.time() - ts) < max_age_sec


def is_slot_occupied(slot: str) -> bool:
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        return False
    if os.path.isfile(f"{KA_DIR}/want/{s}") or os.path.isfile(f"{KA_DIR}/state/{s}/stop-pending"):
        return True
    if _has_fresh_create_inflight(s):
        return True
    if systemctl_is_active(sniper_unit_for_slot(s)) not in SNIPER_STOPPED_STATES:
        return True
    return _has_fresh_pending_task(s)


def _iter_disk_slot_names() -> set[str]:
    names: set[str] = set()
    for sub in ("want", "bound"):
        sdir = f"{KA_DIR}/{sub}"
        if os.path.isdir(sdir):
            names.update(fn for fn in os.listdir(sdir) if SAFE_ID_RE.match(fn))
    tdir = f"{KA_DIR}/state/tasks"
    if os.path.isdir(tdir):
        names.update(fn[:-5] for fn in os.listdir(tdir) if fn.endswith(".json") and SAFE_ID_RE.match(fn[:-5]))
    return names


def _occupied_account_slots_on_disk(acct: str, all_accts: dict[str, dict]) -> set[str]:
    return {
        fn for fn in _iter_disk_slot_names()
        if is_slot_occupied(fn) and account_of_slot(fn, all_accts) == acct
    }


def _prioritize_preferred_slot(cands: list[str], preferred_slot: str) -> list[str]:
    if not preferred_slot:
        return cands
    for p_cand in (preferred_slot, normalize_slot_id(preferred_slot)):
        if p_cand and p_cand in cands:
            return [p_cand] + [c for c in cands if c != p_cand]
    return cands


def allocate_slot_for_account(
    acct: str,
    acct_cfg: dict | None = None,
    preferred_slot: str = "",
    excluded_slots: set[str] | None = None,
) -> str | None:
    cands = _prioritize_preferred_slot(account_slot_candidates(acct, acct_cfg), preferred_slot)
    all_accts = _safe_load_accounts()
    live_acct_slots = _occupied_account_slots_on_disk(acct, all_accts) if all_accts else set()
    if cands and len(live_acct_slots) >= len(cands):
        return None
    blocked = (excluded_slots or set()) | {normalize_slot_id(x) for x in live_acct_slots if x}
    for s in cands:
        if s in blocked or is_slot_occupied(s):
            continue
        remove_file_if_exists(f"{KA_DIR}/bound/{s}")
        remove_file_if_exists(f"{KA_DIR}/dead/{s}")
        _clear_slot_transient_state(s, include_inflight=False)
        mark_slot_task_stopped(s)
        return s
    return None


def _get_listening_ports() -> set[int]:
    rc, out = run_cmd(["ss", "-ltn"], timeout=5)
    ports: set[int] = set()
    if rc != 0 or not out:
        return ports
    for line in out.splitlines():
        for m in re.findall(r":(\d{4,5})(?:\s|$)", line):
            try:
                ports.add(int(m))
            except ValueError:
                pass
    return ports


def _profile_uses_no_tunnel(profile: dict | None) -> bool:
    return (
        isinstance(profile, dict)
        and "local_port" in profile
        and profile["local_port"] is not None
        and int(profile["local_port"]) == 0
    )


def _resolve_explicit_port(mapping: dict | None, fallback: int = 18090) -> int:
    if isinstance(mapping, dict) and "local_port" in mapping and mapping["local_port"] is not None:
        return int(mapping["local_port"])
    if _profile_uses_no_tunnel(mapping):
        return 0
    return int(fallback)


def _load_profiles_for_task_fallback() -> dict:
    try:
        return load_profiles_config()[1] or {}
    except Exception:
        return {}


def _extract_extra_local_ports(mapping: dict | None, exclude_port: int = 0) -> list[int]:
    if not isinstance(mapping, dict):
        return []
    blocks: list[dict] = [mapping]
    for sub_key in ("llama_server", "krea2", "profile_snapshot"):
        sub = mapping.get(sub_key)
        if isinstance(sub, dict):
            blocks.append(sub)
            for nested_key in ("llama_server", "krea2"):
                nested = sub.get(nested_key)
                if isinstance(nested, dict):
                    blocks.append(nested)
    out: list[int] = []
    for blk in blocks:
        raw = blk.get("extra_local_ports")
        if not isinstance(raw, (list, tuple)):
            continue
        for item in raw:
            with contextlib.suppress(TypeError, ValueError):
                p = int(item)
                if 1 <= p <= 65535 and p != exclude_port and p not in out:
                    out.append(p)
    return out


def _task_extra_local_ports(td: dict | None, profiles: dict | None = None) -> list[int]:
    """A task's extra_local_ports, falling back to its profile for v0.4.2 tasks.

    M3: a task written before `extra_local_ports` existed carries no such key
    while the slot's dual-mode secondary tunnel is still listening, so fall back
    to `profile_snapshot` and then to the current profile definition.
    """
    if not isinstance(td, dict):
        return []
    raw_ports = td.get("extra_local_ports")
    if isinstance(raw_ports, (list, tuple)):
        return kestrel_common.normalize_port_list(raw_ports)
    if "extra_local_ports" in td and raw_ports is not None:
        return []
    nested_ports: list[int] = []
    for sub_key in ("llama_server", "krea2"):
        sub = td.get(sub_key)
        if isinstance(sub, dict):
            for ep in kestrel_common.normalize_port_list(sub.get("extra_local_ports")):
                if ep not in nested_ports:
                    nested_ports.append(ep)
    if nested_ports:
        return nested_ports
    ports = kestrel_common.profile_extra_local_ports(td.get("profile_snapshot"))
    if ports:
        return ports
    pid = str(td.get("profile_id") or "").strip()
    if not pid:
        return []
    profs = profiles if isinstance(profiles, dict) else _load_profiles_for_task_fallback()
    return kestrel_common.profile_extra_local_ports(profs.get(pid))


def _collect_task_all_ports(td: dict | None, primary_fallback: int = 0) -> list[int]:
    if not isinstance(td, dict):
        return [primary_fallback] if primary_fallback > 0 else []
    ports: list[int] = []
    primary = _resolve_explicit_port(td, primary_fallback) if ("local_port" in td and td["local_port"] is not None) else int(primary_fallback or 0)
    if primary > 0:
        ports.append(primary)
    extras = _task_extra_local_ports(td)
    if str(td.get("status") or "").strip() == "deploying":
        for ep in _extract_extra_local_ports(td, exclude_port=primary):
            if ep not in extras:
                extras.append(ep)
    for ep in extras:
        if ep != primary and ep not in ports:
            ports.append(ep)
    return ports


def _collect_claimed_ports(exclude_slots: set[str] | None = None) -> set[int]:
    claimed: set[int] = set()
    t_dir = f"{KA_DIR}/state/tasks"
    if not os.path.isdir(t_dir):
        return claimed
    skip = exclude_slots or set()
    for fn in os.listdir(t_dir):
        if not fn.endswith(".json") or fn.startswith("."):
            continue
        slot = fn[:-5]
        if slot in skip:
            continue
        td = read_slot_task(slot)
        st = str(td.get("status") or "")
        if st in ("sniping", "deploying", "online", "deploy_failed") and is_slot_occupied(slot):
            claimed |= kestrel_common.slot_port_set(td.get("local_port"), _task_extra_local_ports(td))
            for pt in _collect_task_all_ports(td, 0):
                claimed.add(pt)
    return claimed


def _profile_extra_ports_busy(
    profile: dict | None, exclude_slots: set[str] | None = None, own_ports: set[int] | None = None,
    reserved_ports: set[int] | None = None,
) -> bool:
    """Check claims unconditionally; exempt own ports only from listener probes."""
    extras = kestrel_common.profile_extra_local_ports(profile)
    if not extras:
        return False
    claimed = _collect_claimed_ports(exclude_slots=exclude_slots) | (reserved_ports or set())
    if any(p in claimed for p in extras):
        return True
    own = own_ports or set()
    cand = [p for p in extras if p not in own]
    if not cand:
        return False
    listen = _get_listening_ports()
    return any(p in listen or check_health(p, timeout=1.0)[0] for p in cand)


def _is_candidate_port_free(port: int, exclude_slots: set[str] | None = None) -> bool:
    if port <= 0:
        return True
    busy = _collect_claimed_ports(exclude_slots=exclude_slots) | _get_listening_ports()
    return port not in busy and not check_health(port, timeout=1.0)[0]


def allocate_local_port(
    deploy_mode: str,
    reserved_ports: set[int] | None = None,
    exclude_slots: set[str] | None = None,
    profile: dict | None = None,
    own_ports: set[int] | None = None,
) -> int | None:
    if deploy_mode == "keepalive_only" or _profile_uses_no_tunnel(profile):
        return 0
    if _profile_extra_ports_busy(
        profile, exclude_slots=exclude_slots, own_ports=own_ports, reserved_ports=reserved_ports
    ):
        return None
    _, pool = load_pool_settings()
    busy = (
        _collect_claimed_ports(exclude_slots=exclude_slots) | _get_listening_ports()
        | (reserved_ports or set()) | set(kestrel_common.profile_extra_local_ports(profile))
    )
    for port in pool:
        if port in busy:
            continue
        if check_health(port, timeout=1.0)[0]:
            continue
        return port
    return None


def append_profile_log(
    profile: dict,
    event_msg: str,
    token: str = "",
    chat_id: str = "",
    slot: str = "",
) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    clean = sanitize(event_msg, token, chat_id, limit=500, plain_text=True).replace("\n", " ").strip()
    s_tag = str(slot or "").strip()
    prefix = f"[{s_tag}] " if s_tag else ""
    line = f"[{ts}] {prefix}[bot] {clean}\n"
    targets: list[str] = []
    p_log = str(profile.get("log_file") or "").strip()
    if p_log:
        targets.append(p_log)
    if s_tag:
        s_log = slot_log_path(s_tag)
        if s_log not in targets and (os.path.isdir(f"{KA_DIR}/logs") or not p_log):
            targets.append(s_log)
    for target in targets:
        try:
            ldir = os.path.dirname(target)
            if ldir:
                os.makedirs(ldir, exist_ok=True)
            with open(target, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError as exc:
            log(f"append_profile_log warning: {exc}", token, chat_id)


def _format_error_event(body: str, token: str = "", chat_id: str = "") -> str:
    lower = body.lower()
    for needle, summary in ERROR_SUMMARY_RULES:
        if needle in lower:
            return f"❌ 部署异常（{summary}）"
    cleaned = re.sub(r"^(?:\[[^\]]+\]\s*)*", "", body)
    cleaned = re.sub(r"^(?:FATAL(?:\s*\([^)]*\))?|ERROR):\s*", "", cleaned, flags=re.I)
    cleaned = re.sub(r"^(?:RuntimeError|ToolError|Exception):\s*", "", cleaned)
    cleaned = re.sub(r"\s+", " ", sanitize(cleaned, token, chat_id, limit=80, plain_text=True)).strip()
    if not cleaned:
        return "❌ 部署异常"
    if len(cleaned) > 22:
        cleaned = cleaned[:21] + "…"
    return f"❌ 部署异常（{cleaned}）"


def _extract_line_hhmm_and_body(raw: str) -> tuple[str, str]:
    m = LOG_PREFIX_RE.match(raw)
    if m:
        return m.group(1)[:5], raw[m.end():].strip()
    return "--:--", raw.strip()


def _classify_log_event(body: str, token: str = "", chat_id: str = "") -> tuple[str, str] | None:
    act_m = ACTION_RE.search(body)
    if act_m:
        act = act_m.group(1).lower()
        if act == "down":
            return "event", "🛑 已手动停止全部实例"
        if act == "down_slot":
            return "event", "⏹ 已停止指定实例"
        if act == "up":
            return "event", "🚀 手动启动实例"
        if act == "up_race":
            return "event", "🏁 启动多账号并发启动"
        if act == "up_combo":
            return "event", "🔥 启动多实例并发启动"
        if act == "switch_spec":
            sp_m = re.search(r"\bto=([^\s]+)", body)
            return "event", (f"🎛 已切换默认卡型（{sp_m.group(1)}）" if sp_m else "🎛 已切换默认卡型")
        if act == "switch_account":
            to_m = re.search(r"\bto=([A-Za-z0-9][A-Za-z0-9._-]*)", body)
            if to_m:
                to_acct = to_m.group(1)
                return "event", f"👤 已切换账号（{(_safe_load_accounts().get(to_acct) or {}).get('tier') or ACCOUNT_TIER_MAP.get(to_acct, to_acct)}）"
            return "event", "👤 已切换账号"
        if act == "reap_inflight":
            return "event", "🧹 已自动清理冗余实例"
    if QUOTA_CAPPED_RE.search(body):
        return "event", "⚠️ 触及并发上限，已自动停止启动"
    if ENTITLEMENT_ERR_RE.search(body):
        return "event", "🚫 无该规格权限，已自动停止启动"
    rw_m = RACE_WINNER_RE.search(body)
    if rw_m:
        return "event", f"🏆 并发启动胜出（{rw_m.group(1)}）"
    ka_m = KEEPALIVE_READY_RE.search(body)
    if ka_m:
        return "event", f"🟢 仅保活实例就绪（{ka_m.group(1)}）"
    if ATTEMPT_RE.search(body) and "create_runtime" in body and ("failed" in body or "pending/transient" in body):
        return "snipe_attempt", ""
    if ACQUIRED_RE.search(body):
        return "event", "✅ 已分配实例，接入保活"
    snipe_m = SNIPE_STARTED_RE.search(body)
    if snipe_m:
        return "event", f"🔍 开始等待可用实例（每 {snipe_m.group(1) or '15s'} 重试一次）"
    stage_m = STAGE_RE.search(body)
    if stage_m:
        stage = stage_m.group(1)
        if stage in TIMELINE_STAGE_MAP:
            return "event", TIMELINE_STAGE_MAP[stage]
        if stage.startswith("error"):
            return "error", _format_error_event(body, token, chat_id)
    if PROBE_OK_RE.search(body):
        return "event", "🚀 服务已就绪"
    if ERROR_LINE_RE.search(body):
        return "error", _format_error_event(body, token, chat_id)
    return None


def _push_timeline_event(
    events: list[tuple[str, str, str]],
    kind: str,
    ts_label: str,
    desc: str,
) -> None:
    if events:
        prev_kind, _, prev_desc = events[-1]
        if prev_desc == desc:
            return
        if kind == "error" and prev_kind == "error" and desc == "❌ 部署异常（部署脚本执行失败）":
            return
    events.append((kind, ts_label, desc))


def extract_timeline_events(
    raw_lines: list[str],
    token: str = "",
    chat_id: str = "",
    limit: int = TIMELINE_MAX_EVENTS,
) -> list[tuple[str, str]]:
    events: list[tuple[str, str, str]] = []
    streak_start = ""
    streak_end = ""
    streak_count = 0

    def _flush_streak() -> None:
        nonlocal streak_start, streak_end, streak_count
        if streak_count <= 0:
            return
        ts_label = f"{streak_start}–{streak_end}" if streak_start != streak_end else streak_start
        _push_timeline_event(events, "snipe_attempt", ts_label, f"⏳ 正在等待可用实例（已重试 {streak_count} 次）")
        streak_start = ""
        streak_end = ""
        streak_count = 0

    for raw in raw_lines:
        if is_noise_log_line(raw):
            continue
        hhmm, body = _extract_line_hhmm_and_body(raw)
        classified = _classify_log_event(body, token, chat_id)
        if not classified:
            continue
        kind, desc = classified
        if kind == "snipe_attempt":
            if streak_count == 0:
                streak_start = hhmm
            streak_end = hhmm
            streak_count += 1
            continue
        _flush_streak()
        _push_timeline_event(events, kind, hhmm, desc)

    _flush_streak()
    trimmed = events[-limit:] if limit > 0 else events
    return [(ts_label, desc) for _, ts_label, desc in trimmed]


def _discover_log_sources(profile: dict) -> list[tuple[str, str]]:
    p_log = str(profile.get("log_file") or "").strip()
    ka_abs = os.path.abspath(KA_DIR)
    if p_log and not os.path.abspath(p_log).startswith(ka_abs + os.sep):
        if os.path.isfile(p_log):
            bn = os.path.basename(p_log)
            inferred = bn[len("sniper_"):-4] if (bn.startswith("sniper_") and bn.endswith(".log")) else ""
            return [(inferred, p_log)]
        return []
    sources: list[tuple[str, str]] = []
    seen_paths: set[str] = set()
    logs_dir = f"{KA_DIR}/logs"
    if os.path.isdir(logs_dir):
        for fn in sorted(os.listdir(logs_dir)):
            full = os.path.join(logs_dir, fn)
            if not os.path.isfile(full):
                continue
            if fn.startswith("sniper_") and fn.endswith(".log"):
                slot = fn[len("sniper_"):-4]
                sources.append((slot, full))
                seen_paths.add(os.path.abspath(full))
            elif fn == "sniper.log":
                sources.append(("default-slot-01", full))
                seen_paths.add(os.path.abspath(full))
    p_log = str(profile.get("log_file") or "").strip()
    if p_log and os.path.isfile(p_log) and os.path.abspath(p_log) not in seen_paths:
        bn = os.path.basename(p_log)
        inferred = bn[len("sniper_"):-4] if (bn.startswith("sniper_") and bn.endswith(".log")) else ""
        sources.append((inferred, p_log))
    return sources


def _extract_slot_sortable_events(
    default_slot: str,
    raw_lines: list[str],
    use_slot_tag: bool,
    token: str = "",
    chat_id: str = "",
) -> tuple[list[tuple[str, int, str, str]], list[tuple[str, int, str]]]:
    events: list[tuple[str, str, str, str]] = []
    clean_rows: list[tuple[str, int, str]] = []
    s_start, s_end, s_sort, s_slot, s_cnt = "", "", "", default_slot, 0
    label_cache: dict[str, str] = {}

    def _user_tag(raw_slot: str) -> str:
        if not (use_slot_tag and raw_slot):
            return ""
        if raw_slot not in label_cache:
            label_cache[raw_slot] = _format_slot_user_label(raw_slot)
        return f"[{label_cache[raw_slot]}] "

    def _flush() -> None:
        nonlocal s_start, s_end, s_sort, s_cnt
        if s_cnt <= 0:
            return
        ts_lbl = f"{s_start}–{s_end}" if s_start != s_end else s_start
        tag = _user_tag(s_slot)
        events.append((s_sort, "snipe_attempt", ts_lbl, f"{tag}⏳ 正在等待可用实例（已重试 {s_cnt} 次）"))
        s_start = s_end = s_sort = ""
        s_cnt = 0

    for idx, raw in enumerate(raw_lines):
        if is_noise_log_line(raw):
            continue
        m = SLOT_LOG_LINE_RE.match(raw)
        if m:
            dt_part = m.group(1) or "0000-00-00"
            tm_part = m.group(2)
            hhmm = tm_part[:5]
            line_slot = m.group(3) or default_slot
            body = (m.group(4) or "").strip()
            sort_k = f"{dt_part} {tm_part}"
        else:
            hhmm, body = _extract_line_hhmm_and_body(raw)
            line_slot = default_slot
            sort_k = f"0000-00-00 {hhmm}:00"
        disp_slot = f"[{line_slot}] " if (use_slot_tag and line_slot) else ""
        compact = f"{hhmm} {disp_slot}{body}".strip()
        masked = sanitize(compact, token, chat_id, limit=240, plain_text=True)
        if masked:
            clean_rows.append((sort_k, idx, masked))
        classified = _classify_log_event(body, token, chat_id)
        if not classified:
            continue
        kind, desc = classified
        if kind == "snipe_attempt":
            if s_cnt == 0:
                s_start, s_slot = hhmm, line_slot
            s_end, s_sort = hhmm, sort_k
            s_cnt += 1
            continue
        _flush()
        tag = _user_tag(line_slot)
        full_desc = f"{tag}{desc}"
        if events and events[-1][3] == full_desc:
            continue
        if kind == "error" and events and events[-1][1] == "error" and desc == "❌ 部署异常（部署脚本执行失败）":
            continue
        events.append((sort_k, kind, hhmm, full_desc))
    _flush()
    out_ev = [(sk, i, tl, d) for i, (sk, _, tl, d) in enumerate(events)]
    return out_ev, clean_rows


def build_timeline_text(profile: dict, token: str = "", chat_id: str = "") -> str:
    short_name = get_model_short_name(profile)
    gpu = str(profile.get("gpu") or "L4").strip()
    tier = get_account_tier(profile)
    sources = _discover_log_sources(profile)
    has_slot_sources = len(sources) > 1 or any(bool(s[0]) for s in sources)

    if not has_slot_sources:
        log_file = sources[0][1] if sources else str(profile.get("log_file") or "")
        raw_lines = read_tail_lines(log_file, TIMELINE_TAIL_LINES)
        has_inline_slot = any(bool(SLOT_LOG_LINE_RE.match(r) and SLOT_LOG_LINE_RE.match(r).group(3)) for r in raw_lines)
        if not has_inline_slot:
            events = extract_timeline_events(raw_lines, token=token, chat_id=chat_id, limit=TIMELINE_MAX_EVENTS)
            detail_lines = collect_clean_log_lines(raw_lines, n=DEBUG_DETAIL_LINES, token=token, chat_id=chat_id, max_chars=1400)
        else:
            ev_rows, cl_rows = _extract_slot_sortable_events("", raw_lines, True, token, chat_id)
            events = [(tl, d) for _, _, tl, d in ev_rows[-TIMELINE_MAX_EVENTS:]]
            detail_lines = [txt for _, _, txt in cl_rows[-DEBUG_DETAIL_LINES:]]
    else:
        merged_ev: list[tuple[str, int, str, str]] = []
        merged_cl: list[tuple[str, int, str]] = []
        for s_idx, (s_name, s_path) in enumerate(sources):
            rlines = read_tail_lines(s_path, TIMELINE_TAIL_LINES)
            evs, cls = _extract_slot_sortable_events(s_name, rlines, True, token, chat_id)
            merged_ev.extend((sk, s_idx * 10000 + idx, tl, d) for sk, idx, tl, d in evs)
            merged_cl.extend((sk, s_idx * 10000 + idx, txt) for sk, idx, txt in cls)
        merged_ev.sort(key=lambda x: (x[0], x[1]))
        merged_cl.sort(key=lambda x: (x[0], x[1]))
        events = [(tl, d) for _, _, tl, d in merged_ev[-TIMELINE_MAX_EVENTS:]]
        detail_lines = [txt for _, _, txt in merged_cl[-DEBUG_DETAIL_LINES:]]

    if not events and not detail_lines:
        return f"📜 <b>{esc(short_name)} · 运行记录</b>\n{esc(gpu)} · {esc(tier)}\n\n暂无有效运行记录。"

    sections: list[str] = [
        f"📜 <b>{esc(short_name)} · 运行记录</b>",
        f"{esc(gpu)} · {esc(tier)}",
    ]

    if events:
        sections.append("")
        sections.append("<b>⏱️ 关键事件时间线</b>")
        for ts_label, desc in events:
            sections.append(f"<code>{esc(ts_label)}</code>  {esc(desc)}")

    if detail_lines:
        body_prefix = "\n".join(sections) + "\n\n<b>调试详情</b>\n"
        budget = max(200, MAX_MSG_LEN - len(body_prefix) - 64)
        trimmed = list(detail_lines)
        while len(trimmed) > 1 and len(esc("\n".join(trimmed))) > budget:
            trimmed.pop(0)
        raw_joined = "\n".join(trimmed)
        if len(esc(raw_joined)) > budget:
            raw_joined = raw_joined[-max(80, budget // 2):]
        detail_html = esc(raw_joined)
        sections.extend([
            "",
            "<b>调试详情</b>",
            f"<blockquote expandable>{detail_html}</blockquote>",
        ])

    return sanitize("\n".join(sections), token, chat_id, limit=MAX_MSG_LEN)


def _load_colab_keyring():
    repo_bin = os.path.join(_REPO_ROOT, "bin")
    for bdir in (f"{KA_DIR}/bin", repo_bin):
        if os.path.isfile(os.path.join(bdir, "colab_keyring.py")) and bdir not in sys.path:
            sys.path.insert(0, bdir)
    import colab_keyring  # type: ignore
    return colab_keyring


def get_cu_usage(acct: str, token: str = "", chat_id: str = "") -> dict[str, str | bool]:
    cache_key = ("cu", str(acct or "").strip())
    hit = _read_cache_get(cache_key)
    if hit is not None:
        return dict(hit)
    gen = _read_cache_gen()
    res = _get_cu_usage_uncached(acct, token=token, chat_id=chat_id)
    if res.get("ok"):
        _read_cache_set(cache_key, res, expected_gen=gen)
    return res


def _get_cu_usage_uncached(acct: str, token: str = "", chat_id: str = "") -> dict[str, str | bool]:
    all_accts_cu = _safe_load_accounts()
    acfg_cu = all_accts_cu.get(acct) or {}
    tf_cu = _normalize_account_token_file(acct, acfg_cu.get("token_file"))
    px_cu = acfg_cu.get("proxy") if (acct in all_accts_cu and "proxy" in acfg_cu) else None
    kr = _load_colab_keyring()
    try:
        env, sync_ctx = kr.prepare_colab_cli_env(KA_DIR, acct, token_file=tf_cu, proxy=px_cu)
    except ValueError as exc:
        return {"ok": False, "error": sanitize(str(exc), token, chat_id, 200, plain_text=True)}
    try:
        rc, out = run_cmd([COLAB_BIN, "usage"], env=env, timeout=25)
    finally:
        kr.finalize_colab_cli_sync(sync_ctx)
    if rc != 0:
        return {"ok": False, "error": sanitize(out or f"rc={rc}", token, chat_id, 200, plain_text=True)}
    bal_m = re.search(r"^Current balance:\s*([0-9][0-9.]*)", out, re.M)
    rate_m = re.search(r"^Usage rate:\s*([^\r\n]+)", out, re.M)
    act_m = re.search(r"^Active assignments:\s*(\d+)", out, re.M)
    if not bal_m:
        return {"ok": False, "error": sanitize(out or "balance not found", token, chat_id, 200, plain_text=True)}
    return {
        "ok": True,
        "balance": bal_m.group(1),
        "rate": rate_m.group(1).strip() if rate_m else "unknown",
        "assignments": act_m.group(1) if act_m else "unknown",
        "error": "",
    }


def list_account_runtimes(
    acct: str,
    token: str = "",
    chat_id: str = "",
) -> tuple[bool, list[dict[str, str]], str]:
    rc, out = run_cmd([MCP_ACCT, acct, "list_runtimes"], timeout=30)
    if rc != 0:
        return False, [], sanitize(out or f"rc={rc}", token, chat_id, 240, plain_text=True)
    try:
        data = json.loads(out) or {}
    except Exception as exc:
        return False, [], sanitize(f"JSON parse error: {exc}", token, chat_id, 240, plain_text=True)
    runtimes: list[dict[str, str]] = []
    for rt in data.get("runtimes") or []:
        name = str(rt.get("name") or "").strip()
        if not name:
            continue
        spec = rt.get("runtimeSpec") or {}
        runtimes.append(
            {
                "name": name,
                "variant": str(spec.get("variant") or ""),
                "accelerator": str(spec.get("accelerator") or ""),
                "shape": str(spec.get("shape") or ""),
            }
        )
    return True, runtimes, ""


def remove_file_if_exists(path: str) -> bool:
    try:
        os.unlink(path)
        return True
    except FileNotFoundError:
        return False


def _allowed_relay_users() -> set[str]:
    users = {"relay"}
    env_u = os.environ.get("KESTREL_RELAY_USER", "").strip()
    if env_u:
        users.add(env_u)
    if os.geteuid() != 0:
        with contextlib.suppress(Exception):
            users.add(pwd.getpwuid(os.geteuid()).pw_name)
    return users


def _is_relay_sshd_pid(pid: int) -> bool:
    rc, out = run_cmd(["ps", "-o", "user=,comm=", "-p", str(pid)], timeout=5)
    if rc != 0 or not out.strip():
        return False
    parts = out.strip().splitlines()[0].split(None, 1)
    if len(parts) < 2:
        return False
    user = parts[0].strip()
    comm = os.path.basename(parts[1].strip())
    return user in _allowed_relay_users() and comm in ("sshd", "sshd-session")


def _extract_relay_listen_pids(ss_out: str, port: int) -> list[int]:
    targets = {f"127.0.0.1:{port}", f"[::1]:{port}", f"0.0.0.0:{port}", f"[::]:{port}", f"*:{port}"}
    pids: list[int] = []
    for line in (ss_out or "").splitlines():
        cols = line.split()
        if not cols:
            continue
        local_col = cols[3] if (len(cols) >= 5 and cols[0] == "LISTEN") else (cols[2] if len(cols) >= 4 else "")
        if local_col not in targets:
            continue
        for m in re.findall(r"\bpid=(\d+)\b", line):
            pid = int(m)
            if pid > 1 and pid not in pids:
                pids.append(pid)
    return pids


def _terminate_relay_pid(pid: int) -> bool:
    if not _is_relay_sshd_pid(pid):
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return False
    except OSError:
        return False
    deadline = time.monotonic() + 1.0
    alive = True
    while time.monotonic() < deadline:
        time.sleep(0.05)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            alive = False
            break
        except PermissionError:
            break
    if alive and _is_relay_sshd_pid(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    return True


def cleanup_relay_port(port: int) -> list[int]:
    try:
        p = int(port)
    except (TypeError, ValueError):
        return []
    if p < 1024 or p > 65535 or p in (22, 1022):
        return []
    rc, out = run_cmd(["ss", "-ltnp"], timeout=5)
    if rc != 0 or not out:
        return []
    return [pid for pid in _extract_relay_listen_pids(out, p) if _terminate_relay_pid(pid)]


def get_model_short_name(profile: dict) -> str:
    explicit = str(profile.get("short_name") or "").strip()
    if explicit:
        return explicit
    raw_name = str(profile.get("name") or profile.get("id") or "Kestrel · Colab 算力控制台").strip()
    short = TRAIL_PARENS_RE.sub("", raw_name).strip()
    return short or raw_name


def get_account_tier(profile: dict) -> str:
    explicit = str(profile.get("tier") or "").strip()
    if explicit:
        return explicit
    all_accts = _safe_load_accounts(profile)
    acct = str(profile.get("account") or next(iter(all_accts), "")).strip()
    if not acct:
        return "Pro"
    cfg_t = str((all_accts.get(acct) or {}).get("tier") or "").strip()
    return cfg_t or ACCOUNT_TIER_MAP.get(acct, acct)


def get_short_recipe(profile: dict) -> str:
    explicit = str(profile.get("short_desc") or profile.get("recipe") or "").strip()
    if explicit:
        return explicit
    desc = str(profile.get("desc") or "").strip()
    if not desc:
        return str(profile.get("shape") or "").strip()
    first_seg = desc.split("·", 1)[0].strip()
    quant = first_seg.split("+", 1)[0].strip()
    ctx_m = CTX_LEN_RE.search(desc)
    if quant and ctx_m and ctx_m.group(1).lower() not in quant.lower():
        return f"{quant} {ctx_m.group(1)}"
    return quant or first_seg


def _parse_float_token(raw: object) -> float | None:
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)", str(raw or ""))
    if not m:
        return None
    try:
        return float(m.group(1))
    except ValueError:
        return None


def estimate_remaining_hours(balance_str: object, rate_str: object) -> tuple[float | None, int | None]:
    cu = _parse_float_token(balance_str)
    rate = _parse_float_token(rate_str)
    if rate is None:
        return None, None
    if rate <= 0:
        return 0.0, None
    if cu is None:
        return rate, None
    hours = int(max(0.0, (cu - 5.0) / rate))
    return rate, hours


def format_cu_line(label: str, info: dict[str, str | bool]) -> str:
    if not info.get("ok"):
        err = esc(sanitize(info.get("error", "unknown"), limit=100, plain_text=True))
        return f"• {esc(label)}：查询失败（{err}）"
    bal = str(info.get("balance") or "0").strip()
    rate_raw = str(info.get("rate") or "").strip()
    rate_val, hours = estimate_remaining_hours(bal, rate_raw)
    if rate_val is not None and rate_val > 0 and hours is not None:
        rate_disp = rate_raw if "/hr" in rate_raw else f"{rate_raw}/hr"
        suffix = f"（{esc(rate_disp)} · 约可跑 {hours}h）"
    elif rate_val == 0.0:
        suffix = "（空闲）"
    else:
        suffix = ""
    return f"• {esc(label)}：<b>{esc(bal)} CU</b>{suffix}"


def shorten_runtime_id(name: str) -> str:
    raw = str(name or "").strip()
    if raw.startswith("runtimes/"):
        raw = raw[len("runtimes/"):]
    return raw[:10]


def format_runtime_ids(runtimes: list[dict[str, str]]) -> str:
    parts = [f"<code>{esc(shorten_runtime_id(r.get('name', '')))}</code>" for r in runtimes if r.get("name")]
    return ", ".join(parts)


def parse_sniper_progress(lines: list[str]) -> str:
    for line in reversed(lines):
        stage_m = STAGE_RE.search(line)
        if stage_m:
            stage = stage_m.group(1)
            if stage in STAGE_LABELS:
                return STAGE_LABELS[stage]
            if stage.startswith("error"):
                return "部署异常，请查看日志"
        if "[deploy]" in line:
            return "正在部署推理环境"
        if "ACQUIRED" in line or "found existing" in line:
            return "已分配实例，准备部署"
        att_m = ATTEMPT_RE.search(line)
        if att_m:
            return f"正在等待可用实例（第 {att_m.group(1)} 次重试）"
    return "正在启动 / 部署中"


def _has_fresh_create_inflight(slot: str, max_age_sec: int = 210) -> bool:
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        return False
    path = f"{KA_DIR}/state/{s}/create-inflight"
    if not os.path.isfile(path):
        return False
    now = time.time()
    ts: float | None = None
    try:
        with open(path, "r", encoding="utf-8") as f:
            parts = f.read(128).strip().split()
        if parts:
            ts = float(parts[0])
    except (OSError, ValueError):
        ts = None
    if ts is None:
        try:
            ts = os.path.getmtime(path)
        except OSError:
            return False
    return (now - ts) < float(max_age_sec)


def _clear_slot_transient_state(slot: str, include_inflight: bool = False) -> None:
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        return
    for name in SLOT_TRANSIENT_STATE_FILES:
        remove_file_if_exists(f"{KA_DIR}/state/{s}/{name}")
    if include_inflight:
        remove_file_if_exists(f"{KA_DIR}/state/{s}/create-inflight")


def load_bound_runtime(slot: str) -> str:
    """Return the runtime bound to a slot (full name), or empty string if none."""
    slot = str(slot or "").strip()
    if not slot or not SAFE_ID_RE.match(slot):
        return ""
    path = f"{KA_DIR}/bound/{slot}"
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


HW_STAT_SCRIPT = (
    "import json, os, subprocess\n"
    "def _sh(cmd):\n"
    "    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)\n"
    "    return p.returncode, p.stdout\n"
    "q = ['--query-gpu=name,temperature.gpu,pstate,utilization.gpu,memory.used,memory.total,"
    "memory.free,power.draw,power.limit', '--format=csv,noheader,nounits']\n"
    "g_rc, g_raw = _sh(['nvidia-smi'] + q)\n"
    "m_rc, m_raw = _sh(['free', '-h'])\n"
    "d_rc, d_raw = _sh(['df', '-h', '/content'])\n"
    "gpu = []\n"
    "if g_rc == 0:\n"
    "    for row in g_raw.strip().splitlines():\n"
    "        p = [x.strip() for x in row.split(',')]\n"
    "        if len(p) >= 9:\n"
    "            gpu.append({'name': p[0], 'temp': p[1], 'pstate': p[2], 'util': p[3], "
    "'mem_used': p[4], 'mem_total': p[5], 'mem_free': p[6], 'power': p[7], 'power_limit': p[8]})\n"
    "mem = {}\n"
    "if m_rc == 0:\n"
    "    for line in m_raw.splitlines():\n"
    "        if line.startswith('Mem:'):\n"
    "            p = line.split()\n"
    "            mem = {'total': p[1], 'used': p[2], 'free': p[3], 'cache': p[5], 'avail': p[6]}\n"
    "disk = {}\n"
    "if d_rc == 0:\n"
    "    rows = d_raw.strip().splitlines()\n"
    "    if len(rows) > 1:\n"
    "        p = rows[-1].split()\n"
    "        disk = {'size': p[1], 'used': p[2], 'avail': p[3], 'pct': p[4]}\n"
    "cpu = {'cores': os.cpu_count() or 0, 'load1': f'{os.getloadavg()[0]:.2f}'}\n"
    "has_tpu = os.path.exists('/dev/accel0') or os.path.exists('/dev/vfio') or bool(os.environ.get('TPU_NAME') or os.environ.get('COLAB_TPU_ADDR'))\n"
    "print('HWSTAT_JSON ' + json.dumps({'gpu': gpu, 'mem': mem, 'disk': disk, 'cpu': cpu, 'has_tpu': has_tpu, 'gpu_rc': g_rc}))\n"
)

HW_STAT_MARKER = "HWSTAT_JSON "


def _load_colab_mcp(
    timeout: float = 45.0,
    token_file: str | None = None,
    quota_project: str | None = None,
    proxy: str | None = None,
):
    """Import ColabMCP from the keepalive bin dir; credentials passed directly in memory."""
    repo_bin = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "bin"))
    for bdir in (f"{KA_DIR}/bin", repo_bin):
        if os.path.isdir(bdir) and bdir not in sys.path:
            sys.path.insert(0, bdir)
    from colab_mcp import ColabMCP  # type: ignore
    return ColabMCP(timeout=timeout, token_file=token_file, quota_project=quota_project, proxy=proxy)


def _invoke_colab_mcp_loader(
    *,
    timeout: float,
    token_file: str,
    quota_project: str,
    proxy: str,
):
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
        return _load_colab_mcp(
            timeout=timeout,
            token_file=token_file,
            quota_project=quota_project,
            proxy=proxy,
        )
    return _load_colab_mcp(timeout=timeout, token_file=token_file, quota_project=quota_project)


def _is_ephemeral_hook_session_name(session_name: str) -> bool:
    sid = session_name.rsplit("/sessions/", 1)[-1] if "/sessions/" in session_name else session_name
    return sid.startswith("swap-") or sid == "kestrel-hook"


def _read_cached_hw_session(runtime: str, slot: str) -> str:
    if not slot or not SAFE_ID_RE.match(slot):
        return ""
    sfile = f"{KA_DIR}/state/{slot}/mcp_session"
    if not os.path.isfile(sfile):
        return ""
    with contextlib.suppress(OSError):
        cached = _read_text_file(sfile).strip()
        if cached.startswith(f"{runtime}/sessions/") and not _is_ephemeral_hook_session_name(cached):
            return cached
    return ""


def _find_hw_session(mcp, runtime: str, slot: str, allow_file_cache: bool = True) -> str:
    """Locate this slot's session (prefer cached state/<slot>/mcp_session, excluding ephemeral swap-* sessions)."""
    if allow_file_cache:
        cached = _read_cached_hw_session(runtime, slot)
        if cached:
            return cached
    try:
        data = mcp.call("list_sessions", {"parent": runtime})
    except (Exception, SystemExit):
        return ""
    names = [
        str(s.get("name") or "")
        for s in (data.get("sessions") or [])
        if isinstance(s, dict) and not _is_ephemeral_hook_session_name(str(s.get("name") or ""))
    ]
    cands = (slot, sanitize_colab_session_id(slot) if slot else "", sanitize_colab_session_id(f"hw-{slot}" if slot else "hw-probe"))
    for cand_sid in cands:
        full = f"{runtime}/sessions/{cand_sid}"
        if cand_sid and full in names:
            return full
    return next((n for n in names if n.startswith(f"{runtime}/sessions/")), "")


def _parse_hw_json(stdout: str) -> dict | None:
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line.startswith(HW_STAT_MARKER):
            continue
        try:
            data = json.loads(line[len(HW_STAT_MARKER):])
        except json.JSONDecodeError:
            return None
        return data if isinstance(data, dict) else None
    return None


def _safe_close_mcp(mcp: object) -> None:
    close_fn = getattr(mcp, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


def _execute_hw_probe_with_mcp(mcp, runtime: str, slot: str, token: str, chat_id: str) -> dict:
    created_session = ""
    session_name = _find_hw_session(mcp, runtime, slot)
    if not session_name:
        try:
            hw_sid = sanitize_colab_session_id(f"hw-{slot}" if slot else "hw-probe")
            res = mcp.call("create_session", {"parent": runtime, "sessionId": hw_sid})
            session_name = str(res.get("name") or "")
            created_session = session_name
        except (Exception, SystemExit) as exc:
            return {"ok": False, "error": sanitize(f"create_session failed: {exc}", token, chat_id, 200, plain_text=True)}
    if not session_name:
        return {"ok": False, "error": "session unavailable"}

    try:
        res = mcp.call(
            "execute_code",
            {"session": session_name, "code": HW_STAT_SCRIPT, "executionId": str(uuid.uuid4())},
        )
    except (Exception, SystemExit) as exc:
        return {"ok": False, "error": sanitize(f"execute_code failed: {exc}", token, chat_id, 200, plain_text=True)}
    finally:
        if created_session:
            with contextlib.suppress(Exception, SystemExit):
                mcp.call("delete_session", {"name": created_session})

    if res.get("executionError"):
        return {"ok": False, "error": sanitize(json.dumps(res["executionError"]), token, chat_id, 200, plain_text=True)}
    stats = _parse_hw_json(res.get("stdout") or "")
    if stats is None:
        return {"ok": False, "error": "stats parse failed"}
    stats["ok"] = True
    stats["sampled_at"] = time.strftime("%H:%M:%S")
    return stats


def _resolve_hw_probe_port(slot: str, profile: dict) -> int:
    td = read_slot_task(slot) if slot else {}
    if str(td.get("deploy_mode") or "") == "keepalive_only":
        return 0
    if "local_port" in profile and profile["local_port"] is not None:
        if "local_port" in td and td["local_port"] is not None and int(td["local_port"]) == 0:
            return 0
        return int(profile["local_port"])
    if "local_port" in td and td["local_port"] is not None:
        return int(td["local_port"])
    return 0 if _profile_uses_no_tunnel(profile) else 18090


def _resolve_hw_stats_proxy(profile: dict, acct: str, token_path: str) -> str:
    if "proxy" in profile and profile.get("proxy") is not None:
        explicit_px = kestrel_common.validate_account_proxy(profile.get("proxy"))
        if explicit_px:
            return explicit_px
    cfg_p = _resolve_ka_file(None, PROFILES_FILE, "profiles.json")
    return kestrel_common.resolve_account_proxy(
        ka_dir=KA_DIR,
        account=acct or None,
        token_file=token_path,
        profiles_path=cfg_p if os.path.exists(cfg_p) else None,
    )


def fetch_hw_stats(profile: dict, token: str = "", chat_id: str = "") -> dict:
    """Read-only hardware stats for the profile's slot; reuses the bound runtime session.

    Never touches inference processes; on no active instance returns an offline hint.
    """
    slot = str(profile.get("slot") or "").strip()
    runtime = load_bound_runtime(slot)
    if not runtime:
        return {"ok": False, "offline": True, "error": "no active instance"}
    port = _resolve_hw_probe_port(slot, profile)
    if os.path.isfile(f"{KA_DIR}/dead/{slot}") or (
        not os.path.isfile(f"{KA_DIR}/want/{slot}") and not (port > 0 and check_health(port, path=_resolve_slot_health_path(slot, profile))[0])
    ):
        return {"ok": False, "offline": True, "error": "no active instance"}

    all_accts = _safe_load_accounts(profile)
    acct = str(profile.get("account") or next(iter(all_accts), "default")).strip()
    acct_cfg = all_accts.get(acct) or DEFAULT_ACCOUNTS.get(acct, {})
    token_path = _normalize_account_token_file(acct, profile.get("token_file") or acct_cfg.get("token_file"))
    quota_project = str(profile.get("quota_project") or acct_cfg.get("quota_project") or "").strip()

    try:
        eff_proxy = _resolve_hw_stats_proxy(profile, acct, token_path)
        mcp = _invoke_colab_mcp_loader(
            timeout=25.0,
            token_file=token_path,
            quota_project=quota_project,
            proxy=eff_proxy,
        )
    except (Exception, SystemExit) as exc:
        return {"ok": False, "error": sanitize(f"MCP init failed: {exc}", token, chat_id, 200, plain_text=True)}
    try:
        return _execute_hw_probe_with_mcp(mcp, runtime, slot, token, chat_id)
    finally:
        _safe_close_mcp(mcp)


HW_MULTI_SLOT_BUDGET = 3500


def _esc_clean(val: object, token: str = "", chat_id: str = "", limit: int = 120) -> str:
    return esc(sanitize(str(val), token, chat_id, limit=limit, plain_text=True))


def _render_single_hw_body(stats: dict, spec_hint: str = "", token: str = "", chat_id: str = "") -> list[str]:
    if not stats.get("ok"):
        if stats.get("offline"):
            return ["• ⚪ 当前离线"]
        err = _esc_clean(stats.get("error", "unknown"), token, chat_id, 140)
        return [f"• ❌ 采集失败：<code>{err}</code>"]
    gpu = (stats.get("gpu") or [{}])[0] if stats.get("gpu") else {}
    mem = stats.get("mem") or {}
    disk = stats.get("disk") or {}
    cpu = stats.get("cpu") or {}
    out = ["🎮 <b>GPU / 加速器</b>" if spec_hint else "🎮 <b>GPU</b>"]
    if gpu:
        out.append(f"• {_esc_clean(gpu.get('name', '?'), token, chat_id, 80)}")
        out.append(
            f"• 显存：{_esc_clean(gpu.get('mem_used', '?'), token, chat_id, 24)} / "
            f"{_esc_clean(gpu.get('mem_total', '?'), token, chat_id, 24)} MiB"
            f"（余 {_esc_clean(gpu.get('mem_free', '?'), token, chat_id, 24)} MiB）"
        )
        out.append(
            f"• 温度 {_esc_clean(gpu.get('temp', '?'), token, chat_id, 16)}°C · "
            f"P-State {_esc_clean(gpu.get('pstate', '?'), token, chat_id, 16)} · "
            f"负载 {_esc_clean(gpu.get('util', '?'), token, chat_id, 16)}%"
        )
        out.append(
            f"• 功耗 {_esc_clean(gpu.get('power', '?'), token, chat_id, 20)} W / "
            f"上限 {_esc_clean(gpu.get('power_limit', '?'), token, chat_id, 20)} W"
        )
    else:
        dev_lbl = f"TPU 运行时（{spec_hint} · 无 NVIDIA GPU）" if (stats.get("has_tpu") or "TPU" in spec_hint.upper()) else "TPU/CPU 运行时（无 NVIDIA GPU）"
        out.append(f"• {_esc_clean(dev_lbl, token, chat_id, 80)}")
    out.append("")
    out.append("🧠 <b>主机资源</b>")
    if cpu and (cpu.get("cores") or cpu.get("load1")):
        out.append(f"• CPU：{_esc_clean(cpu.get('cores', '?'), token, chat_id, 16)} 核 · 1m 负载 {_esc_clean(cpu.get('load1', '?'), token, chat_id, 16)}")
    if mem:
        out.append(
            f"• 内存：{_esc_clean(mem.get('used', '?'), token, chat_id, 24)} / {_esc_clean(mem.get('total', '?'), token, chat_id, 24)}"
            f"（缓存 {_esc_clean(mem.get('cache', '?'), token, chat_id, 24)} · 可用 {_esc_clean(mem.get('avail', '?'), token, chat_id, 24)}）"
        )
    else:
        out.append("• 内存：无数据")
    if disk:
        out.append(
            f"• 磁盘：{_esc_clean(disk.get('used', '?'), token, chat_id, 24)} / {_esc_clean(disk.get('size', '?'), token, chat_id, 24)}"
            f"（余 {_esc_clean(disk.get('avail', '?'), token, chat_id, 24)} · {_esc_clean(disk.get('pct', '?'), token, chat_id, 16)}）"
        )
    else:
        out.append("• 磁盘：无数据")
    return out


def build_hw_text(profile: dict, stats: dict, token: str = "", chat_id: str = "") -> str:
    short_name = _esc_clean(get_model_short_name(profile), token, chat_id, 60)
    if "slots" in stats and isinstance(stats["slots"], list):
        items = stats["slots"]
        if not items:
            return "⚪ 当前无运行中的实例，暂无硬件占用数据"
        ts_clean = _esc_clean(stats.get("sampled_at", time.strftime("%H:%M:%S")), token, chat_id, 32)
        header = f"📊 <b>{short_name} · 多实例硬件占用（在线 {len(items)} 个）</b>"
        footer = f"\n\n🕒 采样于 {ts_clean}"
        acc_text = header
        shown = 0
        disp_map = _build_slot_display_map(items)
        for item in items:
            raw_slot = str(item.get("slot") or "")
            tier = str(item.get("tier") or "")
            sp = str(item.get("spec_short") or "GPU")
            label = disp_map.get(raw_slot) or f"{tier} · {sp}".strip(" ·")
            model_lbl = str(item.get("display_badge") or item.get("profile_short") or "").strip()
            if not model_lbl:
                model_lbl = "仅保活" if str(item.get("deploy_mode") or "") == "keepalive_only" else "默认模型"
            card_lines = [f"🔹 <b>{esc(label)}</b> · {esc(model_lbl)}"]
            card_lines.extend(_render_single_hw_body(item.get("stats") or {}, spec_hint=sp, token=token, chat_id=chat_id))
            card_block = "\n\n" + "\n".join(card_lines)
            if shown > 0 and (len(acc_text) + len(card_block) + len(footer) + 48 > HW_MULTI_SLOT_BUDGET):
                break
            acc_text += card_block
            shown += 1
        omitted = len(items) - shown
        if omitted > 0:
            acc_text += f"\n\n<i>…其余 {omitted} 个在线实例已折叠</i>"
        return acc_text + footer

    if not stats.get("ok"):
        if stats.get("offline"):
            return "⚪ 当前无运行中的实例，暂无硬件占用数据"
        err = _esc_clean(stats.get("error", "unknown"), token, chat_id, 140)
        return f"❌ 硬件占用查询失败：<code>{err}</code>"
    lines = [f"📊 <b>{short_name} · 硬件占用</b>", ""]
    lines.extend(_render_single_hw_body(stats, token=token, chat_id=chat_id))
    lines.extend(["", f"🕒 采样于 {_esc_clean(stats.get('sampled_at', '--:--:--'), token, chat_id, 32)}"])
    return sanitize("\n".join(lines), token, chat_id, limit=MAX_MSG_LEN)


def build_hw_markup() -> dict:
    return {
        "inline_keyboard": [
            [
                {"text": "🔄 刷新硬件", "callback_data": "hw"},
                {"text": "↩️ 返回控制台", "callback_data": "refresh"},
            ]
        ]
    }


def match_runtime_spec_short(rt: dict, catalog: dict[str, dict] | None = None) -> str:
    _, cat = load_hardware_catalog() if catalog is None else (DEFAULT_SPEC_ID, catalog)
    sp = rt["runtimeSpec"] if isinstance(rt.get("runtimeSpec"), dict) else (rt["key"] if isinstance(rt.get("key"), dict) else rt)
    triple = _normalize_spec_triple(sp.get("variant"), sp.get("accelerator"), sp.get("shape"))
    for scfg in cat.values():
        if _normalize_spec_triple(scfg.get("variant"), scfg.get("accelerator"), scfg.get("shape")) == triple:
            return str(scfg.get("short_label") or scfg.get("accelerator") or "GPU")
    acc = str(sp.get("accelerator") or "").strip()
    if acc and acc not in ("NONE", "ACCELERATOR_NONE"):
        return acc
    var = str(sp.get("variant") or "").strip()
    return "CPU" if var == "VARIANT_CPU" else "TPU" if var == "VARIANT_TPU" else "GPU"


def _read_slot_exec_alert(slot: str) -> dict | None:
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        return None
    ap = f"{KA_DIR}/state/{s}/exec-alert"
    if not os.path.isfile(ap):
        return None
    try:
        raw = _read_text_file(ap).strip()
    except OSError:
        return None
    if not raw:
        return {"fails": 0, "last_error": "heartbeat failed"}
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return {
                "fails": int(obj.get("fails") or 0),
                "last_error": str(obj.get("last_error") or "").strip(),
                "first_ts": int(obj.get("first_ts") or 0),
            }
    except Exception:
        pass
    return {"fails": 0, "last_error": raw[:160]}


def _parse_switch_state_payload(slot: str, obj: dict) -> dict | None:
    pid = int(obj.get("pid", 0) or 0)
    if pid <= 1 or _read_live_local_pid(f"{KA_DIR}/state/{slot}/switch.pid") != pid:
        return None
    if os.path.isdir("/proc") and os.path.exists(f"/proc/{pid}/cmdline") and not _is_verified_slot_hot_swap_pid(pid, slot):
        return None
    phase = str(obj.get("phase", "cutover") or "cutover").strip().lower()
    to_pid = str(obj.get("to_profile", "")).strip()
    to_name = str(obj.get("to_name", "")).strip() or to_pid
    return {
        "from_profile": str(obj.get("from_profile", "")).strip(),
        "to_profile": to_pid,
        "to_name": to_name,
        "phase": phase,
        "phase_label": SWAP_PHASE_LABELS.get(phase, phase),
        "pid": pid,
    }


def _read_slot_switch_state(slot: str) -> dict | None:
    st_path = f"{KA_DIR}/state/{slot}/switch_state.json"
    if not SAFE_ID_RE.match(slot) or not os.path.isfile(st_path):
        return None
    try:
        obj = _read_json_file(st_path)
    except Exception:
        return None
    return _parse_switch_state_payload(slot, obj) if isinstance(obj, dict) else None


def _safe_load_raw_profiles_map() -> dict[str, dict]:
    try:
        return load_profiles_config()[1]
    except Exception:
        return {}


def _classify_running_model_entry(item: object) -> tuple[str, str]:
    if isinstance(item, str):
        tok = item.strip()
        return ("ready", tok) if tok else ("", "")
    if not isinstance(item, dict):
        return "", ""
    st = str(item.get("state") or "").strip().lower()
    if st in ("stopped", "stopping", "shutdown", "unloaded"):
        return "", ""
    mid = str(item.get("model") or item.get("name") or item.get("id") or "").strip()
    if not mid:
        return "", ""
    if st in ("starting", "loading"):
        return "loading", mid
    return "ready", mid


def _extract_running_model_token(item: object) -> str:
    kind, mid = _classify_running_model_entry(item)
    return mid if kind == "ready" else ""


def _parse_llama_swap_running_states(body: str) -> tuple[bool, list[str], list[str]]:
    try:
        parsed = json.loads(body)
    except Exception:
        return False, [], []
    if not isinstance(parsed, dict) or not isinstance(parsed.get("running"), list):
        return False, [], []
    ready_out: list[str] = []
    loading_out: list[str] = []
    for item in parsed["running"]:
        kind, mid = _classify_running_model_entry(item)
        if kind == "ready" and mid not in ready_out:
            ready_out.append(mid)
        elif kind == "loading" and mid not in loading_out:
            loading_out.append(mid)
    return True, ready_out, loading_out


def _parse_llama_swap_running_body(body: str) -> tuple[bool, list[str]]:
    is_swap, ready_out, _ = _parse_llama_swap_running_states(body)
    return is_swap, ready_out


def probe_running_swap_details(port: int, timeout: float = 2.0) -> tuple[bool, list[str], list[str]]:
    """Probe GET http://127.0.0.1:<port>/running; return (is_swap, ready_models, loading_models)."""
    if int(port or 0) <= 0:
        return False, [], []
    req = urllib.request.Request(f"http://127.0.0.1:{int(port)}/running", method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return False, [], []
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        exc.close()
        return False, [], []
    except (urllib.error.URLError, OSError, ValueError):
        return False, [], []
    return _parse_llama_swap_running_states(body)


def probe_running_swap_models(port: int, timeout: float = 2.0) -> tuple[bool, list[str]]:
    """Probe GET http://127.0.0.1:<port>/running; return (is_llama_swap_router, running_model_ids)."""
    is_swap, ready_out, _ = probe_running_swap_details(port, timeout=timeout)
    return is_swap, ready_out


def _nested_swap_model_ids(nested: dict) -> list[str]:
    mids: list[str] = []
    for mid, mcfg in sorted(nested.items()):
        raw = mcfg.get("model_id") if isinstance(mcfg, dict) else ""
        eff = str(raw or mid).strip()
        if eff and eff not in mids:
            mids.append(eff)
    return mids


def _extract_profile_swap_model_ids(prof_id: str, prof: dict) -> list[str]:
    sw = prof.get("llama_swap")
    if not isinstance(sw, dict):
        return []
    nested = sw.get("models")
    if isinstance(nested, dict) and nested:
        return _nested_swap_model_ids(nested)
    if sw.get("model_id") or sw.get("cmd"):
        eff_single = str(sw.get("model_id") or prof_id).strip()
        return [eff_single] if eff_single else []
    return []


def _match_running_model_to_profile(model_id: str, profiles_map: dict[str, dict]) -> tuple[str, str]:
    for pid, entry in profiles_map.items():
        if not isinstance(entry, dict):
            continue
        if model_id in _extract_profile_swap_model_ids(pid, entry):
            return pid, get_model_short_name(entry)
    return "", model_id


def _resolve_profile_short_badge(prof_id: str, profiles_map: dict[str, dict], dep_mode: str) -> str:
    if dep_mode != "deploy" or not prof_id:
        return ""
    entry = profiles_map.get(prof_id)
    if isinstance(entry, dict):
        return get_model_short_name(entry)
    return prof_id


def _static_live_model_meta(prof_id: str, prof_short: str, dep_mode: str) -> dict[str, object]:
    return {
        "is_llama_swap": False,
        "running_models": [],
        "running_profile_id": prof_id if dep_mode == "deploy" else "",
        "running_short": prof_short,
        "display_badge": prof_short,
    }


def _should_probe_slot_running(dep_mode: str, state: str, port: int, health_ok: bool, sw_state: dict | None) -> bool:
    return state == "online" and dep_mode == "deploy" and port > 0 and health_ok and sw_state is None


def _resolve_slot_live_model_meta(
    prof_id: str,
    prof_short: str,
    profiles_map: dict[str, dict],
    dep_mode: str,
    state: str,
    port: int,
    health_ok: bool,
    sw_state: dict | None,
) -> dict[str, object]:
    if not _should_probe_slot_running(dep_mode, state, port, health_ok, sw_state):
        return _static_live_model_meta(prof_id, prof_short, dep_mode)
    is_swap, running, loading = probe_running_swap_details(port)
    if not is_swap:
        return _static_live_model_meta(prof_id, prof_short, dep_mode)
    if not running:
        if loading:
            _, load_short = _match_running_model_to_profile(loading[0], profiles_map)
            l_badge = f"⏳ 加载中:{load_short}" if load_short else "⏳ 加载中"
            return {"is_llama_swap": True, "running_models": [], "running_profile_id": "", "running_short": "", "display_badge": l_badge}
        badge = f"默认:{prof_short} · 待命" if prof_short else "待命"
        return {"is_llama_swap": True, "running_models": [], "running_profile_id": "", "running_short": "", "display_badge": badge}
    def_entry = profiles_map.get(prof_id)
    def_mids = _extract_profile_swap_model_ids(prof_id, def_entry) if isinstance(def_entry, dict) else []
    if any(m in def_mids for m in running):
        return {"is_llama_swap": True, "running_models": running, "running_profile_id": prof_id, "running_short": prof_short, "display_badge": prof_short}
    live_mid = running[0]
    run_pid, run_short = _match_running_model_to_profile(live_mid, profiles_map)
    badge = f"默认:{prof_short} · 当前运行:{run_short}" if prof_short else f"当前运行:{run_short}"
    return {"is_llama_swap": True, "running_models": running, "running_profile_id": run_pid, "running_short": run_short, "display_badge": badge}


def _append_dir_slot_names(cand_slots: list[str], dir_path: str, strip_json: bool = False) -> None:
    if not os.path.isdir(dir_path):
        return
    for fn in sorted(os.listdir(dir_path)):
        if strip_json:
            if not fn.endswith(".json"):
                continue
            name = fn[:-5]
        else:
            name = fn
        if SAFE_ID_RE.match(name) and name not in cand_slots:
            cand_slots.append(name)


def _collect_candidate_slot_names(accts: dict[str, dict], max_slots: int) -> list[str]:
    cand_slots: list[str] = []
    for aid, acfg in accts.items():
        for s in account_slot_candidates(aid, acfg, max_slots):
            if s not in cand_slots:
                cand_slots.append(s)
    _append_dir_slot_names(cand_slots, f"{KA_DIR}/want")
    _append_dir_slot_names(cand_slots, f"{KA_DIR}/bound")
    _append_dir_slot_names(cand_slots, f"{KA_DIR}/state/tasks", strip_json=True)
    return cand_slots


def _resolve_discovered_slot_account(
    slot: str, accts: dict[str, dict], td: dict, active_flags: bool
) -> dict | None:
    aid = account_of_slot(slot, accts)
    if aid in accts:
        return accts[aid]
    if not active_flags:
        return None
    return {
        "id": aid,
        "tier": "Custom",
        "slot_prefix": f"{aid}-slot",
        "slot": slot,
        "max_slots": 4,
        "quota_project": str(td.get("quota_project", "")),
        "token_file": _normalize_account_token_file(aid),
    }


def _slot_task_state_is_stale(slot: str) -> bool:
    """True when a slot's sniping/deploying task aged out with no live sniper/swap."""
    if not slot or not SAFE_ID_RE.match(slot):
        return False
    try:
        ev = kestrel_common.evaluate_stale_slot_task(KA_DIR, slot)
    except Exception:
        return False
    return ev.get("kind") == "stale"


def _classify_bound_slot_state(
    dep_mode: str,
    port: int,
    t_status: str,
    unit_busy: bool,
    sw_active: bool = False,
    path: str = "/health",
    slot: str = "",
) -> tuple[str, bool]:
    if sw_active:
        hok = check_health(port, timeout=1.5, path=path)[0] if (dep_mode == "deploy" and port > 0) else False
        return "online", hok
    if t_status == "deploy_failed" and not unit_busy:
        return "deploy_failed", False
    if dep_mode == "keepalive_only" or port <= 0:
        return "online", False
    health_ok = check_health(port, timeout=1.5, path=path)[0]
    if health_ok:
        return "online", True
    if unit_busy:
        return "deploying", False
    if t_status == "deploying":
        # F2: a deploying task older than KESTREL_STATE_STALE_SEC with no live
        # sniper/hot-swap is a stuck leftover, not an active deployment.
        return ("deploy_failed", False) if _slot_task_state_is_stale(slot) else ("deploying", False)
    return "tunnel_down", False


def _classify_discovered_slot_state(
    bound_rt: str,
    wanted: bool,
    dead: bool,
    inflight: bool,
    unit_busy: bool,
    dep_mode: str,
    port: int,
    t_status: str,
    sw_active: bool = False,
    path: str = "/health",
    slot: str = "",
) -> tuple[str, bool]:
    if bound_rt and wanted and not dead:
        return _classify_bound_slot_state(
            dep_mode, port, t_status, unit_busy, sw_active=sw_active, path=path, slot=slot
        )
    if unit_busy or inflight:
        return ("deploying" if (bound_rt and t_status == "deploying") else "sniping"), False
    if dead and wanted:
        return "dead", False
    return (t_status if t_status in ("quota_capped", "entitlement_error", "deploy_failed") else ""), False


def _resolve_slot_deploy_port(slot: str, td: dict, dep_mode: str, profile: dict | None) -> int:
    if dep_mode == "keepalive_only":
        return 0
    if "local_port" in td and td["local_port"] is not None:
        return int(td["local_port"])
    if _profile_uses_no_tunnel(td.get("profile_snapshot")) or _profile_uses_no_tunnel(profile):
        return 0
    return _resolve_explicit_port(profile, 18090) if slot.endswith("-01") else 0


def _resolve_slot_spec_and_port(
    slot: str, td: dict, cat: dict[str, dict], profile: dict | None
) -> tuple[str, str, str, int]:
    fb_spec = profile.get("spec_id", DEFAULT_SPEC_ID) if isinstance(profile, dict) else DEFAULT_SPEC_ID
    spec_id = str(td.get("spec_id") or fb_spec).lower()
    scfg = cat.get(spec_id, {})
    spec_short = str(td.get("spec_label") or scfg.get("short_label", "L4"))
    sup_dep = bool(td["supports_deploy"]) if "supports_deploy" in td else profile_supports_spec_deploy(profile, spec_id)
    dep_mode = str(td.get("deploy_mode") or ("deploy" if sup_dep else "keepalive_only"))
    return spec_id, spec_short, dep_mode, _resolve_slot_deploy_port(slot, td, dep_mode, profile)


def _read_slot_liveness_flags(slot: str) -> tuple[str, bool, bool, bool, bool]:
    bound_rt = load_bound_runtime(slot)
    wanted = os.path.isfile(f"{KA_DIR}/want/{slot}")
    dead = os.path.isfile(f"{KA_DIR}/dead/{slot}")
    inflight = _has_fresh_create_inflight(slot)
    unit_busy = systemctl_is_active(sniper_unit_for_slot(slot)) in SNIPER_BUSY_STATES
    return bound_rt, wanted, dead, inflight, unit_busy


def _read_slot_idle_warn(slot: str, bound_rt: str = "") -> dict | None:
    if not slot or not SAFE_ID_RE.match(slot):
        return None
    rec = kestrel_common.read_slot_idle_guard(KA_DIR, slot, bound_rt)
    return rec if (isinstance(rec, dict) and rec.get("state") == "warned") else None


def _build_discovered_slot_record(
    slot: str,
    accts: dict[str, dict],
    cat: dict[str, dict],
    profile: dict | None,
    profiles_map: dict[str, dict],
) -> dict | None:
    td = read_slot_task(slot)
    bound_rt, wanted, dead, inflight, unit_busy = _read_slot_liveness_flags(slot)
    acfg = _resolve_discovered_slot_account(slot, accts, td, any((wanted, bound_rt, inflight, unit_busy)))
    if acfg is None:
        return None

    aid = str(acfg["id"])
    tier = str(acfg.get("tier") or ACCOUNT_TIER_MAP.get(aid, aid))
    slot_prof = profiles_map.get(str(td.get("profile_id") or "").strip()) or profile
    snapshot = td.get("profile_snapshot")
    health_prof = profiles_map.get(str(td.get("profile_id") or "").strip()) or (snapshot if isinstance(snapshot, dict) else None) or profile
    spec_id, spec_short, dep_mode, port = _resolve_slot_spec_and_port(slot, td, cat, slot_prof)
    sw_state = _read_slot_switch_state(slot)
    state, health_ok = _classify_discovered_slot_state(
        bound_rt, wanted, dead, inflight, unit_busy, dep_mode, port, str(td.get("status", "")),
        sw_active=(sw_state is not None), path=_resolve_profile_health_path(health_prof), slot=slot
    )
    if not state:
        return None
    prog = parse_sniper_progress(read_tail_lines(slot_log_path(slot), 30)) if state in ("sniping", "deploying") else ""
    prof_id = str(td.get("profile_id", "")).strip()
    prof_short = _resolve_profile_short_badge(prof_id, profiles_map, dep_mode)
    live_meta = _resolve_slot_live_model_meta(
        prof_id, prof_short, profiles_map, dep_mode, state, port, health_ok, sw_state
    )
    return {
        "slot": slot,
        "account": aid,
        "tier": tier,
        "state": state,
        "spec_id": spec_id,
        "spec_short": spec_short,
        "deploy_mode": dep_mode,
        "local_port": port,
        "extra_local_ports": [ep for ep in _collect_task_all_ports(td, port) if ep != port] if dep_mode == "deploy" else [],
        "runtime": bound_rt or str(td.get("runtime_name", "")),
        "health_ok": health_ok,
        "race_id": str(td.get("race_id", "")),
        "progress": prog,
        "profile_id": prof_id,
        "profile_short": prof_short,
        "display_badge": live_meta["display_badge"],
        "is_llama_swap": live_meta["is_llama_swap"],
        "running_models": live_meta["running_models"],
        "running_profile_id": live_meta["running_profile_id"],
        "running_short": live_meta["running_short"],
        "switch_state": sw_state,
        "exec_alert": _read_slot_exec_alert(slot) if state == "online" else None,
        "idle_warn": _read_slot_idle_warn(slot, bound_rt) if state == "online" else None,
        "last_error": str(td.get("last_error", "")),
        "token_file": acfg["token_file"],
        "quota_project": acfg["quota_project"],
        "proxy": str(acfg.get("proxy") or ""),
    }


def discover_slot_states(
    profile: dict | None = None,
    all_accounts: dict[str, dict] | None = None,
    catalog: dict[str, dict] | None = None,
) -> list[dict]:
    accts = all_accounts if all_accounts is not None else _safe_load_accounts(profile)
    _, cat = load_hardware_catalog() if catalog is None else (DEFAULT_SPEC_ID, catalog)
    max_slots, _ = load_pool_settings()
    profiles_map = _safe_load_raw_profiles_map()
    results: list[dict] = []
    for slot in _collect_candidate_slot_names(accts, max_slots):
        rec = _build_discovered_slot_record(slot, accts, cat, profile, profiles_map)
        if rec is not None:
            results.append(rec)
    return results


def _active_display_slot_states(profile: dict | None = None) -> list[dict]:
    """当前活跃实例的展示快照，与停止 / 换模 / 重新部署菜单同一口径。"""
    try:
        return [s for s in discover_slot_states(profile) if isinstance(s, dict)]
    except Exception:
        return []


def fetch_all_hw_stats(profile: dict, token: str = "", chat_id: str = "") -> dict:
    cache_key = (
        "hw",
        str((profile or {}).get("id") or ""),
        str((profile or {}).get("account") or ""),
    )
    hit = _read_cache_get(cache_key)
    if hit is not None:
        return copy.deepcopy(hit)
    gen = _read_cache_gen()
    res = _fetch_all_hw_stats_uncached(profile, token=token, chat_id=chat_id)
    slots = res.get("slots") or []
    if res.get("ok") and all((s.get("stats") or {}).get("ok") for s in slots):
        # Only cache a fully healthy sample; a degraded slot must not be
        # pinned in cache for the whole TTL.
        _read_cache_set(cache_key, res, expected_gen=gen)
    return res


def _fetch_all_hw_stats_uncached(profile: dict, token: str = "", chat_id: str = "") -> dict:
    slot_states = [
        s for s in discover_slot_states(profile)
        if s["state"] in ("online", "deploying", "deploy_failed", "tunnel_down") and s.get("runtime")
    ]
    if not slot_states:
        single = fetch_hw_stats(profile, token=token, chat_id=chat_id)
        if single.get("ok"):
            return single
        return {"ok": False, "offline": True, "slots": [], "sampled_at": time.strftime("%H:%M:%S")}

    def _query_one(sinfo: dict) -> dict:
        s_port = int(sinfo["local_port"]) if ("local_port" in sinfo and sinfo["local_port"] is not None) else 0
        p_stub = {
            "slot": sinfo["slot"], "account": sinfo["account"], "tier": sinfo["tier"],
            "local_port": s_port, "token_file": sinfo["token_file"],
            "quota_project": sinfo["quota_project"],
        }
        if str(sinfo.get("proxy") or "").strip():
            p_stub["proxy"] = sinfo["proxy"]
        st = fetch_hw_stats(p_stub, token=token, chat_id=chat_id)
        return {
            "slot": sinfo["slot"], "account": sinfo["account"], "tier": sinfo["tier"],
            "spec_short": sinfo["spec_short"], "local_port": sinfo["local_port"],
            "display_badge": sinfo.get("display_badge", ""),
            "profile_short": sinfo.get("profile_short", ""),
            "deploy_mode": sinfo.get("deploy_mode", ""),
            "stats": st,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(_query_one, s) for s in slot_states]
        collected = [f.result() for f in futs]
    return {"ok": True, "slots": collected, "sampled_at": time.strftime("%H:%M:%S")}


def _is_snapshot_slot_active(slot: str) -> bool:
    if not slot:
        return False
    bound_rt, wanted, dead, inflight, unit_busy = _read_slot_liveness_flags(slot)
    return bool((bound_rt and wanted and not dead) or unit_busy or inflight)


def _task_active_local_port(td: dict) -> int | None:
    st = str(td.get("status") or "").strip()
    port = td.get("local_port")
    if st in ("stopped", "quota_capped", "entitlement_error") or port is None:
        return None
    return int(port)


def _resolve_snapshot_primary_port(profile: dict) -> int:
    sniper = str(profile.get("sniper_service") or "").strip()
    legacy_busy = bool(sniper) and (systemctl_is_active(sniper) in SNIPER_BUSY_STATES)
    slot = str(profile.get("slot") or "").strip()
    slot_active = _is_snapshot_slot_active(slot)
    if not slot_active and not legacy_busy:
        return 0
    td = read_slot_task(slot) if slot_active else {}
    if td.get("deploy_mode") == "keepalive_only":
        return 0
    task_port = _task_active_local_port(td) if slot_active else None
    if task_port is not None:
        return task_port
    return 0 if _profile_uses_no_tunnel(profile) else _resolve_explicit_port(profile, 18090)


def collect_snapshot(profile: dict, token: str = "", chat_id: str = "") -> dict:
    all_accts = _safe_load_accounts(profile)
    acct = str(profile.get("account") or next(iter(all_accts), "default"))
    port = _resolve_snapshot_primary_port(profile)
    sniper = str(profile.get("sniper_service") or "")
    _, catalog = load_hardware_catalog()

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        f_health = pool.submit(check_health, port, path=_resolve_slot_health_path(str(profile.get("slot") or ""), profile)) if port > 0 else None
        f_sniper = pool.submit(systemctl_is_active, sniper)
        f_ka = pool.submit(systemctl_is_active, KEEPALIVE_SERVICE)
        f_slots = pool.submit(discover_slot_states, profile, all_accts, catalog)
        rt_futs = {a: pool.submit(list_account_runtimes, a, token, chat_id) for a in all_accts}
        cu_futs = {a: pool.submit(get_cu_usage, a, token, chat_id) for a in all_accts}

        health_ok, health_info = f_health.result() if f_health is not None else (False, "no_tunnel")
        sniper_state = f_sniper.result()
        ka_state = f_ka.result()
        slot_states = f_slots.result()
        rts_by_acct = {a: fut.result() for a, fut in rt_futs.items()}
        cu_by_acct = {a: fut.result() for a, fut in cu_futs.items()}

    rt_ok, runtimes, rt_err = rts_by_acct.get(acct, (True, [], ""))
    return {
        "health_ok": health_ok, "health_info": health_info,
        "sniper_state": sniper_state, "ka_state": ka_state,
        "rt_ok": rt_ok, "runtimes": runtimes, "rt_err": rt_err,
        "rts_by_acct": rts_by_acct, "slot_states": slot_states,
        "cu_by_acct": cu_by_acct,
        "catalog": catalog, "accounts": all_accts,
    }


def _format_online_panel_title(
    names: list[str], degraded_online: list[dict], degraded_bound_cnt: int
) -> str:
    uniq = list(dict.fromkeys(n for n in names if n))
    primary = uniq[0] if uniq else ""
    cnt = max(len(names), 1)
    if degraded_bound_cnt > 0:
        return f"⚠️ <b>{esc(primary)} · 运行中（{cnt} 台 · +{degraded_bound_cnt} 服务异常）</b>"
    if degraded_online:
        if cnt > 1:
            return f"⚠️ <b>{esc(primary)} · 运行中（{len(degraded_online)} 台心跳异常）</b>"
        return f"⚠️ <b>{esc(primary)} · 运行中（心跳异常）</b>"
    if cnt > 1:
        if len(uniq) > 1:
            return f"🟢 <b>运行中 · {cnt} 个模型在线</b>"
        return f"🟢 <b>运行中 · {esc(primary)}（{cnt} 台）</b>"
    return f"🟢 <b>运行中 · {esc(primary)}</b>"


_STANDARD_PANEL_TIERS = frozenset({"free", "pro", "ultra", "custom", "未配置账号", "账号"})


def _lookup_mapped_tier(aid: str) -> str:
    if not aid:
        return ""
    val = ACCOUNT_TIER_MAP.get(aid)
    return str(val).strip() if val else ""


def _is_raw_account_id_tier(cand: str, aid: str, accts_map: dict[str, dict] | None) -> bool:
    if aid and cand == aid:
        return True
    return isinstance(accts_map, dict) and (cand in accts_map)


def _is_trusted_tier_label(cand: str, mapped: str) -> bool:
    if cand.lower() in _STANDARD_PANEL_TIERS:
        return True
    return bool(mapped) and cand == mapped


def _sanitize_panel_tier(
    tier_raw: object, acct_id: object = "", accts_map: dict[str, dict] | None = None
) -> str:
    t = "" if tier_raw is None else str(tier_raw).strip()
    aid = "" if acct_id is None else str(acct_id).strip()
    if not (t or aid):
        return ""
    mapped = _lookup_mapped_tier(aid)
    cand = t or mapped
    if not cand:
        return "账号"
    if _is_trusted_tier_label(cand, mapped):
        return cand
    if _is_raw_account_id_tier(cand, aid, accts_map):
        return mapped or "账号"
    return cand


def _panel_tier_label(aid: str, accts_map: dict[str, dict]) -> str:
    acfg = accts_map.get(aid) or {}
    return _sanitize_panel_tier(acfg.get("tier"), aid, accts_map) or "账号"


def _is_keepalive_only_slot(s: dict) -> bool:
    return str(s.get("deploy_mode") or "") == "keepalive_only" or str(s.get("profile_id") or "") == "keepalive-only"


def _slot_model_name(s: dict, fallback: str) -> str:
    if _is_keepalive_only_slot(s):
        return "仅保活"
    for key in ("running_short", "profile_short"):
        v = str(s.get(key) or "").strip()
        if v:
            return v
    return fallback


_ALERT_SLOT_REASONS = {
    "quota_capped": "并发已达上限，已自动停止启动",
    "entitlement_error": "无该规格权限，已自动停止启动",
    "deploy_failed": "部署失败（实例已保留）",
    "tunnel_down": "连接断开（实例在线）",
    "dead": "实例已失效",
}


def _slot_needs_detail_line(s: dict) -> bool:
    """单槽位面板在存在在线切换进度、闲置预警或心跳异常时退回详情行展示。"""
    ea = s.get("exec_alert")
    sw = s.get("switch_state")
    iw = s.get("idle_warn")
    return (
        bool(isinstance(ea, dict) and ea)
        or bool(isinstance(sw, dict) and sw.get("to_profile"))
        or bool(isinstance(iw, dict) and iw)
    )


def _format_slot_swap_badge(sw: object) -> str:
    if not isinstance(sw, dict) or not sw.get("to_profile"):
        return ""
    to_lbl = str(sw.get("to_name") if sw.get("to_name") else sw["to_profile"])
    ph_raw = sw.get("phase_label") if sw.get("phase_label") else sw.get("phase")
    ph_lbl = str(ph_raw) if ph_raw else "切换中"
    return f" [🔄 在线切换 → {esc(to_lbl)} · {esc(ph_lbl)}]"


def _format_slot_status_line(s: dict, name: str, cfg: str) -> str:
    ea = s.get("exec_alert")
    if isinstance(ea, dict) and ea:
        fails = int(ea["fails"]) if ea.get("fails") else 0
        cnt = f"，连续 {fails} 次" if fails > 0 else ""
        return f"• ⚠️ 异常 · {name}{cfg} · 心跳异常{cnt}"
    sw_badge = _format_slot_swap_badge(s.get("switch_state"))
    if sw_badge:
        return f"• 🟢 {name}{cfg}{sw_badge}"
    iw = s.get("idle_warn")
    if isinstance(iw, dict) and iw:
        return f"• ⏰ 闲置预警 · {name}{cfg} · 无新调用即将自动停止"
    st = str(s.get("state") or "")
    if st in ("sniping", "deploying"):
        return f"• ⏳ 启动中 · {name}{cfg}"
    reason = _ALERT_SLOT_REASONS.get(st, "")
    return f"• ⚠️ 异常 · {name}{cfg} — {esc(reason)}" if reason else f"• 🟢 {name}{cfg}"


def _format_panel_slot_line(
    s: dict, fallback_name: str, accts_map: dict[str, dict] | None = None
) -> str:
    name = esc(_slot_model_name(s, fallback_name))
    tier = _sanitize_panel_tier(s.get("tier"), s.get("account"), accts_map)
    spec = str(s.get("spec_short") or "GPU").strip()
    cfg = f"（{esc(tier)} · <b>{esc(spec)}</b>）" if tier else f"（<b>{esc(spec)}</b>）"
    return _format_slot_status_line(s, name, cfg)


def _estimate_pool_hours(snap: dict) -> int | None:
    cu_by_acct = snap.get("cu_by_acct")
    if not isinstance(cu_by_acct, dict):
        return None
    vals: list[int] = []
    for info in cu_by_acct.values():
        if not isinstance(info, dict) or not info.get("ok"):
            continue
        rate, hours = estimate_remaining_hours(info.get("balance"), info.get("rate"))
        if rate is not None and rate > 0 and hours is not None:
            vals.append(int(hours))
    return min(vals) if vals else None


def _render_panel_cu_lines(snap: dict, accts_map: dict[str, dict]) -> list[str]:
    cu_by_acct = snap.get("cu_by_acct")
    if isinstance(cu_by_acct, dict):
        cu_keys = list(accts_map.keys()) if accts_map else list(cu_by_acct.keys())
        if not cu_keys:
            return ["• ⚠️ 尚未在 <code>profiles.json</code> 配置 Colab 账号"]
        return [
            format_cu_line(_panel_tier_label(aid, accts_map), cu_by_acct.get(aid, {"ok": False, "error": "unavailable"}))
            for aid in cu_keys
        ]
    return [
        format_cu_line(lbl_l, snap[k_l])
        for k_l, lbl_l in (("pro", "Pro"), ("ultra", "Ultra"))
        if isinstance(snap.get(k_l), dict)
    ]


def _partition_panel_slots(slot_states: list[dict]) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
    online = [s for s in slot_states if s["state"] == "online"]
    degraded = [s for s in online if s.get("exec_alert")]
    busy = [s for s in slot_states if s["state"] in ("sniping", "deploying")]
    alerts = [s for s in slot_states if s["state"] in ("quota_capped", "entitlement_error", "deploy_failed", "tunnel_down", "dead")]
    return online, degraded, busy, alerts


def _extract_valid_acct_runtimes(entry: object) -> list[dict]:
    if not isinstance(entry, (tuple, list)) or len(entry) < 2 or not entry[0] or not isinstance(entry[1], list):
        return []
    return [rt for rt in entry[1] if isinstance(rt, dict)]


def _canon_runtime_id(raw: object) -> str:
    s = str(raw or "").strip()
    return s.removeprefix("runtimes/") if s else ""


def _bound_runtime_names(slot_states: object) -> set[str]:
    if not isinstance(slot_states, list):
        return set()
    out: set[str] = set()
    for s in slot_states:
        if isinstance(s, dict):
            rn = _canon_runtime_id(s.get("runtime"))
            if rn:
                out.add(rn)
    return out


def _is_inflight_unbound_slot(slot: str, counted_slots: set[str]) -> bool:
    if slot in counted_slots or _canon_runtime_id(load_bound_runtime(slot)):
        return False
    return _has_fresh_create_inflight(slot)


def _add_inflight_pending_counts(
    counts: dict[str, int], counted_slots: set[str], accts_map: dict[str, dict]
) -> None:
    if not accts_map:
        return
    max_slots = load_pool_settings()[0]
    for aid, acfg in accts_map.items():
        cfg = acfg if isinstance(acfg, dict) else {}
        for sl in account_slot_candidates(aid, cfg, max_slots):
            if _is_inflight_unbound_slot(sl, counted_slots):
                counts[aid] = counts.get(aid, 0) + 1
                counted_slots.add(sl)


def _resolve_pending_slot_acct(s: dict, accts_map: dict[str, dict]) -> tuple[str, str]:
    sl = str(s.get("slot") or "").strip()
    aid = str(s.get("account") or "").strip()
    if not aid and sl:
        aid = account_of_slot(sl, accts_map)
    return sl, aid


def _is_pending_unbound_slot_record(s: object) -> bool:
    if not isinstance(s, dict) or _canon_runtime_id(s.get("runtime")):
        return False
    return s.get("state") in ("sniping", "deploying")


def _count_pending_allocations_by_acct(
    slot_states: object, accts_map: dict[str, dict]
) -> dict[str, int]:
    counts: dict[str, int] = {}
    counted_slots: set[str] = set()
    items = slot_states if isinstance(slot_states, list) else ()
    for s in items:
        if not _is_pending_unbound_slot_record(s):
            continue
        sl, aid = _resolve_pending_slot_acct(s, accts_map)
        if aid:
            counts[aid] = counts.get(aid, 0) + 1
        if sl:
            counted_slots.add(sl)
    _add_inflight_pending_counts(counts, counted_slots, accts_map)
    return counts


def _scan_acct_unbound_runtimes(
    aid_s: str,
    tier_lbl: str,
    entry: object,
    bound_rts: set[str],
    pending_budget: int,
    seen: set[tuple[str, str]],
) -> list[tuple[str, str]]:
    rem = pending_budget
    found: list[tuple[str, str]] = []
    for rt in _extract_valid_acct_runtimes(entry):
        rn = _canon_runtime_id(rt.get("name"))
        key = (aid_s, rn)
        if not rn or rn in bound_rts or key in seen:
            continue
        seen.add(key)
        if rem > 0:
            rem -= 1
            continue
        found.append((tier_lbl, str(rt.get("accelerator") or "").strip()))
    return found


def _collect_unbound_account_runtimes(snap: dict, accts_map: dict[str, dict]) -> list[tuple[str, str]]:
    rts_by_acct = snap.get("rts_by_acct")
    if not isinstance(rts_by_acct, dict):
        return []
    slot_states = snap.get("slot_states")
    bound_rts = _bound_runtime_names(slot_states)
    pending_by_acct = _count_pending_allocations_by_acct(slot_states, accts_map)
    seen: set[tuple[str, str]] = set()
    unbound: list[tuple[str, str]] = []
    for aid, entry in rts_by_acct.items():
        aid_s = str(aid)
        unbound.extend(
            _scan_acct_unbound_runtimes(
                aid_s, _panel_tier_label(aid_s, accts_map), entry, bound_rts, pending_by_acct.get(aid_s, 0), seen
            )
        )
    return unbound


def _select_panel_title(
    template_name: str,
    online_names: list[str],
    online_slots: list[dict],
    degraded_online: list[dict],
    degraded_bound_cnt: int,
    sniper_active: bool,
    unbound_rts: list[tuple[str, str]],
    alert_slots: list[dict],
    busy_slots: list[dict] | None = None,
) -> str:
    if online_slots:
        return _format_online_panel_title(online_names, degraded_online, degraded_bound_cnt)
    if degraded_bound_cnt > 0:
        return f"🟠 <b>{esc(template_name)} · 启动异常（{degraded_bound_cnt} 台待处理）</b>"
    if sniper_active and busy_slots and all(_is_keepalive_only_slot(s) for s in busy_slots):
        return "🟡 <b>启动 / 部署中 · 仅保活</b>"
    if sniper_active:
        return f"🟡 <b>启动 / 部署中 · {esc(template_name)}</b>"
    if unbound_rts:
        return f"🟠 <b>发现未纳管实例（{len(unbound_rts)} 个计费中）</b>"
    if alert_slots:
        return "🟠 <b>当前无运行中的实例 · 上次任务异常</b>"
    return "⚪ <b>当前无运行中的实例（不扣费）</b>"


def _format_single_online_compact_line(
    s0: dict, snap: dict, accts_map: dict[str, dict] | None = None
) -> str:
    gpu = str(s0.get("spec_short") or "GPU").strip()
    tier = _sanitize_panel_tier(s0.get("tier"), s0.get("account"), accts_map)
    gpu_lbl = f"显卡：{esc(gpu)}" + (f"（{esc(tier)}）" if tier else "")
    hours = _estimate_pool_hours(snap)
    if hours is not None:
        gpu_lbl += f" · 预计可用约 {hours}h"
    return gpu_lbl


def _render_detailed_panel_body(
    template_name: str,
    all_slots: list[dict],
    unbound_rts: list[tuple[str, str]],
    sniper_active: bool,
    progress_text: str,
    token: str,
    chat_id: str,
    accts_map: dict[str, dict] | None = None,
) -> list[str]:
    out = [_format_panel_slot_line(s, template_name, accts_map) for s in all_slots]
    for tier_lbl, accel in unbound_rts:
        lbl = accel if accel else "Colab"
        out.append(f"• ⚠️ 未纳管实例（{esc(tier_lbl)} · <b>{esc(lbl)}</b>） — 仍在后台计费，请点「停止实例」清理")
    if sniper_active and not all_slots:
        prog = progress_text if progress_text else "正在启动 / 部署中"
        out.append(f"• ⏳ {esc(sanitize(prog, token, chat_id, 60, plain_text=True))}")
    return out


def _render_panel_body_lines(
    profile: dict,
    snap: dict,
    accts_map: dict[str, dict],
    template_name: str,
    online_slots: list[dict],
    busy_slots: list[dict],
    alert_slots: list[dict],
    unbound_rts: list[tuple[str, str]],
    sniper_active: bool,
    progress_text: str,
    token: str,
    chat_id: str,
) -> list[str]:
    all_slots = [*online_slots, *busy_slots, *alert_slots]
    if not all_slots and not sniper_active and not unbound_rts:
        gpu = str(profile.get("spec_short") or profile.get("gpu") or "L4").strip()
        p_acct = profile.get("account") or next(iter(accts_map), "")
        tier = _sanitize_panel_tier(get_account_tier(profile), p_acct, accts_map) or "账号"
        return [f"默认启动：{esc(template_name)} · {esc(gpu)} · {esc(tier)}"]
    if len(all_slots) == 1 and len(online_slots) == 1 and not unbound_rts and not _slot_needs_detail_line(online_slots[0]):
        return [_format_single_online_compact_line(online_slots[0], snap, accts_map)]
    return _render_detailed_panel_body(
        template_name, all_slots, unbound_rts, sniper_active, progress_text, token, chat_id, accts_map
    )


def render_panel_text(
    profile: dict,
    snap: dict,
    progress_text: str = "",
    token: str = "",
    chat_id: str = "",
    note: str = "",
    now_str: str | None = None,
) -> str:
    online_slots, degraded_online, busy_slots, alert_slots = _partition_panel_slots(snap.get("slot_states") or [])
    degraded_bound_cnt = len(_degraded_bound_slots(alert_slots))
    sniper_active = bool(busy_slots) or (snap.get("sniper_state") in SNIPER_BUSY_STATES)
    template_name = get_model_short_name(profile)
    accts_map = snap["accounts"] if isinstance(snap.get("accounts"), dict) else _safe_load_accounts(profile)
    unbound_rts = _collect_unbound_account_runtimes(snap, accts_map)
    online_names = [_slot_model_name(s, template_name) for s in online_slots]
    title = _select_panel_title(
        template_name, online_names, online_slots, degraded_online, degraded_bound_cnt, sniper_active, unbound_rts, alert_slots, busy_slots=busy_slots
    )
    lines: list[str] = [
        title,
        *_render_panel_body_lines(
            profile, snap, accts_map, template_name, online_slots, busy_slots, alert_slots, unbound_rts, sniper_active, progress_text, token, chat_id
        ),
        "",
        "<b>💳 账号余量</b>",
        *_render_panel_cu_lines(snap, accts_map),
    ]
    if note:
        lines.append(f"• 📌 操作：{esc(sanitize(note, token, chat_id, limit=180, plain_text=True))}")
    ts = now_str if now_str is not None else time.strftime("%H:%M")
    lines.extend(["", f"🕒 更新于 {esc(ts)}"])
    return sanitize("\n".join(lines), token, chat_id, limit=MAX_MSG_LEN)


def _degraded_bound_slots(slot_states: list[dict] | None) -> list[dict]:
    return [
        s
        for s in (slot_states or [])
        if isinstance(s, dict) and s.get("state") in ("deploy_failed", "tunnel_down") and s.get("runtime")
    ]


def build_panel_card(profile: dict, token: str = "", chat_id: str = "", note: str = "") -> tuple[str, dict]:
    snap = collect_snapshot(profile, token, chat_id)
    sniper_active = snap.get("sniper_state") in SNIPER_BUSY_STATES
    progress_text = ""
    if not snap["health_ok"] and sniper_active:
        progress_text = parse_sniper_progress(read_tail_lines(str(profile.get("log_file") or ""), 40))
    accts_map = snap["accounts"] if isinstance(snap.get("accounts"), dict) else _safe_load_accounts(profile)
    has_unbound = bool(_collect_unbound_account_runtimes(snap, accts_map))
    txt = render_panel_text(profile, snap, progress_text=progress_text, token=token, chat_id=chat_id, note=note)
    markup = build_panel_markup(
        profile,
        slot_states=snap.get("slot_states"),
        sniper_active=sniper_active,
        has_unbound_runtimes=has_unbound,
    )
    return txt, markup


def build_panel_text(profile: dict, token: str = "", chat_id: str = "", note: str = "") -> str:
    return build_panel_card(profile, token=token, chat_id=chat_id, note=note)[0]


def _panel_states_active(slot_states: list[dict]) -> bool:
    return any(
        isinstance(s, dict) and str(s.get("state") or "") in ("online", "sniping", "deploying", "deploy_failed", "tunnel_down")
        for s in slot_states
    )


def _resolve_panel_markup_sniper_active(
    profile: dict | None, states: list[dict], sniper_active: bool | None
) -> bool:
    if sniper_active is not None:
        return bool(sniper_active)
    if _panel_states_active(states):
        return False
    sniper = str((profile or {}).get("sniper_service") or "").strip()
    return bool(sniper) and (systemctl_is_active(sniper) in SNIPER_BUSY_STATES)


def build_panel_markup(
    profile: dict,
    slot_states: list[dict] | None = None,
    *,
    sniper_active: bool | None = None,
    has_unbound_runtimes: bool = False,
) -> dict:
    states = slot_states
    if states is None:
        try:
            states = discover_slot_states(profile)
        except Exception:
            states = []
    eff_sniper = _resolve_panel_markup_sniper_active(profile, states, sniper_active)
    if not _panel_states_active(states) and not eff_sniper and not has_unbound_runtimes:
        return {
            "inline_keyboard": [
                [
                    {"text": "🚀 启动实例", "callback_data": "up"},
                    {"text": "⚙️ 启动配置", "callback_data": "prefs"},
                ],
                [
                    {"text": "🔁 刷新余额", "callback_data": "refresh"},
                    {"text": "📊 硬件与日志", "callback_data": "hwlogs"},
                ],
            ]
        }
    rows: list[list[dict[str, str]]] = [
        [
            {"text": "🔄 切换模型", "callback_data": "sw_menu"},
            {"text": "🛑 停止实例", "callback_data": "down_menu"},
        ],
        [
            {"text": "🔁 刷新状态", "callback_data": "refresh"},
            {"text": "➕ 新增实例", "callback_data": "launch_menu"},
        ],
        [
            {"text": "📊 硬件与日志", "callback_data": "hwlogs"},
            {"text": "⚙️ 偏好设置", "callback_data": "prefs"},
        ],
    ]
    deg_slots = _degraded_bound_slots(states)
    disp_map = _build_slot_display_map([s for s in (states or []) if isinstance(s, dict)])
    if len(deg_slots) == 1:
        sl = str(deg_slots[0]["slot"])
        lbl = disp_map.get(sl) or "当前实例"
        rows.append([{"text": f"🩹 重新部署服务 [{lbl}] 服务异常"[:60], "callback_data": f"rd_slot:{sl}"}])
    elif len(deg_slots) > 1:
        rows.append([{"text": f"🩹 重新部署服务 ({len(deg_slots)}) 服务异常", "callback_data": "rd_menu"}])
    for ws in (states or []):
        if isinstance(ws, dict) and ws.get("state") == "online" and isinstance(ws.get("idle_warn"), dict) and ws.get("idle_warn"):
            wsl = str(ws.get("slot") or "").strip()
            if wsl and SAFE_ID_RE.match(wsl):
                wlbl = disp_map.get(wsl) or "当前实例"
                rows.append([
                    {"text": f"⏳ 续期 1 小时 [{wlbl}]"[:60], "callback_data": _idle_callback_data("ext", wsl)},
                    {"text": f"🛑 立即停止 [{wlbl}]"[:60], "callback_data": _idle_callback_data("off", wsl)},
                ])
    return {"inline_keyboard": rows}


def build_prefs_text(profile: dict) -> str:
    short_name = get_model_short_name(profile)
    gpu = str(profile.get("spec_short") or profile.get("gpu") or "L4").strip()
    tier = get_account_tier(profile)
    return (
        "⚙️ <b>偏好 / 启动配置</b>\n\n"
        f"当前默认：{esc(short_name)} · {esc(tier)} · {esc(gpu)}\n\n"
        "点击下方按钮进入对应配置页。"
    )


def build_prefs_markup(profile: dict) -> dict:
    spec_short = str(profile.get("spec_short") or profile.get("gpu") or "L4").strip()
    tier = get_account_tier(profile)
    return {
        "inline_keyboard": [
            [{"text": f"🎛 默认卡型：{spec_short}", "callback_data": "specs"}],
            [{"text": f"👤 默认账号：{tier}", "callback_data": "accounts"}],
            [{"text": "🧩 模型配置", "callback_data": "profiles"}],
            [{"text": "🚀 组合 / 并发启动", "callback_data": "launch_menu"}],
            [{"text": "⬅️ 返回主面板", "callback_data": "refresh"}],
        ]
    }


def build_hwlogs_tech_lines(slot_states: list[dict]) -> list[str]:
    profiles_map = _safe_load_raw_profiles_map()
    out: list[str] = []
    for s in slot_states:
        slot = str(s.get("slot") or "")
        port = int(s.get("local_port") or 0)
        rt = str(s.get("runtime") or "—")
        aid = str(s.get("account") or "—")
        prof_id = str(s.get("profile_id") or "")
        p_entry = profiles_map.get(prof_id)
        p_entry = p_entry if isinstance(p_entry, dict) else {}
        p_short = get_model_short_name(p_entry) if p_entry else (prof_id or "—")
        p_desc = str(p_entry.get("desc") or "")
        out.append(
            f"• <code>{esc(slot)}</code> · 端口 :{port or '无'} · 运行时 <code>{esc(rt)}</code> · "
            f"账号 <code>{esc(aid)}</code> · 模型 {esc(p_short)}"
            + (f"（{esc(p_desc)}）" if p_desc else "")
            + f" · 状态 {esc(str(s.get('state') or ''))}"
        )
    return out or ["• ⚪ 当前无槽位"]


def build_hwlogs_text(profile: dict, stats: dict, slot_states: list[dict], token: str = "", chat_id: str = "") -> str:
    parts = [
        build_hw_text(profile, stats, token, chat_id),
        "",
        "📜 <b>运行记录</b>",
        build_timeline_text(profile, token=token, chat_id=chat_id),
        "",
        "🔧 <b>技术详情（运维排障）</b>",
        *build_hwlogs_tech_lines(slot_states),
    ]
    return sanitize("\n".join(parts), token, chat_id, limit=MAX_MSG_LEN)


def build_hwlogs_markup(slot_states: list[dict] | None = None) -> dict:
    rows: list[list[dict[str, str]]] = [
        [
            {"text": "🔄 刷新", "callback_data": "hwlogs"},
            {"text": "⬅️ 返回主面板", "callback_data": "refresh"},
        ]
    ]
    deg_slots = _degraded_bound_slots(slot_states or [])
    disp_map = _build_slot_display_map([s for s in (slot_states or []) if isinstance(s, dict)])
    if len(deg_slots) == 1:
        sl = str(deg_slots[0]["slot"])
        lbl = disp_map.get(sl) or "当前实例"
        rows.append([{"text": f"🩹 重新部署服务 [{lbl}]"[:60], "callback_data": f"rd_slot:{sl}"}])
    elif len(deg_slots) > 1:
        rows.append([{"text": f"🩹 重新部署服务 ({len(deg_slots)}) 服务异常", "callback_data": "rd_menu"}])
    return {"inline_keyboard": rows}


def build_down_confirm_text(profile: dict, slot_states: list[dict] | None = None) -> str:
    states = discover_slot_states(profile) if slot_states is None else slot_states
    if not states:
        return (
            "⚠️ <b>确认停止实例</b>\n\n"
            "当前无活跃实例（所有账号空闲），无需释放算力。\n"
            "仍可点击下方按钮清理全账号残留实例（停止计费）。"
        )
    lines = ["⚠️ <b>确认停止实例</b>", f"活跃 {len(states)} 个实例", ""]
    disp_map = _build_slot_display_map(states)
    for s in states:
        if _is_keepalive_only_slot(s):
            badge = "仅保活"
        else:
            badge = str(s.get("display_badge") or s.get("profile_short") or "—")
        label = disp_map.get(str(s.get("slot") or "")) or "实例"
        lines.append(
            f"• <b>{esc(label)}</b> · 模型 {esc(badge)} · {esc(_slot_state_label_zh(s.get('state')))}"
        )
    lines.extend([
        "",
        "确认要停止实例并释放当前算力吗？",
        "",
        "• 立即停止计费（CU）",
        "• 当前在线服务连接将断开",
    ])
    return "\n".join(lines)


def build_down_confirm_markup(slot_states: list[dict] | None = None) -> dict:
    ok_lbl = "⚠️ 确认停止全部实例" if (slot_states is None or slot_states) else "🧹 清理全账号残留实例（无活跃实例）"
    return {
        "inline_keyboard": [
            [
                {"text": ok_lbl, "callback_data": "down_confirm"},
                {"text": "↩️ 取消", "callback_data": "refresh"},
            ]
        ]
    }


def build_specs_text(
    visible_ids: list[str],
    catalog: dict[str, dict],
    current_spec_id: str,
    tier_desc: str,
    title_prefix: str = "🎛 <b>切换默认硬件卡型</b>",
) -> str:
    lines = [title_prefix, f"当前账号范围：<b>{esc(tier_desc)}</b> · 可见 <b>{len(visible_ids)}</b> 款", ""]
    for sid in visible_ids:
        scfg = catalog.get(sid) or {}
        mark = "✅" if sid == current_spec_id else "▫️"
        lines.append(f"{mark} <b>{esc(scfg.get('label', sid))}</b>")
    lines.extend(["", "点击下方按钮选择卡型。"])
    return "\n".join(lines)


def build_specs_markup(visible_ids: list[str], catalog: dict[str, dict], current_spec_id: str) -> dict:
    rows: list[list[dict[str, str]]] = []
    for sid in visible_ids:
        scfg = catalog.get(sid) or {}
        prefix = "✅ " if sid == current_spec_id else ""
        rows.append([{"text": f"{prefix}{scfg.get('short_label', sid)} · {scfg.get('label', sid)}", "callback_data": f"spec:{sid}"}])
    rows.append([{"text": "↩️ 返回控制台", "callback_data": "refresh"}])
    return {"inline_keyboard": rows}


def build_launch_menu_text(profile: dict, slot_states: list[dict] | None = None) -> str:
    all_accts = _safe_load_accounts(profile)
    cur_a = str(profile.get("account") or next(iter(all_accts), ""))
    tier_lbl = _account_display_label(cur_a, all_accts) if cur_a in all_accts else get_account_tier(profile)
    sp = str(profile.get("spec_short") or profile.get("gpu") or "L4")
    active = slot_states if slot_states is not None else discover_slot_states(profile)
    if not all_accts:
        return "\n".join([
            "🚀 <b>新增实例菜单</b>",
            "⚠️ 尚未在 <code>profiles.json</code> 配置 Colab 账号，请先在 <code>accounts</code> 中添加账号后再启动实例。",
        ])
    if len(all_accts) < 2:
        lines = [
            "🚀 <b>新增实例菜单</b>",
            f"默认配置：<b>{esc(tier_lbl)} · {esc(sp)}</b>（当前活跃 {len(active)} 个实例）",
            "",
            "当前已配置 1 个订阅账号，支持直接启动实例与同账号多实例并发：",
            f"• <b>启动默认实例</b>：按默认卡型（{esc(sp)}）立即启动 1 个实例",
            f"• <b>新增实例（同账号多实例）</b>：给 <b>{esc(tier_lbl)}</b> 任选可见卡型再启动 1 个实例（自动分配空闲资源）",
        ]
        return "\n".join(lines)
    n_word = "双号" if len(all_accts) == 2 else f"{len(all_accts)} 号"
    or_lbl = " / ".join(_account_display_label(a, all_accts) for a in all_accts)
    join_lbl = " + ".join(_account_display_label(a, all_accts) for a in all_accts)
    lines = [
        "🚀 <b>新增实例 / 组合菜单</b>",
        f"默认配置：<b>{esc(tier_lbl)} · {esc(sp)}</b>（当前活跃 {len(active)} 个实例）",
        "",
        "支持 3 种启动方式，随时可在已有实例上叠加新实例：",
        f"• <b>模式 A（单账号新增）</b>：给 {esc(or_lbl)} 选任意可见卡型再启动 1 个实例（自动分配空闲资源）",
        f"• <b>模式 B（{n_word}并发启动）</b>：{esc(join_lbl)} 同时启动同一规格实例，首个成功者保留，其余并发启动任务自动取消，避免重复计费",
        f"• <b>模式 C（多实例并发）</b>：{n_word}各启动 1 个 {esc(sp)}，或同账号连续启动多个不同或相同规格的实例",
    ]
    return "\n".join(lines)


def build_launch_menu_markup(profile: dict) -> dict:
    all_accts = _safe_load_accounts(profile)
    if not all_accts:
        return {"inline_keyboard": [[{"text": "↩️ 返回控制台", "callback_data": "refresh"}]]}
    cur_a = str(profile.get("account") or next(iter(all_accts), ""))
    tier_lbl = _account_display_label(cur_a, all_accts) if cur_a in all_accts else get_account_tier(profile)
    sp = str(profile.get("spec_short") or profile.get("gpu") or "L4")
    _, cat = load_hardware_catalog()
    rows: list[list[dict[str, str]]] = [
        [{"text": f"🚀 按默认配置启动 1 个实例（{tier_lbl} · {sp}）", "callback_data": "up"}],
    ]
    if len(all_accts) >= 2:
        n_word = "双号" if len(all_accts) == 2 else f"{len(all_accts)} 号"
        common = compute_visible_specs(list(all_accts.keys()), all_accts, cat)
        cur_sid = str(profile.get("spec_id") or resolve_spec_alias(profile.get("gpu"), cat) or DEFAULT_SPEC_ID)
        if common:
            race_sid = cur_sid if cur_sid in common else (DEFAULT_SPEC_ID if DEFAULT_SPEC_ID in common else common[0])
            race_short = str((cat.get(race_sid) or {}).get("short_label") or race_sid.upper())
            race_m = "d" if profile_supports_spec_deploy(profile, race_sid) else "k"
            rows.append([{"text": f"⚡ {n_word}并发启动 {race_short}（首个成功者保留）", "callback_data": f"ln_race:{race_sid}:{race_m}"}])
            rows.append([{"text": f"⚡ {n_word}并发启动：自选其他交集卡型", "callback_data": "ln_race_menu"}])
        each_accts = [a for a, c in all_accts.items() if cur_sid in get_account_eligible_specs(a, c, cat)]
        each_sid = cur_sid
        if len(each_accts) < 2 and common:
            each_sid = common[0]
            each_accts = [a for a, c in all_accts.items() if each_sid in get_account_eligible_specs(a, c, cat)]
        if len(each_accts) >= 2:
            each_short = str((cat.get(each_sid) or {}).get("short_label") or each_sid.upper())
            lw = "双号" if len(each_accts) == 2 else f"{len(each_accts)} 号"
            rows.append([{"text": f"🔥 {lw}各启动 1 个 {each_short}（共 {len(each_accts)} 个实例）", "callback_data": "ln_dual_l4"}])
    for aid, acfg in all_accts.items():
        albl = _account_display_label(aid, all_accts)
        ecnt = len(get_account_eligible_specs(aid, acfg, cat))
        rows.append([{"text": f"➕ 给 {albl} 新增 1 个实例（可见 {ecnt} 款）", "callback_data": f"ln_acct:{aid}"}])
    rows.append([{"text": "↩️ 返回控制台", "callback_data": "refresh"}])
    return {"inline_keyboard": rows}


def _launch_pair_digest(acct: str, spec_id: str) -> str:
    return hashlib.sha1(f"{acct}\0{spec_id}".encode("utf-8")).hexdigest()[:12]


def make_launch_spec_callback(acct: str, spec_id: str) -> str:
    plain = f"ln_sp:{acct}:{spec_id}"
    if len(plain.encode("utf-8")) <= 61:
        return plain
    return f"ln_sp_h:{_launch_pair_digest(acct, spec_id)}"


def make_launch_go_callback(acct: str, spec_id: str, mode_flag: str) -> str:
    m = "k" if str(mode_flag or "").strip() == "k" else "d"
    plain = f"ln_go:{acct}:{spec_id}:{m}"
    if len(plain.encode("utf-8")) <= 61:
        return plain
    return f"ln_go_h:{_launch_pair_digest(acct, spec_id)}:{m}"


def resolve_launch_pair_digest(
    digest: str, all_accts: dict[str, dict], catalog: dict[str, dict]
) -> tuple[str, str]:
    key = str(digest or "").strip().lower()
    for aid in all_accts:
        for sid in catalog:
            if _launch_pair_digest(aid, sid) == key:
                return aid, sid
    return "", ""


def build_launch_acct_specs_markup(acct: str, visible_ids: list[str], catalog: dict[str, dict], profile: dict | None = None) -> dict:
    rows: list[list[dict[str, str]]] = []
    for sid in visible_ids:
        scfg = catalog.get(sid) or {}
        sup = profile_supports_spec_deploy(profile, sid)
        cb = make_launch_spec_callback(acct, sid) if sup else make_launch_go_callback(acct, sid, "k")
        rows.append([{"text": f"➕ {scfg.get('label', sid)}", "callback_data": cb}])
    rows.append([{"text": "⬅️ 返回新增实例菜单", "callback_data": "launch_menu"}, {"text": "↩️ 控制台", "callback_data": "refresh"}])
    return {"inline_keyboard": rows}


def build_launch_deploy_choice_text(acct: str, tier: str, spec_cfg: dict, profile: dict | None = None) -> str:
    lbl = str(spec_cfg.get("label") or spec_cfg.get("short_label") or "GPU")
    p_name = get_model_short_name(profile) if isinstance(profile, dict) and profile else ""
    hook_desc = f"运行关联启动脚本（{esc(p_name)}）并分配空闲服务端口" if p_name else "启动成功后自动运行当前配置关联的启动脚本"
    return (
        f"🚀 <b>给 {esc(tier)} (<code>{esc(acct)}</code>) 新增 {esc(lbl)} 实例</b>\n\n"
        "请选择该实例的工作方式：\n"
        f"• <b>启动实例并部署服务</b>：{hook_desc}\n"
        "• <b>仅保活</b>：不运行启动脚本、不占本地端口，仅挂入心跳保活"
    )


def build_launch_deploy_choice_markup(acct: str, spec_id: str) -> dict:
    return {
        "inline_keyboard": [
            [{"text": "🚀 启动实例并部署服务", "callback_data": make_launch_go_callback(acct, spec_id, "d")}],
            [{"text": "🛡 仅保活（不占用本地端口）", "callback_data": make_launch_go_callback(acct, spec_id, "k")}],
            [{"text": "⬅️ 重选卡型", "callback_data": f"ln_acct:{acct}"}, {"text": "↩️ 控制台", "callback_data": "refresh"}],
        ]
    }


def build_launch_race_menu_text(visible_ids: list[str], catalog: dict[str, dict], tier_desc: str, acct_count: int = 2) -> str:
    n_word = "双号" if acct_count == 2 else f"{acct_count} 号"
    lines = [
        f"⚡ <b>{n_word}并发启动（{esc(tier_desc)} 共有规格 · 共 {len(visible_ids)} 款）</b>",
        "自动取各并发账号可见卡型的交集；任一账号先启动成功即保留，其余并发启动任务自动取消，避免重复计费：",
        "",
    ]
    for sid in visible_ids:
        scfg = catalog.get(sid) or {}
        lines.append(f"• <b>{esc(scfg.get('label', sid))}</b>")
    return "\n".join(lines)


def build_launch_race_menu_markup(visible_ids: list[str], catalog: dict[str, dict], profile: dict | None = None) -> dict:
    rows: list[list[dict[str, str]]] = []
    for sid in visible_ids:
        scfg = catalog.get(sid) or {}
        sup = profile_supports_spec_deploy(profile, sid)
        short = str(scfg.get("short_label") or sid.upper())
        if sup:
            rows.append([
                {"text": f"⚡ 并发启动 {short}（部署服务）", "callback_data": f"ln_race:{sid}:d"},
                {"text": f"🛡 并发启动 {short}（仅保活）", "callback_data": f"ln_race:{sid}:k"},
            ])
        else:
            rows.append([{"text": f"⚡ 并发启动 {scfg.get('label', sid)}", "callback_data": f"ln_race:{sid}:k"}])
    rows.append([{"text": "⬅️ 返回新增实例菜单", "callback_data": "launch_menu"}, {"text": "↩️ 控制台", "callback_data": "refresh"}])
    return {"inline_keyboard": rows}


def build_race_spec_conflict_card(
    spec_cfg: dict,
    ultra_acct: str = "",
    ultra_tier: str = "Ultra",
    missing_desc: str = "其他并发账号",
    fb_sid: str = "",
    fb_short: str = "L4",
    fb_mode: str = "k",
    own_mode: str = "k",
    all_accts: dict[str, dict] | None = None,
    has_common: bool = True,
) -> tuple[str, dict]:
    sp_short = str(spec_cfg.get("short_label") or "GPU")
    accts_d = all_accts or {}
    n_word = "双号" if len(accts_d) <= 2 else f"{len(accts_d)} 号"
    rows: list[list[dict[str, str]]] = []
    if not has_common or not fb_sid:
        txt = (
            f"⚠️ <b>当前各账号可用卡型无交集，无法发起{n_word}并发启动</b>\n"
            "各已配置账号的可见硬件池不存在共同卡型，请改为选择单个账号独立启动："
        )
        if ultra_acct:
            rows.append([{"text": f"🚀 仅用 {ultra_tier} 单账号启动 {sp_short}", "callback_data": make_launch_go_callback(ultra_acct, str(spec_cfg.get("id", "l4")), own_mode)}])
        for aid in accts_d:
            rows.append([{"text": f"➕ 给 {_account_display_label(aid, accts_d)} 单独启动实例", "callback_data": f"ln_acct:{aid}"}])
        rows.append([{"text": "↩️ 返回控制台", "callback_data": "refresh"}])
        return txt, {"inline_keyboard": rows}
    txt = (
        f"⚠️ <b>当前卡型不在{n_word}共有规格内</b>\n"
        f"<b>{esc(spec_cfg.get('label', sp_short))}</b> 仅对 <b>{esc(ultra_tier)}</b> 可见，{esc(missing_desc)} 无权使用该卡型。\n\n"
        "请选择处理方式："
    )
    rows.append([{"text": f"⚡ 改用共有卡型 {fb_short} 立即启动{n_word}并发启动", "callback_data": f"ln_race:{fb_sid}:{fb_mode}"}])
    rows.append([{"text": "🎛 自选其他共有卡型并发启动", "callback_data": "ln_race_menu"}])
    if ultra_acct:
        rows.append([{"text": f"🚀 仅用 {ultra_tier} 单账号启动 {sp_short}", "callback_data": make_launch_go_callback(ultra_acct, str(spec_cfg.get("id", "l4")), own_mode)}])
    rows.append([{"text": "↩️ 返回控制台", "callback_data": "refresh"}])
    return txt, {"inline_keyboard": rows}


def build_down_menu_text(slot_states: list[dict]) -> str:
    if not slot_states:
        return "🛑 <b>停止实例管理</b>\n\n当前无活跃实例；如需清理残留实例，可点击下方「清理全账号残留实例」。"
    lines = [
        f"🛑 <b>停止实例管理（活跃 {len(slot_states)} 个实例）</b>",
        "",
        "可单独停止任意一个实例（不影响同账号其他实例），或一次性停止全部：",
    ]
    disp_map = _build_slot_display_map(slot_states)
    for s in slot_states:
        label = disp_map.get(str(s.get("slot") or "")) or "实例"
        st_lbl = _slot_state_label_zh(s.get("state"))
        if s.get("state") == "online" and s.get("exec_alert"):
            st_lbl += " · ⚠️ 心跳异常"
        lines.append(f"• <b>{esc(label)}</b>（{esc(st_lbl)}）")
    return "\n".join(lines)


def build_down_menu_markup(slot_states: list[dict]) -> dict:
    rows: list[list[dict[str, str]]] = []
    disp_map = _build_slot_display_map(slot_states)
    for s in slot_states:
        slot = s["slot"]
        verb = "停止" if s["state"] in ("online", "deploying", "deploy_failed", "tunnel_down", "dead") else "取消启动"
        label = disp_map.get(slot) or "实例"
        rows.append([{"text": f"⏹ {verb} {label}"[:60], "callback_data": f"down_slot_ask:{slot}"}])
    cnt = len(slot_states)
    all_lbl = f"🛑 停止全部实例（释放全部 {cnt} 个实例）" if cnt > 0 else "🛑 停止全部实例（清理全账号残留实例）"
    rows.append([{"text": all_lbl, "callback_data": "down_all_ask"}])
    rows.append([{"text": "↩️ 返回控制台", "callback_data": "refresh"}])
    return {"inline_keyboard": rows}


def build_slot_down_confirm_text(
    slot: str, sinfo: dict | None = None, slot_states: list[dict] | None = None
) -> str:
    states = [s for s in (slot_states or []) if isinstance(s, dict)]
    tier = str((sinfo or {}).get("tier") or ACCOUNT_TIER_MAP.get(account_of_slot(slot), ""))
    sp = str((sinfo or {}).get("spec_short") or "实例")
    label = _format_slot_user_label(slot, tier=tier, spec_short=sp, slots=states or None)
    model_lbl = _slot_model_label(slot)
    return (
        f"⚠️ <b>确认停止单个实例</b>\n"
        f"目标实例：<b>{esc(label)}</b>（{esc(model_lbl)}）\n\n"
        "• 仅停止该实例与对应服务连接\n"
        "• <b>同账号或其他账号的其余在线实例 100% 保持运行不受影响</b>"
    )


def build_slot_down_confirm_markup(slot: str, slot_states: list[dict] | None = None) -> dict:
    states = [s for s in (slot_states or []) if isinstance(s, dict)]
    label = _format_slot_user_label(slot, slots=states or None)
    return {
        "inline_keyboard": [
            [
                {"text": f"⚠️ 确认停止 {label}"[:60], "callback_data": f"down_slot_ok:{slot}"},
                {"text": "⬅️ 返回列表", "callback_data": "down_menu"},
            ]
        ]
    }


def build_profiles_text(all_profiles: dict[str, dict], current_id: str) -> str:
    lines = ["🧩 <b>切换模型</b>", ""]
    for pid, prof in all_profiles.items():
        mark = "✅" if pid == current_id else "▫️"
        short_name = get_model_short_name(prof)
        gpu = str(prof.get("gpu") or "L4").strip()
        tier = get_account_tier(prof)
        recipe = get_short_recipe(prof)
        sub = f"{esc(gpu)} · {esc(tier)} · {esc(recipe)}" if recipe else f"{esc(gpu)} · {esc(tier)}"
        lines.append(f"{mark} <b>{esc(short_name)}</b>\n{sub}")
        lines.append("")
    lines.append("点击下方按钮即可切换配置。")
    return "\n".join(lines)


def build_profiles_markup(all_profiles: dict[str, dict], current_id: str) -> dict:
    rows = []
    for pid, prof in all_profiles.items():
        prefix = "✅ " if pid == current_id else ""
        rows.append([{"text": f"{prefix}{prof.get('name', pid)}", "callback_data": f"use:{pid}"}])
    rows.append([{"text": "↩️ 返回控制台", "callback_data": "refresh"}])
    return {"inline_keyboard": rows}


def build_logs_markup() -> dict:
    return {
        "inline_keyboard": [
            [
                {"text": "🔄 刷新记录", "callback_data": "logs"},
                {"text": "↩️ 返回控制台", "callback_data": "refresh"},
            ]
        ]
    }


def make_swap_callback_token(slot: str, profile_id: str) -> str:
    digest = hashlib.sha1(f"{slot}\0{profile_id}".encode("utf-8")).hexdigest()[:12]
    return f"sw_go:{digest}"


def resolve_swap_callback_token(
    digest: str, bound_slots: list[dict], all_profiles: dict[str, dict]
) -> tuple[dict | None, str]:
    key = str(digest or "").strip().lower()
    for sinfo in bound_slots:
        slot = str(sinfo.get("slot") or "")
        for pid in all_profiles:
            if hashlib.sha1(f"{slot}\0{pid}".encode("utf-8")).hexdigest()[:12] == key:
                return sinfo, pid
    return None, ""


def get_compatible_deploy_profiles(spec_id: str, all_profiles: dict[str, dict]) -> dict[str, dict]:
    sid = str(spec_id or DEFAULT_SPEC_ID).strip().lower()
    return {pid: prof for pid, prof in all_profiles.items() if profile_supports_spec_deploy(prof, sid)}


def _is_slot_currently_deploying(slot: str, sinfo: dict) -> bool:
    if str(sinfo.get("state") or "") == "deploying":
        return True
    if str(read_slot_task(slot).get("status") or "").strip() != "deploying":
        return False
    # F2: a stale deploying task with no live sniper/hot-swap must not block /switch.
    return not _slot_task_state_is_stale(slot)


def get_swappable_bound_slots(profile: dict | None = None) -> list[dict]:
    out: list[dict] = []
    for sinfo in discover_slot_states(profile):
        sl = str(sinfo.get("slot") or "")
        if not sl or not load_bound_runtime(sl) or _is_slot_currently_deploying(sl, sinfo):
            continue
        if not os.path.isfile(f"{KA_DIR}/want/{sl}") or os.path.isfile(f"{KA_DIR}/dead/{sl}"):
            continue
        if os.path.isfile(f"{KA_DIR}/state/{sl}/stop-pending"):
            continue
        out.append(sinfo)
    return out


def build_swap_slots_text(bound_slots: list[dict]) -> str:
    if not bound_slots:
        return "🔄 <b>在线切换模型（保留实例）</b>\n\n⚪ 当前无已绑定实例，请先通过 /up 或「新增实例」启动实例。"
    lines = ["🔄 <b>在线切换模型 · 选择目标实例</b>", "", "点击要在线切换模型的实例（全程保留实例与保活心跳）："]
    disp_map = _build_slot_display_map(bound_slots)
    for s in bound_slots:
        cur = s.get("display_badge") or s.get("profile_short") or ("仅保活" if s.get("deploy_mode") == "keepalive_only" else "默认")
        label = disp_map.get(str(s.get("slot") or "")) or "实例"
        lines.append(f"• <b>{esc(label)}</b>（{esc(str(cur))}）")
    return "\n".join(lines)


def build_swap_slots_markup(bound_slots: list[dict]) -> dict:
    rows: list[list[dict]] = []
    disp_map = _build_slot_display_map(bound_slots)
    for s in bound_slots:
        cur = s.get("display_badge") or s.get("profile_short") or ("仅保活" if s.get("deploy_mode") == "keepalive_only" else "在线")
        label = disp_map.get(str(s.get("slot") or "")) or "实例"
        lbl = f"🔄 {label}（{cur}）"
        rows.append([{"text": lbl[:60], "callback_data": f"sw_slot:{s['slot']}"}])
    rows.append([{"text": "↩️ 返回控制台", "callback_data": "refresh"}])
    return {"inline_keyboard": rows}


def _format_swap_profile_status_header(sinfo: dict) -> str:
    if _is_keepalive_only_slot(sinfo):
        return "当前负载：<b>仅保活</b>\n"
    cur_pid = str(sinfo.get("profile_id") or "")
    cur_lbl = str(sinfo.get("profile_short") or cur_pid or "仅保活")
    if not sinfo.get("is_llama_swap"):
        return f"当前负载：<b>{esc(cur_lbl)}</b>\n"
    run_pid = str(sinfo.get("running_profile_id") or "")
    run_lbl = str(sinfo.get("running_short") or "")
    if run_pid == cur_pid and run_lbl:
        return f"当前负载：<b>{esc(cur_lbl)}</b>（默认路由与显存一致）\n"
    live_txt = esc(run_lbl) if run_lbl else "待命（未加载）"
    return f"📌 默认路由：<b>{esc(cur_lbl)}</b> ｜ 🟢 当前运行：<b>{live_txt}</b>\n"


def _swap_profile_row_mark(pid: str, cur_pid: str, run_pid: str, dep_mode: str, is_swap: bool) -> str:
    is_def = pid == cur_pid and dep_mode == "deploy"
    if not is_swap:
        return "✅ 当前" if is_def else "▫️ 可选"
    is_run = bool(run_pid) and pid == run_pid
    if is_def and is_run:
        return "✅ 当前"
    if is_def:
        return "📌 默认路由"
    if is_run:
        return "🟢 当前运行"
    return "▫️ 可选"


def build_swap_profiles_text(
    sinfo: dict, compat_profiles: dict[str, dict], slots: list[dict] | None = None
) -> str:
    slot = str(sinfo.get("slot") or "")
    spec_short = str(sinfo.get("spec_short") or "L4")
    cur_pid = str(sinfo.get("profile_id") or "")
    run_pid = str(sinfo.get("running_profile_id") or "")
    dep_mode = str(sinfo.get("deploy_mode") or "deploy")
    is_swap = bool(sinfo.get("is_llama_swap"))
    header = (
        f"🔄 <b>在线切换模型 · {esc(_format_slot_user_label(slot, tier=str(sinfo.get('tier') or ''), spec_short=spec_short, slots=slots))}</b>\n"
        + _format_swap_profile_status_header(sinfo)
    )
    if not compat_profiles:
        return header + "\n⚠️ <code>profiles.json</code> 中暂无兼容该卡型且配置了 <code>deploy_script</code> 的模型配置。"
    lines = [header, "先后台预拉取新模型权重（当前服务不中断），就绪后原机切换服务并探活，失败自动回滚并保留实例："]
    for pid, prof in compat_profiles.items():
        mark = _swap_profile_row_mark(pid, cur_pid, run_pid, dep_mode, is_swap)
        rec = get_short_recipe(prof)
        rec_s = f" · {esc(rec)}" if rec else ""
        lines.append(f"{mark} <b>{esc(get_model_short_name(prof))}</b> (<code>{esc(pid)}</code>){rec_s}")
    return "\n".join(lines)


def _swap_profile_button_prefix(
    pid: str, current_profile_id: str, running_profile_id: str, current_deploy_mode: str, is_llama_swap: bool
) -> str:
    is_def = pid == current_profile_id and current_deploy_mode == "deploy"
    if not is_llama_swap:
        return "✅ 当前 · " if is_def else "🔄 "
    is_run = bool(running_profile_id) and pid == running_profile_id
    if is_def and is_run:
        return "✅ 当前 · "
    if is_def:
        return "📌 默认路由 · "
    if is_run:
        return "🟢 当前运行 · "
    return "🔄 "


def build_swap_profiles_markup(
    slot: str,
    compat_profiles: dict[str, dict],
    current_profile_id: str = "",
    current_deploy_mode: str = "deploy",
    multi_slot: bool = False,
    running_profile_id: str = "",
    is_llama_swap: bool = False,
) -> dict:
    rows: list[list[dict]] = []
    for pid, prof in compat_profiles.items():
        prefix = _swap_profile_button_prefix(
            pid, current_profile_id, running_profile_id, current_deploy_mode, is_llama_swap
        )
        btn_txt = f"{prefix}{prof.get('name', pid)}"
        rows.append([{"text": btn_txt[:60], "callback_data": make_swap_callback_token(slot, pid)}])
    nav = [{"text": "↩️ 返回实例列表", "callback_data": "sw_slots"}] if multi_slot else []
    nav.append({"text": "↩️ 返回控制台", "callback_data": "refresh"})
    rows.append(nav)
    return {"inline_keyboard": rows}


def build_accounts_text(
    all_accounts: dict[str, dict],
    current_acct: str,
    profile: dict | None = None,
) -> str:
    lines = ["👤 <b>切换 Colab 账号</b>"]
    if profile:
        lines.append(f"当前模型：{esc(get_model_short_name(profile))}（{esc(profile.get('gpu') or 'L4')}）")
    lines.append("")
    for aid, cfg in all_accounts.items():
        mark = "✅" if aid == current_acct else "▫️"
        tier = str(cfg.get("tier") or ACCOUNT_TIER_MAP.get(aid, aid)).strip()
        active_n = len(_account_active_slot_names(aid, all_accounts))
        active_part = f" · 活跃 {active_n} 个实例" if active_n > 0 else " · 当前无活跃实例"
        cur_tag = "（当前使用）" if aid == current_acct else ""
        lines.append(f"{mark} <b>{esc(tier)}</b> · <code>{esc(aid)}</code>{active_part}{cur_tag}")
    if not all_accounts:
        lines.append("⚠️ 尚未在 <code>profiles.json</code> 配置 Colab 账号。")
    elif len(all_accounts) < 2:
        lines.extend(["", "当前仅配置 1 个订阅账号（无需切换）。"])
    else:
        lines.extend(["", "点击下方按钮切换账号（运行中将弹出账号切换确认）。"])
    return "\n".join(lines)


def build_accounts_markup(all_accounts: dict[str, dict], current_acct: str) -> dict:
    rows = []
    for aid, cfg in all_accounts.items():
        prefix = "✅ " if aid == current_acct else ""
        tier = str(cfg.get("tier") or ACCOUNT_TIER_MAP.get(aid, aid)).strip()
        rows.append([{"text": f"{prefix}{tier} ({aid})", "callback_data": f"acct:{aid}"}])
    rows.append([{"text": "↩️ 返回控制台", "callback_data": "refresh"}])
    return {"inline_keyboard": rows}


def _is_unit_owned_by_account(unit: str, acct: str, all_accts: dict[str, dict]) -> bool:
    u = str(unit or "").strip()
    if not u:
        return False
    if u.startswith(SNIPER_UNIT_PREFIX) and u.endswith(".service"):
        return account_of_slot(u[len(SNIPER_UNIT_PREFIX):-len(".service")], all_accts) == acct
    try:
        return get_active_account(fallback_account=acct)[0] == acct
    except Exception:
        return True


def _collect_account_all_slots(acct: str, prof: dict, all_accts: dict[str, dict], has_cfg: bool) -> list[str]:
    if not acct:
        return []
    if has_cfg:
        cands = [s for s in account_slot_candidates(acct, all_accts.get(acct) or {}) if account_of_slot(s, all_accts) == acct] if all_accts else []
    else:
        cands = [str(prof.get("slot") or "default-slot-01")]
    slots = list(dict.fromkeys(cands))
    for sub in ("want", "bound"):
        sdir = f"{KA_DIR}/{sub}"
        if os.path.isdir(sdir):
            for fn in sorted(os.listdir(sdir)):
                if SAFE_ID_RE.match(fn) and account_of_slot(fn, all_accts) == acct and fn not in slots:
                    slots.append(fn)
    tdir = f"{KA_DIR}/state/tasks"
    if os.path.isdir(tdir):
        for fn in sorted(os.listdir(tdir)):
            if fn.endswith(".json") and SAFE_ID_RE.match(fn[:-5]):
                sl = fn[:-5]
                if account_of_slot(sl, all_accts) == acct and sl not in slots:
                    slots.append(sl)
    st_dir = f"{KA_DIR}/state"
    if os.path.isdir(st_dir):
        for fn in sorted(os.listdir(st_dir)):
            if SAFE_ID_RE.match(fn) and fn not in ("tasks", "races") and os.path.isfile(f"{st_dir}/{fn}/create-inflight"):
                if account_of_slot(fn, all_accts) == acct and fn not in slots:
                    slots.append(fn)
    return slots


def _collect_owned_ports_for_accounts(
    sweep_accts: list[str], slots_by_acct: dict[str, list[str]], prof: dict, all_accts: dict[str, dict]
) -> list[int]:
    live_foreign = [
        x for x in discover_slot_states(prof, all_accts)
        if x["account"] not in sweep_accts and x["state"] in ("online", "deploying", "sniping", "deploy_failed", "tunnel_down")
    ]
    foreign_ports: set[int] = set()
    for x in live_foreign:
        fp = int(x.get("local_port") or 0)
        if fp > 0:
            foreign_ports.add(fp)
        for ep in _extract_extra_local_ports(x, exclude_port=fp):
            foreign_ports.add(ep)
        for ep in _collect_task_all_ports(read_slot_task(str(x.get("slot") or "")), 0):
            foreign_ports.add(ep)
    owned: list[int] = []
    t_dir = f"{KA_DIR}/state/tasks"
    any_tasks = os.path.isdir(t_dir) and any(fn.endswith(".json") and not fn.startswith(".") for fn in os.listdir(t_dir))
    for a in sweep_accts:
        has_acct_task = False
        for s in slots_by_acct.get(a, []):
            td = read_slot_task(s)
            if not td:
                continue
            has_acct_task = True
            active_m = (
                td.get("status") in ("sniping", "deploying", "online", "deploy_failed", "tunnel_down")
                or os.path.isfile(f"{KA_DIR}/want/{s}")
                or _has_fresh_create_inflight(s)
            )
            if active_m:
                for pt in _collect_task_all_ports(td, 0):
                    if pt > 0 and pt not in foreign_ports and pt not in owned:
                        owned.append(pt)
        if not has_acct_task:
            prim_s = str((all_accts.get(a) or {}).get("slot") or prof.get("slot") or "default-slot-01")
            def_pt = _resolve_explicit_port(prof, 18090)
            if os.path.isfile(f"{KA_DIR}/want/{prim_s}") or (not any_tasks and not live_foreign):
                cand_ports = ([def_pt] if def_pt > 0 else []) + _extract_extra_local_ports(prof, exclude_port=def_pt)
                for pt in cand_ports:
                    if pt > 0 and pt not in foreign_ports and pt not in owned:
                        owned.append(pt)
    return owned


def _check_account_snipers_state(acct: str, acct_slots: list[str], prof: dict, all_accts: dict[str, dict], has_cfg: bool) -> tuple[bool, str]:
    units: list[str] = []
    legacy = str(prof.get("sniper_service") or "").strip()
    if legacy and _is_unit_owned_by_account(legacy, acct, all_accts):
        units.append(legacy)
    if has_cfg:
        for s in acct_slots:
            u = sniper_unit_for_slot(s)
            if u not in units:
                units.append(u)
    for u in units:
        st = systemctl_is_active(u)
        if st in SNIPER_BUSY_STATES or st not in SNIPER_STOPPED_STATES:
            return True, st
    return False, "inactive"


def check_account_busy(cur_profile: dict, token: str = "", chat_id: str = "") -> dict:
    raw_acct = str(cur_profile.get("account") or "").strip()
    has_cfg = os.path.isfile(_resolve_ka_file(None, PROFILES_FILE, "profiles.json"))
    cur_acct = raw_acct if has_cfg else (raw_acct or "default")
    all_accts = _safe_load_accounts(cur_profile) if has_cfg else {cur_acct: _build_account_entry(cur_acct, cur_profile)}
    if not cur_acct or (has_cfg and not all_accts):
        return {
            "busy": False, "sniper_state": "inactive", "sniper_active": False,
            "inflight": False, "wanted_alive": False, "health_ok": False, "health_info": "no_account",
            "rt_ok": True, "runtimes": [], "rt_err": "",
        }
    acct_slots = _collect_account_all_slots(cur_acct, cur_profile, all_accts, has_cfg)
    sniper_active, sniper_state = _check_account_snipers_state(cur_acct, acct_slots, cur_profile, all_accts, has_cfg)
    inflight = any(_has_fresh_create_inflight(s) for s in acct_slots)
    wanted_alive = any(os.path.isfile(f"{KA_DIR}/want/{s}") and not os.path.isfile(f"{KA_DIR}/dead/{s}") for s in acct_slots)
    owned_ports = _collect_owned_ports_for_accounts([cur_acct], {cur_acct: acct_slots}, cur_profile, all_accts)
    health_ok, health_info = False, "no_owned_port"
    port_health_path: dict[int, str] = {}
    for s in acct_slots:
        td = read_slot_task(s)
        if not td:
            continue
        active_m = (
            td.get("status") in ("sniping", "deploying", "online", "deploy_failed", "tunnel_down")
            or os.path.isfile(f"{KA_DIR}/want/{s}")
            or _has_fresh_create_inflight(s)
        )
        pt = _resolve_explicit_port(td, 0)
        if pt > 0 and active_m and pt not in port_health_path:
            port_health_path[pt] = _resolve_slot_health_path(s, cur_profile)
    for pt in owned_ports:
        hok, hinfo = check_health(pt, path=port_health_path.get(pt, _resolve_profile_health_path(cur_profile)))
        if hok:
            health_ok, health_info = True, hinfo
            break
        health_info = hinfo
    rt_ok, runtimes, rt_err = list_account_runtimes(cur_acct, token, chat_id)
    busy = bool(sniper_active or inflight or wanted_alive or health_ok or (not rt_ok) or len(runtimes) > 0)
    return {
        "busy": busy, "sniper_state": sniper_state, "sniper_active": sniper_active,
        "inflight": inflight, "wanted_alive": wanted_alive,
        "health_ok": health_ok, "health_info": health_info,
        "rt_ok": rt_ok, "runtimes": runtimes, "rt_err": rt_err,
    }


def _describe_busy_reasons(busy_info: dict) -> list[str]:
    reasons: list[str] = []
    if busy_info.get("health_ok"):
        reasons.append("本地推理隧道端口在线")
    if busy_info.get("sniper_active"):
        reasons.append(f"实例启动服务仍在运行（{esc(_service_state_label_zh(busy_info.get('sniper_state')))}）")
    if busy_info.get("inflight"):
        reasons.append("后台实例创建请求仍在处理中")
    if not busy_info.get("rt_ok"):
        reasons.append("实例状态查询失败（需先确认已停止，避免误切导致持续计费）")
    elif busy_info.get("runtimes"):
        rt_ids = format_runtime_ids(busy_info["runtimes"])
        reasons.append(f"持有活跃实例：{rt_ids}" if rt_ids else "持有活跃实例")
    return reasons or ["当前账号非空闲"]


def build_account_handover_text(
    cur_profile: dict,
    target_cfg: dict,
    busy_info: dict,
    token: str = "",
    chat_id: str = "",
) -> str:
    _ = (token, chat_id)
    short_name = get_model_short_name(cur_profile)
    cur_acct = str(cur_profile.get("account") or "default").strip()
    cur_tier = get_account_tier(cur_profile)
    target_acct = str(target_cfg.get("id") or "").strip()
    target_tier = str(target_cfg.get("tier") or ACCOUNT_TIER_MAP.get(target_acct, target_acct)).strip()
    reasons = _describe_busy_reasons(busy_info)
    lines = [
        "⚠️ <b>确认账号安全交接</b>",
        f"{esc(short_name)} · {esc(cur_tier)} (<code>{esc(cur_acct)}</code>) → <b>{esc(target_tier)}</b> (<code>{esc(target_acct)}</code>)",
        "",
        "检测到当前账号仍在占用或状态未明，直接切号会导致旧机器失管持续扣费：",
    ]
    for r in reasons:
        lines.append(f"• {r}")
    lines.extend(["", "请选择安全交接方式（将先彻底停止实例并释放旧账号算力）："])
    return "\n".join(lines)


def build_account_handover_markup(target_acct: str, target_tier: str = "") -> dict:
    tier = str(target_tier or ACCOUNT_TIER_MAP.get(target_acct, target_acct)).strip()
    return {
        "inline_keyboard": [
            [{"text": f"🔄 停旧账号并切至 {tier} 立即启动实例", "callback_data": f"acct_up:{target_acct}"}],
            [{"text": f"🛑 仅停旧账号并切至 {tier}", "callback_data": f"acct_down:{target_acct}"}],
            [{"text": "↩️ 取消", "callback_data": "refresh"}],
        ]
    }


def _reset_switched_from_slots(acct_slots: list[str], owned_ports: set[int], cur_profile: dict, all_accts: dict[str, dict]) -> None:
    cleaned: set[int] = set()
    for s in acct_slots:
        td_before = read_slot_task(s)
        slot_ports = _collect_task_all_ports(td_before, _resolve_down_slot_port(s, td_before, cur_profile))
        for sub in ("want", "bound", "dead"):
            remove_file_if_exists(f"{KA_DIR}/{sub}/{s}")
        _clear_slot_transient_state(s, include_inflight=True)
        mark_slot_task_stopped(s)
        cleanup_slot_all_ports(s, profile=cur_profile, extra_ports=slot_ports)
        cleaned.update(slot_ports)
    for pt in owned_ports:
        if pt not in cleaned:
            _clean_unused_slot_port("", pt, cur_profile, all_accts)


def _perform_idle_account_switch(
    cur_profile: dict, target_acct: str, token: str = "", chat_id: str = ""
) -> tuple[dict, str, str]:
    cur_acct = str(cur_profile.get("account") or "default").strip()
    cur_tier = get_account_tier(cur_profile)
    has_cfg = os.path.isfile(_resolve_ka_file(None, PROFILES_FILE, "profiles.json"))
    all_accts = _safe_load_accounts(cur_profile)
    acct_slots = _collect_account_all_slots(cur_acct, cur_profile, all_accts, has_cfg)
    owned_ports = _collect_owned_ports_for_accounts([cur_acct], {cur_acct: acct_slots}, cur_profile, all_accts)
    _reset_switched_from_slots(acct_slots, owned_ports, cur_profile, all_accts)
    new_cfg = set_active_account(target_acct)
    _, _, fb_note = _ensure_compatible_spec_for_accounts([target_acct], all_accts)
    target_slot = str(new_cfg.get("slot") or "").strip()
    if target_slot and not os.path.isfile(f"{KA_DIR}/want/{target_slot}"):
        remove_file_if_exists(f"{KA_DIR}/bound/{target_slot}")
        remove_file_if_exists(f"{KA_DIR}/dead/{target_slot}")
        _clear_slot_transient_state(target_slot, include_inflight=False)
    target_tier = str(new_cfg.get("tier") or ACCOUNT_TIER_MAP.get(target_acct, target_acct)).strip()
    append_profile_log(cur_profile, f"ACTION=switch_account from={cur_acct} to={target_acct}", token=token, chat_id=chat_id)
    invalidate_read_cache()
    _, new_profile, _ = get_active_profile()
    note = f"已切换默认账号：{cur_tier} ({cur_acct}) → {target_tier} ({target_acct})" + (f"（{fb_note}）" if fb_note else "")
    return new_profile, note, f"✅ 已切换至 {target_tier} ({target_acct})"


def _stop_systemd_unit(unit: str, token: str = "", chat_id: str = "") -> str:
    if not unit:
        return ""
    sl = _slot_from_sniper_unit(unit)
    stopped_local = _stop_local_sniper_fallback(sl) if sl else False
    rc, out = _run_systemctl("stop", unit, timeout=35)
    en_rc, en_out = _run_systemctl("is-enabled", unit, timeout=5)
    if en_rc == 0 and en_out and en_out.splitlines()[0].strip() == "enabled":
        _run_systemctl("disable", unit, timeout=15)
    st = systemctl_is_active(unit)
    if st not in SNIPER_STOPPED_STATES:
        if (stopped_local or _is_systemd_unavailable_error(rc, out)) and st == "unknown":
            return ""
        detail = sanitize(out, token, chat_id, 180, plain_text=True)
        log(
            f"stop unit failed unit={unit} slot={sl} rc={rc} state={st} local_fallback={stopped_local} detail={detail}",
            token, chat_id,
        )
        slot_lbl = _format_slot_user_label(sl) if sl else ""
        if not slot_lbl or slot_lbl.startswith(UNKNOWN_SLOT_LABEL):
            slot_lbl = sl or unit
        state_lbl = _service_state_label_zh(st)
        return (
            f"实例 {slot_lbl} 启动服务停止超时（服务状态：{state_lbl}），请稍后重试"
            + (f"：{detail}" if detail else "")
        )
    return ""


def _resolve_profile_deploy_script(prof: dict) -> str:
    d_script = str(prof.get("deploy_script") or "").strip()
    if "deploy_script" not in prof and prof.get("id"):
        with contextlib.suppress(Exception):
            d_script = str((load_profiles_config()[1].get(str(prof["id"])) or {}).get("deploy_script") or "").strip()
    if d_script and not _deploy_script_path_allowed(d_script):
        return ""
    return d_script


def _resolve_launch_port_locked(
    slot: str,
    dmode: str,
    prof: dict,
    forced_port: int | None,
    race_id: str,
    race_peers: list[str] | None,
) -> int | None:
    excl = {slot, *(race_peers or [])}
    # M3: a v0.4.2 task has no `extra_local_ports` key; fall back to its profile
    # snapshot so the slot's own listening secondary tunnel is not a conflict.
    td_own = read_slot_task(slot)
    own_ports = (
        kestrel_common.slot_port_set(td_own.get("local_port"), _task_extra_local_ports(td_own))
        if is_slot_occupied(slot) else set()
    )
    if forced_port is None:
        return allocate_local_port(dmode, exclude_slots=excl, profile=prof, own_ports=own_ports)
    if forced_port in kestrel_common.profile_extra_local_ports(prof):
        return None
    if forced_port <= 0 or race_id or (
        _is_candidate_port_free(int(forced_port), exclude_slots={slot})
        and not _profile_extra_ports_busy(prof, exclude_slots=excl, own_ports=own_ports)
    ):
        return int(forced_port)
    return allocate_local_port(dmode, exclude_slots={slot}, profile=prof, own_ports=own_ports)


def _build_sniping_task_payload(
    slot: str,
    prof: dict,
    acct: str,
    tier: str,
    sid: str,
    scfg: dict,
    sup_dep: bool,
    dmode: str,
    port: int,
    d_script: str,
    race_id: str = "",
    race_peers: list[str] | None = None,
) -> dict[str, object]:
    if dmode == "keepalive_only":
        return {
            "slot": slot,
            "profile_id": "keepalive-only",
            "profile_snapshot": None,
            "account": acct,
            "tier": tier,
            "spec_id": sid,
            "spec_label": str(scfg.get("short_label") or sid.upper()),
            "variant": str(scfg.get("variant") or "VARIANT_GPU"),
            "accelerator": str(scfg.get("accelerator") or "L4"),
            "shape": str(scfg.get("shape") or "SHAPE_STANDARD"),
            "supports_deploy": False,
            "deploy_mode": dmode,
            "local_port": 0,
            "extra_local_ports": [],
            "race_id": race_id,
            "race_peers": [x for x in (race_peers or []) if x != slot],
            "deploy_script": "",
            "log_file": slot_log_path(slot),
            "status": "sniping",
        }
    return {
        "slot": slot,
        "profile_id": str(prof.get("id") or "default"),
        "profile_snapshot": dict(prof),
        "account": acct,
        "tier": tier,
        "spec_id": sid,
        "spec_label": str(scfg.get("short_label") or sid.upper()),
        "variant": str(scfg.get("variant") or "VARIANT_GPU"),
        "accelerator": str(scfg.get("accelerator") or "L4"),
        "shape": str(scfg.get("shape") or "SHAPE_STANDARD"),
        "supports_deploy": sup_dep,
        "deploy_mode": dmode,
        "local_port": int(port),
        "extra_local_ports": _extract_extra_local_ports(prof, exclude_port=int(port)) if int(port) > 0 else [],
        "race_id": race_id,
        "race_peers": [x for x in (race_peers or []) if x != slot],
        "deploy_script": d_script,
        "log_file": slot_log_path(slot),
        "status": "sniping",
    }


def _allocate_slot_and_port_for_launch(
    res_acct: str,
    acfg: dict,
    prof: dict,
    tier: str,
    sid: str,
    scfg: dict,
    sup_dep: bool,
    dmode: str,
    d_script: str,
    forced_slot: str,
    forced_port: int | None,
    race_id: str,
    race_peers: list[str] | None,
    t_disp: str,
) -> tuple[str, int, dict[str, object] | None]:
    acct_ms = int(acfg.get("max_slots") or load_pool_settings()[0])
    with _TasksFileLock():
        slot = forced_slot or allocate_slot_for_account(res_acct, acfg, preferred_slot=str(acfg.get("slot") or ""))
        if not slot:
            return "", 0, {
                "ok": False,
                "msg": f"⚠️ <b>{esc(t_disp)}</b> 已有 {acct_ms} 个实例在运行，请先停止不用的实例后再新增。",
                "toast": f"⚠️ {t_disp} 实例数已达上限",
            }
        port = _resolve_launch_port_locked(slot, dmode, prof, forced_port, race_id, race_peers)
        if port is None:
            return "", 0, {
                "ok": False,
                "msg": "⚠️ 当前可用服务通道已达上限，请改选「仅保活」或先停止不用的实例。",
                "toast": "⚠️ 服务通道已达上限",
            }
        t_payload = _build_sniping_task_payload(
            slot, prof, res_acct, tier, sid, scfg, sup_dep, dmode, port, d_script, race_id=race_id, race_peers=race_peers
        )
        write_slot_task(slot, t_payload)
    return slot, port, None


def _start_slot_unit_or_fallback(slot: str, unit_override: str) -> tuple[str, int, str]:
    unit = unit_override or sniper_unit_for_slot(slot)
    rc, out = _run_systemctl("start", unit, timeout=20)
    if rc != 0 and not unit_override and _is_systemd_unavailable_error(rc, out):
        ok_fb, err_fb = _start_local_sniper_fallback(slot)
        if ok_fb:
            return unit, 0, out
        out = f"{out}; local fallback failed: {err_fb}".strip("; ")
    return unit, rc, out


def _validate_launch_account_and_spec(
    acct: str, spec_id: str, all_accts: dict[str, dict]
) -> tuple[str, dict, str, str, dict, dict[str, object] | None]:
    if not all_accts:
        return "", {}, "", "", {}, {"ok": False, "msg": "⚠️ 尚未在 <code>profiles.json</code> 配置 Colab 账号，请先配置后再启动实例。", "toast": "⚠️ 尚未配置 Colab 账号"}
    res_acct = resolve_account_alias(acct, all_accts) or acct
    if res_acct not in all_accts:
        return "", {}, "", "", {}, {"ok": False, "msg": f"❌ 未知账号：<code>{esc(acct)}</code>", "toast": "❌ 未知账号"}
    acfg = all_accts[res_acct]
    tier = str(acfg.get("tier") or ACCOUNT_TIER_MAP.get(res_acct, res_acct))
    _, catalog = load_hardware_catalog()
    sid = resolve_spec_alias(spec_id, catalog) or DEFAULT_SPEC_ID
    scfg = catalog.get(sid) or catalog[DEFAULT_SPEC_ID]
    if sid not in get_account_eligible_specs(res_acct, acfg, catalog):
        return "", {}, "", "", {}, {
            "ok": False,
            "msg": f"❌ 账号 <b>{esc(tier)}</b> (<code>{esc(res_acct)}</code>) 无权使用卡型 <b>{esc(scfg.get('short_label', sid))}</b>",
            "toast": f"❌ {tier} 不支持 {scfg.get('short_label', sid)}",
        }
    return res_acct, acfg, tier, sid, scfg, None


def launch_slot_task(
    acct: str,
    spec_id: str,
    deploy_mode: str = "",
    profile: dict | None = None,
    race_id: str = "",
    race_peers: list[str] | None = None,
    forced_slot: str = "",
    forced_port: int | None = None,
    unit_override: str = "",
    token: str = "",
    chat_id: str = "",
) -> dict[str, object]:
    prof = profile if profile is not None else get_active_profile()[1]
    all_accts = _safe_load_accounts(prof)
    res_acct, acfg, tier, sid, scfg, err_res = _validate_launch_account_and_spec(acct, spec_id, all_accts)
    if err_res is not None:
        return err_res
    sup_dep = profile_supports_spec_deploy(prof, sid)
    dmode = "keepalive_only" if (not sup_dep or deploy_mode == "keepalive_only") else "deploy"
    slot, port, alloc_err = _allocate_slot_and_port_for_launch(
        res_acct, acfg, prof, tier, sid, scfg, sup_dep, dmode, _resolve_profile_deploy_script(prof),
        forced_slot, forced_port, race_id, race_peers, _account_display_label(res_acct, all_accts),
    )
    if alloc_err is not None:
        return alloc_err
    unit, rc, out = _start_slot_unit_or_fallback(slot, unit_override)
    if rc != 0:
        mark_slot_task_stopped(slot)
        invalidate_read_cache()
        err = sanitize(out, token, chat_id, 220, plain_text=True)
        log(f"start unit failed unit={unit} slot={slot} rc={rc} err={err}", token, chat_id)
        brief = sanitize(out, token, chat_id, 60, plain_text=True)
        return {
            "ok": False,
            "msg": (
                f"❌ 实例启动服务异常（退出码 {rc}）：<code>{esc(brief)}</code>\n"
                "详细原因可在「📊 硬件与日志 → 技术详情」查看。"
            ),
            "toast": "❌ 实例启动服务异常",
        }

    sp_short = str(scfg.get("short_label") or sid.upper())
    if not race_id:
        append_profile_log(
            prof,
            f"ACTION=up slot={slot} profile={'keepalive-only' if dmode == 'keepalive_only' else prof.get('id', '')} gpu={sp_short} account={res_acct} mode={dmode} port={port}",
            token=token, chat_id=chat_id, slot=slot,
        )
    invalidate_read_cache()
    model_lbl = "仅保活" if dmode == "keepalive_only" else get_model_short_name(prof)
    slot_lbl = _format_slot_user_label(slot, tier=tier, spec_short=sp_short, all_accts=all_accts)
    msg = f"🚀 正在启动实例：<b>{esc(slot_lbl)}</b>（{esc(model_lbl)}）"
    return {
        "ok": True, "slot": slot, "port": port, "tier": tier, "spec_short": sp_short,
        "deploy_mode": dmode, "msg": msg, "toast": f"🚀 正在启动 {sp_short} · {model_lbl}",
    }


def _start_legacy_profile_sniper(profile: dict, token: str, chat_id: str) -> tuple[str, str]:
    port = _resolve_explicit_port(profile, 18090)
    short_name = get_model_short_name(profile)
    sniper = str(profile.get("sniper_service") or "").strip()
    gpu = str(profile.get("gpu") or "L4")
    if port > 0 and check_health(port, path=_resolve_profile_health_path(profile))[0]:
        return f"✅ <b>{esc(short_name)}</b> 已在线运行，无需重复启动", f"✅ {short_name} 已在线"
    if systemctl_is_active(sniper) in SNIPER_BUSY_STATES:
        return f"⏳ <b>{esc(short_name)}</b> 正在启动中", "⏳ 实例启动中"
    if not sniper:
        return "❌ 当前配置未设置启动服务", "❌ 未配置启动服务"
    rc, out = _run_systemctl("start", sniper, timeout=20)
    if rc != 0:
        err = sanitize(out, token, chat_id, 240, plain_text=True)
        return f"❌ 实例启动服务异常：<code>{esc(err)}</code>", "❌ 实例启动服务异常"
    append_profile_log(profile, f"ACTION=up profile={profile.get('id', '')} gpu={gpu}", token=token, chat_id=chat_id)
    invalidate_read_cache()
    return f"🚀 正在启动 <b>{esc(gpu)}</b> 实例并自动部署 <b>{esc(short_name)}</b>", f"🚀 正在启动 {gpu} 实例"


def start_sniper_for_profile(profile: dict, token: str, chat_id: str) -> tuple[str, str]:
    acct = str(profile.get("account") or "default").strip()
    spec_id = _profile_launch_spec(profile)
    has_cfg = os.path.isfile(_resolve_ka_file(None, PROFILES_FILE, "profiles.json"))
    if not has_cfg:
        return _start_legacy_profile_sniper(profile, token, chat_id)
    mismatch = check_profile_spec_mismatch(profile, spec_id)
    if mismatch is not None:
        return str(mismatch["msg"]), str(mismatch["toast"])
    res = launch_slot_task(acct=acct, spec_id=spec_id, profile=profile, token=token, chat_id=chat_id)
    invalidate_read_cache()
    return str(res["msg"]), str(res["toast"])


def _prewrite_planned_tasks_locked(
    entries: list[tuple[str, str, int]],
    all_accts: dict[str, dict],
    prof: dict,
    sid: str,
    scfg: dict,
    sup_dep: bool,
    dmode: str,
    race_id: str = "",
) -> None:
    d_script = "" if dmode == "keepalive_only" else _resolve_profile_deploy_script(prof)
    peers = [sl for _, sl, _ in entries] if race_id else None
    for aid, sl, pt in entries:
        acfg = all_accts[aid]
        tier = str(acfg.get("tier") or ACCOUNT_TIER_MAP.get(aid, aid))
        payload = _build_sniping_task_payload(
            sl, prof, aid, tier, sid, scfg, sup_dep, dmode, pt, d_script, race_id=race_id, race_peers=peers
        )
        write_slot_task(sl, payload)


def _rollback_failed_multi_launch(
    all_slots: list[str], started_slots: list[str], token: str, chat_id: str
) -> None:
    for prev_sl in started_slots:
        _stop_systemd_unit(sniper_unit_for_slot(prev_sl), token, chat_id)
    for sl in all_slots:
        mark_slot_task_stopped(sl)


def _resolve_race_conflict_parties(
    sid: str, race_accts: list[str], all_accts: dict[str, dict], catalog: dict[str, dict]
) -> tuple[str, str, str]:
    elig_a = [a for a in race_accts if sid in get_account_eligible_specs(a, all_accts[a], catalog)]
    inelig_a = [a for a in race_accts if a not in elig_a]
    u_acct = elig_a[0] if elig_a else ""
    u_tier = _account_display_label(u_acct, all_accts) if u_acct else "高等级账号"
    miss_desc = "、".join(_account_display_label(a, all_accts) for a in inelig_a) or "其他账号"
    return u_acct, u_tier, miss_desc


def _build_race_conflict_result(
    sid: str,
    scfg: dict,
    race_accts: list[str],
    all_accts: dict[str, dict],
    catalog: dict[str, dict],
    prof: dict,
    common: list[str],
    n_word: str,
) -> dict[str, object]:
    u_acct, u_tier, miss_desc = _resolve_race_conflict_parties(sid, race_accts, all_accts, catalog)
    own_m = "d" if profile_supports_spec_deploy(prof, sid) else "k"
    if not common:
        txt, mk = build_race_spec_conflict_card(
            scfg, ultra_acct=u_acct, ultra_tier=u_tier, missing_desc=miss_desc,
            own_mode=own_m, all_accts=all_accts, has_common=False,
        )
        return {"status": "conflict_spec", "text": txt, "markup": mk, "toast": "⚠️ 各账号可用卡型无交集"}
    fb_sid = DEFAULT_SPEC_ID if DEFAULT_SPEC_ID in common else common[0]
    fb_cfg = catalog.get(fb_sid) or {}
    fb_m = "d" if profile_supports_spec_deploy(prof, fb_sid) else "k"
    txt, mk = build_race_spec_conflict_card(
        scfg, ultra_acct=u_acct, ultra_tier=u_tier, missing_desc=miss_desc,
        fb_sid=fb_sid, fb_short=str(fb_cfg.get("short_label") or fb_sid.upper()),
        fb_mode=fb_m, own_mode=own_m, all_accts=all_accts, has_common=True,
    )
    return {"status": "conflict_spec", "text": txt, "markup": mk, "toast": f"⚠️ {scfg.get('short_label', sid)} 不在{n_word}共有规格内"}


def _handle_single_account_race(
    only_aid: str,
    all_accts: dict[str, dict],
    prof: dict,
    sid: str,
    deploy_mode: str,
    fallback_single: bool,
    token: str,
    chat_id: str,
) -> dict[str, object]:
    only_lbl = _account_display_label(only_aid, all_accts) if only_aid in all_accts else get_account_tier(prof)
    if fallback_single and only_aid:
        sup_s = profile_supports_spec_deploy(prof, sid)
        dm_s = "keepalive_only" if (not sup_s or deploy_mode == "keepalive_only") else "deploy"
        res_s = launch_slot_task(acct=only_aid, spec_id=sid, deploy_mode=dm_s, profile=prof, token=token, chat_id=chat_id)
        invalidate_read_cache()
        return {"status": "ok" if res_s.get("ok") else "err", "msg": str(res_s["msg"]), "toast": str(res_s["toast"])}
    return {
        "status": "single_account",
        "msg": f"ℹ️ 当前仅配置了 1 个账号（<b>{esc(only_lbl)}</b>），无需多账号并发，可直接选择规格启动实例或同账号多实例。",
        "toast": "ℹ️ 当前仅配置 1 个账号，无需并发启动",
    }


def _reserve_race_slots_and_port(
    race_accts: list[str],
    all_accts: dict[str, dict],
    prof: dict,
    sid: str,
    scfg: dict,
    sup_dep: bool,
    dmode: str,
    race_id: str,
    n_word: str,
) -> tuple[dict[str, str], int, dict[str, object] | None]:
    with _TasksFileLock():
        picked_slots: dict[str, str] = {}
        reserved_slots: set[str] = set()
        for aid in race_accts:
            acfg_r = all_accts[aid]
            sl = allocate_slot_for_account(
                aid, acfg_r, preferred_slot=str(acfg_r.get("slot") or ""), excluded_slots=reserved_slots
            )
            if not sl:
                t_lbl = _account_display_label(aid, all_accts)
                ms_r = int(acfg_r.get("max_slots") or load_pool_settings()[0])
                return {}, 0, {"status": "err", "msg": f"⚠️ <b>{esc(t_lbl)}</b> 的实例数已达上限（{ms_r} 个），无法发起{n_word}并发启动。", "toast": f"⚠️ {t_lbl} 实例数已达上限"}
            reserved_slots.add(sl)
            picked_slots[aid] = sl
        shared_port = allocate_local_port(dmode, profile=prof)
        if shared_port is None:
            return {}, 0, {"status": "err", "msg": "⚠️ 当前可用服务通道已达上限，无法为并发启动分配服务通道。", "toast": "⚠️ 服务通道已达上限"}
        race_plan = [(aid, sl, shared_port) for aid, sl in picked_slots.items()]
        _prewrite_planned_tasks_locked(race_plan, all_accts, prof, sid, scfg, sup_dep, dmode, race_id=race_id)
    return picked_slots, shared_port, None


def _launch_planned_race_slots(
    picked_slots: dict[str, str],
    sid: str,
    dmode: str,
    prof: dict,
    race_id: str,
    shared_port: int,
    token: str,
    chat_id: str,
) -> tuple[list[str], dict[str, object] | None]:
    all_race_slots = list(picked_slots.values())
    started: list[str] = []
    for aid, sl in picked_slots.items():
        res = launch_slot_task(
            acct=aid, spec_id=sid, deploy_mode=dmode, profile=prof,
            race_id=race_id, race_peers=[x for x in all_race_slots if x != sl],
            forced_slot=sl, forced_port=shared_port, token=token, chat_id=chat_id,
        )
        if not res.get("ok"):
            _rollback_failed_multi_launch(all_race_slots, started, token, chat_id)
            invalidate_read_cache()
            return [], {"status": "err", "msg": str(res["msg"]), "toast": str(res["toast"])}
        started.append(sl)
    return started, None


def _resolve_race_target_spec(spec_id: str) -> tuple[str, dict, dict[str, dict]]:
    cur_sid, _, catalog = get_active_spec()
    cand_sid = resolve_spec_alias(spec_id, catalog) if spec_id else cur_sid
    sid = cand_sid if (cand_sid and cand_sid in catalog) else cur_sid
    return sid, catalog[sid], catalog


def _finalize_started_race(
    prof: dict,
    started: list[str],
    race_id: str,
    scfg: dict,
    sid: str,
    dmode: str,
    shared_port: int,
    n_word: str,
    token: str,
    chat_id: str,
) -> dict[str, object]:
    raw_lbl = scfg.get("short_label")
    sp_short = str(raw_lbl) if raw_lbl else sid.upper()
    slots_disp = " / ".join(
        esc(_format_slot_user_label(s, spec_short=sp_short)) for s in started
    )
    for sl in started:
        append_profile_log(prof, f"ACTION=up_race race={race_id} slot={sl} spec={sp_short} port={shared_port}", token=token, chat_id=chat_id, slot=sl)
    invalidate_read_cache()
    msg = (
        f"⚡ 已启动{n_word}并发启动任务：<b>{esc(sp_short)}</b>（{slots_disp}）。"
        "首个成功实例将保留，其余并发启动任务自动取消，避免重复计费。"
    )
    return {"status": "ok", "race_id": race_id, "slots": started, "port": shared_port, "msg": msg, "toast": f"⚡ {n_word}并发启动 {sp_short} 已启动"}


def start_race_task(
    spec_id: str = "",
    deploy_mode: str = "",
    profile: dict | None = None,
    token: str = "",
    chat_id: str = "",
    fallback_single: bool = False,
) -> dict[str, object]:
    prof = profile if profile is not None else get_active_profile()[1]
    all_accts = _safe_load_accounts(prof)
    race_accts = list(all_accts.keys())
    sid, scfg, catalog = _resolve_race_target_spec(spec_id)
    if not race_accts:
        return {"status": "no_account", "msg": "⚠️ 尚未在 <code>profiles.json</code> 配置 Colab 账号，请先配置后再启动实例。", "toast": "⚠️ 尚未配置 Colab 账号"}
    if len(race_accts) < 2:
        return _handle_single_account_race(race_accts[0], all_accts, prof, sid, deploy_mode, fallback_single, token, chat_id)

    n_word = "双号" if len(race_accts) == 2 else f"{len(race_accts)} 号"
    common = compute_visible_specs(race_accts, all_accts, catalog)
    if sid not in common:
        return _build_race_conflict_result(sid, scfg, race_accts, all_accts, catalog, prof, common, n_word)

    sup_dep = profile_supports_spec_deploy(prof, sid)
    dmode = "deploy" if (sup_dep and deploy_mode != "keepalive_only") else "keepalive_only"
    race_id = f"race-{int(time.time())}-{uuid.uuid4().hex[:6]}"
    picked_slots, shared_port, res_err = _reserve_race_slots_and_port(
        race_accts, all_accts, prof, sid, scfg, sup_dep, dmode, race_id, n_word
    )
    if res_err is not None:
        return res_err
    started, launch_err = _launch_planned_race_slots(picked_slots, sid, dmode, prof, race_id, shared_port, token, chat_id)
    if launch_err is not None:
        return launch_err
    return _finalize_started_race(prof, started, race_id, scfg, sid, dmode, shared_port, n_word, token, chat_id)


def start_dual_l4_combo(profile: dict | None = None, token: str = "", chat_id: str = "", spec_id: str = "") -> dict[str, object]:
    prof = profile if profile is not None else get_active_profile()[1]
    all_accts = _safe_load_accounts(prof)
    cur_sid, _, cat = get_active_spec()
    sid = resolve_spec_alias(spec_id, cat) if spec_id else str(prof.get("spec_id") or resolve_spec_alias(prof.get("gpu"), cat) or cur_sid or DEFAULT_SPEC_ID)
    if sid not in cat:
        sid = DEFAULT_SPEC_ID
    scfg = cat[sid]
    sp_short = str(scfg.get("short_label") or sid.upper())
    accts_list = [a for a, c in all_accts.items() if sid in get_account_eligible_specs(a, c, cat)]
    if len(accts_list) < 2 and len(all_accts) >= 2:
        common = compute_visible_specs(list(all_accts.keys()), all_accts, cat)
        if common:
            sid = common[0]
            scfg = cat[sid]
            sp_short = str(scfg.get("short_label") or sid.upper())
            accts_list = [a for a, c in all_accts.items() if sid in get_account_eligible_specs(a, c, cat)]
    if not all_accts:
        return {"ok": False, "msg": "⚠️ 尚未在 <code>profiles.json</code> 配置 Colab 账号，请先配置后再启动实例。", "toast": "⚠️ 尚未配置 Colab 账号"}
    if not accts_list:
        return {"ok": False, "msg": f"⚠️ 当前已配置账号均无 <b>{esc(sp_short)}</b> 卡型权限。", "toast": f"⚠️ 无 {sp_short} 权限账号"}
    sup_c = profile_supports_spec_deploy(prof, sid)
    dmode = "deploy" if sup_c else "keepalive_only"
    if len(accts_list) == 1:
        res_1 = launch_slot_task(acct=accts_list[0], spec_id=sid, deploy_mode=dmode, profile=prof, token=token, chat_id=chat_id)
        return {"ok": bool(res_1.get("ok")), "msg": str(res_1["msg"]), "toast": str(res_1["toast"])}

    if dmode == "deploy" and kestrel_common.profile_extra_local_ports(prof):
        return {
            "ok": False,
            "msg": "⚠️ 该配置档使用固定副端口，仅支持单实例部署，无法多号同时启动；请改用单实例或竞速启动。",
            "toast": "⚠️ 固定副端口配置档仅支持单实例部署",
        }
    n_cnt = len(accts_list)
    n_word = "双号" if n_cnt == 2 else f"{n_cnt} 号"
    with _TasksFileLock():
        plan: list[tuple[str, str, int]] = []
        reserved_p: set[int] = set()
        reserved_slots: set[str] = set()
        for aid in accts_list:
            acfg_c = all_accts[aid]
            sl = allocate_slot_for_account(
                aid, acfg_c, preferred_slot=str(acfg_c.get("slot") or ""), excluded_slots=reserved_slots
            )
            if not sl:
                t_lbl = _account_display_label(aid, all_accts)
                ms_c = int(acfg_c.get("max_slots") or load_pool_settings()[0])
                return {"ok": False, "msg": f"⚠️ <b>{esc(t_lbl)}</b> 的实例数已达上限（{ms_c} 个），无法{n_word}同时启动。", "toast": f"⚠️ {t_lbl} 实例数已达上限"}
            reserved_slots.add(sl)
            pt = allocate_local_port(dmode, reserved_ports=reserved_p, profile=prof)
            if pt is None:
                return {"ok": False, "msg": f"⚠️ 当前可用服务通道不足以同时分配 {n_cnt} 个，请减少并发数后重试。", "toast": "⚠️ 服务通道不足"}
            if pt > 0:
                reserved_p.add(pt)
            plan.append((aid, sl, pt))
        _prewrite_planned_tasks_locked(plan, all_accts, prof, sid, scfg, sup_c, dmode)

    all_combo_slots = [sl for _, sl, _ in plan]
    launched: list[str] = []
    started_sl: list[str] = []
    for aid, sl, pt in plan:
        res = launch_slot_task(acct=aid, spec_id=sid, deploy_mode=dmode, profile=prof, forced_slot=sl, forced_port=pt, token=token, chat_id=chat_id)
        if not res.get("ok"):
            _rollback_failed_multi_launch(all_combo_slots, started_sl, token, chat_id)
            return {"ok": False, "msg": str(res["msg"]), "toast": str(res["toast"])}
        started_sl.append(sl)
        launched.append(
            f"<b>{esc(_format_slot_user_label(sl, tier=_account_display_label(aid, all_accts), spec_short=sp_short, all_accts=all_accts))}</b>"
        )
        append_profile_log(prof, f"ACTION=up_combo slot={sl} spec={sp_short} port={pt}", token=token, chat_id=chat_id, slot=sl)

    msg = f"🔥 已启动{n_word}并发启动任务 <b>{esc(sp_short)}</b>（共 {len(launched)} 个实例）：\n• " + "\n• ".join(launched)
    return {"ok": True, "plan": plan, "msg": msg, "toast": f"🔥 已并发启动 {len(launched)} 个 {sp_short} 实例"}


def _read_create_inflight_raw(slot: str) -> str:
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        return ""
    try:
        with open(f"{KA_DIR}/state/{s}/create-inflight", "r", encoding="utf-8") as f:
            return f.read(4096).strip()
    except OSError:
        return ""


def _filter_reapable_runtimes(runtimes: list[dict], protected: set[str], inflight_rec: dict) -> list[dict]:
    """Reapable runtimes: exact rt= credential when present, else pre= + spec match."""
    pre = set(inflight_rec.get("pre") or ())
    target_rt = str(inflight_rec.get("rt") or "").strip()
    var = str(inflight_rec.get("variant") or "")
    gpu = str(inflight_rec.get("gpu") or "")
    out: list[dict] = []
    for rt in runtimes or []:
        name = str(rt.get("name") or "").strip()
        if not name or name in protected or name in pre:
            continue
        if target_rt:
            # M2: the marker names the exact runtime this round created, so only
            # that runtime can be reaped.
            if name == target_rt:
                out.append(rt)
            continue
        if not kestrel_common.runtime_spec_matches_target(rt, var, gpu):
            continue
        out.append(rt)
    return out


def _remove_inflight_if_matches(slot: str, expected_inflight: str = "") -> None:
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        return
    if expected_inflight and _read_create_inflight_raw(s) != expected_inflight:
        return
    remove_file_if_exists(f"{KA_DIR}/state/{s}/create-inflight")


class _BoundClaimLock:
    def __init__(self) -> None:
        self._fp = None

    def __enter__(self) -> "_BoundClaimLock":
        lock_p = f"{KA_DIR}/state/bound_claim.lock"
        os.makedirs(os.path.dirname(lock_p), exist_ok=True)
        self._fp = open(lock_p, "a+", encoding="utf-8")
        fcntl.flock(self._fp.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fp is not None:
            try:
                fcntl.flock(self._fp.fileno(), fcntl.LOCK_UN)
            finally:
                self._fp.close()
                self._fp = None


def collect_protected_runtimes(exclude_slot: str = "") -> tuple[bool, set[str]]:
    excl = str(exclude_slot or "").strip()
    protected: set[str] = set()
    b_dir = f"{KA_DIR}/bound"
    if os.path.isdir(b_dir):
        try:
            b_names = os.listdir(b_dir)
        except OSError:
            return False, set()
        for fn in b_names:
            if fn == excl or fn.startswith("."):
                continue
            try:
                val = _read_text_file(os.path.join(b_dir, fn)).strip()
                if val:
                    protected.add(val)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    return False, set()
    t_dir = f"{KA_DIR}/state/tasks"
    if os.path.isdir(t_dir):
        try:
            t_names = os.listdir(t_dir)
        except OSError:
            return False, set()
        for fn in t_names:
            if not fn.endswith(".json") or fn == f"{excl}.json" or fn.startswith("."):
                continue
            try:
                td = _read_json_file(os.path.join(t_dir, fn))
                if isinstance(td, dict) and td.get("status") in ("online", "deploying") and td.get("runtime_name"):
                    protected.add(str(td["runtime_name"]).strip())
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    return False, set()
            except Exception:
                return False, set()
    return True, protected


def has_unbound_sibling_inflight(acct: str, exclude_slot: str = "") -> bool:
    excl = str(exclude_slot or "").strip()
    all_accts = _safe_load_accounts()
    cands = set(account_slot_candidates(acct, all_accts.get(acct)))
    st_dir = f"{KA_DIR}/state"
    if os.path.isdir(st_dir):
        for fn in os.listdir(st_dir):
            if SAFE_ID_RE.match(fn) and fn not in ("tasks", "races") and account_of_slot(fn, all_accts) == acct:
                cands.add(fn)
    for sib in cands:
        if os.path.isfile(f"{KA_DIR}/state/{sib}/race-self-deleting"):
            if sib != excl:
                return True
        if sib == excl or load_bound_runtime(sib):
            continue
        if _has_fresh_create_inflight(sib):
            return True
        td = read_slot_task(sib)
        if td.get("status") == "sniping" and systemctl_is_active(sniper_unit_for_slot(sib)) not in SNIPER_STOPPED_STATES:
            return True
    return False


def _should_abort_inflight_reaper(
    acct: str,
    slot: str,
    profile: dict,
    expected_inflight: str = "",
) -> str:
    s = str(slot or "").strip()
    if os.path.isfile(f"{KA_DIR}/want/{s}"):
        return "aborted_wanted"
    if expected_inflight:
        cur_raw = _read_create_inflight_raw(s)
        if not cur_raw or cur_raw != expected_inflight:
            return "aborted_superseded"
    if systemctl_is_active(sniper_unit_for_slot(s)) not in SNIPER_STOPPED_STATES:
        return "aborted_active"
    sniper = str(profile.get("sniper_service") or "").strip()
    if sniper and sniper != sniper_unit_for_slot(s) and str(profile.get("slot") or "").strip() == s:
        try:
            active_acct = get_active_account(fallback_account=acct)[0]
        except Exception:
            active_acct = ""
        if active_acct == acct and systemctl_is_active(sniper) not in SNIPER_STOPPED_STATES:
            return "aborted_active"
    return ""


def _snapshot_reap_guard(acct: str, slot: str) -> tuple[bool, set[str]]:
    with _BoundClaimLock():
        ok_p, prot = collect_protected_runtimes(exclude_slot=slot)
        sib_busy = has_unbound_sibling_inflight(acct, exclude_slot=slot)
    return (ok_p and not sib_busy), prot


def _reaper_step_guard(acct: str, slot: str, profile: dict, expected_inflight: str) -> tuple[str, set[str]]:
    with _BoundClaimLock():
        abort_reason = _should_abort_inflight_reaper(acct, slot, profile, expected_inflight)
        if abort_reason:
            return abort_reason, set()
        ok_p, prot = collect_protected_runtimes(exclude_slot=slot)
        if not ok_p or has_unbound_sibling_inflight(acct, exclude_slot=slot):
            return "pending", set()
    return "", prot


def _expire_or_pending_inflight(slot: str, expected_inflight: str) -> str:
    if not _has_fresh_create_inflight(slot):
        _remove_inflight_if_matches(slot, expected_inflight)
        return "expired"
    return "pending"


def _is_delete_runtime_ok(rc: int, out: str) -> bool:
    return rc == 0 or "NOT_FOUND" in (out or "").upper()


def _resolve_reaper_guard_exit(st: str, slot: str, expected_inflight: str) -> str:
    return _expire_or_pending_inflight(slot, expected_inflight) if st == "pending" else st


def _delete_reapable_runtimes(
    acct: str, s: str, profile: dict, expected_inflight: str, reapable: list[dict], mcp_bin: str
) -> tuple[str, list[str], bool, bool]:
    deleted: list[str] = []
    failed = False
    skipped_protected = False
    for rt in reapable:
        rt_name = rt["name"]
        st_now, fresh_prot = _reaper_step_guard(acct, s, profile, expected_inflight)
        if st_now:
            return _resolve_reaper_guard_exit(st_now, s, expected_inflight), deleted, failed, skipped_protected
        if rt_name in fresh_prot:
            skipped_protected = True
            continue
        d_rc, d_out = run_cmd([mcp_bin, acct, "delete_runtime", json.dumps({"name": rt_name})], timeout=60)
        if _is_delete_runtime_ok(d_rc, d_out):
            deleted.append(shorten_runtime_id(rt_name) or rt_name)
        else:
            failed = True
    return "", deleted, failed, skipped_protected


def _run_inflight_reaper_once(
    acct: str,
    slot: str,
    profile: dict,
    token: str = "",
    chat_id: str = "",
    expected_inflight: str = "",
) -> str:
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        return "expired"
    if not os.path.isfile(f"{KA_DIR}/state/{s}/create-inflight") and not expected_inflight:
        return "expired"
    st1, protected = _reaper_step_guard(acct, s, profile, expected_inflight)
    if st1:
        return _resolve_reaper_guard_exit(st1, s, expected_inflight)
    rt_ok, runtimes, _ = list_account_runtimes(acct, token, chat_id)
    st2, prot2 = _reaper_step_guard(acct, s, profile, expected_inflight)
    if st2:
        return _resolve_reaper_guard_exit(st2, s, expected_inflight)
    protected |= prot2
    reapable = _filter_reapable_runtimes(
        runtimes, protected, kestrel_common.parse_inflight_record(_read_create_inflight_raw(s))
    )
    if not rt_ok or not reapable:
        return _expire_or_pending_inflight(s, expected_inflight)
    mcp_bin = _resolve_repo_tool(MCP_ACCT, "bin/mcp_acct.sh")
    early_st, deleted, failed, skipped_protected = _delete_reapable_runtimes(
        acct, s, profile, expected_inflight, reapable, mcp_bin
    )
    if early_st:
        return early_st
    if failed or (skipped_protected and not deleted):
        return _expire_or_pending_inflight(s, expected_inflight)
    with _BoundClaimLock():
        abort_end = _should_abort_inflight_reaper(acct, s, profile, expected_inflight)
    if abort_end:
        return abort_end
    remove_file_if_exists(f"{KA_DIR}/bound/{s}")
    remove_file_if_exists(f"{KA_DIR}/dead/{s}")
    _remove_inflight_if_matches(s, expected_inflight)
    rel_desc = ", ".join(deleted) if deleted else "none"
    append_profile_log(profile, f"ACTION=reap_inflight slot={s} account={acct} released={rel_desc}", token=token, chat_id=chat_id, slot=s)
    return "done"


def _try_retire_reaper_slot(slot: str, snap: str) -> bool:
    with _INFLIGHT_REAPERS_LOCK:
        if _ACTIVE_INFLIGHT_REAPERS.get(slot) == snap:
            _ACTIVE_INFLIGHT_REAPERS.pop(slot, None)
            return True
    return False


def _spawn_inflight_reaper(
    acct: str,
    slot: str,
    profile: dict,
    token: str = "",
    chat_id: str = "",
) -> threading.Thread | None:
    s = str(slot or "").strip()
    if not s or not SAFE_ID_RE.match(s):
        return None
    snap = _read_create_inflight_raw(s)
    if not snap or INFLIGHT_REAPER_POLL_SEC <= 0:
        return None
    with _INFLIGHT_REAPERS_LOCK:
        already_running = s in _ACTIVE_INFLIGHT_REAPERS
        _ACTIVE_INFLIGHT_REAPERS[s] = snap
        if already_running:
            return None

    prof_copy = dict(profile)

    def _reaper_loop() -> None:
        cur_snap = snap
        try:
            while True:
                with _INFLIGHT_REAPERS_LOCK:
                    cur_snap = _ACTIVE_INFLIGHT_REAPERS.get(s, "")
                    if not cur_snap:
                        return
                if _should_abort_inflight_reaper(acct, s, prof_copy, cur_snap):
                    if _try_retire_reaper_slot(s, cur_snap):
                        return
                    continue
                if _has_fresh_create_inflight(s):
                    time.sleep(INFLIGHT_REAPER_POLL_SEC)
                with _INFLIGHT_REAPERS_LOCK:
                    cur_snap = _ACTIVE_INFLIGHT_REAPERS.get(s, cur_snap)
                outcome = _run_inflight_reaper_once(
                    acct, s, prof_copy, token, chat_id, expected_inflight=cur_snap
                )
                if outcome != "pending" and _try_retire_reaper_slot(s, cur_snap):
                    return
        except Exception as exc:
            log(f"inflight reaper warning ({acct}/{s}): {exc}", token, chat_id)
            _try_retire_reaper_slot(s, cur_snap)

    th = threading.Thread(target=_reaper_loop, name=f"inflight-reaper-{s}", daemon=True)
    th.start()
    return th


def _clean_unused_slot_port(slot: str, port: int, prof: dict, all_accts: dict[str, dict]) -> None:
    if port <= 0:
        return
    others = [
        x for x in discover_slot_states(prof, all_accts)
        if x["slot"] != slot and x["state"] in ("online", "deploying", "sniping", "deploy_failed", "tunnel_down") and is_slot_occupied(x["slot"])
    ]
    for x in others:
        other_slot = str(x.get("slot") or "")
        td_other = read_slot_task(other_slot)
        owned = kestrel_common.slot_port_set(x.get("local_port"), _task_extra_local_ports(td_other))
        used_ports: set[int] = set(owned)
        lp = int(x.get("local_port") or 0)
        if lp > 0:
            used_ports.add(lp)
        used_ports.update(_extract_extra_local_ports(x, exclude_port=0))
        used_ports.update(_collect_task_all_ports(td_other, 0))
        if port in used_ports:
            return
    cleanup_relay_port(port)


def _release_bound_slot_runtime(
    acct: str, slot: str, bound_rt: str, ok_prot: bool, protected: set[str], mcp_bin: str, token: str, chat_id: str
) -> tuple[list[str], list[str]]:
    with _BoundClaimLock():
        ok_now, fresh_prot = collect_protected_runtimes(exclude_slot=slot)
    if not ok_prot or not ok_now:
        return [], [f"{shorten_runtime_id(bound_rt)}（其他实例状态读取异常，已拒绝直接删除）"]
    if bound_rt in (protected | fresh_prot):
        return [], []
    d_rc, d_out = run_cmd([mcp_bin, acct, "delete_runtime", json.dumps({"name": bound_rt})], timeout=60)
    if d_rc == 0 or "NOT_FOUND" in (d_out or "").upper():
        return [shorten_runtime_id(bound_rt) or bound_rt], []
    try:
        _write_state_atomic(f"{KA_DIR}/state/{slot}/stop-pending", "1")
    except OSError:
        pass
    return [], [f"{shorten_runtime_id(bound_rt)} ({sanitize(d_out, token, chat_id, 120, plain_text=True)})"]


def _resweep_unbound_slot_inflight(
    acct: str, slot: str, prof: dict, ok_prot: bool, protected: set[str], mcp_bin: str, token: str, chat_id: str
) -> tuple[bool, list[str], list[str], list[str]]:
    def _defer_to_reaper(cur_del: list[str] | None = None, cur_fail: list[str] | None = None) -> tuple[bool, list[str], list[str], list[str]]:
        _clear_slot_transient_state(slot, include_inflight=False)
        _spawn_inflight_reaper(acct, slot, prof, token, chat_id)
        return True, (cur_del or []), (cur_fail or []), []

    safe0, prot0 = _snapshot_reap_guard(acct, slot)
    if not ok_prot or not safe0:
        return _defer_to_reaper()
    protected = set(protected) | prot0
    inflight_rec = kestrel_common.parse_inflight_record(_read_create_inflight_raw(slot))

    rt_ok, runtimes, rt_err = list_account_runtimes(acct, token, chat_id)
    safe1, prot1 = _snapshot_reap_guard(acct, slot)
    if not safe1:
        return _defer_to_reaper()
    protected |= prot1
    reapable = _filter_reapable_runtimes(runtimes, protected, inflight_rec)

    for delay in (INFLIGHT_RESWEEP_DELAYS if (rt_ok and not reapable) else ()):
        time.sleep(delay)
        if not _snapshot_reap_guard(acct, slot)[0]:
            return _defer_to_reaper()
        rt_ok, runtimes, rt_err = list_account_runtimes(acct, token, chat_id)
        safe2, prot2 = _snapshot_reap_guard(acct, slot)
        if not safe2:
            return _defer_to_reaper()
        protected |= prot2
        reapable = _filter_reapable_runtimes(runtimes, protected, inflight_rec)
        if (not rt_ok) or reapable:
            break

    if not rt_ok:
        return False, [], [], [f"list_runtimes 失败：{rt_err}"]
    if not reapable:
        return _defer_to_reaper()

    deleted, failed = [], []
    for rt in reapable:
        rn = rt["name"]
        safe_now, fresh_prot = _snapshot_reap_guard(acct, slot)
        if not safe_now:
            return _defer_to_reaper(deleted, failed)
        if rn in fresh_prot:
            continue
        d_rc, d_out = run_cmd([mcp_bin, acct, "delete_runtime", json.dumps({"name": rn})], timeout=60)
        if _is_delete_runtime_ok(d_rc, d_out):
            deleted.append(shorten_runtime_id(rn) or rn)
        else:
            failed.append(f"{shorten_runtime_id(rn)} ({sanitize(d_out, token, chat_id, 120, plain_text=True)})")
    if not deleted and not failed:
        return _defer_to_reaper()
    if not failed:
        _clear_slot_transient_state(slot, include_inflight=True)
    return True, deleted, failed, []


def _is_verified_slot_hot_swap_pid(pid: int, slot: str) -> bool:
    if pid <= 1 or not slot or not slot.strip():
        return False
    parts = _read_proc_cmdline_parts(pid)
    if not parts:
        return False
    return any(os.path.basename(p) == "hot_swap.py" for p in parts) and _cmdline_has_slot_arg(parts, slot)


def _try_killpg(pgid: int, sig: int) -> bool:
    try:
        os.killpg(pgid, sig)
        return True
    except OSError:
        return False


def _signal_process_tree(pid: int, sig: int) -> None:
    if pid <= 1:
        return
    own_pgrp = os.getpgrp()
    pgid = _resolve_target_pgid(pid)
    sent = False
    if pgid > 1 and pgid != own_pgrp:
        sent = _try_killpg(pgid, sig) or sent
    if pid != pgid and pid != own_pgrp:
        sent = _try_killpg(pid, sig) or sent
    if not sent and pid != os.getpid():
        with contextlib.suppress(OSError):
            os.kill(pid, sig)


def _is_swap_target_alive(slot: str, pid: int, tracked_proc: subprocess.Popen | None) -> bool:
    if tracked_proc is not None and tracked_proc.pid == pid:
        return tracked_proc.poll() is None
    return _is_verified_slot_hot_swap_pid(pid, slot)


def _collect_active_swap_targets(slot: str, pid_f: str) -> tuple[list[int], subprocess.Popen | None]:
    with _ACTIVE_SWAP_PROCS_LOCK:
        proc = _ACTIVE_SWAP_PROCS.get(slot)
    targets: list[int] = []
    if proc is not None and proc.poll() is None and proc.pid > 1:
        targets.append(proc.pid)
    pid = _read_live_local_pid(pid_f)
    if pid > 1 and pid not in targets and _is_verified_slot_hot_swap_pid(pid, slot):
        targets.append(pid)
    return targets, proc


def _wait_and_kill_swap_targets(slot: str, targets: list[int], tracked_proc: subprocess.Popen | None) -> None:
    for pid in targets:
        _signal_process_tree(pid, signal.SIGTERM)
    # /down grace: hot_swap.py needs time to observe SIGTERM, skip the remote
    # rollback (skip-swap-rollback marker below) and clean up local state.
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and any(_is_swap_target_alive(slot, p, tracked_proc) for p in targets):
        time.sleep(0.05)
    for pid in targets:
        if _is_swap_target_alive(slot, pid, tracked_proc):
            _signal_process_tree(pid, signal.SIGKILL)
    if tracked_proc is not None and tracked_proc.poll() is None:
        with contextlib.suppress(subprocess.TimeoutExpired):
            tracked_proc.wait(timeout=0.5)


def _retire_tracked_swap_proc(slot: str, tracked_proc: subprocess.Popen | None) -> None:
    if tracked_proc is None or tracked_proc.poll() is None:
        return
    with _ACTIVE_SWAP_PROCS_LOCK:
        if _ACTIVE_SWAP_PROCS.get(slot) is tracked_proc:
            _ACTIVE_SWAP_PROCS.pop(slot, None)


def _stop_active_slot_swap(slot: str) -> bool:
    pid_f = f"{KA_DIR}/state/{slot}/switch.pid"
    st_f = f"{KA_DIR}/state/{slot}/switch_state.json"
    skip_flag = f"{KA_DIR}/state/{slot}/skip-swap-rollback"
    targets, tracked_proc = _collect_active_swap_targets(slot, pid_f)
    if targets:
        # Ask hot_swap.py to skip the remote rollback on SIGTERM so /down does
        # not kill it half-way through a restore; it exits fast after local
        # cleanup. hot_swap.py clears any stale marker when a new swap starts.
        with contextlib.suppress(OSError):
            os.makedirs(os.path.dirname(skip_flag), exist_ok=True)
            open(skip_flag, "a").close()
        _wait_and_kill_swap_targets(slot, targets, tracked_proc)
        # The target swap process has exited; drop the skip marker so a later
        # fresh swap never inherits it.
        with contextlib.suppress(OSError):
            os.unlink(skip_flag)
    _retire_tracked_swap_proc(slot, tracked_proc)
    remove_file_if_exists(pid_f)
    remove_file_if_exists(st_f)
    return bool(targets)


def _finalize_bound_slot_down(
    acct: str, s: str, bound_rt: str, port: int, prof: dict, all_accts: dict[str, dict], mcp_bin: str, token: str, chat_id: str
) -> tuple[list[str], list[str]]:
    ok_prot, protected = collect_protected_runtimes(exclude_slot=s)
    deleted, failed = _release_bound_slot_runtime(acct, s, bound_rt, ok_prot, protected, mcp_bin, token, chat_id)
    if not failed:
        for sub in ("bound", "dead"):
            remove_file_if_exists(f"{KA_DIR}/{sub}/{s}")
        _clear_slot_transient_state(s, include_inflight=True)
        mark_slot_task_stopped(s)
        cleanup_slot_all_ports(s, profile=prof, extra_ports=[port] if port > 0 else None)
    return deleted, failed


def _finalize_unbound_slot_down(
    acct: str, s: str, inflight_before: bool, port: int, prof: dict, all_accts: dict[str, dict], mcp_bin: str, token: str, chat_id: str
) -> tuple[bool, list[str], list[str], list[str]]:
    remove_file_if_exists(f"{KA_DIR}/dead/{s}")
    mark_slot_task_stopped(s)
    cleanup_slot_all_ports(s, profile=prof, extra_ports=[port] if port > 0 else None)
    if not inflight_before:
        _clear_slot_transient_state(s, include_inflight=True)
        return True, [], [], []
    ok_prot, protected = collect_protected_runtimes(exclude_slot=s)
    return _resweep_unbound_slot_inflight(acct, s, prof, ok_prot, protected, mcp_bin, token, chat_id)


def _format_slot_down_reply(
    s: str, tier: str, spec_short: str, rt_ok: bool, deleted: list[str], failed: list[str], warnings: list[str],
    slot_states: list[dict] | None = None,
) -> tuple[str, str]:
    if failed:
        warnings.append("以下实例释放失败：" + "; ".join(failed))
    if not rt_ok:
        rt_desc = "实例查询失败"
    elif failed:
        rt_desc = "部分释放失败"
    else:
        rt_desc = ", ".join(deleted) if deleted else "已取消启动或无独占实例"
    label = _format_slot_user_label(s, tier=tier, spec_short=spec_short, slots=slot_states or None)
    msg = f"⏹ <b>已停止实例</b> <b>{esc(label)}</b>（{esc(rt_desc)}），其他实例不受影响。"
    if warnings:
        msg += "\n⚠️ 注意：\n" + "\n".join(f"• {esc(w)}" for w in warnings)
    return msg, rt_desc


def _resolve_down_slot_port(s: str, td: dict, prof: dict) -> int:
    if str(td.get("deploy_mode") or "") == "keepalive_only":
        return 0
    if "local_port" in td and td["local_port"] is not None:
        return int(td["local_port"])
    if s != prof.get("slot") or _profile_uses_no_tunnel(prof):
        return 0
    return _resolve_explicit_port(prof, 18090)


def _resolve_down_slot_meta(s: str, prof: dict, all_accts: dict[str, dict]) -> tuple[str, str, str, int]:
    acct = account_of_slot(s, all_accts)
    tier = str((all_accts.get(acct) or {}).get("tier") or ACCOUNT_TIER_MAP.get(acct, acct))
    td = read_slot_task(s)
    spec_short = str(td.get("spec_label") or prof.get("spec_short") or prof.get("gpu") or "L4")
    return acct, tier, spec_short, _resolve_down_slot_port(s, td, prof)


def _snapshot_slot_inflight(s: str) -> tuple[bool, str]:
    fresh = _has_fresh_create_inflight(s)
    return fresh, (_read_create_inflight_raw(s) if fresh else "")


def _reconcile_post_stop_inflight(s: str, had_pre: bool, pre_raw: str) -> bool:
    has_post = _has_fresh_create_inflight(s)
    eff = had_pre or has_post
    if eff and not has_post and not load_bound_runtime(s):
        with contextlib.suppress(OSError):
            _write_state_atomic(f"{KA_DIR}/state/{s}/create-inflight", pre_raw or str(int(time.time())))
    return eff


def execute_slot_down(
    slot: str,
    token: str = "",
    chat_id: str = "",
    profile: dict | None = None,
    slot_states: list[dict] | None = None,
) -> tuple[str, str, list[str]]:
    s = str(slot or "").strip()
    prof = profile if profile is not None else get_active_profile()[1]
    if not SAFE_ID_RE.match(s):
        return f"❌ 实例标识无效：{SLOT_ID_HINT}。", "实例标识无效", ["invalid slot"]
    all_accts = _safe_load_accounts(prof)
    disp_states = (
        [x for x in slot_states if isinstance(x, dict)] if slot_states is not None else _active_display_slot_states(prof)
    )
    remove_file_if_exists(f"{KA_DIR}/want/{s}")
    _stop_active_slot_swap(s)
    pre_inf, pre_raw = _snapshot_slot_inflight(s)
    acct, tier, spec_short, port = _resolve_down_slot_meta(s, prof, all_accts)
    uw = _stop_systemd_unit(sniper_unit_for_slot(s), token, chat_id)
    warnings = [uw] if uw else []

    inflight_before = _reconcile_post_stop_inflight(s, pre_inf, pre_raw)
    bound_rt = load_bound_runtime(s)
    mcp_bin = _resolve_repo_tool(MCP_ACCT, "bin/mcp_acct.sh")
    if bound_rt:
        rt_ok = True
        deleted, failed = _finalize_bound_slot_down(acct, s, bound_rt, port, prof, all_accts, mcp_bin, token, chat_id)
    else:
        rt_ok, deleted, failed, extra_w = _finalize_unbound_slot_down(
            acct, s, inflight_before, port, prof, all_accts, mcp_bin, token, chat_id
        )
        warnings.extend(extra_w)

    msg, rt_desc = _format_slot_down_reply(s, tier, spec_short, rt_ok, deleted, failed, warnings, disp_states)
    append_profile_log(prof, f"ACTION=down_slot slot={s} gpu={spec_short} released={rt_desc}", token=token, chat_id=chat_id, slot=s)
    invalidate_read_cache()
    return msg, rt_desc, warnings


def _collect_down_slots_by_account(
    prof: dict, all_accts: dict[str, dict], sweep_accts: list[str], has_cfg: bool
) -> dict[str, list[str]]:
    return {a: _collect_account_all_slots(a, prof, all_accts, has_cfg) for a in sweep_accts}


def _should_stop_slot_unit_in_all_down(s: str, prim_s: str, pre_stop_slots: set[str]) -> bool:
    if s == prim_s or s in pre_stop_slots:
        return True
    if os.path.isfile(f"{KA_DIR}/state/tasks/{s}.json") or os.path.isfile(f"{KA_DIR}/want/{s}"):
        return True
    if _has_fresh_create_inflight(s):
        return True
    return systemctl_is_active(sniper_unit_for_slot(s)) not in SNIPER_STOPPED_STATES


def _stop_units_for_all_down(
    prof: dict, all_accts: dict[str, dict], slots_by_acct: dict[str, list[str]],
    sweep_accts: list[str], has_cfg: bool, full_sweep: bool, token: str, chat_id: str,
    pre_stop_slots: set[str] | None = None,
) -> list[str]:
    warnings: list[str] = []
    stopped: set[str] = set()
    legacy = str(prof.get("sniper_service") or "").strip()
    if legacy and (not has_cfg or full_sweep or any(_is_unit_owned_by_account(legacy, a, all_accts) for a in sweep_accts)):
        stopped.add(legacy)
        uw = _stop_systemd_unit(legacy, token, chat_id)
        if uw:
            warnings.append(uw)
    if not has_cfg:
        return warnings
    must_stop = pre_stop_slots or set()
    for a in sweep_accts:
        prim_s = str((all_accts.get(a) or {}).get("slot") or "")
        for s in slots_by_acct[a]:
            unit = sniper_unit_for_slot(s)
            if unit not in stopped and _should_stop_slot_unit_in_all_down(s, prim_s, must_stop):
                stopped.add(unit)
                uw = _stop_systemd_unit(unit, token, chat_id)
                if uw:
                    warnings.append(uw)
    return warnings


def _sweep_one_account_down(
    acct: str, slots: list[str], inflight_slots: list[str], prof: dict, mcp_bin: str, token: str, chat_id: str
) -> tuple[bool, list[str], list[str], str]:
    rt_ok, runtimes, rt_err = list_account_runtimes(acct, token, chat_id)
    for delay in (INFLIGHT_RESWEEP_DELAYS if (inflight_slots and rt_ok and not runtimes) else ()):
        time.sleep(delay)
        rt_ok, runtimes, rt_err = list_account_runtimes(acct, token, chat_id)
        if (not rt_ok) or runtimes:
            break
    if not rt_ok:
        return False, [], [], f"list_runtimes ({acct}) 失败：{rt_err}"
    deleted, failed = [], []
    for rt in runtimes:
        rn = rt["name"]
        d_rc, d_out = run_cmd([mcp_bin, acct, "delete_runtime", json.dumps({"name": rn})], timeout=60)
        if _is_delete_runtime_ok(d_rc, d_out):
            deleted.append(shorten_runtime_id(rn) or rn)
        else:
            failed.append(f"{shorten_runtime_id(rn)} ({sanitize(d_out, token, chat_id, 120, plain_text=True)})")
    if not failed:
        for s in slots:
            for sub in ("bound", "dead"):
                remove_file_if_exists(f"{KA_DIR}/{sub}/{s}")
            mark_slot_task_stopped(s)
            unresolved = bool((s in inflight_slots) and not runtimes)
            _clear_slot_transient_state(s, include_inflight=not unresolved)
            if unresolved:
                _spawn_inflight_reaper(acct, s, prof, token, chat_id)
    return True, deleted, failed, ""


def _resolve_all_down_accounts(prof: dict) -> tuple[bool, str, dict[str, dict]]:
    has_cfg = os.path.isfile(_resolve_ka_file(None, PROFILES_FILE, "profiles.json"))
    raw_pacct = str(prof.get("account") or "").strip()
    p_acct = raw_pacct if has_cfg else (raw_pacct or "default")
    if has_cfg:
        return True, p_acct, _safe_load_accounts(prof)
    sl = str(prof.get("slot") or "default-slot-01")
    fallback = {
        p_acct: {
            "id": p_acct,
            "tier": get_account_tier(prof),
            "slot_prefix": re.sub(r"-[0-9]{2}$", "", sl) or "default-slot",
            "slot": sl,
            "quota_project": str(prof.get("quota_project") or ""),
            "token_file": _normalize_account_token_file(p_acct, prof.get("token_file")),
        }
    }
    return False, p_acct, fallback


def _stop_unconfigured_local_slots(sdir: str, is_tasks: bool, token: str, chat_id: str) -> list[str]:
    if not os.path.isdir(sdir):
        return []
    warnings: list[str] = []
    for fn in sorted(os.listdir(sdir)):
        sl = fn[:-5] if (is_tasks and fn.endswith(".json")) else fn
        if not SAFE_ID_RE.match(sl):
            continue
        uw = _stop_systemd_unit(sniper_unit_for_slot(sl), token, chat_id)
        if uw:
            warnings.append(uw)
        remove_file_if_exists(f"{KA_DIR}/want/{sl}")
        _stop_active_slot_swap(sl)
        mark_slot_task_stopped(sl)
    return warnings


def _execute_unconfigured_local_all_down(prof: dict, token: str, chat_id: str) -> tuple[str, str, list[str]]:
    uw0 = _stop_systemd_unit(str(prof.get("sniper_service") or "").strip(), token, chat_id)
    warnings = [uw0] if uw0 else []
    warnings.extend(_stop_unconfigured_local_slots(f"{KA_DIR}/want", False, token, chat_id))
    warnings.extend(_stop_unconfigured_local_slots(f"{KA_DIR}/state/tasks", True, token, chat_id))
    for pt in load_pool_settings()[1]:
        cleanup_relay_port(pt)
    invalidate_read_cache()
    msg = "🛑 <b>已停止全部实例</b>：已清理本地启动任务与服务通道（尚未在 <code>profiles.json</code> 配置 Colab 账号）。"
    if warnings:
        msg += "\n⚠️ 注意：\n" + "\n".join(f"• {esc(w)}" for w in warnings)
    return msg, "无活跃实例", warnings


def _cleanup_all_down_ports(
    full_global_sweep: bool, owned_ports: set[int], prof: dict, all_accts: dict[str, dict]
) -> None:
    if full_global_sweep:
        sweep_ports = list(dict.fromkeys(list(load_pool_settings()[1]) + list(owned_ports)))
        for pt in sweep_ports:
            cleanup_relay_port(pt)
        return
    for pt in owned_ports:
        _clean_unused_slot_port("", pt, prof, all_accts)


def _format_all_down_reply(
    p_acct: str, prof: dict, any_q_fail: bool, deleted: list[str], failed: list[str],
    warnings: list[str], token: str, chat_id: str,
) -> tuple[str, str, list[str]]:
    if failed:
        warnings.append("以下实例释放失败：" + "; ".join(failed))
    if any_q_fail:
        rt_desc = "实例查询失败"
    elif failed:
        rt_desc = "部分释放失败"
    else:
        rt_desc = ", ".join(deleted) if deleted else "无活跃实例"
    acct_usage = get_cu_usage(p_acct, token, chat_id)
    bal_str = f"{acct_usage['balance']} CU" if acct_usage.get("ok") else f"查询失败 ({acct_usage.get('error', '')})"
    gpu = str(prof.get("spec_short") or prof.get("gpu") or "L4")
    append_profile_log(prof, f"ACTION=down profile={prof.get('id', '')} gpu={gpu} released={rt_desc}", token=token, chat_id=chat_id)
    msg = f"🛑 <b>已停止全部实例</b>：已释放全部目标实例（{esc(rt_desc)}），当前余额：<b>{esc(bal_str)}</b>"
    if warnings:
        msg += "\n⚠️ 注意：\n" + "\n".join(f"• {esc(w)}" for w in warnings)
    return msg, rt_desc, warnings


def _pre_stop_prepare_all_down(
    sweep_accts: list[str], slots_by_acct: dict[str, list[str]]
) -> tuple[dict[str, str], set[str]]:
    pre_raw_map: dict[str, str] = {}
    must_stop_slots: set[str] = set()
    for a in sweep_accts:
        for s in slots_by_acct[a]:
            if os.path.isfile(f"{KA_DIR}/want/{s}"):
                must_stop_slots.add(s)
            remove_file_if_exists(f"{KA_DIR}/want/{s}")
            _stop_active_slot_swap(s)
            fresh, raw = _snapshot_slot_inflight(s)
            if fresh:
                must_stop_slots.add(s)
                pre_raw_map[s] = raw
    return pre_raw_map, must_stop_slots


def _reconcile_all_down_inflight(
    sweep_accts: list[str], slots_by_acct: dict[str, list[str]], pre_raw_map: dict[str, str]
) -> dict[str, list[str]]:
    inflight_by_acct: dict[str, list[str]] = {}
    for a in sweep_accts:
        inf_slots: list[str] = []
        for s in slots_by_acct[a]:
            if _reconcile_post_stop_inflight(s, s in pre_raw_map, pre_raw_map.get(s, "")):
                inf_slots.append(s)
        inflight_by_acct[a] = inf_slots
    return inflight_by_acct


def _sweep_accounts_for_all_down(
    sweep_accts: list[str],
    slots_by_acct: dict[str, list[str]],
    inflight_by_acct: dict[str, list[str]],
    prof: dict,
    warnings: list[str],
    token: str,
    chat_id: str,
) -> tuple[list[str], list[str], bool]:
    mcp_bin = _resolve_repo_tool(MCP_ACCT, "bin/mcp_acct.sh")
    deleted: list[str] = []
    failed: list[str] = []
    any_q_fail = False
    for a in sweep_accts:
        rok, d_list, f_list, q_err = _sweep_one_account_down(
            a, slots_by_acct[a], inflight_by_acct[a], prof, mcp_bin, token, chat_id
        )
        if not rok:
            any_q_fail = True
            warnings.append(q_err)
        deleted.extend(d_list)
        failed.extend(f_list)
    return deleted, failed, any_q_fail


def _resolve_all_down_sweep_accts(
    target_accounts: list[str] | None, all_accts: dict[str, dict], p_acct: str
) -> list[str]:
    requested = target_accounts if target_accounts is not None else list(all_accts.keys())
    valid = [a for a in requested if a in all_accts]
    if valid:
        return valid
    return [p_acct] if p_acct else []


def execute_all_down(
    profile: dict | None = None,
    token: str = "",
    chat_id: str = "",
    target_accounts: list[str] | None = None,
) -> tuple[str, str, list[str]]:
    prof = profile if profile is not None else get_active_profile()[1]
    has_cfg, p_acct, all_accts = _resolve_all_down_accounts(prof)
    if has_cfg and not all_accts:
        return _execute_unconfigured_local_all_down(prof, token, chat_id)
    sweep_accts = _resolve_all_down_sweep_accts(target_accounts, all_accts, p_acct)
    slots_by_acct = _collect_down_slots_by_account(prof, all_accts, sweep_accts, has_cfg)
    owned_ports = _collect_owned_ports_for_accounts(sweep_accts, slots_by_acct, prof, all_accts)
    pre_raw_map, must_stop_slots = _pre_stop_prepare_all_down(sweep_accts, slots_by_acct)
    warnings = _stop_units_for_all_down(
        prof, all_accts, slots_by_acct, sweep_accts, has_cfg, target_accounts is None, token, chat_id, pre_stop_slots=must_stop_slots
    )
    inflight_by_acct = _reconcile_all_down_inflight(sweep_accts, slots_by_acct, pre_raw_map)
    deleted, failed, any_q_fail = _sweep_accounts_for_all_down(
        sweep_accts, slots_by_acct, inflight_by_acct, prof, warnings, token, chat_id
    )
    if not any_q_fail and not failed:
        _cleanup_all_down_ports(target_accounts is None and has_cfg, owned_ports, prof, all_accts)
    invalidate_read_cache()
    return _format_all_down_reply(p_acct, prof, any_q_fail, deleted, failed, warnings, token, chat_id)


def execute_down(profile: dict, token: str, chat_id: str) -> tuple[str, str, list[str]]:
    acct = str(profile.get("account") or "default").strip()
    return execute_all_down(profile=profile, token=token, chat_id=chat_id, target_accounts=[acct])


def execute_account_handover(
    target_acct: str,
    auto_up: bool = False,
    token: str = "",
    chat_id: str = "",
) -> tuple[bool, dict, str, str]:
    _, accounts = load_accounts_config()
    resolved = resolve_account_alias(target_acct, accounts)
    if not resolved or resolved not in accounts:
        raise KeyError(f"unknown account: {target_acct}")
    _, cur_profile, _ = get_active_profile()
    cur_acct = str(cur_profile.get("account") or "default").strip()
    cur_tier = get_account_tier(cur_profile)
    target_cfg = accounts[resolved]
    target_tier = str(target_cfg.get("tier") or ACCOUNT_TIER_MAP.get(resolved, resolved)).strip()
    if resolved == cur_acct:
        return True, cur_profile, f"当前已在 {cur_tier} ({cur_acct})，无需切换", f"ℹ️ 当前已在 {cur_tier}"

    _, rt_desc, warnings = execute_down(cur_profile, token, chat_id)
    has_cfg = os.path.isfile(_resolve_ka_file(None, PROFILES_FILE, "profiles.json"))
    acct_slots = _collect_account_all_slots(cur_acct, cur_profile, accounts, has_cfg)
    sniper_unstopped, sniper_state = _check_account_snipers_state(cur_acct, acct_slots, cur_profile, accounts, has_cfg)
    release_failed = rt_desc in ("实例查询失败", "部分释放失败")
    if bool(warnings) or release_failed or sniper_unstopped:
        if release_failed:
            reason = rt_desc
        elif sniper_unstopped:
            reason = f"实例启动服务仍在运行（{_service_state_label_zh(sniper_state)}）"
        else:
            reason = f"停止实例告警（{warnings[0]}）"
        warn_tail = f"（{warnings[0]}）" if (warnings and not reason.startswith("停止实例告警")) else ""
        note = f"账号切换已阻断：旧账号 {cur_tier} ({cur_acct}) 未确认释放 [{reason}]{warn_tail}，已保留当前账号避免重复计费"
        toast = f"❌ 旧账号释放失败（{reason}），已阻断账号切换"
        return False, cur_profile, note, toast

    set_active_account(resolved)
    _, _, fb_note = _ensure_compatible_spec_for_accounts([resolved], accounts)
    mode = "up" if auto_up else "down"
    append_profile_log(
        cur_profile,
        f"ACTION=switch_account from={cur_acct} to={resolved} handover={mode} released={rt_desc}",
        token=token, chat_id=chat_id,
    )
    _, new_profile, _ = get_active_profile()
    if auto_up:
        _, up_toast = start_sniper_for_profile(new_profile, token, chat_id)
        note = f"已停止旧账号 {cur_tier} ({rt_desc}) → 切至 {target_tier} ({resolved})；{up_toast}"
        toast = f"🔄 已切至 {target_tier} 并启动实例"
        return True, new_profile, note, toast
    note = f"已停止旧账号 {cur_tier} ({rt_desc}) → 切至 {target_tier} ({resolved})" + (f"（{fb_note}）" if fb_note else "")
    toast = f"✅ 已停止旧账号并切至 {target_tier}"
    return True, new_profile, note, toast


def handle_status(profile: dict, token: str, chat_id: str) -> str:
    return build_panel_text(profile, token=token, chat_id=chat_id)


def handle_logs(profile: dict, token: str, chat_id: str) -> str:
    return build_timeline_text(profile, token=token, chat_id=chat_id)


def handle_help(profile: dict) -> str:
    short_name = get_model_short_name(profile)
    gpu = str(profile.get("spec_short") or profile.get("gpu") or "L4")
    tier = get_account_tier(profile)
    recipe = get_short_recipe(profile)
    return (
        "🤖 <b>Kestrel · Colab 多实例控制台指令说明</b>\n\n"
        "<code>/panel</code> — 发送控制面板卡片（零命令按钮操作）\n"
        "<code>/up</code> — 用默认账号与默认卡型启动 1 个实例\n"
        "<code>/race [卡型]</code> — 多账号并发启动同一规格实例（首个成功者保留）\n"
        "<code>/down [all|实例标识]</code> — 停止实例（默认全部停止，或单独停止指定实例）\n"
        "<code>/status</code> — 查看全部实例状态与 CU 余额\n"
        "<code>/hw</code> — 并发查看全部在线实例硬件占用\n"
        "<code>/logs</code> — 查看多实例归并运行记录与时间线\n"
        "<code>/spec [卡型]</code> — 查看或切换默认硬件规格（兼容 <code>/specs</code>）\n"
        "<code>/switch [实例标识] [模型]</code> — 在线切换模型（保留实例）\n"
        "<code>/redeploy [实例标识]</code> — 重新部署服务或恢复连接\n"
        "<code>/account [账号]</code> — 切换默认 Colab 账号\n"
        "<code>/help</code> — 查看指令说明\n\n"
        f"📌 <b>实例标识</b>：{esc(SLOT_ID_HINT)}（<code>/down</code>、<code>/switch</code>、<code>/redeploy</code> 均使用同一标识）\n\n"
        f"📌 <b>当前默认</b>：{esc(short_name)}（{esc(tier)} · {esc(gpu)}"
        + (f" · {esc(recipe)}" if recipe else "")
        + "）"
    )


def send_panel_card(
    token: str,
    chat_id: str,
    profile: dict,
    session: requests.Session | None = None,
    note: str = "",
) -> None:
    text, markup = build_panel_card(profile, token=token, chat_id=chat_id, note=note)
    send_message(token, chat_id, text, reply_markup=markup, session=session)


def push_welcome_and_panel(token: str, chat_id: str, session: requests.Session | None = None) -> None:
    _, profile, _ = get_active_profile()
    short_name = get_model_short_name(profile)
    gpu = str(profile.get("gpu") or "L4")
    tier = get_account_tier(profile)
    welcome = (
        f"🎛️ <b>Kestrel · Colab 算力控制台已就绪</b>\n"
        f"当前配置：{esc(short_name)}（{esc(gpu)} · {esc(tier)}）"
    )
    send_message(token, chat_id, welcome, with_keyboard=True, session=session)
    send_panel_card(token, chat_id, profile, session=session)


def _handle_account_command(arg: str, profile: dict, token: str, chat_id: str) -> None:
    cur_acct, _, all_accounts = get_active_account(fallback_account=str(profile.get("account") or ""))
    if not all_accounts:
        send_message(token, chat_id, "⚠️ 尚未在 <code>profiles.json</code> 配置 Colab 账号。", with_keyboard=True)
        return
    if not arg:
        send_message(
            token,
            chat_id,
            build_accounts_text(all_accounts, cur_acct, profile),
            reply_markup=build_accounts_markup(all_accounts, cur_acct),
        )
        return
    target = resolve_account_alias(arg, all_accounts)
    if not target:
        opts = ", ".join(f"{c.get('tier', k)}({k})" for k, c in all_accounts.items())
        send_message(token, chat_id, f"❌ 未知账号或套餐：<code>{esc(arg)}</code>（可选：{esc(opts)}）", with_keyboard=True)
        return
    if target == cur_acct:
        cur_tier = get_account_tier(profile)
        send_message(token, chat_id, f"ℹ️ 当前已在 <b>{esc(cur_tier)}</b>（<code>{esc(cur_acct)}</code>），无需切换。", with_keyboard=True)
        return
    busy_info = check_account_busy(profile, token, chat_id)
    if not busy_info["busy"]:
        new_profile, note, _ = _perform_idle_account_switch(profile, target, token, chat_id)
        send_panel_card(token, chat_id, new_profile, note=note)
        return
    t_cfg = all_accounts[target]
    t_tier = str(t_cfg.get("tier") or ACCOUNT_TIER_MAP.get(target, target)).strip()
    send_message(
        token,
        chat_id,
        build_account_handover_text(profile, t_cfg, busy_info, token, chat_id),
        reply_markup=build_account_handover_markup(target, t_tier),
    )


def _handle_account_callback(action: str, msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    cur_acct, _, all_accounts = get_active_account(fallback_account=str(profile.get("account") or ""))
    if action == "accounts":
        txt = build_accounts_text(all_accounts, cur_acct, profile)
        mk = build_accounts_markup(all_accounts, cur_acct)
        if isinstance(msg_id, int):
            edit_message_text(None, token, chat_id, msg_id, txt, reply_markup=mk)
        else:
            send_message(token, chat_id, txt, reply_markup=mk)
        answer_callback_query(None, token, chat_id, cb_id, text="👤 请选择要切换的 Colab 账号")
        return

    if action.startswith("acct:"):
        raw_t = action.split(":", 1)[1].strip()
        target = resolve_account_alias(raw_t, all_accounts)
        if not target:
            answer_callback_query(None, token, chat_id, cb_id, text=f"❌ 未找到账号：{raw_t}", show_alert=True)
            return
        if target == cur_acct:
            toast = f"ℹ️ 当前已在 {get_account_tier(profile)} ({cur_acct})，无需切换"
            answer_callback_query(None, token, chat_id, cb_id, text=toast)
            if isinstance(msg_id, int):
                ptxt, pmk = build_panel_card(profile, token=token, chat_id=chat_id, note=toast)
                edit_message_text(None, token, chat_id, msg_id, ptxt, reply_markup=pmk)
            return
        busy_info = check_account_busy(profile, token, chat_id)
        if not busy_info["busy"]:
            new_prof, note, toast = _perform_idle_account_switch(profile, target, token, chat_id)
            answer_callback_query(None, token, chat_id, cb_id, text=toast)
            if isinstance(msg_id, int):
                ptxt, pmk = build_panel_card(new_prof, token=token, chat_id=chat_id, note=note)
                edit_message_text(None, token, chat_id, msg_id, ptxt, reply_markup=pmk)
            return
        t_cfg = all_accounts[target]
        t_tier = str(t_cfg.get("tier") or ACCOUNT_TIER_MAP.get(target, target)).strip()
        answer_callback_query(None, token, chat_id, cb_id, text="⚠️ 当前账号占用中，请确认交接方式")
        htxt = build_account_handover_text(profile, t_cfg, busy_info, token, chat_id)
        hmk = build_account_handover_markup(target, t_tier)
        if isinstance(msg_id, int):
            edit_message_text(None, token, chat_id, msg_id, htxt, reply_markup=hmk)
        else:
            send_message(token, chat_id, htxt, reply_markup=hmk)
        return

    auto_up = action.startswith("acct_up:")
    raw_t = action.split(":", 1)[1].strip()
    try:
        ok, final_prof, note, toast = execute_account_handover(raw_t, auto_up=auto_up, token=token, chat_id=chat_id)
    except KeyError:
        answer_callback_query(None, token, chat_id, cb_id, text=f"❌ 未找到账号：{raw_t}", show_alert=True)
        return
    answer_callback_query(None, token, chat_id, cb_id, text=toast, show_alert=not ok)
    if isinstance(msg_id, int):
        ptxt, pmk = build_panel_card(final_prof, token=token, chat_id=chat_id, note=note)
        edit_message_text(None, token, chat_id, msg_id, ptxt, reply_markup=pmk)
    else:
        send_panel_card(token, chat_id, final_prof, note=note)


def _handle_spec_command(arg: str, profile: dict, token: str, chat_id: str) -> None:
    cur_acct, acfg, _ = get_active_account(fallback_account=str(profile.get("account") or ""))
    cur_sid, _, catalog = get_active_spec()
    visible = get_account_eligible_specs(cur_acct, acfg, catalog) if cur_acct else list(catalog.keys())
    tier = str(acfg.get("tier") or ACCOUNT_TIER_MAP.get(cur_acct, cur_acct)) if cur_acct else "未配置账号"
    scope = f"{tier} ({cur_acct})" if cur_acct else tier
    if not arg:
        send_message(
            token, chat_id,
            build_specs_text(visible, catalog, cur_sid, scope),
            reply_markup=build_specs_markup(visible, catalog, cur_sid),
        )
        return
    sid = resolve_spec_alias(arg, catalog)
    if not sid:
        send_message(token, chat_id, f"❌ 未知卡型：<code>{esc(arg)}</code>", with_keyboard=True)
        return
    if sid not in visible:
        scfg = catalog[sid]
        send_message(
            token, chat_id,
            f"❌ 当前默认账号 <b>{esc(tier)}</b> 无权选择 <b>{esc(scfg.get('label', sid))}</b>（可在组合菜单中直接为其他账号新增该规格实例）。",
            with_keyboard=True,
        )
        return
    new_scfg = set_active_spec(sid)
    sp_short = str(new_scfg.get("short_label") or sid.upper())
    append_profile_log(profile, f"ACTION=switch_spec to={sp_short}", token=token, chat_id=chat_id)
    _, new_prof, _ = get_active_profile()
    send_panel_card(token, chat_id, new_prof, note=f"已切换默认卡型为 {sp_short}")


def _handle_race_command(arg: str, profile: dict, token: str, chat_id: str) -> None:
    res = start_race_task(spec_id=arg, profile=profile, token=token, chat_id=chat_id)
    if res.get("status") == "conflict_spec":
        send_message(token, chat_id, str(res["text"]), reply_markup=res["markup"])  # type: ignore[arg-type]
    else:
        send_message(token, chat_id, str(res["msg"]), with_keyboard=True)


def _handle_down_command(arg: str, profile: dict, token: str, chat_id: str) -> None:
    target = arg.strip()
    if target and target.lower() != "all":
        msg, _, _ = execute_slot_down(target, token=token, chat_id=chat_id, profile=profile)
        send_message(token, chat_id, msg, with_keyboard=True)
        return
    msg, _, _ = execute_all_down(profile=profile, token=token, chat_id=chat_id)
    send_message(token, chat_id, msg, with_keyboard=True)


def _is_slot_switch_lock_busy(slot: str) -> bool:
    lock_p = f"{KA_DIR}/state/{slot}/switch.lock"
    os.makedirs(os.path.dirname(lock_p), exist_ok=True)
    with open(lock_p, "a+", encoding="utf-8") as lf:
        try:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES):
                return True
            raise
        fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    return False


EXIT_LOCK_BUSY = 73


def _register_and_reap_swap_proc(
    slot: str,
    proc: subprocess.Popen,
    token: str = "",
    chat_id: str = "",
) -> None:
    with _ACTIVE_SWAP_PROCS_LOCK:
        _ACTIVE_SWAP_PROCS[slot] = proc
    swap_log = f"{KA_DIR}/logs/hot_swap_{slot}.log"

    def _reap() -> None:
        err_text = ""
        rc: int | None = None
        try:
            if proc.stderr is not None:
                with contextlib.suppress(Exception):
                    err_text = (proc.stderr.read() or b"").decode("utf-8", errors="replace")
        finally:
            with contextlib.suppress(Exception):
                rc = proc.wait()
            with _ACTIVE_SWAP_PROCS_LOCK:
                if _ACTIVE_SWAP_PROCS.get(slot) is proc:
                    _ACTIVE_SWAP_PROCS.pop(slot, None)
        if err_text.strip():
            try:
                os.makedirs(os.path.dirname(swap_log), exist_ok=True)
                with open(swap_log, "a", encoding="utf-8") as lf:
                    lf.write(sanitize(err_text, token, chat_id, limit=4000, plain_text=True).rstrip() + "\n")
            except OSError:
                pass
        if rc == EXIT_LOCK_BUSY:
            log(f"hot_swap for slot={slot} exited {EXIT_LOCK_BUSY} (slot lock busy); notifying user", token, chat_id)
            if token and chat_id:
                with contextlib.suppress(Exception):
                    send_message(
                        token,
                        chat_id,
                        f"⚠️ 实例 <b>{esc(_format_slot_user_label(slot, slots=_active_display_slot_states() or None))}</b> 在线切换模型未启动：当前实例正忙，请稍后重试。",
                    )

    threading.Thread(target=_reap, name=f"reap-swap-{proc.pid}", daemon=True).start()


def _resolve_bound_slot_for_swap(raw_slot: str, bound_slots: list[dict]) -> dict | None:
    cand = str(raw_slot or "").strip()
    norm = normalize_slot_id(cand)
    for sinfo in bound_slots:
        if sinfo["slot"] in (cand, norm):
            return sinfo
    return None


def dispatch_slot_hot_swap(
    slot: str,
    target_profile_id: str,
    profile: dict | None = None,
    token: str = "",
    chat_id: str = "",
    force: bool = False,
) -> dict[str, object]:
    prof = profile if profile is not None else get_active_profile()[1]
    _, all_profiles = load_profiles_config()
    t_pid = str(target_profile_id or "").strip()
    if t_pid not in all_profiles:
        return {"ok": False, "msg": f"❌ 未找到模型配置：<code>{esc(t_pid)}</code>", "toast": "❌ 未找到目标模型"}

    bound_slots = get_swappable_bound_slots(prof)
    sinfo = _resolve_bound_slot_for_swap(slot, bound_slots)
    if sinfo is None:
        return {"ok": False, "msg": f"⚠️ 实例 <b>{esc(_format_slot_user_label(slot, slots=bound_slots))}</b> 当前不在线或未绑定实例，无法在线切换模型。\nℹ️ {esc(SLOT_ID_HINT)}。", "toast": "⚠️ 实例不在线"}

    eff_slot = str(sinfo["slot"])
    target_prof = all_profiles[t_pid]
    if not profile_supports_spec_deploy(target_prof, str(sinfo["spec_id"])):
        return {
            "ok": False,
            "msg": f"❌ 模型 <b>{esc(get_model_short_name(target_prof))}</b> 未配置启动脚本或不兼容当前实例卡型 <b>{esc(sinfo['spec_short'])}</b>。",
            "toast": "❌ 模型与当前卡型不兼容",
        }
    if _is_slot_switch_lock_busy(eff_slot):
        return {
            "ok": False,
            "msg": "⏳ 该实例已有在线的模型切换任务，请稍后重试。",
            "toast": "⏳ 正在切换模型",
        }

    hot_swap_py = _resolve_repo_tool(HOT_SWAP_SCRIPT, "scripts/hot_swap.py")
    cmd = [
        sys.executable,
        hot_swap_py,
        "--slot",
        eff_slot,
        "--profile",
        t_pid,
        "--ka-dir",
        KA_DIR,
        "--notify-tg",
    ]
    if force:
        cmd.append("--force")
    cfg_p = _resolve_ka_file(None, PROFILES_FILE, "profiles.json")
    try:
        swap_proxy = kestrel_common.resolve_account_proxy(
            ka_dir=KA_DIR,
            account=str(sinfo.get("account") or "").strip() or None,
            token_file=str(sinfo.get("token_file") or "").strip() or None,
            profiles_path=cfg_p if os.path.exists(cfg_p) else None,
        )
    except ValueError as exc:
        err_clean = sanitize(str(exc), token, chat_id, 200, plain_text=True)
        return {
            "ok": False,
            "msg": f"❌ 账号代理配置异常，已中止切换：<code>{esc(err_clean)}</code>",
            "toast": "❌ 账号代理配置异常",
        }
    swap_env = dict(os.environ)
    swap_env["KESTREL_HOME"] = str(KA_DIR)
    if swap_proxy:
        swap_env["KESTREL_ACCOUNT_PROXY"] = swap_proxy
    else:
        swap_env.pop("KESTREL_ACCOUNT_PROXY", None)
    proc = subprocess.Popen(
        cmd,
        env=swap_env,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        close_fds=True,
    )
    _register_and_reap_swap_proc(eff_slot, proc, token, chat_id)
    tgt_name = get_model_short_name(target_prof)
    log(f"dispatched background hot_swap pid={proc.pid} slot={eff_slot} target={t_pid}", token, chat_id)
    return {
        "ok": True,
        "slot": eff_slot,
        "profile_id": t_pid,
        "pid": proc.pid,
        "msg": (
            f"🔄 已在后台为 <b>{esc(_format_slot_user_label(eff_slot, tier=str(sinfo.get('tier') or ''), spec_short=str(sinfo.get('spec_short') or ''), slots=bound_slots))}</b> 在线切换模型 → <b>{esc(tgt_name)}</b>\n"
            "• 阶段 1：后台预拉取新模型（当前服务不中断）\n"
            "• 阶段 2：原机切换服务并探活（失败自动回滚，实例始终保留）"
        ),
        "toast": f"🔄 在线切换模型 → {tgt_name}",
    }


def _build_swap_entry_card(profile: dict) -> tuple[str, dict, str]:
    bound_slots = get_swappable_bound_slots(profile)
    if len(bound_slots) != 1:
        toast = "🔄 请选择要切换模型的在线实例" if bound_slots else "⚪ 当前无在线的已绑定实例"
        return build_swap_slots_text(bound_slots), build_swap_slots_markup(bound_slots), toast
    sinfo = bound_slots[0]
    _, all_p = load_profiles_config()
    compat = get_compatible_deploy_profiles(str(sinfo["spec_id"]), all_p)
    txt = build_swap_profiles_text(sinfo, compat, bound_slots)
    mk = build_swap_profiles_markup(
        str(sinfo["slot"]),
        compat,
        current_profile_id=str(sinfo.get("profile_id") or ""),
        current_deploy_mode=str(sinfo.get("deploy_mode") or "deploy"),
        multi_slot=False,
        running_profile_id=str(sinfo.get("running_profile_id") or ""),
        is_llama_swap=bool(sinfo.get("is_llama_swap")),
    )
    return txt, mk, f"🔄 请为 {_format_slot_user_label(str(sinfo['slot']), tier=str(sinfo.get('tier') or ''), spec_short=str(sinfo.get('spec_short') or ''), slots=bound_slots)} 选择目标模型"


def _handle_switch_command(arg: str, profile: dict, token: str, chat_id: str) -> None:
    raw_tokens = arg.split()
    force = "--force" in raw_tokens
    tokens = [t for t in raw_tokens if t != "--force"]
    if not tokens:
        txt, mk, _ = _build_swap_entry_card(profile)
        send_message(token, chat_id, txt, reply_markup=mk)
        return
    if len(tokens) == 1:
        bound_slots = get_swappable_bound_slots(profile)
        if not bound_slots:
            send_message(token, chat_id, "⚪ 当前无在线的已绑定实例，请先通过 /up 启动实例后再执行 /switch。", with_keyboard=True)
            return
        if len(bound_slots) > 1:
            txt = (
                f"ℹ️ 当前有 <b>{len(bound_slots)}</b> 个在线实例，请指定目标实例："
                f"<code>/switch &lt;实例标识&gt; {esc(tokens[0])}</code>，或点击下方菜单选择：\n{esc(SLOT_ID_HINT)}。"
            )
            send_message(token, chat_id, txt, reply_markup=build_swap_slots_markup(bound_slots))
            return
        res = dispatch_slot_hot_swap(
            str(bound_slots[0]["slot"]), tokens[0], profile=profile, token=token, chat_id=chat_id, force=force
        )
        send_message(token, chat_id, str(res["msg"]), with_keyboard=True)
        return
    res = dispatch_slot_hot_swap(tokens[0], tokens[1], profile=profile, token=token, chat_id=chat_id, force=force)
    send_message(token, chat_id, str(res["msg"]), with_keyboard=True)


def _render_slot_swap_profile_picker(
    sinfo: dict, multi_slot: bool, msg_id: object, cb_id: str, token: str, chat_id: str,
    slots: list[dict] | None = None,
) -> None:
    _, all_p = load_profiles_config()
    compat = get_compatible_deploy_profiles(str(sinfo["spec_id"]), all_p)
    answer_callback_query(None, token, chat_id, cb_id, text=f"🔄 请为 {_format_slot_user_label(str(sinfo['slot']), tier=str(sinfo.get('tier') or ''), spec_short=str(sinfo.get('spec_short') or ''), slots=slots)} 选择目标模型")
    _edit_or_send(
        msg_id,
        token,
        chat_id,
        build_swap_profiles_text(sinfo, compat, slots),
        build_swap_profiles_markup(
            str(sinfo["slot"]),
            compat,
            current_profile_id=str(sinfo.get("profile_id") or ""),
            current_deploy_mode=str(sinfo.get("deploy_mode") or "deploy"),
            multi_slot=multi_slot,
            running_profile_id=str(sinfo.get("running_profile_id") or ""),
            is_llama_swap=bool(sinfo.get("is_llama_swap")),
        ),
    )


def _should_force_callback_swap(sinfo: dict, target_pid: str) -> bool:
    cur_pid = str(sinfo.get("profile_id") or "")
    if target_pid != cur_pid or str(sinfo.get("deploy_mode") or "") != "deploy":
        return False
    if not sinfo.get("is_llama_swap"):
        return True
    return str(sinfo.get("running_profile_id") or "") == cur_pid


def _handle_swap_callback(action: str, msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    if action == "sw_menu":
        txt, mk, toast = _build_swap_entry_card(profile)
        answer_callback_query(None, token, chat_id, cb_id, text=toast)
        _edit_or_send(msg_id, token, chat_id, txt, mk)
        return
    bound_slots = get_swappable_bound_slots(profile)
    if action == "sw_slots":
        answer_callback_query(None, token, chat_id, cb_id, text="🔄 请选择目标在线实例")
        _edit_or_send(msg_id, token, chat_id, build_swap_slots_text(bound_slots), build_swap_slots_markup(bound_slots))
        return
    if action.startswith("sw_slot:"):
        sinfo = _resolve_bound_slot_for_swap(action.split(":", 1)[1].strip(), bound_slots)
        if sinfo is None:
            answer_callback_query(None, token, chat_id, cb_id, text="⚠️ 该实例已离线或已释放", show_alert=True)
            _refresh_panel_msg(msg_id, token, chat_id, profile)
            return
        _render_slot_swap_profile_picker(sinfo, len(bound_slots) > 1, msg_id, cb_id, token, chat_id, bound_slots)
        return
    _, all_p = load_profiles_config()
    sinfo, t_pid = resolve_swap_callback_token(action.split(":", 1)[1].strip(), bound_slots, all_p)
    if sinfo is None or not t_pid:
        answer_callback_query(None, token, chat_id, cb_id, text="⚠️ 实例或模型状态已变更，请重新选择", show_alert=True)
        _refresh_panel_msg(msg_id, token, chat_id, profile)
        return
    res = dispatch_slot_hot_swap(
        str(sinfo["slot"]),
        t_pid,
        profile=profile,
        token=token,
        chat_id=chat_id,
        force=_should_force_callback_swap(sinfo, t_pid),
    )
    answer_callback_query(None, token, chat_id, cb_id, text=str(res["toast"]), show_alert=not bool(res.get("ok")))
    _refresh_panel_msg(msg_id, token, chat_id, profile, note=str(res["toast"]))


def _resolve_redeploy_profile_id(
    sinfo: dict, active_profile: dict, all_profiles: dict[str, dict]
) -> str:
    spec_id = str(sinfo.get("spec_id") or "")
    for cand in (str(sinfo.get("profile_id") or "").strip(), str(active_profile.get("id") or "").strip()):
        if cand and cand in all_profiles and profile_supports_spec_deploy(all_profiles[cand], spec_id):
            return cand
    compat = get_compatible_deploy_profiles(spec_id, all_profiles)
    if len(compat) == 1:
        return next(iter(compat))
    if _is_keepalive_only_slot(sinfo):
        return ""
    return str(sinfo.get("profile_id") or "").strip()


def _redeploy_menu_slots(slots: list[dict]) -> list[dict]:
    """重新部署菜单渲染条目：有降级实例时只列降级实例，无降级时渲染全量。"""
    return _degraded_bound_slots(slots) or slots


def _redeploy_display_slots(slots: list[dict], all_slots: list[dict] | None) -> list[dict]:
    """展示编号口径：优先用全量已绑定实例，保证与主面板/停止/换模菜单编号一致。"""
    return all_slots if isinstance(all_slots, list) and all_slots else slots


def dispatch_slot_redeploy(
    slot: str,
    profile: dict | None = None,
    token: str = "",
    chat_id: str = "",
) -> dict[str, object]:
    prof = profile if profile is not None else get_active_profile()[1]
    _, all_profiles = load_profiles_config()
    bound_slots = get_swappable_bound_slots(prof)
    sinfo = _resolve_bound_slot_for_swap(slot, bound_slots)
    if sinfo is None:
        return {"ok": False, "msg": f"⚠️ 实例 <b>{esc(_format_slot_user_label(slot, slots=bound_slots))}</b> 当前不在线或未绑定实例，无法重新部署服务。\nℹ️ {esc(SLOT_ID_HINT)}。", "toast": "⚠️ 实例不在线"}
    eff_slot = str(sinfo["slot"])
    t_pid = _resolve_redeploy_profile_id(sinfo, prof, all_profiles)
    if not t_pid:
        return {
            "ok": False,
            "msg": (
                f"❌ 实例 <b>{esc(_format_slot_user_label(eff_slot, tier=str(sinfo.get('tier') or ''), spec_short=str(sinfo.get('spec_short') or ''), slots=bound_slots))}</b> 尚未关联可部署模型，请发送 "
                f"<code>/switch &lt;实例标识&gt; &lt;profile&gt;</code> 选择目标模型配置。\nℹ️ {esc(SLOT_ID_HINT)}。"
            ),
            "toast": "❌ 未关联可部署模型",
        }
    res = dispatch_slot_hot_swap(eff_slot, t_pid, profile=prof, token=token, chat_id=chat_id, force=True)
    if not res.get("ok"):
        return res
    tgt_name = get_model_short_name(all_profiles[t_pid])
    res["msg"] = (
        f"🩹 已在后台为 <b>{esc(_format_slot_user_label(eff_slot, tier=str(sinfo.get('tier') or ''), spec_short=str(sinfo.get('spec_short') or ''), slots=bound_slots))}</b> 重新部署服务 → <b>{esc(tgt_name)}</b>\n"
        "• 重新部署远端服务与本地反向隧道（实例始终保留）"
    )
    res["toast"] = f"🩹 重新部署服务 → {tgt_name}"
    return res


def build_redeploy_slots_text(slots: list[dict], all_slots: list[dict] | None = None) -> str:
    entries = _redeploy_menu_slots(slots)
    if not entries:
        return "🩹 <b>重新部署服务（保留实例）</b>\n\n⚪ 当前无可重新部署的已绑定实例。"
    lines = ["🩹 <b>重新部署服务 · 选择目标实例</b>", "", "点击要重新部署远端服务与反向隧道的实例（保留实例与保活心跳）："]
    disp_map = _build_slot_display_map(_redeploy_display_slots(slots, all_slots))
    for s in entries:
        st = _slot_state_label_zh(s.get("state")) or "运行中"
        cur = "仅保活" if _is_keepalive_only_slot(s) else (s.get("display_badge") or s.get("profile_short") or "默认")
        label = disp_map.get(str(s.get("slot") or "")) or "实例"
        lines.append(f"• <b>{esc(label)}</b>（{esc(st)} · {esc(str(cur))}）")
    return "\n".join(lines)


def build_redeploy_slots_markup(slots: list[dict], all_slots: list[dict] | None = None) -> dict:
    entries = _redeploy_menu_slots(slots)
    rows: list[list[dict[str, str]]] = []
    disp_map = _build_slot_display_map(_redeploy_display_slots(slots, all_slots))
    for s in entries:
        st = _slot_state_label_zh(s.get("state")) or "重新部署"
        label = disp_map.get(str(s.get("slot") or "")) or "实例"
        lbl = f"🩹 {label}（{st}）"
        rows.append([{"text": lbl[:60], "callback_data": f"rd_slot:{s['slot']}"}])
    rows.append([{"text": "↩️ 返回控制台", "callback_data": "refresh"}])
    return {"inline_keyboard": rows}


def _handle_redeploy_command(arg: str, profile: dict, token: str, chat_id: str) -> None:
    tokens = [t for t in arg.split() if t != "--force"]
    if tokens:
        res = dispatch_slot_redeploy(tokens[0], profile=profile, token=token, chat_id=chat_id)
        send_message(token, chat_id, str(res["msg"]), with_keyboard=True)
        return
    bound = get_swappable_bound_slots(profile)
    cands = _redeploy_menu_slots(bound)
    if not cands:
        send_message(token, chat_id, "⚪ 当前无在线的已绑定实例，请先通过 /up 启动实例后再执行 /redeploy。", with_keyboard=True)
        return
    if len(cands) == 1:
        res = dispatch_slot_redeploy(str(cands[0]["slot"]), profile=profile, token=token, chat_id=chat_id)
        send_message(token, chat_id, str(res["msg"]), with_keyboard=True)
        return
    send_message(
        token,
        chat_id,
        build_redeploy_slots_text(cands, all_slots=bound),
        reply_markup=build_redeploy_slots_markup(cands, all_slots=bound),
    )


def _handle_redeploy_callback(action: str, msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    if action == "rd_menu":
        bound = get_swappable_bound_slots(profile)
        cands = _redeploy_menu_slots(bound)
        answer_callback_query(None, token, chat_id, cb_id, text="🩹 请选择要重新部署服务的实例")
        _edit_or_send(
            msg_id, token, chat_id,
            build_redeploy_slots_text(cands, all_slots=bound),
            build_redeploy_slots_markup(cands, all_slots=bound),
        )
        return
    slot = action.split(":", 1)[1].strip()
    res = dispatch_slot_redeploy(slot, profile=profile, token=token, chat_id=chat_id)
    answer_callback_query(None, token, chat_id, cb_id, text=str(res["toast"]), show_alert=not bool(res.get("ok")))
    _refresh_panel_msg(msg_id, token, chat_id, profile, note=str(res["toast"]))


def _handle_model_command(arg: str, token: str, chat_id: str) -> None:
    if not arg:
        cid, _, all_p = get_active_profile()
        send_message(token, chat_id, build_profiles_text(all_p, cid), reply_markup=build_profiles_markup(all_p, cid))
        return
    try:
        np = set_active_profile(arg)
        spec_note = str(np.get("spec_sync_note") or "")
        if spec_note:
            append_profile_log(np, f"ACTION=switch_spec to={np.get('spec_short', '')} reason=profile_switch", token=token, chat_id=chat_id)
        send_panel_card(token, chat_id, np, note=f"已切换模型为 {np.get('name', arg)}" + (f"（{spec_note}）" if spec_note else ""))
    except KeyError:
        send_message(token, chat_id, f"❌ 未找到模型：<code>{esc(arg)}</code>", with_keyboard=True)


def _handle_bottom_keyboard_button(stripped: str, profile: dict, token: str, chat_id: str) -> bool:
    if stripped == "🎛️ 控制台":
        send_panel_card(token, chat_id, profile)
        return True
    if stripped == "🔄 查状态":
        send_message(token, chat_id, handle_status(profile, token, chat_id), with_keyboard=True)
        return True
    if stripped == "🚀 启动实例":
        _send_up_result(profile, token, chat_id)
        return True
    if stripped == "🛑 停止实例":
        slots = discover_slot_states(profile)
        send_message(token, chat_id, build_down_menu_text(slots), reply_markup=build_down_menu_markup(slots))
        return True
    return False


def _dispatch_slash_command(cmd: str, arg: str, profile: dict, token: str, chat_id: str) -> None:
    simple_routes = {
        "/panel": lambda: send_panel_card(token, chat_id, profile),
        "/start": lambda: push_welcome_and_panel(token, chat_id),
        "/up": lambda: _send_up_result(profile, token, chat_id),
        "/race": lambda: _handle_race_command(arg, profile, token, chat_id),
        "/down": lambda: _handle_down_command(arg, profile, token, chat_id),
        "/status": lambda: send_message(token, chat_id, handle_status(profile, token, chat_id), with_keyboard=True),
        "/hw": lambda: send_message(
            token, chat_id, build_hw_text(profile, fetch_all_hw_stats(profile, token=token, chat_id=chat_id), token, chat_id), reply_markup=build_hw_markup()
        ),
        "/logs": lambda: send_message(token, chat_id, handle_logs(profile, token, chat_id), reply_markup=build_logs_markup()),
        "/spec": lambda: _handle_spec_command(arg, profile, token, chat_id),
        "/specs": lambda: _handle_spec_command(arg, profile, token, chat_id),
        "/switch": lambda: _handle_switch_command(arg, profile, token, chat_id),
        "/redeploy": lambda: _handle_redeploy_command(arg, profile, token, chat_id),
        "/account": lambda: _handle_account_command(arg, profile, token, chat_id),
        "/model": lambda: _handle_model_command(arg, token, chat_id),
        "/help": lambda: send_message(token, chat_id, handle_help(profile), with_keyboard=True),
    }
    handler = simple_routes.get(cmd)
    if handler is not None:
        handler()
    else:
        send_message(token, chat_id, "❓ 未知指令，请发送 /help 查看可用指令。", with_keyboard=True)


def handle_text_action(text: str, token: str, chat_id: str) -> None:
    stripped = text.strip()
    if not stripped:
        return
    _, profile, _ = get_active_profile()
    if _handle_bottom_keyboard_button(stripped, profile, token, chat_id):
        return
    if not stripped.startswith("/"):
        return

    parts = stripped.split(None, 1)
    cmd = parts[0].split("@", 1)[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""
    log(f"received authorized command: {cmd}", token, chat_id)
    _dispatch_slash_command(cmd, arg, profile, token, chat_id)


def _edit_or_send(msg_id: object, token: str, chat_id: str, text: str, markup: dict | None = None) -> None:
    if isinstance(msg_id, int):
        edit_message_text(None, token, chat_id, msg_id, text, reply_markup=markup)
    else:
        send_message(token, chat_id, text, reply_markup=markup)


def _refresh_panel_msg(msg_id: object, token: str, chat_id: str, profile: dict | None = None, note: str = "") -> None:
    prof = profile if profile is not None else get_active_profile()[1]
    txt, mk = build_panel_card(prof, token=token, chat_id=chat_id, note=note)
    _edit_or_send(msg_id, token, chat_id, txt, mk)


def _handle_spec_callback(action: str, msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    cur_acct, acfg, _ = get_active_account(fallback_account=str(profile.get("account") or ""))
    cur_sid, _, catalog = get_active_spec()
    visible = get_account_eligible_specs(cur_acct, acfg, catalog) if cur_acct else list(catalog.keys())
    tier = str(acfg.get("tier") or ACCOUNT_TIER_MAP.get(cur_acct, cur_acct)) if cur_acct else "未配置账号"
    scope = f"{tier} ({cur_acct})" if cur_acct else tier
    if action == "specs":
        answer_callback_query(None, token, chat_id, cb_id, text="🎛 请选择默认目标卡型")
        _edit_or_send(
            msg_id, token, chat_id,
            build_specs_text(visible, catalog, cur_sid, scope),
            build_specs_markup(visible, catalog, cur_sid),
        )
        return
    sid = resolve_spec_alias(action.split(":", 1)[1].strip(), catalog)
    if not sid or sid not in visible:
        answer_callback_query(None, token, chat_id, cb_id, text="❌ 当前账号无该卡型权限", show_alert=True)
        return
    new_scfg = set_active_spec(sid)
    sp_short = str(new_scfg.get("short_label") or sid.upper())
    append_profile_log(profile, f"ACTION=switch_spec to={sp_short}", token=token, chat_id=chat_id)
    toast = f"✅ 默认卡型已设为 {sp_short}"
    answer_callback_query(None, token, chat_id, cb_id, text=toast)
    _, new_prof, _ = get_active_profile()
    _refresh_panel_msg(msg_id, token, chat_id, new_prof, note=toast)


def _parse_launch_sp_action(action: str, all_accts: dict[str, dict], catalog: dict[str, dict]) -> tuple[str, str]:
    if action.startswith("ln_sp_h:"):
        return resolve_launch_pair_digest(action.split(":", 1)[1], all_accts, catalog)
    _, aid, sid = (action.split(":", 2) + ["", ""])[:3]
    return aid, sid


def _parse_launch_go_action(action: str, all_accts: dict[str, dict], catalog: dict[str, dict]) -> tuple[str, str, str] | None:
    segs = action.split(":")
    if action.startswith("ln_go_h:"):
        if len(segs) < 3:
            return None
        aid, sid = resolve_launch_pair_digest(segs[1], all_accts, catalog)
        return (aid, sid, segs[2]) if (aid and sid) else None
    if len(segs) < 4:
        return None
    return segs[1], segs[2], segs[3]


def _handle_launch_sp_or_go(
    action: str,
    profile: dict,
    all_accts: dict[str, dict],
    catalog: dict[str, dict],
    msg_id: object,
    cb_id: str,
    token: str,
    chat_id: str,
) -> None:
    if action.startswith(("ln_sp:", "ln_sp_h:")):
        aid, sid = _parse_launch_sp_action(action, all_accts, catalog)
        acfg, scfg = all_accts.get(aid), catalog.get(sid)
        if not acfg or not scfg:
            answer_callback_query(None, token, chat_id, cb_id, text="❌ 参数无效", show_alert=True)
            return
        answer_callback_query(None, token, chat_id, cb_id, text="请选择运行启动脚本或仅保活")
        _edit_or_send(
            msg_id,
            token,
            chat_id,
            build_launch_deploy_choice_text(aid, _account_display_label(aid, all_accts), scfg, profile),
            build_launch_deploy_choice_markup(aid, sid),
        )
        return

    parsed_go = _parse_launch_go_action(action, all_accts, catalog)
    if parsed_go is None:
        answer_callback_query(None, token, chat_id, cb_id, text="❌ 参数不完整", show_alert=True)
        return
    aid, sid, mflag = parsed_go
    res = launch_slot_task(
        acct=aid,
        spec_id=sid,
        deploy_mode=("keepalive_only" if mflag == "k" else "deploy"),
        profile=profile,
        token=token,
        chat_id=chat_id,
    )
    answer_callback_query(None, token, chat_id, cb_id, text=str(res["toast"]), show_alert=not bool(res.get("ok")))
    _refresh_panel_msg(msg_id, token, chat_id, profile, note=str(res["toast"]))


def _handle_launch_callback(action: str, msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    all_accts = _safe_load_accounts(profile)
    _, catalog = load_hardware_catalog()

    if action == "launch_menu":
        answer_callback_query(None, token, chat_id, cb_id, text="🚀 请选择启动方式或新增实例规格")
        _edit_or_send(msg_id, token, chat_id, build_launch_menu_text(profile), build_launch_menu_markup(profile))
        return

    if action == "ln_race_menu":
        if len(all_accts) < 2:
            answer_callback_query(None, token, chat_id, cb_id, text="ℹ️ 当前仅配置 1 个账号，已切换至单账号启动菜单")
            _edit_or_send(msg_id, token, chat_id, build_launch_menu_text(profile), build_launch_menu_markup(profile))
            return
        common = compute_visible_specs(list(all_accts.keys()), all_accts, catalog)
        if not common:
            answer_callback_query(None, token, chat_id, cb_id, text="⚠️ 各账号可用卡型无交集", show_alert=True)
            txt_c, mk_c = build_race_spec_conflict_card({}, all_accts=all_accts, has_common=False)
            _edit_or_send(msg_id, token, chat_id, txt_c, mk_c)
            return
        tdesc = " + ".join(_account_display_label(k, all_accts) for k in all_accts)
        answer_callback_query(None, token, chat_id, cb_id, text="⚡ 请选择多账号交集规格")
        _edit_or_send(msg_id, token, chat_id, build_launch_race_menu_text(common, catalog, tdesc, len(all_accts)), build_launch_race_menu_markup(common, catalog, profile))
        return

    if action.startswith("ln_race:"):
        segs = action.split(":")
        sid = segs[1] if len(segs) > 1 else ""
        dmode = "keepalive_only" if (len(segs) > 2 and segs[2] == "k") else "deploy"
        res = start_race_task(spec_id=sid, deploy_mode=dmode, profile=profile, token=token, chat_id=chat_id, fallback_single=True)
        answer_callback_query(None, token, chat_id, cb_id, text=str(res.get("toast") or ""), show_alert=res.get("status") == "err")
        if res.get("status") == "conflict_spec":
            _edit_or_send(msg_id, token, chat_id, str(res["text"]), res["markup"])  # type: ignore[arg-type]
        else:
            _refresh_panel_msg(msg_id, token, chat_id, profile, note=str(res.get("toast") or ""))
        return

    if action == "ln_dual_l4":
        res = start_dual_l4_combo(profile=profile, token=token, chat_id=chat_id)
        answer_callback_query(None, token, chat_id, cb_id, text=str(res["toast"]), show_alert=not bool(res.get("ok")))
        _refresh_panel_msg(msg_id, token, chat_id, profile, note=str(res["toast"]))
        return

    if action.startswith("ln_acct:"):
        aid = resolve_account_alias(action.split(":", 1)[1].strip(), all_accts)
        if not aid or aid not in all_accts:
            answer_callback_query(None, token, chat_id, cb_id, text="❌ 未知账号", show_alert=True)
            return
        acfg = all_accts[aid]
        albl = _account_display_label(aid, all_accts)
        scope_lbl = albl if f"({aid})" in albl else f"{albl} ({aid})"
        vis = get_account_eligible_specs(aid, acfg, catalog)
        answer_callback_query(None, token, chat_id, cb_id, text=f"➕ 请为 {albl} 选择要新增的卡型")
        txt = build_specs_text(vis, catalog, str(profile.get("spec_id") or "l4"), scope_lbl, title_prefix=f"➕ <b>给 {esc(albl)} 新增 1 个实例</b>")
        _edit_or_send(msg_id, token, chat_id, txt, build_launch_acct_specs_markup(aid, vis, catalog, profile))
        return

    if action.startswith(("ln_sp:", "ln_sp_h:", "ln_go:", "ln_go_h:")):
        _handle_launch_sp_or_go(action, profile, all_accts, catalog, msg_id, cb_id, token, chat_id)


def _handle_down_callback(action: str, msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    if action == "down_menu":
        slots = discover_slot_states(profile)
        answer_callback_query(None, token, chat_id, cb_id, text="🛑 请选择要停止的实例或停止全部")
        _edit_or_send(msg_id, token, chat_id, build_down_menu_text(slots), build_down_menu_markup(slots))
        return

    if action.startswith("down_slot_ask:"):
        slot = action.split(":", 1)[1].strip()
        slots = discover_slot_states(profile)
        sinfo = next((x for x in slots if x["slot"] == slot), None)
        label = _format_slot_user_label(
            slot, tier=str((sinfo or {}).get("tier") or ""), spec_short=str((sinfo or {}).get("spec_short") or ""),
            slots=slots,
        )
        answer_callback_query(None, token, chat_id, cb_id, text=f"⚠️ 请确认是否停止 {label}")
        _edit_or_send(
            msg_id, token, chat_id,
            build_slot_down_confirm_text(slot, sinfo, slots),
            build_slot_down_confirm_markup(slot, slots),
        )
        return

    if action.startswith("down_slot_ok:"):
        slot = action.split(":", 1)[1].strip()
        slots = discover_slot_states(profile)
        answer_callback_query(None, token, chat_id, cb_id, text="⏹ 正在停止实例...")
        _, rt_desc, warns = execute_slot_down(slot, token=token, chat_id=chat_id, profile=profile, slot_states=slots)
        note = f"已停止 {_format_slot_user_label(slot, slots=slots)}（{rt_desc}）" + (f"；告警: {warns[0]}" if warns else "")
        _refresh_panel_msg(msg_id, token, chat_id, profile, note=note)
        return

    if action in ("down_ask", "down_all_ask"):
        slots = discover_slot_states(profile)
        answer_callback_query(None, token, chat_id, cb_id, text="⚠️ 请确认是否停止全部实例")
        _edit_or_send(msg_id, token, chat_id, build_down_confirm_text(profile, slots), build_down_confirm_markup(slots))
        return

    if action in ("down_confirm", "down_all_ok"):
        slots = discover_slot_states(profile)
        toast = "🛑 正在停止全部实例并释放算力..." if slots else "🧹 当前无活跃实例，已清理全账号残留实例"
        answer_callback_query(None, token, chat_id, cb_id, text=toast)
        _, rt_desc, warnings = execute_all_down(profile=profile, token=token, chat_id=chat_id)
        note = f"已停止全部实例（{rt_desc}）" + (f"；告警: {warnings[0]}" if warnings else "")
        _refresh_panel_msg(msg_id, token, chat_id, profile, note=note)


def _handle_refresh_callback(msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    _, cat = load_hardware_catalog()
    for aid in _safe_load_accounts(profile):
        if _read_cached_runtime_specs(aid, cat) is None:
            refresh_account_runtime_specs(aid, cat)
    _refresh_panel_msg(msg_id, token, chat_id, profile)
    answer_callback_query(None, token, chat_id, cb_id, text="✅ 状态与余额已刷新")


def _handle_up_callback(msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    mm = check_profile_spec_mismatch(profile, _profile_launch_spec(profile))
    if mm is not None:
        answer_callback_query(None, token, chat_id, cb_id, text=str(mm["toast"]), show_alert=True)
        _edit_or_send(msg_id, token, chat_id, str(mm["msg"]), mm.get("markup"))  # type: ignore[arg-type]
        return
    _, toast = start_sniper_for_profile(profile, token, chat_id)
    answer_callback_query(None, token, chat_id, cb_id, text=toast)
    _refresh_panel_msg(msg_id, token, chat_id, profile, note=toast)


def _handle_hw_or_logs_callback(action: str, msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    if action == "hw":
        answer_callback_query(None, token, chat_id, cb_id, text="📊 正在并发采集在线实例硬件占用...")
        stats = fetch_all_hw_stats(profile, token=token, chat_id=chat_id)
        _edit_or_send(msg_id, token, chat_id, build_hw_text(profile, stats, token, chat_id), build_hw_markup())
        return
    _edit_or_send(msg_id, token, chat_id, handle_logs(profile, token, chat_id), build_logs_markup())
    answer_callback_query(None, token, chat_id, cb_id, text="📜 已更新运行记录")


def _handle_hwlogs_or_prefs_callback(action: str, msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    if action == "prefs":
        answer_callback_query(None, token, chat_id, cb_id, text="⚙️ 偏好 / 启动配置")
        _edit_or_send(msg_id, token, chat_id, build_prefs_text(profile), build_prefs_markup(profile))
        return
    answer_callback_query(None, token, chat_id, cb_id, text="📊 正在采集硬件与运行记录...")
    stats = fetch_all_hw_stats(profile, token=token, chat_id=chat_id)
    slot_states = discover_slot_states(profile)
    _edit_or_send(
        msg_id, token, chat_id,
        build_hwlogs_text(profile, stats, slot_states, token, chat_id),
        build_hwlogs_markup(slot_states),
    )


def _handle_profile_callback(action: str, msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    if action == "profiles":
        current_id, _, all_profiles = get_active_profile()
        _edit_or_send(msg_id, token, chat_id, build_profiles_text(all_profiles, current_id), build_profiles_markup(all_profiles, current_id))
        answer_callback_query(None, token, chat_id, cb_id, text="🧩 请选择要切换的模型")
        return
    target_id = action.split(":", 1)[1].strip()
    try:
        new_profile = set_active_profile(target_id)
    except KeyError:
        answer_callback_query(None, token, chat_id, cb_id, text=f"❌ 未找到模型：{target_id}", show_alert=True)
        return
    toast = f"✅ 已切换至 {new_profile.get('name', target_id)}"
    spec_note = str(new_profile.get("spec_sync_note") or "")
    if spec_note:
        append_profile_log(new_profile, f"ACTION=switch_spec to={new_profile.get('spec_short', '')} reason=profile_switch", token=token, chat_id=chat_id)
    answer_callback_query(None, token, chat_id, cb_id, text=(f"{toast}；{spec_note}" if spec_note else toast), show_alert=bool(spec_note))
    _refresh_panel_msg(msg_id, token, chat_id, new_profile, note=(f"{toast}（{spec_note}）" if spec_note else toast))


IDLE_EXTEND_DEFAULT_SEC = 3600


def _idle_slot_digest(slot: str) -> str:
    return hashlib.sha1(slot.encode("utf-8")).hexdigest()[:12]


def _idle_callback_data(kind: str, slot: str) -> str:
    prefix = "idle_ext" if kind == "ext" else "idle_off"
    if len(slot.encode("utf-8")) <= 52:
        return f"{prefix}:{slot}"
    return f"{prefix}_h:{_idle_slot_digest(slot)}"


def _resolve_idle_callback_slot(action: str, profile: dict) -> str:
    raw = action.split(":", 1)[1].strip() if ":" in action else ""
    if not action.startswith(("idle_ext_h:", "idle_off_h:")):
        return raw
    if not re.fullmatch(r"[0-9a-f]{12}", raw):
        return ""
    accts = _safe_load_accounts(profile)
    max_slots, _ = load_pool_settings()
    cands = list(_collect_candidate_slot_names(accts, max_slots))
    for sdir in (f"{KA_DIR}/state", f"{KA_DIR}/bound", f"{KA_DIR}/want"):
        if os.path.isdir(sdir):
            with contextlib.suppress(OSError):
                for fn in sorted(os.listdir(sdir)):
                    if SAFE_ID_RE.match(fn) and fn not in cands:
                        cands.append(fn)
    for cand in cands:
        if _idle_slot_digest(cand) == raw:
            return cand
    return ""


def _load_optional_tg_proxy(path: str | None = None) -> str:
    for key in ("TG_PROXY", "POSTBOX_PROXY"):
        env_v = os.environ.get(key, "").strip()
        if env_v:
            return env_v
    eff_path = path if path is not None else _resolve_ka_file(None, ENV_FILE, ".env")
    if not os.path.isfile(eff_path):
        return ""
    with contextlib.suppress(OSError):
        with open(eff_path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip().removeprefix("export ").strip()
                if k in ("TG_PROXY", "POSTBOX_PROXY"):
                    v = v.strip()
                    if len(v) >= 2 and ((v[0] == v[-1] == '"') or (v[0] == v[-1] == "'")):
                        v = v[1:-1]
                    if v:
                        return v
    return ""


def _build_cli_tg_session() -> requests.Session:
    sess = requests.Session()
    proxy = _load_optional_tg_proxy()
    if proxy:
        sess.proxies.update({"http": proxy, "https": proxy})
    return sess


def _resolve_idle_slot_summary(slot: str, profile: dict | None = None) -> tuple[str, str, str]:
    prof = profile if profile is not None else get_active_profile()[1]
    all_accts = _safe_load_accounts(prof)
    acct, tier, spec_short, _ = _resolve_down_slot_meta(slot, prof, all_accts)
    td = read_slot_task(slot)
    dep_mode = str(td.get("deploy_mode") or "")
    prof_id = str(td.get("profile_id") or "").strip()
    profiles_map = _safe_load_raw_profiles_map()
    model_short = _resolve_profile_short_badge(prof_id, profiles_map, dep_mode or "deploy")
    if not model_short:
        model_short = "仅保活" if dep_mode == "keepalive_only" else get_model_short_name(prof)
    tier_lbl = _sanitize_panel_tier(tier, acct, all_accts) or tier
    return model_short, tier_lbl, spec_short


def build_idle_warn_markup(slot: str) -> dict:
    return {
        "inline_keyboard": [
            [
                {"text": "⏳ 续期 1 小时", "callback_data": _idle_callback_data("ext", slot)},
                {"text": "🛑 立即停止", "callback_data": _idle_callback_data("off", slot)},
            ]
        ]
    }


def build_idle_warn_text(
    slot: str, idle_sec: int, grace_sec: int, profile: dict | None = None, slots: list[dict] | None = None
) -> str:
    model_short, tier_lbl, spec_short = _resolve_idle_slot_summary(slot, profile)
    disp_slots = slots if slots is not None else _active_display_slot_states(profile)
    label = _format_slot_user_label(slot, tier=tier_lbl, spec_short=spec_short, slots=disp_slots or None)
    idle_min = max(1, (int(idle_sec) + 59) // 60)
    grace_min = max(1, (int(grace_sec) + 59) // 60)
    return (
        f"⏰ <b>算力闲置预警</b> · <b>{esc(label)}</b>\n"
        f"模型：{esc(model_short)}\n\n"
        f"该实例已连续约 <b>{idle_min} 分钟</b>无真实推理或算力调用。\n"
        f"若 <b>{grace_min} 分钟</b>内仍无新调用，将自动校验实例身份并停止实例计费。\n\n"
        "• 发送任意推理请求将自动解除预警\n"
        "• 也可点击下方按钮续期 1 小时或立即停止"
    )


def push_idle_warning_card(
    slot: str,
    idle_sec: int,
    grace_sec: int,
    token: str,
    chat_id: str,
    session: requests.Session | None = None,
) -> int:
    s = str(slot or "").strip()
    if not SAFE_ID_RE.match(s):
        raise ValueError(f"invalid slot: {slot!r}")
    bound_rt = load_bound_runtime(s)
    wanted = os.path.isfile(f"{KA_DIR}/want/{s}") and not os.path.isfile(f"{KA_DIR}/dead/{s}")
    if not bound_rt or not wanted:
        return 0
    ig_rec = kestrel_common.read_slot_idle_guard(KA_DIR, s, bound_rt)
    if ig_rec and ig_rec.get("state") != "warned":
        return 0
    text = build_idle_warn_text(s, idle_sec, grace_sec)
    resp = send_message(token, chat_id, text, reply_markup=build_idle_warn_markup(s), session=session)
    msg_id = int(((resp or {}).get("result") or {}).get("message_id") or 0) if isinstance(resp, dict) else 0
    if msg_id > 0:
        kestrel_common.set_slot_idle_warn_message_id(KA_DIR, s, bound_rt, msg_id)
    return msg_id


def resolve_idle_warning_card(
    slot: str,
    mode: str,
    message_id: int,
    token: str,
    chat_id: str,
    session: requests.Session | None = None,
) -> bool:
    s = str(slot or "").strip()
    if not SAFE_ID_RE.match(s):
        return False
    model_short, tier_lbl, spec_short = _resolve_idle_slot_summary(s)
    label = _format_slot_user_label(
        s, tier=tier_lbl, spec_short=spec_short, slots=_active_display_slot_states() or None
    )
    panel_btn = {"inline_keyboard": [[{"text": "🎛 打开主面板", "callback_data": "refresh"}]]}
    if mode == "stopped":
        txt = (
            f"🛑 <b>闲置超时，已自动停止实例</b> · <b>{esc(label)}</b>\n"
            f"模型：{esc(model_short)}，实例已释放并停止计费。"
        )
        if message_id > 0:
            return edit_message_text(session, token, chat_id, message_id, txt, reply_markup=panel_btn)
        return False
    txt = (
        f"🟢 <b>已检测到新调用，自动停止已取消</b> · <b>{esc(label)}</b>\n"
        f"模型：{esc(model_short)}，实例已恢复活跃并重新计时。"
    )
    if message_id > 0:
        return edit_message_text(session, token, chat_id, message_id, txt, reply_markup=panel_btn)
    send_message(token, chat_id, txt, reply_markup=panel_btn, session=session)
    return True


def cleanup_slot_all_ports(
    slot: str,
    profile: dict | None = None,
    extra_ports: list[int] | None = None,
) -> None:
    s = str(slot or "").strip()
    if not SAFE_ID_RE.match(s):
        return
    prof = profile if profile is not None else get_active_profile()[1]
    all_accts = _safe_load_accounts(prof)
    td = read_slot_task(s)
    ports: list[int] = []
    primary = _resolve_down_slot_port(s, td, prof)
    if primary > 0:
        ports.append(primary)
    task_extras = _task_extra_local_ports(td)
    if str(td.get("status") or "").strip() == "deploying":
        task_extras = list(dict.fromkeys(task_extras + _extract_extra_local_ports(td, exclude_port=0)))
    for ep in task_extras:
        if ep > 0 and ep not in ports:
            ports.append(ep)
    for ep in (extra_ports or []):
        with contextlib.suppress(TypeError, ValueError):
            pi = int(ep)
            if pi > 0 and pi not in ports:
                ports.append(pi)
    for pt in ports:
        if pt > 0:
            _clean_unused_slot_port(s, pt, prof, all_accts)


def _handle_idle_extend_callback(
    slot: str, profile: dict, panel_btn: dict, msg_id: object, cb_id: str, token: str, chat_id: str
) -> None:
    bound_rt = load_bound_runtime(slot)
    wanted = os.path.isfile(f"{KA_DIR}/want/{slot}") and not os.path.isfile(f"{KA_DIR}/dead/{slot}")
    if not bound_rt or not wanted:
        answer_callback_query(None, token, chat_id, cb_id, text="ℹ️ 该实例已停止或离线", show_alert=True)
        _edit_or_send(msg_id, token, chat_id, f"ℹ️ 实例 <b>{esc(_format_slot_user_label(slot, slots=_active_display_slot_states(profile) or None))}</b> 当前已不在线，无需续期。", panel_btn)
        return
    kestrel_common.extend_slot_idle_guard(KA_DIR, slot, bound_rt, extend_sec=IDLE_EXTEND_DEFAULT_SEC)
    model_short, tier_lbl, spec_short = _resolve_idle_slot_summary(slot, profile)
    label = _format_slot_user_label(
        slot, tier=tier_lbl, spec_short=spec_short, slots=_active_display_slot_states(profile) or None
    )
    append_profile_log(profile, f"ACTION=idle_extend slot={slot} sec={IDLE_EXTEND_DEFAULT_SEC}", token=token, chat_id=chat_id, slot=slot)
    answer_callback_query(None, token, chat_id, cb_id, text=f"✅ 已为 {label} 续期 1 小时，取消自动停止")
    _edit_or_send(
        msg_id,
        token,
        chat_id,
        f"✅ <b>已续期 1 小时</b> · <b>{esc(label)}</b>\n"
        f"模型：{esc(model_short)}，已重置闲置计时并取消本次自动停止。",
        panel_btn,
    )


def _handle_idle_callback(action: str, msg_id: object, cb_id: str, token: str, chat_id: str) -> None:
    _, profile, _ = get_active_profile()
    panel_btn = {"inline_keyboard": [[{"text": "🎛 打开主面板", "callback_data": "refresh"}]]}
    slot = _resolve_idle_callback_slot(action, profile)
    if not slot or not SAFE_ID_RE.match(slot):
        answer_callback_query(None, token, chat_id, cb_id, text=f"❌ 实例标识无效或已失效：{SLOT_ID_HINT}", show_alert=True)
        return
    if action.startswith(("idle_ext:", "idle_ext_h:")):
        _handle_idle_extend_callback(slot, profile, panel_btn, msg_id, cb_id, token, chat_id)
        return
    if action.startswith(("idle_off:", "idle_off_h:")):
        answer_callback_query(None, token, chat_id, cb_id, text="🛑 正在停止实例...")
        slots = _active_display_slot_states(profile)
        msg, _, _ = execute_slot_down(slot, token=token, chat_id=chat_id, profile=profile, slot_states=slots)
        _edit_or_send(msg_id, token, chat_id, msg, panel_btn)


_CALLBACK_EXACT_GROUPS = (
    (
        {"launch_menu", "ln_race_menu", "ln_dual_l4"},
        ("ln_race:", "ln_acct:", "ln_sp:", "ln_sp_h:", "ln_go:", "ln_go_h:"),
        _handle_launch_callback,
    ),
    ({"down_menu", "down_ask", "down_all_ask", "down_confirm", "down_all_ok"}, ("down_slot_ask:", "down_slot_ok:"), _handle_down_callback),
    (set(), ("idle_ext:", "idle_off:", "idle_ext_h:", "idle_off_h:"), _handle_idle_callback),
    ({"specs"}, ("spec:",), _handle_spec_callback),
    ({"sw_menu", "sw_slots"}, ("sw_slot:", "sw_go:"), _handle_swap_callback),
    ({"rd_menu"}, ("rd_slot:",), _handle_redeploy_callback),
    ({"profiles"}, ("use:",), _handle_profile_callback),
    ({"accounts"}, ("acct:", "acct_down:", "acct_up:"), _handle_account_callback),
    ({"hw", "logs"}, (), _handle_hw_or_logs_callback),
    ({"hwlogs", "prefs"}, (), _handle_hwlogs_or_prefs_callback),
)


def handle_callback_action(cb: dict, token: str, chat_id: str) -> None:
    cb_id = str(cb.get("id") or "")
    msg_id = (cb.get("message") or {}).get("message_id")
    raw_data = str(cb.get("data") or "").strip()
    action = raw_data[3:] if raw_data.startswith("cb:") else raw_data
    log(f"received authorized callback: {action}", token, chat_id)

    if action == "refresh":
        _handle_refresh_callback(msg_id, cb_id, token, chat_id)
        return
    if action == "up":
        _handle_up_callback(msg_id, cb_id, token, chat_id)
        return
    for exact_set, prefixes, handler in _CALLBACK_EXACT_GROUPS:
        if action in exact_set or (prefixes and action.startswith(prefixes)):
            handler(action, msg_id, cb_id, token, chat_id)
            return
    answer_callback_query(None, token, chat_id, cb_id, text="❓ 未知按钮操作")


def register_commands(session: requests.Session, token: str, chat_id: str) -> None:
    last_err = ""
    for attempt in range(1, 4):
        try:
            tg_post(session, token, chat_id, "setMyCommands", {"commands": BOT_COMMANDS}, timeout=15.0)
            log(f"setMyCommands succeeded ({len(BOT_COMMANDS)} commands registered)", token, chat_id)
            return
        except Exception as exc:
            last_err = sanitize(str(exc), token, chat_id, 300, plain_text=True)
            log(f"setMyCommands attempt {attempt}/3 failed: {last_err}", token, chat_id)
            time.sleep(2)
    raise RuntimeError(f"setMyCommands failed after 3 attempts: {last_err}")


def _is_int_id(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _fetch_drain_batch(session: requests.Session, token: str, chat_id: str, offset: int | None) -> list:
    payload: dict[str, object] = {
        "timeout": 0,
        "limit": 100,
        "allowed_updates": ["message", "callback_query"],
    }
    if offset is not None:
        payload["offset"] = offset
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            data = tg_post(session, token, chat_id, "getUpdates", payload, timeout=15.0)
            res = data.get("result") if isinstance(data, dict) else []
            return res if isinstance(res, list) else []
        except Exception as exc:
            last_exc = exc
            if attempt < 2:
                time.sleep(1.0)
    if last_exc is not None:
        raise last_exc
    return []


def drain_backlog(session: requests.Session, token: str, chat_id: str) -> int | None:
    offset: int | None = None
    skipped = 0
    for _ in range(1000):
        updates = _fetch_drain_batch(session, token, chat_id, offset)
        if not updates:
            break
        valid_ids = [u["update_id"] for u in updates if isinstance(u, dict) and _is_int_id(u.get("update_id"))]
        if not valid_ids:
            break
        skipped += len(updates)
        offset = max(valid_ids) + 1
    log(f"backlog drain completed (skipped={skipped}, next_offset={offset})", token, chat_id)
    return offset


def _tg_allowed_user_ids() -> set[str]:
    raw = os.environ.get("TG_ALLOWED_USER_IDS", "").strip()
    ids: set[str] = set()
    for part in raw.split(","):
        p = part.strip()
        if p.isdigit():
            ids.add(p)
    return ids


def _is_group_chat(chat: dict) -> bool:
    ctype = str(chat.get("type") or "").strip().lower()
    if ctype in ("group", "supergroup", "channel"):
        return True
    try:
        return int(str(chat.get("id", "")).strip()) < 0
    except ValueError:
        return ctype != "private"


def is_authorized_message(msg: object, auth_chat_id: str, *, actor: object = None) -> bool:
    if not isinstance(msg, dict):
        return False
    chat = msg.get("chat")
    if not isinstance(chat, dict):
        return False
    chat_id_str = str(chat.get("id", "")).strip()
    if not chat_id_str:
        return False
    # The chat must always match TG_CHAT_ID first: a whitelisted user may never
    # trigger control from some other group chat.
    if chat_id_str != auth_chat_id:
        return False
    sender = actor if isinstance(actor, dict) else msg.get("from")
    allowed_ids = _tg_allowed_user_ids()
    if allowed_ids:
        # Explicit sender whitelist configured: sender.id must be listed.
        fid = str(sender.get("id", "")).strip() if isinstance(sender, dict) else ""
        return fid in allowed_ids
    if _is_group_chat(chat):
        # Fail closed: group/supergroup/channel chats are rejected unless an
        # explicit TG_ALLOWED_USER_IDS whitelist is configured.
        return False
    # Private chat without a whitelist stays backward compatible.
    return True


def is_authorized_callback(cb: object, auth_chat_id: str) -> bool:
    if not isinstance(cb, dict):
        return False
    # cb["from"] is the clicking user; cb["message"]["from"] is the bot itself,
    # so the actor must be taken from the callback query, never from the message.
    return is_authorized_message(cb.get("message"), auth_chat_id, actor=cb.get("from"))


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tg_bot.py",
        description="Kestrel Telegram multi-account, multi-slot control plane for Google Colab runtimes.",
    )
    parser.add_argument(
        "--push-panel",
        action="store_true",
        help="Push welcome banner + inline control panel card to TG_CHAT_ID and exit.",
    )
    parser.add_argument("--idle-warn", default="", help="Send interactive idle warning card for a slot and exit.")
    parser.add_argument("--idle-sec", type=int, default=3600, help="Observed idle duration in seconds for --idle-warn.")
    parser.add_argument("--grace-sec", type=int, default=300, help="Shutdown grace window in seconds for --idle-warn.")
    parser.add_argument("--idle-clear", default="", help="Resolve an active idle warning card for a slot and exit.")
    parser.add_argument("--idle-clear-mode", choices=("resumed", "stopped"), default="resumed", help="Resolution mode for --idle-clear.")
    parser.add_argument("--message-id", type=int, default=0, help="Optional warning message_id to edit in place.")
    parser.add_argument("--cleanup-slot-ports", default="", help="Clean unused local relay ports for a stopped slot and exit.")
    return parser


# Read-only commands/callbacks never take cmd_lock: they run in parallel with
# each other and never queue behind (or block) urgent write ops like /down.
# Anything not explicitly read-only keeps the old global cmd_lock mutual exclusion.
_READONLY_TEXT_CMDS = frozenset({"/status", "/hw", "/logs", "/help", "/panel", "/start"})
# /spec, /specs, /account, /model are read-only only without an argument; with an
# argument they mutate state (set_active_spec / account switch / profile switch).
_ARG_SENSITIVE_READ_CMDS = frozenset({"/spec", "/specs", "/account", "/model"})
_READONLY_BUTTONS = frozenset({"🎛️ 控制台", "🔄 查状态"})


def _is_readonly_text(stripped: str) -> bool:
    if stripped in _READONLY_BUTTONS:
        return True
    if not stripped.startswith("/"):
        return False
    parts = stripped.split(None, 1)
    cmd = parts[0].split("@", 1)[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""
    if cmd in _READONLY_TEXT_CMDS:
        return True
    if cmd in _ARG_SENSITIVE_READ_CMDS:
        return not arg
    return False


_READONLY_CB_EXACT = frozenset({
    "refresh", "hw", "logs", "specs", "launch_menu", "sw_menu", "sw_slots",
    "rd_menu", "profiles", "accounts", "hwlogs", "prefs",
})
_READONLY_CB_PREFIXES = ("ln_sp:", "ln_sp_h:", "sw_slot:")


def _is_readonly_callback(raw_data: str) -> bool:
    action = raw_data[3:] if raw_data.startswith("cb:") else raw_data
    if action in _READONLY_CB_EXACT:
        return True
    return action.startswith(_READONLY_CB_PREFIXES)


def _run_readonly_worker(target, arg) -> None:
    """Run a read-only worker under the bounded concurrency semaphore."""
    try:
        target(arg, False)
    finally:
        _READONLY_WORKER_SEM.release()


def _dispatch_polled_update(
    update: dict,
    cmd_lock: threading.Lock,
    run_cb_worker,
    run_text_worker,
    token: str,
    auth_chat_id: str,
) -> None:
    cb = update.get("callback_query")
    if cb is not None:
        if not is_authorized_callback(cb, auth_chat_id):
            return
        raw_data = str(cb.get("data") or "").strip()
        if _is_readonly_callback(raw_data):
            if not _READONLY_WORKER_SEM.acquire(blocking=False):
                answer_callback_query(
                    None,
                    token,
                    auth_chat_id,
                    str(cb.get("id") or ""),
                    text="⏳ 只读查询正在处理中，请稍候再试。",
                )
                return
            threading.Thread(target=_run_readonly_worker, args=(run_cb_worker, cb), daemon=True).start()
            return
        if not cmd_lock.acquire(blocking=False):
            answer_callback_query(
                None,
                token,
                auth_chat_id,
                str(cb.get("id") or ""),
                text="⏳ 上一条操作仍在执行中，请稍候再试。",
            )
            return
        threading.Thread(target=run_cb_worker, args=(cb, True), daemon=True).start()
        return

    msg = update.get("message")
    if not is_authorized_message(msg, auth_chat_id):
        return
    text = msg.get("text")
    if not isinstance(text, str):
        return
    stripped = text.strip()
    is_known_btn = stripped in ("🎛️ 控制台", "🔄 查状态", "🚀 启动实例", "🛑 停止实例")
    if not is_known_btn and not stripped.startswith("/"):
        return
    if _is_readonly_text(stripped):
        if not _READONLY_WORKER_SEM.acquire(blocking=False):
            try:
                send_message(token, auth_chat_id, "⏳ 只读查询正在处理中，请稍候再试。", with_keyboard=True)
            except Exception as exc:
                log(f"failed to send busy notice: {exc}", token, auth_chat_id)
            return
        threading.Thread(target=_run_readonly_worker, args=(run_text_worker, stripped), daemon=True).start()
        return
    if not cmd_lock.acquire(blocking=False):
        try:
            send_message(token, auth_chat_id, "⏳ 上一条指令仍在执行中，请稍候再试。", with_keyboard=True)
        except Exception as exc:
            log(f"failed to send busy notice: {exc}", token, auth_chat_id)
        return
    threading.Thread(target=run_text_worker, args=(stripped, True), daemon=True).start()


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    parsed = _build_cli_parser().parse_args(args)
    if parsed.cleanup_slot_ports:
        cleanup_slot_all_ports(parsed.cleanup_slot_ports)
        return 0
    token, auth_chat_id = load_telegram_env()

    if parsed.idle_warn:
        with _build_cli_tg_session() as session:
            push_idle_warning_card(
                parsed.idle_warn,
                parsed.idle_sec,
                parsed.grace_sec,
                token,
                auth_chat_id,
                session=session,
            )
        return 0

    if parsed.idle_clear:
        with _build_cli_tg_session() as session:
            resolve_idle_warning_card(
                parsed.idle_clear,
                parsed.idle_clear_mode,
                parsed.message_id,
                token,
                auth_chat_id,
                session=session,
            )
        return 0

    if parsed.push_panel:
        with _build_cli_tg_session() as session:
            push_welcome_and_panel(token, auth_chat_id, session=session)
        log("pushed welcome + inline panel card", token, auth_chat_id)
        return 0

    stop_event = threading.Event()
    cmd_lock = threading.Lock()

    def _on_signal(signum: int, _frame: object) -> None:
        log(f"received signal {signum}, shutting down", token, auth_chat_id)
        stop_event.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    def _run_text_worker(text: str, acquired: bool) -> None:
        try:
            handle_text_action(text, token, auth_chat_id)
        except Exception as exc:
            err_raw = sanitize(f"❌ 执行指令异常：{type(exc).__name__}: {exc}", token, auth_chat_id, 900, plain_text=True)
            log(err_raw, token, auth_chat_id)
            try:
                send_message(token, auth_chat_id, f"❌ 执行指令异常：<code>{esc(err_raw)}</code>", with_keyboard=True)
            except Exception as send_exc:
                log(f"failed to send error reply: {send_exc}", token, auth_chat_id)
        finally:
            if acquired:
                # A completed write op may have changed runtime state; drop the
                # read cache so the next /hw or /status reflects reality.
                invalidate_read_cache()
                cmd_lock.release()

    def _run_cb_worker(cb: dict, acquired: bool) -> None:
        try:
            handle_callback_action(cb, token, auth_chat_id)
        except Exception as exc:
            err = sanitize(f"❌ 按钮处理异常：{type(exc).__name__}: {exc}", token, auth_chat_id, 1000, plain_text=True)
            log(err, token, auth_chat_id)
            answer_callback_query(None, token, auth_chat_id, str(cb.get("id") or ""), text=err[:180], show_alert=True)
        finally:
            if acquired:
                invalidate_read_cache()
                cmd_lock.release()

    with requests.Session() as session:
        register_commands(session, token, auth_chat_id)
        offset = drain_backlog(session, token, auth_chat_id)
        log("long polling started (timeout=30s, updates=message,callback_query)", token, auth_chat_id)
        while not stop_event.is_set():
            payload: dict[str, object] = {
                "timeout": 30,
                "limit": 50,
                "allowed_updates": ["message", "callback_query"],
            }
            if offset is not None:
                payload["offset"] = offset
            try:
                data = tg_post(session, token, auth_chat_id, "getUpdates", payload, timeout=40.0)
            except Exception as exc:
                log(f"getUpdates error: {exc}", token, auth_chat_id)
                stop_event.wait(5)
                continue
            updates = data.get("result") if isinstance(data, dict) else None
            if not isinstance(updates, list):
                continue
            for update in updates:
                if not isinstance(update, dict):
                    continue
                uid = update.get("update_id")
                if _is_int_id(uid):
                    offset = uid + 1
                try:
                    _dispatch_polled_update(update, cmd_lock, _run_cb_worker, _run_text_worker, token, auth_chat_id)
                except Exception as exc:
                    log(f"polled update dispatch error: {exc}", token, auth_chat_id)

    log("bot exited cleanly", token, auth_chat_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
