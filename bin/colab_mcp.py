#!/usr/bin/env python3
"""Minimal client for Google Colab's hosted MCP endpoint, https://colaboratory.googleapis.com/mcp.

Adapted from https://github.com/xbill9/colab/blob/main/tools/colab_mcp.py.
The access token comes from `colab_token.py`, which reads and atomically refreshes
the Colab CLI's OAuth token under per-account file locking; tokens are never printed.

JSON-RPC over HTTP: `tools/list` and `tools/call`. The endpoint may answer a
call with plain JSON or with a server-sent event stream; both are handled with
explicit UTF-8 decoding, automatic 401 token refresh, and immediate return on
terminal JSON-RPC frames.

    python3 bin/colab_mcp.py tools
    python3 bin/colab_mcp.py call list_runtime_specs
    python3 bin/colab_mcp.py call get_runtime '{"name": "runtimes/abc"}'

Set COLAB_QUOTA_PROJECT to the GCP project with colaboratory.googleapis.com enabled.

Note: for execute_code the server stream drops at ~300 s and interrupts the
kernel, so treat 300 s as the practical execute_code ceiling rather than 600 s.
"""

from __future__ import annotations

import email.utils
import fcntl
import itertools
import json
import os
import re
import sys
import time
import uuid

import requests

ENDPOINT = (
    os.environ.get("COLAB_MCP_URL", "https://colaboratory.googleapis.com/mcp").strip()
    or "https://colaboratory.googleapis.com/mcp"
)
REATTACH = ("DEADLINE_EXCEEDED", "UNAVAILABLE")

_PERMANENT_NON_RATE_PREFIX_RE = re.compile(
    r"^(?:FAILED_PRECONDITION|INVALID_ARGUMENT|PERMISSION_DENIED|NOT_FOUND|"
    r"ALREADY_EXISTS|UNAUTHENTICATED|UNIMPLEMENTED|ABORTED|OUT_OF_RANGE)\s*:"
)
_RESOURCE_EXHAUSTED_PREFIX_RE = re.compile(r"^RESOURCE_EXHAUSTED\s*:")
_NON_RATE_QUOTA_RE = re.compile(
    r"(?i)\b(?:GPU_UNAVAILABLE|TPU_UNAVAILABLE|accelerator|capacity|insufficient|"
    r"concurrent|assignments?|stockout)\b|"
    r"too many (?:active |concurrent )?(?:runtimes|assignments|sessions)|"
    r"maximum .*(?:runtimes|assignments|sessions)|"
    r"(?:runtime|concurrency|session) limit|"
    r"already have the maximum|compute units"
)
_EXPLICIT_RATE_FREQ_RE = re.compile(
    r"(?i)\b(?:per[-_ ]minute|requests\s+per|rate[-_ ]?limit(?:ed|\s+exceeded)?|"
    r"too\s+many\s+requests|execute\s+code\s+requests)\b"
)
_HTTP_429_HEAD_RE = re.compile(r"(?i)^HTTP\s+429\b")
_TRANSIENT_HTTP_RE = re.compile(r"^HTTP\s+(?:502|503|504)\b")
_DEADLINE_RE = re.compile(r"\bDEADLINE_EXCEEDED\b")
_TRANSIENT_UNAVAILABLE_RE = re.compile(
    r"(?<!GPU_)(?<!TPU_)\bUNAVAILABLE\b|(?i:\b(?:currently|service|temporarily)\s+unavailable\b)"
)

_YA29_RE = re.compile(r"ya29\.[A-Za-z0-9._-]+")
_GOOGLE_REFRESH_RE = re.compile(r"1//[A-Za-z0-9_-]+")
_HF_TOKEN_RE = re.compile(r"hf_[A-Za-z0-9]{8,}")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_BOT_URL_RE = re.compile(r"bot[0-9]+:[A-Za-z0-9_-]+")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")
_URL_USERINFO_RE = re.compile(r"(https?://)([^/@\s:]+:[^/@\s]*)@")
_SECRET_KV_RE = (
    re.compile(
    r"(?i)(?<![A-Za-z0-9])(token|secret|key|cookie|bearer|password|authorization)([=:\"'\s]+)[^\s,\"'}<>&]+"
    )
)


def sanitize_error_text(text: object) -> str:
    """Mask credential-shaped secrets before error text reaches stderr or logs."""
    s = str(text or "")
    if not s:
        return s
    s = _YA29_RE.sub("ya29.***", s)
    s = _GOOGLE_REFRESH_RE.sub("1//***", s)
    s = _HF_TOKEN_RE.sub("hf_***", s)
    s = _JWT_RE.sub("eyJ***", s)
    s = _BOT_URL_RE.sub("bot***", s)
    s = _BEARER_RE.sub("Bearer ***", s)
    s = _URL_USERINFO_RE.sub(r"\1***:***@", s)
    s = _SECRET_KV_RE.sub(r"\1\2***", s)
    return s


def _extract_error_lead(text: str) -> str:
    stripped = str(text or "").strip()
    if not stripped.startswith("{"):
        return stripped
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return stripped
    if isinstance(parsed, dict) and isinstance(parsed.get("message"), str):
        return parsed["message"].strip()
    return stripped


def is_rate_limit_error_text(text: str, tool_name: str = "") -> bool:
    raw = str(text or "").strip()
    if not raw:
        return False
    lead = _extract_error_lead(raw)
    if _PERMANENT_NON_RATE_PREFIX_RE.match(raw) or _PERMANENT_NON_RATE_PREFIX_RE.match(lead):
        return False
    if _NON_RATE_QUOTA_RE.search(raw) or _NON_RATE_QUOTA_RE.search(lead):
        return False
    has_freq = bool(_EXPLICIT_RATE_FREQ_RE.search(raw) or _EXPLICIT_RATE_FREQ_RE.search(lead))
    if str(tool_name or "").strip() == "create_runtime":
        return has_freq
    return has_freq or bool(_HTTP_429_HEAD_RE.match(raw) or _HTTP_429_HEAD_RE.match(lead))


def _matches_head_or_lead(pattern: re.Pattern[str], raw: str, lead: str) -> bool:
    return bool(pattern.match(raw) or pattern.match(lead))


def is_reattachable_error_text(text: str, tool_name: str = "") -> bool:
    raw = str(text or "").strip()
    if not raw:
        return False
    lead = _extract_error_lead(raw)
    if _matches_head_or_lead(_PERMANENT_NON_RATE_PREFIX_RE, raw, lead):
        return False
    if is_rate_limit_error_text(raw, tool_name=tool_name):
        return True
    if _matches_head_or_lead(_HTTP_429_HEAD_RE, raw, lead) or _matches_head_or_lead(_RESOURCE_EXHAUSTED_PREFIX_RE, raw, lead):
        return False
    if _TRANSIENT_HTTP_RE.match(raw) or "no json-rpc result in sse response stream" in raw.lower():
        return True
    return bool(_DEADLINE_RE.search(raw) or _TRANSIENT_UNAVAILABLE_RE.search(raw) or _TRANSIENT_UNAVAILABLE_RE.search(lead))


def _parse_retry_after_seconds(raw_hdr: object) -> float | None:
    val = str(raw_hdr or "").strip()
    if not val:
        return None
    try:
        return max(0.0, float(val))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(val)
    except (TypeError, ValueError):
        return None
    return max(0.0, dt.timestamp() - time.time())


def _quota_backoff_bounds() -> tuple[float, float, float]:
    init_s = max(0.0, float(os.environ.get("KESTREL_MCP_429_INITIAL_DELAY_SEC", "30.0") or 30.0))
    max_s = max(init_s, float(os.environ.get("KESTREL_MCP_429_MAX_DELAY_SEC", "90.0") or 90.0))
    budget_s = max(0.0, float(os.environ.get("KESTREL_QUOTA_RETRY_BUDGET_SEC", "1800.0") or 1800.0))
    return init_s, max_s, budget_s


def _shared_backoff_path(explicit: str | None = None) -> str | None:
    """Account-level shared 429 backoff file (JSON {"until": epoch, "hits": int})."""
    p = str(explicit or os.environ.get("KESTREL_QUOTA_BACKOFF_FILE", "") or "").strip()
    return p or None


def _open_backoff_lock(path: str) -> int:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return fd


def _read_shared_backoff(path: str) -> tuple[float, int]:
    try:
        fd = _open_backoff_lock(path)
    except OSError:
        return 0.0, 0
    try:
        raw = os.read(fd, 8192).decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip() else {}
        if not isinstance(data, dict):
            data = {}
        until = float(data.get("until") or 0.0)
        hits = int(data.get("hits") or 0)
        now = time.time()
        _init_s, max_s, budget_s = _quota_backoff_bounds()
        if until > now + max(max_s, budget_s):
            # Wall-clock skew or absurd stale value: never lock accounts out
            # forever -- treat as expired and reset under the held lock.
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, 0)
            os.write(fd, json.dumps({"until": 0, "hits": 0}).encode("utf-8"))
            return 0.0, 0
        return until, hits
    except (OSError, ValueError):
        return 0.0, 0
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _record_shared_backoff(path: str, wait_s: float) -> None:
    new_until = time.time() + max(0.0, wait_s)
    try:
        fd = _open_backoff_lock(path)
    except OSError:
        return
    try:
        raw = os.read(fd, 8192).decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip() else {}
        if not isinstance(data, dict):
            data = {}
        old_until = float(data.get("until") or 0.0)
        hits = int(data.get("hits") or 0) + 1
        payload = {"until": max(old_until, new_until), "hits": hits}
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, 0)
        os.write(fd, json.dumps(payload).encode("utf-8"))
    except (OSError, ValueError):
        pass
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _clear_shared_backoff(path: str) -> None:
    # Never unlink unconditionally: a concurrent process may have just written
    # a fresh (future) backoff window. Clear only when the window is expired,
    # all under the shared lock.
    try:
        fd = _open_backoff_lock(path)
    except OSError:
        return
    try:
        raw = os.read(fd, 8192).decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip() else {}
        if not isinstance(data, dict):
            data = {}
        until = float(data.get("until") or 0.0)
        if until <= time.time():
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, 0)
            os.write(fd, json.dumps({"until": 0, "hits": 0}).encode("utf-8"))
    except (OSError, ValueError):
        pass
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


class ToolError(RuntimeError):
    """A tool call that came back with isError, or a JSON-RPC error."""

    def __init__(self, text: str, retry_after: float | None = None, tool_name: str = ""):
        super().__init__(text)
        self.tool_name = tool_name
        self.reattach = is_reattachable_error_text(text, tool_name=tool_name)
        self.rate_limited = is_rate_limit_error_text(text, tool_name=tool_name)
        self.retry_after = retry_after


def _decode_utf8_response_body(resp: requests.Response) -> str:
    raw_bytes = getattr(resp, "content", None)
    if isinstance(raw_bytes, (bytes, bytearray)):
        return bytes(raw_bytes).decode("utf-8", errors="replace")
    return str(getattr(resp, "text", "") or "")


def _try_parse_terminal_sse_event(data_lines: list[str], req_id: int) -> dict | None:
    if not data_lines:
        return None
    payload = "\n".join(data_lines).strip()
    data_lines.clear()
    if not payload:
        return None
    try:
        event = json.loads(payload)
    except ValueError:
        return None
    if not isinstance(event, dict):
        return None
    if ("result" in event or "error" in event) and event.get("id") in (None, req_id):
        return event
    return None


def _iter_raw_sse_lines(resp: requests.Response):
    iter_fn = getattr(resp, "iter_lines", None)
    if callable(iter_fn):
        try:
            stream = iter_fn(decode_unicode=False, delimiter=b"\n")
        except TypeError:
            stream = iter_fn(decode_unicode=False)
        yield from stream
        return
    for ln in _decode_utf8_response_body(resp).split("\n"):
        yield ln.encode("utf-8")


def _read_sse_terminal_message(resp: requests.Response, req_id: int) -> dict:
    data_lines: list[str] = []
    for raw_line in _iter_raw_sse_lines(resp):
        line = (
            bytes(raw_line).decode("utf-8", errors="replace")
            if isinstance(raw_line, (bytes, bytearray))
            else str(raw_line)
        ).rstrip("\r")
        if line == "":
            matched = _try_parse_terminal_sse_event(data_lines, req_id)
            if matched is not None:
                return matched
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            val = line[5:]
            data_lines.append(val[1:] if val.startswith(" ") else val)
    matched = _try_parse_terminal_sse_event(data_lines, req_id)
    if matched is not None:
        return matched
    raise ToolError("no JSON-RPC result in SSE response stream")


def _parse_plain_json_rpc(resp: requests.Response) -> dict:
    try:
        msg = resp.json()
    except ValueError as exc:
        preview = sanitize_error_text(_decode_utf8_response_body(resp)[:500])
        raise ToolError(f"invalid JSON-RPC response ({exc}): {preview}") from exc
    if not isinstance(msg, dict) or ("result" not in msg and "error" not in msg):
        preview = sanitize_error_text(_decode_utf8_response_body(resp)[:500])
        raise ToolError(f"no JSON-RPC result in response: {preview}")
    return msg


class ColabMCP:
    def __init__(
        self,
        timeout: float = 700.0,
        token_file: str | None = None,
        quota_project: str | None = None,
        retry_base_delay: float = 0.25,
        backoff_file: str | None = None,
    ):
        from colab_token import headers

        self.token_file = token_file
        self.quota_project = quota_project
        self.backoff_file = _shared_backoff_path(backoff_file)
        self._retry_base_delay = float(retry_base_delay)
        self.session = requests.Session()
        self.session.headers.update(
            {
                **headers(token_path=self.token_file, project_override=self.quota_project),
                "content-type": "application/json",
                "accept": "application/json, text/event-stream",
            }
        )
        self.timeout = timeout
        self._ids = itertools.count(1)

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> "ColabMCP":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _refresh_auth_headers(self) -> None:
        from colab_token import headers

        self.session.headers.update(
            headers(token_path=self.token_file, project_override=self.quota_project, force_refresh=True)
        )

    def _decode_rpc_response(self, resp: requests.Response, req_id: int, tool_name: str = "") -> dict:
        retry_after = _parse_retry_after_seconds(resp.headers.get("Retry-After"))
        if resp.status_code >= 400:
            err_body = sanitize_error_text(_decode_utf8_response_body(resp)[:1000])
            raise ToolError(f"HTTP {resp.status_code}: {err_body}", retry_after=retry_after, tool_name=tool_name)
        ctype = str(resp.headers.get("content-type", "") or "").lower()
        if ctype.startswith("text/event-stream"):
            msg = _read_sse_terminal_message(resp, req_id)
        else:
            msg = _parse_plain_json_rpc(resp)
        if "error" in msg:
            raise ToolError(sanitize_error_text(json.dumps(msg["error"], ensure_ascii=False)), retry_after=retry_after, tool_name=tool_name)
        return msg["result"]

    def _rpc_once(self, method: str, params: dict | None = None, tool_name: str = "") -> dict:
        req_id = next(self._ids)
        body: dict[str, object] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            body["params"] = params
        for auth_attempt in range(2):
            with self.session.post(ENDPOINT, json=body, timeout=self.timeout, stream=True) as resp:
                if resp.status_code == 401 and auth_attempt == 0:
                    self._refresh_auth_headers()
                    continue
                return self._decode_rpc_response(resp, req_id, tool_name=tool_name)
        raise ToolError("HTTP 401: authentication retry exhausted", tool_name=tool_name)

    def _run_with_quota_backoff(self, label: str, fn, quota_deadline: float | None = None):
        init_s, max_s, budget_s = _quota_backoff_bounds()
        deadline = (time.monotonic() + budget_s) if quota_deadline is None else quota_deadline
        backoff_path = self.backoff_file
        fast_fail = os.environ.get("KESTREL_QUOTA_FAST_FAIL", "").strip() == "1"
        hits = 0
        while True:
            if backoff_path:
                shared_until, _shared_hits = _read_shared_backoff(backoff_path)
                if time.time() < shared_until:
                    remaining = shared_until - time.time()
                    rem_budget = deadline - time.monotonic()
                    if fast_fail or remaining > rem_budget:
                        raise ToolError(
                            f"HTTP 429: shared account quota backoff active for {remaining:.0f}s",
                            retry_after=remaining,
                            tool_name=label,
                        )
                    time.sleep(remaining)
            try:
                result = fn()
            except ToolError as exc:
                rem = deadline - time.monotonic()
                is_rl = exc.rate_limited and is_rate_limit_error_text(str(exc), tool_name=label)
                if not is_rl or budget_s <= 0.0 or rem <= 0.0:
                    raise
                raw_wait = exc.retry_after if exc.retry_after is not None else min(max_s, init_s * (1.5**hits))
                sleep_s = min(rem, max(0.0, raw_wait))
                hits += 1
                if backoff_path:
                    _record_shared_backoff(backoff_path, sleep_s)
                print(
                    f"  {label}: rate-limited ({sanitize_error_text(str(exc))[:80]}) -- backoff {sleep_s:.2f}s (#{hits})",
                    file=sys.stderr,
                    flush=True,
                )
                if sleep_s > 0.0:
                    time.sleep(sleep_s)
                continue
            if backoff_path:
                _clear_shared_backoff(backoff_path)
            return result

    def _rpc(self, method: str, params: dict | None = None) -> dict:
        return self._run_with_quota_backoff(method, lambda: self._rpc_once(method, params))

    def tools(self) -> list[dict]:
        return self._rpc("tools/list")["tools"]

    def _call_once(self, name: str, call_args: dict) -> dict:
        result = self._rpc_once("tools/call", {"name": name, "arguments": call_args}, tool_name=name)
        text = "".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
        if result.get("isError"):
            raise ToolError(
                sanitize_error_text(text or json.dumps(result, ensure_ascii=False)),
                tool_name=name,
            )
        if "structuredContent" in result:
            return result["structuredContent"]
        try:
            return json.loads(text) if text else {}
        except json.JSONDecodeError:
            return {"text": text}

    def call(self, name: str, arguments: dict | None = None, *, quota_deadline: float | None = None) -> dict:
        call_args = self._prepare_idempotent_args(name, arguments)
        return self._run_with_quota_backoff(
            name,
            lambda: self._call_once(name, call_args),
            quota_deadline=quota_deadline,
        )

    def _prepare_idempotent_args(self, name: str, arguments: dict | None) -> dict:
        call_args = dict(arguments or {})
        if name == "execute_code":
            call_args.setdefault("executionId", str(uuid.uuid4()))
        elif name == "create_runtime":
            call_args.setdefault("requestId", str(uuid.uuid4()))
        return call_args

    def _sleep_before_retry(self, attempt: int) -> None:
        delay = min(3.0, max(0.0, self._retry_base_delay) * attempt)
        if delay > 0:
            time.sleep(delay)

    def call_reattaching(self, name: str, arguments: dict, attempts: int = 20) -> dict:
        """Repeat an identical call while the endpoint says the work is still in progress."""
        call_args = self._prepare_idempotent_args(name, arguments)
        _, _, budget_s = _quota_backoff_bounds()
        shared_deadline = time.monotonic() + budget_s
        for attempt in range(1, attempts + 1):
            try:
                return self.call(name, call_args, quota_deadline=shared_deadline)
            except ToolError as exc:
                exhausted = exc.rate_limited and time.monotonic() >= shared_deadline
                shared_paused = "shared account quota backoff active" in str(exc)
                if exhausted or shared_paused or not exc.reattach or attempt == attempts:
                    raise
                print(f"  {name}: {sanitize_error_text(str(exc))[:80]} -- reattaching ({attempt})", file=sys.stderr, flush=True)
                self._sleep_before_retry(attempt)
            except (
                requests.exceptions.ReadTimeout,
                requests.exceptions.ConnectionError,
                requests.exceptions.ChunkedEncodingError,
            ) as exc:
                if attempt == attempts:
                    raise
                print(f"  {name}: {type(exc).__name__} -- reattaching ({attempt})", file=sys.stderr, flush=True)
                self._sleep_before_retry(attempt)
        raise AssertionError("unreachable")


def main() -> int:
    if any(a in ("-h", "--help") for a in sys.argv[1:]):
        print(__doc__.strip())
        return 0
    if len(sys.argv) < 2 or sys.argv[1] not in ("tools", "call"):
        print(__doc__, file=sys.stderr)
        return 2
    from colab_token import ColabTokenError

    try:
        with ColabMCP() as mcp:
            if sys.argv[1] == "tools":
                for t in mcp.tools():
                    first_ln = ((t.get("description") or "").splitlines()[:1] or [""])[0]
                    print(f"{t['name']:20s} {first_ln}")
                return 0
            args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
            print(json.dumps(mcp.call(sys.argv[2], args), indent=2, ensure_ascii=False))
            return 0
    except (ColabTokenError, ToolError) as exc:
        print(f"ERROR: {sanitize_error_text(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
