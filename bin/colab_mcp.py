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

_PERMANENT_CODE_PREFIX_RE = re.compile(
    r"^(?:FAILED_PRECONDITION|INVALID_ARGUMENT|PERMISSION_DENIED|NOT_FOUND|"
    r"ALREADY_EXISTS|UNAUTHENTICATED|RESOURCE_EXHAUSTED|UNIMPLEMENTED|ABORTED|OUT_OF_RANGE)\s*:"
)
_TRANSIENT_HTTP_RE = re.compile(r"^HTTP\s+(?:502|503|504)\b")
_DEADLINE_RE = re.compile(r"\bDEADLINE_EXCEEDED\b")
_TRANSIENT_UNAVAILABLE_RE = re.compile(r"(?<!GPU_)(?<!TPU_)\bUNAVAILABLE\b")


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


def is_reattachable_error_text(text: str) -> bool:
    raw = str(text or "").strip()
    if not raw:
        return False
    lead = _extract_error_lead(raw)
    if _PERMANENT_CODE_PREFIX_RE.match(raw) or _PERMANENT_CODE_PREFIX_RE.match(lead):
        return False
    if _TRANSIENT_HTTP_RE.match(raw):
        return True
    return bool(_DEADLINE_RE.search(raw) or _TRANSIENT_UNAVAILABLE_RE.search(raw))


class ToolError(RuntimeError):
    """A tool call that came back with isError, or a JSON-RPC error."""

    def __init__(self, text: str):
        super().__init__(text)
        self.reattach = is_reattachable_error_text(text)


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
        preview = _decode_utf8_response_body(resp)[:500]
        raise ToolError(f"invalid JSON-RPC response ({exc}): {preview}") from exc
    if not isinstance(msg, dict) or ("result" not in msg and "error" not in msg):
        preview = _decode_utf8_response_body(resp)[:500]
        raise ToolError(f"no JSON-RPC result in response: {preview}")
    return msg


class ColabMCP:
    def __init__(
        self,
        timeout: float = 700.0,
        token_file: str | None = None,
        quota_project: str | None = None,
        retry_base_delay: float = 0.25,
    ):
        from colab_token import headers

        self.token_file = token_file
        self.quota_project = quota_project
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

    def _decode_rpc_response(self, resp: requests.Response, req_id: int) -> dict:
        if resp.status_code >= 400:
            err_body = _decode_utf8_response_body(resp)[:1000]
            raise ToolError(f"HTTP {resp.status_code}: {err_body}")
        ctype = str(resp.headers.get("content-type", "") or "").lower()
        if ctype.startswith("text/event-stream"):
            msg = _read_sse_terminal_message(resp, req_id)
        else:
            msg = _parse_plain_json_rpc(resp)
        if "error" in msg:
            raise ToolError(json.dumps(msg["error"], ensure_ascii=False))
        return msg["result"]

    def _rpc(self, method: str, params: dict | None = None) -> dict:
        req_id = next(self._ids)
        body: dict[str, object] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            body["params"] = params
        for auth_attempt in range(2):
            with self.session.post(ENDPOINT, json=body, timeout=self.timeout, stream=True) as resp:
                if resp.status_code == 401 and auth_attempt == 0:
                    self._refresh_auth_headers()
                    continue
                return self._decode_rpc_response(resp, req_id)
        raise ToolError("HTTP 401: authentication retry exhausted")

    def tools(self) -> list[dict]:
        return self._rpc("tools/list")["tools"]

    def call(self, name: str, arguments: dict | None = None) -> dict:
        result = self._rpc("tools/call", {"name": name, "arguments": dict(arguments or {})})
        text = "".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
        if result.get("isError"):
            raise ToolError(text or json.dumps(result, ensure_ascii=False))
        if "structuredContent" in result:
            return result["structuredContent"]
        try:
            return json.loads(text) if text else {}
        except json.JSONDecodeError:
            return {"text": text}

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
        for attempt in range(1, attempts + 1):
            try:
                return self.call(name, call_args)
            except ToolError as exc:
                if not exc.reattach or attempt == attempts:
                    raise
                print(f"  {name}: {str(exc)[:80]} -- reattaching ({attempt})", file=sys.stderr, flush=True)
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
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
