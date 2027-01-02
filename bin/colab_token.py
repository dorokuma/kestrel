#!/usr/bin/env python3
"""Google OAuth access-token loader and atomic refresher carrying the `colaboratory` scope.

The token comes from the Colab CLI login (`~/.config/colab-cli/token.json` or an
account-isolated `accounts/<id>/.config/colab-cli/token.json`). Plain
`gcloud auth application-default login` grants `cloud-platform` only, which the
Colab MCP endpoint rejects with `ACCESS_TOKEN_SCOPE_INSUFFICIENT`. Sign in with:

    ./bin/kestrel-login <account_id>

The endpoint also requires a quota project with `colaboratory.googleapis.com`
enabled, sent as `x-goog-user-project`:

    gcloud services enable colaboratory.googleapis.com --project <your-project>

Tokens are never printed to stdout or logs; refreshed OAuth credentials (including
rotated refresh tokens and expiry timestamps) are persisted atomically (`0600`)
under an exclusive per-token `flock`.
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Iterator

_BIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)
import kestrel_common  # noqa: E402

SCOPE = "https://www.googleapis.com/auth/colaboratory"
MIN_FRESH_SECONDS = 300.0
_CRED_FIELDS = ("token", "refresh_token", "token_uri", "client_id", "client_secret", "scopes", "expiry")
_OBJ_ADDR_RE = re.compile(r"(?i)(?:\s+object)?\s+at\s+0x[0-9a-f]+\b")
_HEX_ADDR_RE = re.compile(r"(?i)\b0x[0-9a-f]+\b")


def _sanitize_transport_error(exc: object) -> str:
    cleaned = kestrel_common.redact_secrets_text(str(exc))
    cleaned = _OBJ_ADDR_RE.sub("", cleaned)
    return _HEX_ADDR_RE.sub("<addr>", cleaned)


def _configure_requests_session(sess: object, eff_proxy: str) -> None:
    sess.trust_env = False  # type: ignore[attr-defined]
    ca_bundle = os.environ.get("REQUESTS_CA_BUNDLE", "").strip() or os.environ.get("CURL_CA_BUNDLE", "").strip()
    if ca_bundle:
        sess.verify = ca_bundle  # type: ignore[attr-defined]
    sess.proxies = {"http": eff_proxy, "https": eff_proxy} if eff_proxy else {}  # type: ignore[attr-defined]


class ColabTokenError(RuntimeError):
    """Raised when Colab OAuth credentials are missing, malformed, unscoped, or unrefreshable."""


def quota_project(project_override: str | None = None) -> str:
    """project_override when given, else COLAB_QUOTA_PROJECT, else active gcloud project, else empty."""
    if project_override is not None and str(project_override).strip():
        return str(project_override).strip()
    if os.environ.get("COLAB_QUOTA_PROJECT"):
        return os.environ["COLAB_QUOTA_PROJECT"].strip()
    try:
        out = subprocess.run(
            ["gcloud", "config", "get-value", "project"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        return out.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def token_file(token_path: str | None = None) -> pathlib.Path:
    raw = (
        str(token_path).strip()
        if (token_path is not None and str(token_path).strip())
        else (
            os.environ.get("COLAB_CLI_TOKEN")
            or os.environ.get("COLAB_TOKEN_FILE")
            or "~/.config/colab-cli/token.json"
        )
    )
    return pathlib.Path(os.path.abspath(os.path.expanduser(raw)))


@contextlib.contextmanager
def _exclusive_token_lock(tf: pathlib.Path) -> Iterator[None]:
    lock_path = f"{os.path.abspath(str(tf))}.lock"
    parent = os.path.dirname(lock_path)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass
    with os.fdopen(fd, "a+", encoding="utf-8") as lock_fp:
        fcntl.flock(lock_fp.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_fp.fileno(), fcntl.LOCK_UN)


def _is_token_fresh(creds: object) -> bool:
    tok = getattr(creds, "token", None)
    if not isinstance(tok, str) or not tok.strip():
        return False
    if not bool(getattr(creds, "valid", True)):
        return False
    exp = getattr(creds, "expiry", None)
    if not isinstance(exp, datetime.datetime):
        return False
    exp_utc = exp if exp.tzinfo is not None else exp.replace(tzinfo=datetime.timezone.utc)
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    return (exp_utc - now_utc).total_seconds() >= MIN_FRESH_SECONDS


def _build_auth_request(req_cls: object, session: object) -> object:
    try:
        return req_cls(session=session)  # type: ignore[operator]
    except TypeError:
        return req_cls()  # type: ignore[operator]


def _format_expiry_iso(exp: object) -> str:
    if isinstance(exp, datetime.datetime):
        exp_utc = exp.astimezone(datetime.timezone.utc) if exp.tzinfo is not None else exp
        return exp_utc.replace(tzinfo=None).isoformat() + "Z"
    return str(exp).strip() if exp is not None else ""


def _read_existing_json_dict(tf: pathlib.Path) -> dict[str, object]:
    try:
        loaded = json.loads(tf.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return dict(loaded) if isinstance(loaded, dict) else {}


def _extract_serialized_creds(creds: object) -> dict[str, object]:
    to_json_fn = getattr(creds, "to_json", None)
    if not callable(to_json_fn):
        return {}
    try:
        parsed = json.loads(to_json_fn())
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _merge_credential_payload(tf: pathlib.Path, creds: object) -> str | None:
    merged = _read_existing_json_dict(tf)
    serialized = _extract_serialized_creds(creds)
    if not serialized and not merged:
        return None
    for key in _CRED_FIELDS:
        if key == "expiry":
            continue
        val = serialized.get(key) or getattr(creds, key, None)
        if val not in (None, ""):
            merged[key] = val
    tok_val = getattr(creds, "token", None)
    if tok_val:
        merged["token"] = str(tok_val)
    exp_iso = _format_expiry_iso(getattr(creds, "expiry", None)) or str(serialized.get("expiry") or "")
    if exp_iso:
        merged["expiry"] = exp_iso
    return json.dumps(merged, ensure_ascii=False, indent=2) + "\n"


def _atomic_write_0600_text(tf: pathlib.Path, payload_txt: str) -> None:
    parent = str(tf.parent)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{tf.name}.", suffix=".tmp", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            wf.write(payload_txt)
            wf.flush()
            os.fsync(wf.fileno())
        os.replace(tmp_path, str(tf))
        os.chmod(tf, 0o600)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _load_authorized_credentials(tf: pathlib.Path) -> object:
    from google.oauth2.credentials import Credentials

    try:
        creds = Credentials.from_authorized_user_file(str(tf))
    except Exception as exc:
        raise ColabTokenError(f"failed to load Colab CLI credentials at {tf}: {exc}") from exc
    if SCOPE not in (getattr(creds, "scopes", None) or []):
        raise ColabTokenError(f"{tf} lacks the {SCOPE} scope; run: colab --auth oauth2 sessions")
    return creds


def access_token(
    token_path: str | None = None,
    force_refresh: bool = False,
    proxy: str | None = None,
) -> str:
    tf = token_file(token_path)
    if not tf.is_file():
        raise ColabTokenError(f"no Colab CLI login at {tf}; run: colab --auth oauth2 sessions")
    try:
        eff_proxy = kestrel_common.resolve_effective_account_proxy(proxy, token_file=str(tf))
    except ValueError as exc:
        raise ColabTokenError(
            kestrel_common.redact_secrets_text(f"invalid account proxy configuration for {tf}: {exc}")
        ) from exc
    try:
        import google.auth.exceptions as _ga_exc
        import google.auth.transport.requests
        import requests
        from google.auth.exceptions import RefreshError
    except ImportError as exc:
        raise ColabTokenError(f"missing google-auth/requests dependency: {exc}") from exc

    transport_err_cls = getattr(_ga_exc, "TransportError", RefreshError)

    with _exclusive_token_lock(tf):
        if not tf.is_file():
            raise ColabTokenError(f"no Colab CLI login at {tf}; run: colab --auth oauth2 sessions")
        creds = _load_authorized_credentials(tf)
        if not force_refresh and _is_token_fresh(creds):
            return str(getattr(creds, "token"))
        try:
            with requests.Session() as sess:
                _configure_requests_session(sess, eff_proxy)
                req_obj = _build_auth_request(google.auth.transport.requests.Request, sess)
                creds.refresh(req_obj)  # type: ignore[attr-defined]
        except RefreshError as exc:
            raise ColabTokenError(
                f"Colab CLI login expired ({kestrel_common.redact_secrets_text(exc)}); run: colab --auth oauth2 sessions"
            ) from exc
        except (transport_err_cls, requests.exceptions.RequestException, ValueError) as exc:
            raise ColabTokenError(f"token refresh transport error: {_sanitize_transport_error(exc)}") from exc
        tok = str(getattr(creds, "token", "") or "").strip()
        if not tok:
            raise ColabTokenError(f"OAuth refresh returned empty access token for {tf}")
        merged_txt = _merge_credential_payload(tf, creds)
        if merged_txt is not None:
            _atomic_write_0600_text(tf, merged_txt)
        return tok


def headers(
    token_path: str | None = None,
    project_override: str | None = None,
    force_refresh: bool = False,
    proxy: str | None = None,
) -> dict[str, str]:
    """Authorization plus the quota project header the Colab MCP endpoint requires."""
    tok = (
        access_token(token_path, force_refresh=force_refresh)
        if proxy is None
        else access_token(token_path, force_refresh=force_refresh, proxy=proxy)
    )
    h = {"Authorization": f"Bearer {tok}"}
    if project := quota_project(project_override):
        h["x-goog-user-project"] = project
    return h


def main() -> int:
    if any(a in ("-h", "--help") for a in sys.argv[1:]):
        print(__doc__.strip())
        return 0
    print("refusing to print credentials; use colab_mcp.py, which imports headers() instead", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
