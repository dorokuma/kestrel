#!/usr/bin/env python3
"""In-memory Google OAuth access-token loader carrying the `colaboratory` scope.

The token comes from the Colab CLI login (`~/.config/colab-cli/token.json` or an
account-isolated `accounts/<id>/.config/colab-cli/token.json`). Plain
`gcloud auth application-default login` grants `cloud-platform` only, which the
Colab MCP endpoint rejects with `ACCESS_TOKEN_SCOPE_INSUFFICIENT`. Sign in with:

    ./bin/kestrel-login <account_id>

The endpoint also requires a quota project with `colaboratory.googleapis.com`
enabled, sent as `x-goog-user-project`:

    gcloud services enable colaboratory.googleapis.com --project <your-project>

Adapted from https://github.com/xbill9/colab/blob/main/tools/colab_token.py with
all stdout token-printing modes removed. This module is imported in memory by
`colab_mcp.py`; refreshed tokens are held in memory only and never written back
or printed to stdout/logs.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys

SCOPE = "https://www.googleapis.com/auth/colaboratory"


def quota_project(project_override: str | None = None) -> str:
    """project_override when given, else COLAB_QUOTA_PROJECT, else active gcloud project, else empty."""
    if project_override is not None and str(project_override).strip():
        return str(project_override).strip()
    if os.environ.get("COLAB_QUOTA_PROJECT"):
        return os.environ["COLAB_QUOTA_PROJECT"]
    try:
        out = subprocess.run(
            ["gcloud", "config", "get-value", "project"],
            capture_output=True,
            text=True,
            timeout=20,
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
    return pathlib.Path(raw).expanduser()


def access_token(token_path: str | None = None) -> str:
    import google.auth.transport.requests
    from google.auth.exceptions import RefreshError
    from google.oauth2.credentials import Credentials

    tf = token_file(token_path)
    if not tf.is_file():
        sys.exit(f"no Colab CLI login at {tf}; run: colab --auth oauth2 sessions")
    creds = Credentials.from_authorized_user_file(str(tf))
    if SCOPE not in (creds.scopes or []):
        sys.exit(f"{tf} lacks the {SCOPE} scope; run: colab --auth oauth2 sessions")
    try:
        creds.refresh(google.auth.transport.requests.Request())
    except RefreshError as e:
        sys.exit(f"Colab CLI login expired ({e}); run: colab --auth oauth2 sessions")
    return creds.token


def headers(token_path: str | None = None, project_override: str | None = None) -> dict:
    """Authorization plus the quota project header the Colab MCP endpoint requires."""
    h = {"Authorization": f"Bearer {access_token(token_path)}"}
    if project := quota_project(project_override):
        h["x-goog-user-project"] = project
    return h


def main() -> int:
    if any(a in ("-h", "--help") for a in sys.argv[1:]):
        print(__doc__.strip())
        return 0
    sys.exit("refusing to print credentials; use colab_mcp.py, which imports headers() instead")


if __name__ == "__main__":
    raise SystemExit(main())
