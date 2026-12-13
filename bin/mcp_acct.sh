#!/bin/bash
# Colab MCP call as a configured account. Usage:
#   mcp_acct.sh <account> <tool> [json-args]
# Resolves account credentials dynamically from profiles.json["accounts"].
set -e

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "Usage: mcp_acct.sh <account_id> <mcp_tool_name> [json_args]"
  exit 0
fi

ACCT="${1:-}"
TOOL="${2:-}"
ARGS="${3:-}"

if [ -z "$ACCT" ] || [ -z "$TOOL" ]; then
  echo "Usage: mcp_acct.sh <account_id> <mcp_tool_name> [json_args]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_KA="$(cd "$SCRIPT_DIR/.." && pwd)"
RAW_KA="${KESTREL_HOME:-${KA_DIR:-$DEFAULT_KA}}"

if command -v python3 >/dev/null 2>&1; then
  BOOTSTRAP_PY="$(command -v python3)"
else
  BOOTSTRAP_PY="python3"
fi

KA="$("$BOOTSTRAP_PY" -c 'import os, sys; print(os.path.abspath(os.path.expanduser(sys.argv[1])))' "$RAW_KA")"
if [ -n "${KA_PROFILES_FILE:-}" ]; then
  PROFILES_JSON="$("$BOOTSTRAP_PY" -c 'import os, sys; print(os.path.abspath(os.path.expanduser(sys.argv[1])))' "$KA_PROFILES_FILE")"
else
  PROFILES_JSON="$KA/profiles.json"
fi

if [ -x "$KA/.venv/bin/python" ]; then
  PY_BIN="$KA/.venv/bin/python"
elif [ -x "$KA/venv/bin/python" ]; then
  PY_BIN="$KA/venv/bin/python"
elif [ -x "$DEFAULT_KA/.venv/bin/python" ]; then
  PY_BIN="$DEFAULT_KA/.venv/bin/python"
else
  PY_BIN="$BOOTSTRAP_PY"
fi

if [[ "$ACCT" == *..* ]] || [[ ! "$ACCT" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ ]]; then
  echo "unknown account: $ACCT" >&2
  exit 2
fi

RESOLVED_CREDS=$("$PY_BIN" - "$ACCT" "$KA" "$PROFILES_JSON" <<'PY'
import json, os, re, sys

acct, ka_dir, profiles_path = sys.argv[1], sys.argv[2], sys.argv[3]
if ".." in acct or not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$", acct):
    sys.exit(2)

entry = {}
if profiles_path and os.path.isfile(profiles_path):
    try:
        with open(profiles_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        accts = raw.get("accounts") if isinstance(raw, dict) else None
        if isinstance(accts, dict) and isinstance(accts.get(acct), dict):
            entry.update({k: str(v) for k, v in accts[acct].items() if v is not None})
    except Exception:
        pass
if not entry:
    sys.exit(2)

raw_tf = os.path.expanduser(str(entry.get("token_file") or "").strip())
if not raw_tf:
    token_file = os.path.abspath(os.path.join(ka_dir, "accounts", acct, ".config", "colab-cli", "token.json"))
elif not os.path.isabs(raw_tf):
    token_file = os.path.abspath(os.path.join(ka_dir, raw_tf))
else:
    token_file = os.path.abspath(raw_tf)

quota_project = str(entry.get("quota_project") or "").strip()
if not token_file or not quota_project or "\n" in token_file or "\n" in quota_project:
    sys.exit(2)
print(token_file)
print(quota_project)
PY
) || {
  echo "unknown account: $ACCT" >&2
  exit 2
}

mapfile -t _CRED_ARR <<< "$RESOLVED_CREDS"
if [ "${#_CRED_ARR[@]}" -lt 2 ] || [ -z "${_CRED_ARR[0]}" ] || [ -z "${_CRED_ARR[1]}" ]; then
  echo "unknown account: $ACCT" >&2
  exit 2
fi
export COLAB_CLI_TOKEN="${_CRED_ARR[0]}"
export COLAB_QUOTA_PROJECT="${_CRED_ARR[1]}"

# Account-level shared 429 backoff state (colab_mcp.py honors this file under
# flock). Only auto-exported when KA_DIR state is writable and the caller has
# not explicitly set KESTREL_QUOTA_BACKOFF_FILE.
if [ -z "${KESTREL_QUOTA_BACKOFF_FILE:-}" ]; then
  _QBF_DIR="$KA/state/quota-backoff"
  if mkdir -p "$_QBF_DIR" 2>/dev/null && [ -w "$_QBF_DIR" ]; then
    chmod 700 "$_QBF_DIR" 2>/dev/null || true
    export KESTREL_QUOTA_BACKOFF_FILE="$_QBF_DIR/${ACCT}.json"
  fi
fi

MCP_SCRIPT="$SCRIPT_DIR/colab_mcp.py"
if [ -f "$KA/bin/colab_mcp.py" ]; then
  MCP_SCRIPT="$KA/bin/colab_mcp.py"
fi

if [ -n "$ARGS" ]; then
  exec "$PY_BIN" "$MCP_SCRIPT" call "$TOOL" "$ARGS"
else
  exec "$PY_BIN" "$MCP_SCRIPT" call "$TOOL"
fi
