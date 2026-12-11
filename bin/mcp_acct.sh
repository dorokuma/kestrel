#!/bin/bash
# Colab MCP call as a configured account. Usage:
#   mcp_acct.sh <account> <tool> [json-args]
# Resolves account credentials dynamically from profiles.json["accounts"].
# Never prints tokens; colab_mcp.py holds refreshed tokens in memory only.
set -e

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "Usage: mcp_acct.sh <account_id> <mcp_tool_name> [json_args]"
  exit 0
fi

ACCT=${1:-}; TOOL=${2:-}; ARGS=${3:-}
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_KA="$(cd "$SCRIPT_DIR/.." && pwd)"
KA="${KESTREL_HOME:-${KA_DIR:-$DEFAULT_KA}}"
PROFILES_JSON="${KA_PROFILES_FILE:-$KA/profiles.json}"

if [ -x "$KA/.venv/bin/python" ]; then
  PY_BIN="$KA/.venv/bin/python"
elif [ -x "$KA/venv/bin/python" ]; then
  PY_BIN="$KA/venv/bin/python"
else
  PY_BIN="$(command -v python3 || echo python3)"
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

token_file = os.path.expanduser(
    str(entry.get("token_file") or f"{ka_dir}/accounts/{acct}/.config/colab-cli/token.json").strip()
)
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

cd "$SCRIPT_DIR"
if [ -n "$ARGS" ]; then
  exec "$PY_BIN" colab_mcp.py call "$TOOL" "$ARGS"
else
  exec "$PY_BIN" colab_mcp.py call "$TOOL"
fi
