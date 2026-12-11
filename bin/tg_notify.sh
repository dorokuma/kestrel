#!/bin/bash
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_KA="$(cd "$SCRIPT_DIR/.." && pwd)"
KA="${KESTREL_HOME:-${KA_DIR:-$DEFAULT_KA}}"
ENV_FILE="${TG_ENV_FILE:-$KA/.env}"
if [ -f "$ENV_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE" >/dev/null 2>&1 || true
  set +a
fi

if [ -z "${TG_BOT_TOKEN:-}" ] || [ -z "${TG_CHAT_ID:-}" ]; then
  exit 0
fi

if [ $# -gt 0 ]; then
  msg="$*"
elif [ ! -t 0 ]; then
  msg=$(cat)
else
  msg=""
fi

if [ -z "${msg//[[:space:]]/}" ]; then
  exit 0
fi

# Redact accidental token strings in outgoing notification body
msg="${msg//"$TG_BOT_TOKEN"/***}"
msg=$(printf '%s' "$msg" | sed -E 's/bot[0-9]+:[A-Za-z0-9_-]+/bot***/g; s/ya29\.[A-Za-z0-9._-]+/ya29.***/g; s/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/eyJ***/g')

if [ "${#msg}" -gt 3900 ]; then
  msg="${msg:0:3900}..."
fi

curl -sS --max-time 10 -X POST \
  "https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage" \
  -d "chat_id=${TG_CHAT_ID}" \
  --data-urlencode "text=${msg}" \
  >/dev/null 2>/dev/null || true

exit 0
