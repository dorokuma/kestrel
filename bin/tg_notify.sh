#!/bin/bash
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_KA="$(cd "$SCRIPT_DIR/.." && pwd)"
KA="${KESTREL_HOME:-${KA_DIR:-$DEFAULT_KA}}"
ENV_FILE="${TG_ENV_FILE:-$KA/.env}"

load_tg_env_file() {
  local env_f="$1" raw line k v
  [ -f "$env_f" ] || return 0
  while IFS= read -r raw || [ -n "$raw" ]; do
    line="${raw#"${raw%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    if [ -z "$line" ] || [[ "$line" == \#* ]] || [[ "$line" != *=* ]]; then
      continue
    fi
    if [[ "$line" == export[[:space:]]* ]]; then
      line="${line#export}"
      line="${line#"${line%%[![:space:]]*}"}"
    fi
    k="${line%%=*}"
    v="${line#*=}"
    k="${k%"${k##*[![:space:]]}"}"
    v="${v#"${v%%[![:space:]]*}"}"
    if [ "$k" != "TG_BOT_TOKEN" ] && [ "$k" != "TG_CHAT_ID" ]; then
      continue
    fi
    if [[ "$v" =~ ^\"(.*)\"$ ]]; then
      v="${BASH_REMATCH[1]}"
    elif [[ "$v" =~ ^\'(.*)\'$ ]]; then
      v="${BASH_REMATCH[1]}"
    fi
    if [ "$k" = "TG_BOT_TOKEN" ] && [ -z "${TG_BOT_TOKEN:-}" ]; then
      TG_BOT_TOKEN="$v"
    elif [ "$k" = "TG_CHAT_ID" ] && [ -z "${TG_CHAT_ID:-}" ]; then
      TG_CHAT_ID="$v"
    fi
  done < "$env_f"
}

load_tg_env_file "$ENV_FILE"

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

# Redact accidental token/credential strings in outgoing notification body
msg="${msg//"$TG_BOT_TOKEN"/***}"
msg=$(printf '%s' "$msg" | sed -E \
  -e 's/bot[0-9]+:[A-Za-z0-9_-]+/bot***/g' \
  -e 's/[0-9]{6,}:[A-Za-z0-9_-]{25,}/***:***/g' \
  -e 's/hf_[A-Za-z0-9]{8,}/hf_***/g' \
  -e 's|1//[A-Za-z0-9_-]+|1//***|g' \
  -e 's/ya29\.[A-Za-z0-9._-]+/ya29.***/g' \
  -e 's/eyJ[A-Za-z0-9_-]{8,}(\.[A-Za-z0-9._-]+)+/eyJ***/g' \
  -e 's/[Bb]earer[[:space:]]+[A-Za-z0-9._~+/=-]+/Bearer ***/g')

if [ "${#msg}" -gt 3900 ]; then
  msg="${msg:0:3900}..."
fi

if [[ "$TG_BOT_TOKEN" == *$'\n'* ]] || [[ "$TG_BOT_TOKEN" == *$'\r'* ]]; then
  exit 0
fi

esc_tok="${TG_BOT_TOKEN//\\/\\\\}"
esc_tok="${esc_tok//\"/\\\"}"

printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$esc_tok" | \
  curl -sS --max-time 10 -K - -X POST \
    -d "chat_id=${TG_CHAT_ID}" \
    --data-urlencode "text=${msg}" \
    >/dev/null 2>/dev/null || true

exit 0
