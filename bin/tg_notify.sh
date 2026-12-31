#!/bin/bash
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_KA="$(cd "$SCRIPT_DIR/.." && pwd)"
KA="${KESTREL_HOME:-${KA_DIR:-$DEFAULT_KA}}"
ENV_FILE="${TG_ENV_FILE:-$KA/.env}"

assign_tg_env_kv() {
  local k="$1" v="$2"
  if [[ "$v" =~ ^\"(.*)\"$ ]] || [[ "$v" =~ ^\'(.*)\'$ ]]; then
    v="${BASH_REMATCH[1]}"
  fi
  case "$k" in
    TG_BOT_TOKEN)
      if [ -z "${TG_BOT_TOKEN:-}" ]; then TG_BOT_TOKEN="$v"; fi
      ;;
    TG_CHAT_ID)
      if [ -z "${TG_CHAT_ID:-}" ]; then TG_CHAT_ID="$v"; fi
      ;;
    TG_PROXY)
      if [ -z "${TG_PROXY:-}" ]; then TG_PROXY="$v"; fi
      ;;
    POSTBOX_PROXY)
      if [ -z "${POSTBOX_PROXY:-}" ]; then POSTBOX_PROXY="$v"; fi
      if [ -n "${POSTBOX_PROXY:-}" ]; then export POSTBOX_PROXY; fi
      ;;
    TG_TOPIC)
      if [ -z "${TG_TOPIC:-}" ]; then TG_TOPIC="$v"; fi
      ;;
    POSTBOX_PROFILE)
      if [ -z "${POSTBOX_PROFILE:-}" ]; then POSTBOX_PROFILE="$v"; fi
      ;;
  esac
}

load_tg_env_file() {
  local env_f="$1" raw line k v
  [ -f "$env_f" ] || return 0
  while IFS= read -r raw || [ -n "$raw" ]; do
    line="${raw#"${raw%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [ -n "$line" ] && [[ "$line" != \#* ]] && [[ "$line" == *=* ]] || continue
    if [[ "$line" == export[[:space:]]* ]]; then
      line="${line#export}"
      line="${line#"${line%%[![:space:]]*}"}"
    fi
    k="${line%%=*}"
    v="${line#*=}"
    k="${k%"${k##*[![:space:]]}"}"
    v="${v#"${v%%[![:space:]]*}"}"
    case "$k" in
      TG_BOT_TOKEN|TG_CHAT_ID|TG_PROXY|POSTBOX_PROXY|TG_TOPIC|POSTBOX_PROFILE)
        assign_tg_env_kv "$k" "$v"
        ;;
    esac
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

if [[ "$TG_BOT_TOKEN" == *$'\n'* ]] || [[ "$TG_BOT_TOKEN" == *$'\r'* ]]; then
  exit 0
fi

postbox_bin=""
if [ "${KESTREL_USE_POSTBOX:-auto}" != "0" ]; then
  if [ -n "${POSTBOX_BIN:-}" ] && [ -x "${POSTBOX_BIN}" ]; then
    postbox_bin="$POSTBOX_BIN"
  else
    postbox_bin="$(command -v postbox 2>/dev/null || true)"
    if [ -n "$postbox_bin" ] && [ ! -x "$postbox_bin" ]; then
      postbox_bin=""
    fi
  fi
fi

if [ -n "$postbox_bin" ]; then
  pb_args=(send)
  if [ -n "${TG_PROXY:-}" ]; then
    pb_args+=(--proxy "$TG_PROXY")
  fi
  if [[ "${TG_TOPIC:-}" =~ ^[0-9]+$ ]]; then
    pb_args+=(--topic "$TG_TOPIC")
  fi
  if [ -n "${POSTBOX_PROFILE:-}" ]; then
    pb_args+=(--profile "$POSTBOX_PROFILE")
  fi
  printf '%s' "$msg" | \
    POSTBOX_TG_TOKEN="$TG_BOT_TOKEN" POSTBOX_TG_CHAT_ID="$TG_CHAT_ID" \
    "$postbox_bin" "${pb_args[@]}" \
    >/dev/null 2>/dev/null || true
  exit 0
fi

if [ "${#msg}" -gt 3900 ]; then
  msg="${msg:0:3900}..."
fi

esc_tok="${TG_BOT_TOKEN//\\/\\\\}"
esc_tok="${esc_tok//\"/\\\"}"

curl_args=(-sS --max-time 10)
if [ -n "${TG_PROXY:-}" ]; then
  curl_args+=(--proxy "$TG_PROXY")
fi
curl_args+=(
  -X POST
  -d "chat_id=${TG_CHAT_ID}"
  --data-urlencode "text@-"
)

printf '%s' "$msg" | \
  curl "${curl_args[@]}" \
    -K <(printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$esc_tok") \
    >/dev/null 2>/dev/null || true

exit 0
