#!/bin/bash
# Unified Colab runtime keepalive daemon for Kestrel (multi-account, multi-slot).
# Purpose: keep runtimes ALIVE (not just restart them after death). A
# trivial execute_code every KA_INT (default 240s) counts as kernel
# activity, so Colab does not idle-reclaim the VM; an HTTP service alone
# does NOT count as kernel activity.
#
# Machines are registered below (MACHINES + acct_of). A machine is kept
# alive only while its want flag exists: $KA/want/<name>.
ONCE_MODE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --once) ONCE_MODE=1; shift ;;
    -h|--help)
      echo "Usage: keepalive.sh [--once]"
      echo "  Run the unified Google Colab MCP keepalive & CU balance guard daemon."
      echo "  --once   Execute a single heartbeat/balance pass and exit 0."
      exit 0
      ;;
    *) shift ;;
  esac
done

DEFAULT_KA="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KA="${KESTREL_HOME:-${KA_DIR:-$DEFAULT_KA}}"
D="$KA"

load_kestrel_dotenv() {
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
    if [[ "$k" =~ ^(KESTREL_[A-Za-z0-9_]+|TG_[A-Za-z0-9_]+)$ ]]; then
      if [[ "$v" =~ ^\"(.*)\"$ ]]; then
        v="${BASH_REMATCH[1]}"
      elif [[ "$v" =~ ^\'(.*)\'$ ]]; then
        v="${BASH_REMATCH[1]}"
      fi
      if [ -z "${!k+x}" ]; then
        export "$k=$v"
      fi
    fi
  done < "$env_f"
}
load_kestrel_dotenv "$KA/.env"

# S1: keep the systemd scope consistent across the keepalive -> snipe.sh ->
# kestrel_common.py chain so unit-busy probes never silently fall back to the
# system bus in a user-mode install. Only an explicit user/system scope is
# exported; with `auto`/unset, kestrel_common.py probes both scopes instead.
_kestrel_scope="$(printf '%s' "${KESTREL_SYSTEMD_SCOPE:-auto}" | tr '[:upper:]' '[:lower:]')"
case "$_kestrel_scope" in
  user|system) export KESTREL_RESOLVED_SYSTEMD_SCOPE="$_kestrel_scope" ;;
  *)
    _eff_uid="${KESTREL_ASSUME_UID:-$(id -u)}"
    _xdg_cfg="${XDG_CONFIG_HOME:-$HOME/.config}"
    _unit_pref="${KESTREL_SNIPER_UNIT_PREFIX:-kestrel-sniper@}"
    if [ "$_eff_uid" -ne 0 ] 2>/dev/null && { [ -f "$_xdg_cfg/systemd/user/${_unit_pref}.service" ] || [ -f "$_xdg_cfg/systemd/user/kestrel-sniper@.service" ]; }; then
      export KESTREL_RESOLVED_SYSTEMD_SCOPE=user
    fi
    ;;
esac

if [ -f "$KA/bin/colab_keyring.py" ]; then
  KA_BIN_DIR="$KA/bin"
else
  KA_BIN_DIR="$DEFAULT_KA/bin"
fi
export KESTREL_BIN_DIR="$KA_BIN_DIR"
if [ -f "$KA/bin/mcp_lib.sh" ]; then
  # shellcheck disable=SC1091
  . "$KA/bin/mcp_lib.sh"
else
  # shellcheck disable=SC1091
  . "$DEFAULT_KA/bin/mcp_lib.sh"
fi
if [ -n "${KESTREL_COLAB_BIN:-}" ]; then
  CC="$KESTREL_COLAB_BIN"
elif [ -n "${COLAB_BIN:-}" ]; then
  CC="$COLAB_BIN"
elif [ -x "$KA/.venv/bin/colab" ]; then
  CC="$KA/.venv/bin/colab"
elif [ -x "$KA/venv/bin/colab" ]; then
  CC="$KA/venv/bin/colab"
elif [ -x "$DEFAULT_KA/.venv/bin/colab" ]; then
  CC="$DEFAULT_KA/.venv/bin/colab"
elif command -v colab >/dev/null 2>&1; then
  CC="$(command -v colab)"
else
  CC="$HOME/.local/bin/colab"
fi

# --- machine registry: dynamic multi-slot pool from profiles.json["accounts"] ---
load_base_machines(){
  if [ -f "$KA/profiles.json" ]; then
    local dyn rc errf
    errf="$(mktemp /tmp/kestrel-lbm.XXXXXX 2>/dev/null)" || errf=""
    dyn=$(python3 -c '
import hashlib, json, os, pathlib, re, sys
p_path, ka = sys.argv[1], sys.argv[2]
raw = json.loads(pathlib.Path(p_path).read_text(encoding="utf-8")) or {}
accts = raw.get("accounts")
id_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_kbd = os.environ.get("KESTREL_BIN_DIR", "")
for _d in (_kbd, os.path.join(os.path.dirname(os.path.abspath(sys.argv[1])), "bin")):
    if _d and os.path.isfile(os.path.join(_d, "kestrel_common.py")):
        sys.path.insert(0, _d)
        break
from kestrel_common import normalize_full_slot_stem as norm_full, normalize_slot_id as norm_slot, disambiguate_slot_prefix as disambig_pf
if isinstance(accts, dict) and accts:
    out, pf_map = [], {}
    for a, c in accts.items():
        a = str(a).strip()
        if not isinstance(c, dict) or ".." in a or not id_re.match(a): continue
        raw_sl = str(c.get("slot") or "").strip()
        raw_pf = str(c.get("slot_prefix") or (re.sub(r"-[0-9]{2}$", "", raw_sl) if re.search(r"-[0-9]{2}$", raw_sl) else f"{a}-slot")).strip()
        pf = disambig_pf(raw_pf, pf_map)
        sl = (norm_slot(raw_sl, "s-") if raw_sl else "") or f"{pf}-01"
        if not raw_sl and sl in out:
            for idx in range(1, len(accts) + 5):
                cand = f"{pf}-{idx:02d}"
                if cand not in out:
                    sl = cand; break
        if sl and ".." not in sl and id_re.match(sl) and sl not in out:
            out.append(sl)
        leg_sl = raw_sl or f"{raw_pf}-01"
        if leg_sl and leg_sl != sl and ".." not in leg_sl and id_re.match(leg_sl) and leg_sl not in out:
            if os.path.exists(os.path.join(ka, "want", leg_sl)) or os.path.exists(os.path.join(ka, "bound", leg_sl)):
                out.append(leg_sl)
    if out: print(" ".join(out))
' "$KA/profiles.json" "$KA" 9>&- 2>"${errf:-/dev/null}") && rc=0 || rc=$?
    if [ "$rc" -ne 0 ]; then
      echo "ERROR: load_base_machines: profiles.json parse or kestrel_common import failed (rc=$rc); refusing to run with an empty machine list" >&2
      if [ -n "$errf" ] && [ -s "$errf" ]; then
        sed 's/^/  /' "$errf" >&2
      fi
      if [ -n "$errf" ]; then rm -f "$errf"; fi
      return 1
    fi
    if [ -n "$errf" ]; then rm -f "$errf"; fi
    if [ -n "$dyn" ]; then
      echo "$dyn"
      return 0
    fi
  fi
  echo ""
}
if ! BASE_MACHINES="$(load_base_machines)"; then
  echo "ERROR: machine registry load failed; aborting keepalive instead of idling with an empty machine list" >&2
  exit 1
fi
MACHINES="$BASE_MACHINES"
fallback_valid_acct_token(){
  local _cand_a
  for _cand_a in "$1" "$2"; do
    if [ -n "$_cand_a" ] && [[ "$_cand_a" != *..* ]] && [[ "$_cand_a" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ ]]; then
      echo "$_cand_a"
      return 0
    fi
  done
  echo ""
}

acct_of(){
  local s="$1" st_a="" task_a="" res="" rc errf
  [ -f "$KA/state/$s/account" ] && st_a=$(tr -d '[:space:]' < "$KA/state/$s/account" 2>/dev/null || true)
  if [ -f "$KA/state/tasks/$s.json" ]; then
    task_a=$(python3 -c 'import json,pathlib,sys; print(str((json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")) or {}).get("account") or "").strip())' "$KA/state/tasks/$s.json" 9>&- 2>/dev/null || true)
  fi
  if [ -f "$KA/profiles.json" ]; then
    errf="$(mktemp /tmp/kestrel-acct.XXXXXX 2>/dev/null)" || errf=""
    res=$(python3 -c '
import hashlib, json, os, pathlib, re, sys
raw = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")) or {}
s, st_a, task_a = sys.argv[2], sys.argv[3], sys.argv[4]
id_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_kbd = os.environ.get("KESTREL_BIN_DIR", "")
for _d in (_kbd, os.path.join(os.path.dirname(os.path.abspath(sys.argv[1])), "bin")):
    if _d and os.path.isfile(os.path.join(_d, "kestrel_common.py")):
        sys.path.insert(0, _d)
        break
from kestrel_common import normalize_full_slot_stem as norm_full, normalize_slot_id as norm_slot, disambiguate_slot_prefix as disambig_pf
raw_ac = raw.get("accounts")
accts = {str(k).strip(): v for k, v in raw_ac.items() if isinstance(v, dict) and ".." not in str(k) and id_re.match(str(k).strip())} if isinstance(raw_ac, dict) else {}
if accts:
    for explicit in (st_a, task_a):
        if explicit and explicit in accts:
            print(explicit); sys.exit(0)
    ns = norm_slot(s)
    prefs, pf_map, used_sl = [], {}, set()
    for a, c in accts.items():
        raw_sl = str(c.get("slot") or "").strip()
        raw_pf = str(c.get("slot_prefix") or (re.sub(r"-[0-9]{2}$", "", raw_sl) if re.search(r"-[0-9]{2}$", raw_sl) else f"{a}-slot")).strip()
        pf = disambig_pf(raw_pf, pf_map)
        sl = (norm_slot(raw_sl) if raw_sl else "") or f"{pf}-01"
        if not raw_sl and sl in used_sl:
            for idx in range(1, len(accts) + 5):
                cand_sl = f"{pf}-{idx:02d}"
                if cand_sl not in used_sl:
                    sl = cand_sl; break
        used_sl.add(sl)
        if s == sl or (raw_sl and s == raw_sl) or (ns and ns == sl):
            print(a); sys.exit(0)
        if pf: prefs.append((len(pf), pf, a))
        if raw_pf and raw_pf != pf: prefs.append((len(raw_pf), raw_pf, a))
    for _, p, a in sorted(prefs, key=lambda x: x[0], reverse=True):
        if s.startswith(p + "-") or (ns and ns.startswith(p + "-")):
            print(a); sys.exit(0)
    for explicit in (st_a, task_a):
        if explicit and ".." not in explicit and id_re.match(explicit):
            print(explicit); sys.exit(0)
    print("__EXPLICIT_NONE__")
' "$KA/profiles.json" "$s" "$st_a" "$task_a" 9>&- 2>"${errf:-/dev/null}") && rc=0 || rc=$?
    if [ "$rc" -ne 0 ]; then
      echo "ERROR: acct_of('$s'): profiles.json parse or kestrel_common import failed (rc=$rc); no silent empty account mapping" >&2
      if [ -n "$errf" ] && [ -s "$errf" ]; then
        sed 's/^/  /' "$errf" >&2
      fi
      if [ -n "$errf" ]; then rm -f "$errf"; fi
      return 1
    fi
    if [ -n "$errf" ]; then rm -f "$errf"; fi
    if [ "$res" = "__EXPLICIT_NONE__" ]; then
      echo ""
      return 0
    elif [ -n "$res" ]; then
      echo "$res"
      return 0
    fi
  fi
  fallback_valid_acct_token "$st_a" "$task_a"
}
project_of(){
  local a="$1" res=""
  if [ -f "$KA/profiles.json" ]; then
    res=$(python3 -c '
import json, pathlib, sys
raw = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")) or {}
accts = raw.get("accounts")
if isinstance(accts, dict) and accts:
    qp = str((accts.get(sys.argv[2]) or {}).get("quota_project") or "").strip()
    print(qp if qp else "__EXPLICIT_NONE__")
' "$KA/profiles.json" "$a" 9>&- 2>/dev/null || true)
    if [ "$res" = "__EXPLICIT_NONE__" ]; then
      echo ""
      return 0
    elif [ -n "$res" ]; then
      echo "$res"
      return 0
    fi
  fi
  echo ""
}
is_valid_acct_name(){
  local a="$1"
  [[ "$a" != *..* ]] && [[ "$a" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ ]]
}
token_file_of(){
  local a="$1" res=""
  is_valid_acct_name "$a" || { echo ""; return 1; }
  if [ -f "$KA/profiles.json" ]; then
    res=$(python3 -c '
import json, os, pathlib, sys
ka_dir = sys.argv[3]
raw = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")) or {}
accts = raw.get("accounts")
if isinstance(accts, dict) and isinstance(accts.get(sys.argv[2]), dict):
    tf = str(accts[sys.argv[2]].get("token_file") or "").strip()
    if tf and "\n" not in tf and "\r" not in tf:
        exp = os.path.expanduser(tf)
        print(exp if os.path.isabs(exp) else os.path.abspath(os.path.join(ka_dir, exp)))
' "$KA/profiles.json" "$a" "$KA" 9>&- 2>/dev/null || true)
  fi
  if [ -n "$res" ]; then
    echo "$res"
  else
    echo "$KA/accounts/$a/.config/colab-cli/token.json"
  fi
}
account_proxy_of(){
  local a="$1" py_b="" kc_py="" _d
  is_valid_acct_name "$a" || { echo ""; return 1; }
  if [ -n "${MCP_PY:-}" ] && [ -x "${MCP_PY}" ]; then
    py_b="$MCP_PY"
  elif [ -x "$KA/.venv/bin/python" ]; then
    py_b="$KA/.venv/bin/python"
  elif [ -x "$KA/venv/bin/python" ]; then
    py_b="$KA/venv/bin/python"
  elif [ -n "${DEFAULT_KA:-}" ] && [ -x "$DEFAULT_KA/.venv/bin/python" ]; then
    py_b="$DEFAULT_KA/.venv/bin/python"
  else
    py_b="$(command -v python3 || echo python3)"
  fi
  for _d in "${KESTREL_BIN_DIR:-}" "${KA_BIN_DIR:-}" "$KA/bin" "${DEFAULT_KA:-}/bin"; do
    if [ -n "$_d" ] && [ -f "$_d/kestrel_common.py" ]; then
      kc_py="$_d/kestrel_common.py"
      break
    fi
  done
  if [ -n "$kc_py" ]; then
    "$py_b" "$kc_py" account-proxy --ka "$KA" --account "$a" 9>&-
    return $?
  fi
  [ -f "$KA/profiles.json" ] || { echo ""; return 0; }
  echo "ERROR: account_proxy_of('$a'): kestrel_common.py not found" >&2
  return 1
}
LOG="${KA_LOG:-$KA/logs/keepalive.log}"
mkdir -p "$(dirname "$LOG")" "$KA/want" "$KA/bound" "$KA/dead" "$KA/state"
PID="${KA_PID:-$KA/state/keepalive.pid}"
LOCK="${KA_LOCK:-$KA/state/keepalive.lock}"
GEN_FILE="${KA_GEN:-$KA/state/ka.gen}"
INT=${KESTREL_INTERVAL:-${KA_INT:-240}}; GAPX=${KA_GAP:-$(( INT + 240 ))}
GONE_NEED=${KA_GONE_NEED:-3}; GONE_PAUSE=${KA_GONE_PAUSE:-20}
AUTH_WINDOW=${KA_AUTH_WINDOW:-900}; AUTH_BACKOFF=${KA_AUTH_BACKOFF:-30}
UNKNOWN_WINDOW=${KA_UNKNOWN_WINDOW:-1800}
EXEC_ALERT_NEED=${KESTREL_EXEC_ALERT_THRESHOLD:-${KA_EXEC_ALERT_NEED:-3}}
EXEC_ALERT_WINDOW=${KESTREL_EXEC_ALERT_WINDOW:-${KA_UNKNOWN_WINDOW:-900}}
LOG_MAX_BYTES=${KA_LOG_MAX:-5242880}
CU_MIN=${KESTREL_CU_MIN:-${KA_CU_MIN:-5}}
if [[ ! "$CU_MIN" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
  printf '%s\n' "keepalive: invalid CU_MIN value '${CU_MIN}' (KESTREL_CU_MIN/KA_CU_MIN); falling back to safe default 5" >&2
  CU_MIN=5
fi
IDLE_WARN_SEC=${KESTREL_IDLE_WARN_SEC:-3600}
if [[ ! "$IDLE_WARN_SEC" =~ ^[0-9]+$ ]]; then
  printf '%s\n' "keepalive: invalid KESTREL_IDLE_WARN_SEC '${IDLE_WARN_SEC}'; falling back to safe default 3600" >&2
  IDLE_WARN_SEC=3600
fi
IDLE_GRACE_SEC=${KESTREL_IDLE_SHUTDOWN_GRACE_SEC:-300}
if [[ ! "$IDLE_GRACE_SEC" =~ ^[0-9]+$ ]] || [ "$IDLE_GRACE_SEC" -le 0 ]; then
  printf '%s\n' "keepalive: invalid KESTREL_IDLE_SHUTDOWN_GRACE_SEC '${IDLE_GRACE_SEC}'; falling back to safe default 300" >&2
  IDLE_GRACE_SEC=300
fi
IDLE_POLL_SEC=${KESTREL_IDLE_POLL_SEC:-30}
if [[ ! "$IDLE_POLL_SEC" =~ ^[0-9]+$ ]] || [ "$IDLE_POLL_SEC" -le 0 ]; then
  IDLE_POLL_SEC=30
fi
RECONCILE_INTERVAL_SEC=${KESTREL_RECONCILE_INTERVAL_SEC:-300}
if [[ ! "$RECONCILE_INTERVAL_SEC" =~ ^[0-9]+$ ]]; then
  printf '%s\n' "keepalive: invalid KESTREL_RECONCILE_INTERVAL_SEC '${RECONCILE_INTERVAL_SEC}'; falling back to safe default 300" >&2
  RECONCILE_INTERVAL_SEC=300
fi
LAST_RECONCILE_EPOCH=0
MCP_ACCT_BIN="${KESTREL_MCP_ACCT_BIN:-${KA_BIN_DIR:-$KA/bin}/mcp_acct.sh}"
if [ -z "${TG_NOTIFY:-}" ]; then
  if [ -x "${KA_TG_NOTIFY:-}" ]; then
    TG_NOTIFY="$KA_TG_NOTIFY"
  elif [ -x "$KA/bin/tg_notify.sh" ]; then
    TG_NOTIFY="$KA/bin/tg_notify.sh"
  else
    TG_NOTIFY="$DEFAULT_KA/bin/tg_notify.sh"
  fi
fi

declare -A FAILS GONE_STREAK UNKNOWN_SINCE LAST_OK LAST_PROBE_EPOCH NEXT_IDLE_EPOCH LAST_CU_EPOCH ACCT_FREE_EXEMPT
is_valid_slot_name(){
  local s="$1"
  [[ "$s" != *..* ]] && [[ "$s" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ ]]
}
discover_machines(){
  if declare -F load_base_machines >/dev/null 2>&1 && [ -f "$KA/profiles.json" ]; then
    if ! BASE_MACHINES="$(load_base_machines)"; then
      log "machine registry reload failed; keeping previous machine list"
    fi
  fi
  local -A seen=()
  local list=() cand base
  for cand in $BASE_MACHINES; do
    if is_valid_slot_name "$cand" && [ -z "${seen[$cand]:-}" ]; then
      seen[$cand]=1
      list+=("$cand")
    fi
  done
  for cand in "$KA"/want/* "$KA"/bound/* "$KA"/state/*/stop-pending; do
    [ -e "$cand" ] || continue
    if [[ "$cand" == */stop-pending ]]; then
      base=$(basename "$(dirname "$cand")")
    else
      base=$(basename "$cand")
    fi
    if is_valid_slot_name "$base" && [ -z "${seen[$base]:-}" ]; then
      seen[$base]=1
      list+=("$base")
    fi
  done
  MACHINES="${list[*]}"
  for _m in $MACHINES; do
    if [ -z "${FAILS[$_m]+x}" ]; then
      local _ef=0
      if [ -f "$KA/state/$_m/exec-fails" ]; then
        _ef=$(tr -dc '0-9' < "$KA/state/$_m/exec-fails" 2>/dev/null || echo 0)
        [ -z "$_ef" ] && _ef=0
      fi
      FAILS[$_m]="$_ef"
      GONE_STREAK[$_m]=0
      UNKNOWN_SINCE[$_m]=""
      LAST_OK[$_m]=""
      LAST_PROBE_EPOCH[$_m]=""
      NEXT_IDLE_EPOCH[$_m]=""
    fi
  done
}
discover_machines

if ! exec 9>"$LOCK"; then
  echo "$(date '+%F %T') ERROR: failed to open keepalive lock $LOCK" >&2
  exit 1
fi
if ! flock -n 9; then
  echo "$(date '+%F %T') keepalive lock busy; skipping overlapping tick (lock=$LOCK)" >> "$LOG"
  exit 0
fi
KA_TMP=$(mktemp /tmp/kestrel_ka_code.XXXXXX.py)
OUT=$(mktemp /tmp/kestrel_ka_out.XXXXXX)
cleanup(){ rm -f "$OUT" "$OUT.s" "$KA_TMP" "$PID.$$"; [ "$(cat "$PID" 2>/dev/null)" = "$$" ] && rm -f "$PID"; }
_ka_collect_descendants(){
  local parent="$1" child
  for child in $(pgrep -P "$parent" 2>/dev/null || true); do
    _ka_collect_descendants "$child"
    printf '%s\n' "$child"
  done
}
_ka_pid_alive(){
  local p="$1" line="" rest=""
  [ -n "$p" ] || return 1
  if { read -r line < "/proc/$p/stat"; } 2>/dev/null; then
    rest="${line##*) }"
    case "${rest%% *}" in
      Z|X) return 1 ;;
      *) return 0 ;;
    esac
  fi
  kill -0 "$p" 2>/dev/null
}
_ka_proc_pgid(){
  local p="${1:-}" line="" rest=""
  local -a fields=()
  [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -gt 0 ] 2>/dev/null || return 1
  { read -r line < "/proc/$p/stat"; } 2>/dev/null || return 1
  rest="${line##*) }"
  read -r -a fields <<< "$rest"
  local pgid="${fields[2]:-}"
  [[ "$pgid" =~ ^[0-9]+$ ]] && [ "$pgid" -gt 1 ] 2>/dev/null || return 1
  printf '%s\n' "$pgid"
}
_ka_terminate_tree(){
  local pid="$1" grace="${2:-3}"
  [ -n "$pid" ] || return 0
  case "$grace" in ''|*[!0-9]*) grace=2 ;; esac
  grace=$((10#$grace))
  local _self_pgid _target_pgid _use_pg=0
  _self_pgid=$(_ka_proc_pgid "$$" || true)
  _target_pgid=$(_ka_proc_pgid "$pid" || true)
  if [ -n "$_target_pgid" ] && [ "$_target_pgid" = "$pid" ] && [ "$_target_pgid" != "$_self_pgid" ]; then
    _use_pg=1
  fi
  local -A _seen=()
  local -a all_pids=() extra=() newly=()
  local p q alive=0
  _seen["$pid"]=1
  mapfile -t extra < <(_ka_collect_descendants "$pid")
  for p in ${extra[@]+"${extra[@]}"}; do
    if [ -n "$p" ] && [ -z "${_seen[$p]:-}" ]; then
      _seen["$p"]=1
      all_pids+=("$p")
    fi
  done
  all_pids+=("$pid")
  if [ "$_use_pg" -eq 1 ]; then
    kill -TERM "-$_target_pgid" 2>/dev/null || true
  fi
  for p in "${all_pids[@]}"; do
    [ -n "$p" ] && kill -TERM "$p" 2>/dev/null || true
  done
  local dead_ms=$(( $(date +%s%3N) + grace * 1000 ))
  while true; do
    newly=()
    for p in "${all_pids[@]}"; do
      if [ -n "$p" ] && _ka_pid_alive "$p"; then
        mapfile -t extra < <(_ka_collect_descendants "$p")
        for q in ${extra[@]+"${extra[@]}"}; do
          if [ -n "$q" ] && [ -z "${_seen[$q]:-}" ]; then
            _seen["$q"]=1
            newly+=("$q")
          fi
        done
      fi
    done
    if [ "${#newly[@]}" -gt 0 ]; then
      for p in "${newly[@]}"; do
        [ -n "$p" ] && kill -TERM "$p" 2>/dev/null || true
      done
      all_pids=("${newly[@]}" "${all_pids[@]}")
    fi
    alive=0
    for p in "${all_pids[@]}"; do
      [ -n "$p" ] && _ka_pid_alive "$p" && { alive=1; break; }
    done
    [ "$alive" -eq 0 ] && break
    [ "$(date +%s%3N)" -ge "$dead_ms" ] && break
    sleep 0.05
  done
  newly=()
  for p in "${all_pids[@]}"; do
    if [ -n "$p" ] && _ka_pid_alive "$p"; then
      mapfile -t extra < <(_ka_collect_descendants "$p")
      for q in ${extra[@]+"${extra[@]}"}; do
        if [ -n "$q" ] && [ -z "${_seen[$q]:-}" ]; then
          _seen["$q"]=1
          newly+=("$q")
        fi
      done
    fi
  done
  if [ "${#newly[@]}" -gt 0 ]; then
    all_pids=("${newly[@]}" "${all_pids[@]}")
  fi
  if [ "$_use_pg" -eq 1 ]; then
    kill -KILL "-$_target_pgid" 2>/dev/null || true
  fi
  for p in "${all_pids[@]}"; do
    [ -n "$p" ] && kill -KILL "$p" 2>/dev/null || true
  done
}
_ka_on_signal(){
  trap '' TERM INT HUP
  log "keepalive stopped by signal"
  local _cp="$cpid"
  cpid=""
  if [ -n "$_cp" ]; then
    _ka_terminate_tree "$_cp" 3
    wait "$_cp" 2>/dev/null || true
  fi
  exit 0
}
cpid=""; trap cleanup EXIT; trap _ka_on_signal TERM INT HUP
log(){
  local line; line="$(date '+%F %T') $*"
  echo "$line" >> "$LOG"
  if [ -f "$LOG" ]; then
    local sz; sz=$(wc -c < "$LOG" 2>/dev/null || echo 0)
    if [ "$sz" -gt "$LOG_MAX_BYTES" ]; then
      tail -c $(( LOG_MAX_BYTES / 2 )) "$LOG" > "$LOG.rot" 2>/dev/null && mv -f "$LOG.rot" "$LOG"
    fi
  fi
}
notify_tg(){
  [ -x "$TG_NOTIFY" ] && "$TG_NOTIFY" "$1" 9>&- >/dev/null 2>&1 || true
}
read_gen_value(){
  if [ -n "${KA_GEN:-}" ]; then
    cat "$KA_GEN" 2>/dev/null || echo 0
  elif [ -f "$GEN_FILE" ]; then
    cat "$GEN_FILE" 2>/dev/null || echo 0
  elif [ -f "$KA/ka.gen" ]; then
    cat "$KA/ka.gen" 2>/dev/null || echo 0
  else
    echo 0
  fi
}
MY_GEN=$(read_gen_value)
check_gen(){
  local g; g=$(read_gen_value)
  if [ "$g" != "$MY_GEN" ]; then
    log "stale generation (mine=$MY_GEN now=$g); exit 0"
    exit 0
  fi
}

setup_machine(){
  unset KESTREL_ACCOUNT_PROXY
  export M="$1"
  export M_ACCT
  M_ACCT=$(acct_of "$M")
  [ -n "$M_ACCT" ] || { log "[$M] unknown machine; no account mapping"; return 1; }
  M_WANT="$KA/want/$M"
  M_DEAD="$KA/dead/$M"
  M_BOUND="$KA/bound/$M"
  M_STATE="$KA/state/$M"
  M_AUTH_STATE="$M_STATE/auth-state"
  M_AUTH_STOPPED="$M_STATE/auth-stopped"
  M_STOP_PENDING="$M_STATE/stop-pending"
  M_UNKNOWN_ALERT="$M_STATE/unknown-alert"
  M_IDENTITY_ALERT="$M_STATE/identity-alert"
  M_EXEC_ALERT="$M_STATE/exec-alert"
  M_EXEC_FAILS="$M_STATE/exec-fails"
  mkdir -p "$M_STATE"
  local _tf
  _tf=$(token_file_of "$M_ACCT") || _tf=""
  [ -n "$_tf" ] || { log "[$M] invalid account/token_file for $M_ACCT"; return 1; }
  local _px="" _px_err="" _px_rc=0
  _px_err=$(mktemp /tmp/kestrel-px.XXXXXX 2>/dev/null) || _px_err=""
  _px=$(account_proxy_of "$M_ACCT" 2>"${_px_err:-/dev/null}") || _px_rc=$?
  if [ "$_px_rc" -ne 0 ]; then
    local _px_msg=""
    if [ -n "$_px_err" ] && [ -s "$_px_err" ]; then
      if declare -F sanitize_exec_err >/dev/null 2>&1; then
        _px_msg=$(sanitize_exec_err "$(cat "$_px_err" 2>/dev/null)")
      else
        _px_msg=$(tr '\r\n' '  ' < "$_px_err" 2>/dev/null | cut -c1-180)
      fi
    fi
    [ -n "$_px_err" ] && rm -f "$_px_err"
    unset KESTREL_ACCOUNT_PROXY
    log "[$M] invalid proxy config for account $M_ACCT${_px_msg:+: $_px_msg}; refusing direct fallback"
    return 1
  fi
  [ -n "$_px_err" ] && rm -f "$_px_err"
  if [ -n "$_px" ]; then
    export KESTREL_ACCOUNT_PROXY="$_px"
  else
    unset KESTREL_ACCOUNT_PROXY
  fi
  export COLAB_CLI_TOKEN="$_tf"
  export COLAB_TOKEN_FILE="$_tf"
  export COLAB_CLI_CONFIG_DIR
  COLAB_CLI_CONFIG_DIR="$(dirname "$_tf")"
  export MCP_QUOTA_PROJECT
  MCP_QUOTA_PROJECT=$(project_of "$M_ACCT")
  export MCP_SESSION_ID="$M"
  export MCP_BOUND_FILE="$M_BOUND"
  export MCP_SESSION_FILE="$M_STATE/mcp_session"
  export MCP_CONN_FILE="$M_STATE/connection.json"
  return 0
}

# Identity gate: 0=match, 1=not listed, 4=missing bound, 5=mismatch.
read_bound_runtime(){ local rt=""; [ -f "$M_BOUND" ] && rt=$(tr -d '[:space:]' < "$M_BOUND"); printf '%s' "$rt"; }
slot_binding_unchanged(){
  local exp_b="$1"
  [ -f "$M_WANT" ] || return 1
  [ "$(read_bound_runtime)" = "$exp_b" ]
}
listed_runtimes(){
  # fd 9 (keepalive.lock) must never be inherited: an orphaned child holding
  # the lock would block the next tick for up to 700s after an OOM/SIGKILL.
  ( exec 9>&-; mcp_list_runtimes 2>/dev/null || true )
}
verify_bound_identity(){
  local exp_rt="${1:-}" bound listed
  bound=$(read_bound_runtime)
  if [ -z "$bound" ]; then return 4; fi
  if [ -n "$exp_rt" ] && [ "$bound" != "$exp_rt" ]; then return 5; fi
  listed=$(listed_runtimes)
  if [ -z "$listed" ]; then return 1; fi
  if printf '%s\n' "$listed" | grep -Fxq -- "$bound"; then return 0; fi
  return 5
}
quarantine_identity(){
  touch "$M_IDENTITY_ALERT"
  log "[$M] ALERT identity quarantine ($1); want kept; NO VM stop; recoverable"
}
do_stop_machine(){
  local target_rt="${1:-}"
  if [ -z "$target_rt" ]; then
    target_rt=$(read_bound_runtime)
  fi
  local _drc=0
  if [ -n "${KA_STOP_CMD:-}" ]; then
    ( exec 9>&-; MCP_RUNTIME="$target_rt" timeout 120 bash -c "$KA_STOP_CMD" 2>&1 | sanitize_log_stream >> "$LOG"; exit "${PIPESTATUS[0]}" ) || _drc=$?
    return "$_drc"
  fi
  [ -n "$target_rt" ] || return 1
  ( exec 9>&-; MCP_RUNTIME="$target_rt" mcp_stop_this_vm "protective-stop:$M" 2>&1 | sanitize_log_stream >> "$LOG"; exit "${PIPESTATUS[0]}" ) || _drc=$?
  return "$_drc"
}
gate_stop_identity(){
  local reason="$1" exp_rt="${2:-}" irc=0
  verify_bound_identity "$exp_rt" || irc=$?
  case $irc in
    0) rm -f "$M_IDENTITY_ALERT"; return 0 ;;
    1)
      log "[$M] identity gate ($reason): runtime not listed (empty/query miss); UNKNOWN — want+stop-pending KEPT; refusing fake stop success"
      touch "$M_UNKNOWN_ALERT"
      return 1
      ;;
    4)
      quarantine_identity "missing bound-runtime ($reason)"
      return 4
      ;;
    5)
      quarantine_identity "runtime mismatch ($reason); refusing stop"
      return 5
      ;;
    *)
      quarantine_identity "identity check rc=$irc ($reason)"
      return 5
      ;;
  esac
}
protective_stop_machine(){
  # Stop ONLY this machine; never exits the loop. Returns 0 on a real stop.
  local reason=$1 err_tag="${2:-}" was_pending=0 stop_bound="" pend_tag=""
  if [ -f "$M_STOP_PENDING" ]; then
    was_pending=1
    pend_tag=$(tr -d '[:space:]' < "$M_STOP_PENDING" 2>/dev/null || true)
  fi
  if [ -z "$err_tag" ]; then
    if [ "$pend_tag" = "idle_timeout" ]; then
      err_tag="protective_stop_idle_timeout"
    else
      err_tag="protective_stop_low_cu"
    fi
  fi
  stop_bound=$(resolve_protective_stop_bound)
  if [ "$err_tag" = "protective_stop_idle_timeout" ]; then
    printf 'idle_timeout\n' > "$M_STOP_PENDING"
  else
    touch "$M_STOP_PENDING"
  fi
  log "[$M] protective stop ($reason): stop-pending set; attempting stop (want kept until success)"
  if ! gate_stop_identity "protective:$reason" "$stop_bound"; then
    log "[$M] ALERT protective stop ($reason) blocked by identity; stop-pending kept, want kept"
    [ "$was_pending" -eq 0 ] && [[ "$reason" == CU* ]] && notify_tg "⚠️ 余额不足（$reason）：停止实例被身份校验阻塞（账号 $M_ACCT），实例仍在计费，已保留并在下轮重试"
    return 1
  fi
  if do_stop_machine "$stop_bound"; then
    if declare -p FAILS 2>/dev/null | grep -q 'declare -A'; then FAILS[$M]=0; fi
    local _clean_rc=0
    "${MCP_PY:-python3}" - "$KA" "$M" "$stop_bound" 9>&- <<'PY' || _clean_rc=$?
import fcntl, os, sys
ka, slot, stop_bound = sys.argv[1], sys.argv[2], sys.argv[3]
b_dir = os.path.join(ka, "bound")
lock_p = os.path.join(ka, "state", "bound_claim.lock")
os.makedirs(os.path.dirname(lock_p), exist_ok=True)
with open(lock_p, "a+", encoding="utf-8") as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
    b_path = os.path.join(b_dir, slot)
    cur = ""
    try:
        with open(b_path, "r", encoding="utf-8") as bf:
            cur = bf.read().strip()
    except OSError:
        cur = ""
    if stop_bound and cur and cur != stop_bound:
        # Binding replaced concurrently (re-armed): protect the new binding.
        try:
            os.unlink(os.path.join(ka, "state", slot, "stop-pending"))
        except OSError:
            pass
        sys.exit(3)
    for p in (
        os.path.join(ka, "want", slot),
        b_path,
        os.path.join(ka, "state", slot, "stop-pending"),
        os.path.join(ka, "state", slot, "identity-alert"),
        os.path.join(ka, "state", slot, "exec-alert"),
        os.path.join(ka, "state", slot, "exec-fails"),
        os.path.join(ka, "state", slot, "tunnel-fails"),
        os.path.join(ka, "state", slot, "tunnel-loading-since"),
        os.path.join(ka, "state", slot, "tunnel-heal.cooldown"),
        os.path.join(ka, "state", slot, "idle_guard.json"),
        os.path.join(ka, "state", slot, "mcp_session"),
        os.path.join(ka, "state", slot, "connection.json"),
    ):
        try:
            os.unlink(p)
        except OSError:
            pass
sys.exit(0)
PY
    if [ "$_clean_rc" -eq 3 ]; then
      log "[$M] protective stop ($reason): stop ok but bound/<slot> was replaced concurrently; skipped cleanup to protect the new binding (stop-pending cleared)"
      return 0
    fi
    clear_protective_stop_task "$err_tag"
    log "[$M] protective stop ($reason): stop ok; want+bound+task cleared"
    if [ "$err_tag" = "protective_stop_idle_timeout" ]; then
      notify_tg "🛑 实例长时间闲置，已自动停止计费（账号 $M_ACCT）：实例已释放，服务已停止"
    else
      notify_tg "🛑 余额不足，已暂停保活并释放实例（账号 $M_ACCT）：实例已释放，不再继续计费"
    fi
    return 0
  fi
  log "[$M] ALERT protective stop ($reason) FAILED; stop-pending kept, want kept (retry next loop)"
  [ "$was_pending" -eq 0 ] && [[ "$reason" == CU* ]] && notify_tg "⚠️ 余额不足（$reason）：停止实例失败（账号 $M_ACCT），实例仍在计费，将自动重试"
  return 1
}

resolve_protective_stop_bound(){
  if declare -F read_bound_runtime >/dev/null 2>&1; then
    read_bound_runtime
  elif [ -f "$M_BOUND" ]; then
    tr -d '[:space:]' < "$M_BOUND" 2>/dev/null || true
  fi
}

clear_protective_stop_task(){
  local stop_err="${1:-protective_stop_low_cu}"
  [ -f "$KA/state/tasks/$M.json" ] || return 0
  python3 - "$KA" "$M" "$stop_err" 9>&- <<'PY' >/dev/null 2>&1 || true
import fcntl, json, os, sys, tempfile, time
ka, slot, stop_err = sys.argv[1], sys.argv[2], sys.argv[3]
t_dir = os.path.join(ka, "state", "tasks")
t_path = os.path.join(t_dir, f"{slot}.json")
lock_p = os.path.join(ka, "state", "tasks.lock")
os.makedirs(os.path.dirname(lock_p), exist_ok=True)
with open(lock_p, "a+", encoding="utf-8") as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
    if os.path.isfile(t_path):
        with open(t_path, "r", encoding="utf-8") as rf:
            data = json.load(rf) or {}
        if isinstance(data, dict):
            data["status"] = "stopped"
            data["last_error"] = stop_err
            data["updated_at"] = time.time()
            data.pop("runtime_name", None)
            fd, tmp = tempfile.mkstemp(prefix=f".{slot}.", dir=t_dir)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as wf:
                    json.dump(data, wf, ensure_ascii=False, indent=2)
                os.replace(tmp, t_path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
PY
}

echo $$ > "$PID.$$" && mv -f "$PID.$$" "$PID"; last_loop=$(date +%s)
log "keepalive start pid $$ machines=[$MACHINES] interval ${INT}s gen=$MY_GEN transport=mcp cu_min=$CU_MIN"

is_auth_err(){
  local t; t=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  if printf '%s\n' "$t" | grep -qE 'token (refresh|\*\*\*) transport error|proxy transport error|proxyerror|cannot connect to proxy|unable to connect to proxy|tunnel connection failed|http transport error|proxy authentication required|(http[s]?|status|code|failed:?)[[:space:]]+407([^0-9a-z_]|$)|(^|[^0-9a-z_])407[[:space:]]+proxy'; then
    return 1
  fi
  printf '%s\n' "$t" | grep -qE '(^|[^0-9a-z_])(401|403)([^0-9a-z_]|$)|unauthor|unauthenticated|invalid_grant|invalid_client|access_token_scope_insufficient|authentication failed|auth(entication)? error|not authenticated|not logged|login required|login expired|no colab cli login|re-?login|reauth|invalid[ _-]?token|token.*expired|credentials?.*invalid|invalid credentials?|failed to load colab cli credentials|lacks the .* scope|oauth refresh (failed|returned empty)|token refresh failed'
}

runtime_listed(){
  # 0 bound runtime listed, 1 listed but absent, 2 transient, 3 auth.
  local exp_bound="${1:-}"
  : > "$OUT.s"
  ( exec 9>&-; mcp_list_runtimes ) > "$OUT.s" 2>&1 & cpid=$!
  local src=0
  wait_bounded "$cpid" 60 10 || src=$?
  cpid=""
  local sl; sl=$(cat "$OUT.s" 2>/dev/null)
  if [ "$src" -ne 0 ]; then
    if is_auth_err "$sl"; then echo "$sl"; return 3; fi
    echo "$sl"; return 2
  fi
  local bound="${exp_bound:-$(read_bound_runtime)}"
  if [ -n "$bound" ] && printf '%s\n' "$sl" | grep -Fxq -- "$bound"; then return 0; fi
  return 1
}

sanitize_log_stream(){
  sed -E "s/hf_[A-Za-z0-9]{8,}/hf_***/g; s|1//[A-Za-z0-9_-]+|1//***|g; s/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/eyJ***/g; s/bot[0-9]+:[A-Za-z0-9_-]+/bot***/g; s/ya29\.[A-Za-z0-9._-]+/ya29.***/g; s/(token|secret|key|cookie|bearer|password|authorization)([=:\"' ]+)[^ ,\"'\}]+/\1\2***/Ig"
}
sanitize_exec_err(){
  printf '%s' "$1" | tr '\r\n' '  ' | sed -E "s/[[:space:]]+/ /g" | sanitize_log_stream | cut -c1-180
}

classify_probe_error(){
  local rc="$1" err="$2"
  echo "$err"
  if is_auth_err "$err"; then return 3; fi
  if [ "$rc" -eq 124 ] || printf '%s\n' "$err" | grep -qiE 'HTTP 429|\b429\b|too many requests|rate[- ]?limit|per[- ]minute|requests per|execute code requests|quota exceeded.*(per|request)|no json-rpc result in sse|token (refresh|\*\*\*) transport error|proxy transport error|proxyerror|cannot connect to proxy|unable to connect to proxy|tunnel connection failed|http transport error|proxy authentication required|(http[s]?|status|code|failed:?)[[:space:]]+407([^0-9a-z_]|$)|(^|[^0-9a-z_])407[[:space:]]+proxy|connectionerror|connection aborted|connection broken|remotedisconnected|brokenpipeerror|broken pipe|sslerror|ssleoferror|eof occurred|chunkedencodingerror|incompleteread|protocolerror|no route to host|nameresolutionerror|connection refused|5[0-9][0-9]|timeout|temporar|connection reset|unavailable|network|deadline_exceeded'; then
    return 2
  fi
  return 1
}

_slot_swap_pid_is_ours(){
  # $1 = pid. True only when /proc/<pid>/cmdline really shows this slot's
  # hot_swap.py; never trust kill -0 alone (a reused PID -- sleep, init, ...
  # -- would otherwise look like a live swap and block self-heal forever).
  local p="$1" cl=""
  [ -n "$p" ] && [ "$p" -gt 1 ] 2>/dev/null || return 1
  cl=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null) || return 1
  [[ "$cl" == *hot_swap.py* ]] || return 1
  [[ "$cl" == *"--slot $M "* || "$cl" == *"--slot $M" ]] || return 1
  return 0
}
_slot_swap_pid_alive(){
  local pf="$M_STATE/switch.pid" p=""
  [ -f "$pf" ] || return 1
  p=$(tr -dc '0-9' < "$pf" 2>/dev/null || true)
  [ -n "$p" ] && [ "$p" -gt 1 ] 2>/dev/null && kill -0 "$p" 2>/dev/null && _slot_swap_pid_is_ours "$p"
}
_slot_swap_lock_busy(){
  local lk="$M_STATE/switch.lock"
  [ -f "$lk" ] || return 1
  if ( exec 9<"$lk"; flock -n 9 ) 2>/dev/null; then return 1; else return 0; fi
}
_slot_swap_active(){
  _slot_swap_pid_alive && return 0
  _slot_swap_lock_busy && return 0
  return 1
}
_clear_stale_swap_markers(){
  local pf="$M_STATE/switch.pid" sf="$M_STATE/switch_state.json" lk="$M_STATE/switch.lock"
  [ -f "$pf" ] || [ -f "$sf" ] || return 0
  # Zombie cleanup runs under the exclusive switch.lock (no TOCTOU): re-read
  # switch.pid inside the lock and verify via /proc that it is really this
  # slot's hot_swap.py before removing markers. A busy lock means a hot-swap
  # owns the slot -- leave everything untouched.
  (
    exec 9>>"$lk" 2>/dev/null || exit 1
    flock -n 9 || exit 1
    local p=""
    if [ -f "$pf" ]; then
      p=$(tr -dc '0-9' < "$pf" 2>/dev/null || true)
      if [ -n "$p" ] && [ "$p" -gt 1 ] 2>/dev/null && kill -0 "$p" 2>/dev/null && _slot_swap_pid_is_ours "$p"; then
        exit 1
      fi
    fi
    log "[$M] clearing stale hot-swap markers (dead switch.pid / free switch.lock)"
    rm -f "$pf" "$sf"
  ) || return 0
}
resolve_slot_tunnel_target(){
  local t_json="$KA/state/tasks/$M.json"
  [ -f "$t_json" ] || return 1
  if _slot_swap_active; then
    return 1
  fi
  _clear_stale_swap_markers
  (
    exec 9>&-
    "${MCP_PY:-python3}" - "$t_json" "${KA_BIN_DIR:-$KA/bin}" "$KA" <<'PY' 2>/dev/null
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
try:
    from kestrel_common import task_extra_local_ports
except ImportError:
    task_extra_local_ports = None
try:
    d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")) or {}
except Exception:
    sys.exit(1)
if isinstance(d, dict) and d.get("status") in ("online", "deploy_failed") and d.get("deploy_mode") == "deploy":
    pt = int(d.get("local_port") or 0)
    pf = str(d.get("profile_id") or "").strip()
    if pt > 0 and pf:
        extras = task_extra_local_ports(d, ka_dir=sys.argv[3]) if task_extra_local_ports else d.get("extra_local_ports")
        ex = ""
        if isinstance(extras, list):
            try:
                ex = ",".join(str(int(x)) for x in extras if int(x) > 0 and int(x) != pt)
            except (TypeError, ValueError):
                ex = ""
        print(f"{pt} {pf}" + (f" {ex}" if ex else ""))
        sys.exit(0)
sys.exit(1)
PY
  )
}

trigger_slot_tunnel_self_heal(){
  local _tw_port="$1" _tw_prof="$2"
  local tf_p="$M_STATE/tunnel-fails" cd_p="$M_STATE/tunnel-heal.cooldown"
  local cd_sec="${KESTREL_TUNNEL_HEAL_COOLDOWN_SEC:-180}" now_ts last_cd=0
  now_ts=$(date +%s)
  if [ -f "$cd_p" ]; then
    last_cd=$(tr -dc '0-9' < "$cd_p" 2>/dev/null || echo 0)
  fi
  if [ "${cd_sec:-0}" -gt 0 ] 2>/dev/null && [ $(( now_ts - ${last_cd:-0} )) -lt "$cd_sec" ]; then
    log "[$M] tunnel self-heal in cooldown ($(( now_ts - ${last_cd:-0} ))s < ${cd_sec}s); deferring"
    return 0
  fi
  local hs_py="$KA/scripts/hot_swap.py"
  [ -f "$hs_py" ] || hs_py="$DEFAULT_KA/scripts/hot_swap.py"
  [ -f "$hs_py" ] || return 0
  if _slot_swap_lock_busy; then
    log "[$M] tunnel self-heal skipped: slot switch.lock is busy (hot-swap in progress)"
    return 0
  fi
  printf '%s\n' "$now_ts" > "$cd_p"
  chmod 600 "$cd_p" 2>/dev/null || true
  rm -f "$tf_p"
  rm -f "$M_STATE/tunnel-loading-since"
  log "[$M] triggering background tunnel/service self-heal via hot_swap.py --force (profile=${_tw_prof}, port=${_tw_port})"
  # Double fork: the inner subshell exits immediately after spawning, so the
  # long-running hot_swap never lingers as a zombie. The outer subshell is not
  # our direct child's job, so there is nothing to wait on here.
  # KESTREL_SWAP_HEALTH_TIMEOUT is passed through ONLY when the operator already
  # exported it; hot_swap.py:_resolve_swap_health_timeout computes the per-profile
  # budget itself (deferred-health profiles get max(1200s, their configured
  # timeout), plain profiles 15s, and an operator value above 1200s is never
  # truncated), so no unconditional :-1200 override may be baked in here.
  ( exec 9>&-; KESTREL_TUNNEL_SELF_HEAL=1 "$MCP_PY" "$hs_py" --slot "$M" --profile "$_tw_prof" --ka-dir "$KA" --force --notify-tg </dev/null >/dev/null 2>&1 & )
}

# Host swap health_path requires llama_swap_hook.py; unlike hot_swap, these
# probes never synthesize /upstream/<model>/health.
resolve_slot_tunnel_probe_path(){
  "${MCP_PY:-python3}" - "$KA/profiles.json" "$KA/state/tasks/$M.json" "$1" 9>&- <<'PY' 2>/dev/null
import json, os, pathlib, sys
config_path, task_path, profile_id = sys.argv[1:]

def _load_dict(p):
    try:
        d = json.loads(pathlib.Path(p).read_text(encoding="utf-8"))
    except Exception:
        return {}
    return d if isinstance(d, dict) else {}

def _norm(v):
    s = str(v or "").strip()
    if not s:
        return ""
    return s if s.startswith("/") else "/" + s

config = _load_dict(config_path) if pathlib.Path(config_path).is_file() else {}
profiles = config.get("profiles") if isinstance(config.get("profiles"), dict) else {}
prof = profiles.get(profile_id)
if not isinstance(prof, dict):
    prof = _load_dict(task_path).get("profile_snapshot") or {}
hp = ""
if isinstance(prof, dict):
    hp = _norm(prof.get("health_path"))
    if not hp:
        ls = prof.get("llama_server")
        if isinstance(ls, dict):
            hp = _norm(ls.get("health_path")) or _norm(ls.get("check_endpoint"))
    if not hp:
        k2 = prof.get("krea2")
        if isinstance(k2, dict):
            hp = _norm(k2.get("health_path")) or _norm(k2.get("check_endpoint"))
    if not hp:
        sw = prof.get("llama_swap")
        dep = str(prof.get("deploy_script") or "").strip()
        if isinstance(sw, dict) and os.path.basename(dep) == "llama_swap_hook.py":
            hp = _norm(sw.get("health_path"))
print(hp or "/health")
PY
}

check_slot_tunnel_watchdog(){
  local meta="" _tw_port="" _tw_prof="" _tw_extra="" _tw_path="${1:-}"
  meta=$(resolve_slot_tunnel_target) || return 0
  read -r _tw_port _tw_prof _tw_extra <<< "$meta"
  [ -n "$_tw_port" ] && [ -n "$_tw_prof" ] || return 0
  if [ -z "$_tw_path" ]; then
    _tw_path=$(resolve_slot_tunnel_probe_path "$_tw_prof") || _tw_path="/health"
  fi
  _tw_path="${_tw_path:-/health}"
  [[ "$_tw_path" == /* ]] || _tw_path="/$_tw_path"
  local p_to="${KESTREL_TUNNEL_PROBE_TIMEOUT_SEC:-3}"
  local all_ports="$_tw_port" p _tw_verdicts _tw_v _tw_i=0 any_bad=0 any_loading=0 primary_loading=0 first=1
  local -a _tw_v_arr=()
  if [ -n "$_tw_extra" ]; then
    all_ports="$_tw_port $(printf '%s' "$_tw_extra" | tr ',' ' ')"
  fi
  # One code+body probe per port: H=healthy 200, L=loading (503, or 200 whose JSON
  # body reports {"loaded": false}), 0=connection refused (port not bound yet),
  # B=hard failure. During sequential dual-engine startup the secondary port is
  # legitimately unbound (curl 000) while the primary is still loading; that must
  # ride the same grace window instead of striking immediately. A hard primary
  # (000/4xx/5xx-other) strikes right away regardless of the extra ports.
  _tw_verdicts=$("${MCP_PY:-python3}" - "$_tw_path" "$p_to" $all_ports 9>&- <<'PY' 2>/dev/null
import json, sys, urllib.error, urllib.request
path, to_s = sys.argv[1], float(sys.argv[2])
ports = []
for x in sys.argv[3:]:
    try:
        ports.append(int(x))
    except ValueError:
        pass
out = []
for p in ports:
    verdict = "B"
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{p}{path}", method="GET")
        with urllib.request.urlopen(req, timeout=to_s) as resp:
            code = int(resp.status)
            if code == 200:
                try:
                    parsed = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
                except Exception:
                    parsed = None
                verdict = "L" if isinstance(parsed, dict) and "loaded" in parsed and parsed.get("loaded") is not True else "H"
                if isinstance(parsed, dict) and str(parsed.get("load_error") or "").strip():
                    verdict = "B"
            elif code == 503:
                try:
                    parsed = json.loads(resp.read(8192).decode("utf-8", errors="replace"))
                except Exception:
                    parsed = None
                verdict = "B" if isinstance(parsed, dict) and str(parsed.get("load_error") or "").strip() else "L"
            else:
                verdict = "B"
    except urllib.error.HTTPError as he:
        verdict = "B"
        if he.code == 503:
            verdict = "L"
            try:
                parsed = json.loads(he.read(8192).decode("utf-8", errors="replace"))
                if isinstance(parsed, dict) and str(parsed.get("load_error") or "").strip():
                    verdict = "B"
            except Exception:
                pass
        he.close()
    except Exception:
        verdict = "0"
    out.append(verdict)
print(" ".join(out))
PY
)
  read -r -a _tw_v_arr <<< "$_tw_verdicts"
  for p in $all_ports; do
    [ -n "$p" ] || continue
    _tw_v="${_tw_v_arr[$_tw_i]:-B}"
    _tw_i=$((_tw_i + 1))
    if [ "$first" -eq 1 ]; then
      first=0
      [ "$_tw_v" = "L" ] && primary_loading=1
    fi
    case "$_tw_v" in
      H) : ;;
      L) any_loading=1 ;;
      0)
        if [ "$primary_loading" -eq 1 ] && [ "$_tw_i" -gt 1 ]; then
          any_loading=1
        else
          any_bad=1
        fi
        ;;
      *) any_bad=1 ;;
    esac
  done
  if [ "$any_bad" -eq 0 ] && [ "$any_loading" -eq 0 ]; then
    rm -f "$M_STATE/tunnel-fails" "$M_STATE/tunnel-loading-since"
    return 0
  fi
  if [ "$any_bad" -eq 0 ]; then
    # Only a healthy 200 counts as ready; 503 (dual engines run --health-loading
    # 503), 200 with {"loaded": false}, and — while the primary port is loading —
    # an unbound secondary port (000) all mean "engine still loading". Tolerate
    # them inside a bounded startup grace window, but a stuck loading state past
    # the grace must still trip the failure counter.
    local ls_p="$M_STATE/tunnel-loading-since" grace="${KESTREL_TUNNEL_LOADING_GRACE_SEC:-600}" now_ts first_ts
    now_ts=$(date +%s)
    first_ts=""
    if [ -f "$ls_p" ]; then
      first_ts=$(tr -dc '0-9' < "$ls_p" 2>/dev/null || echo "")
    fi
    if [ -z "$first_ts" ]; then
      printf '%s\n' "$now_ts" > "$ls_p"
      chmod 600 "$ls_p" 2>/dev/null || true
      log "[$M] tunnel still loading (503/loaded:false/unbound secondary); ${grace}s grace window started"
      return 0
    fi
    if [ $((now_ts - ${first_ts:-0})) -le "$grace" ] 2>/dev/null; then
      log "[$M] tunnel loading within grace ($((now_ts - ${first_ts:-0}))s/${grace}s)"
      return 0
    fi
  fi
  # Grace-expired loading strikes must KEEP the stamp: every subsequent
  # still-loading probe then keeps advancing the failure counter on its own
  # beat until self-heal trips, instead of re-arming a full grace window on
  # the very next probe. Hard failures still clear it (self-heal, a 200 and
  # a slot reset clear it too).
  if [ "$any_bad" -eq 1 ]; then
    rm -f "$M_STATE/tunnel-loading-since"
  fi
  local tf_p="$M_STATE/tunnel-fails" need="${KESTREL_TUNNEL_FAIL_THRESHOLD:-2}" cur_tf=0
  if [ -f "$tf_p" ]; then
    cur_tf=$(tr -dc '0-9' < "$tf_p" 2>/dev/null || echo 0)
  fi
  cur_tf=$(( ${cur_tf:-0} + 1 ))
  printf '%s\n' "$cur_tf" > "$tf_p"
  chmod 600 "$tf_p" 2>/dev/null || true
  log "[$M] local tunnel health failed (${cur_tf}/${need}) on 127.0.0.1:${all_ports// /,}${_tw_path} while remote runtime is alive"
  if [ "$cur_tf" -ge "$need" ]; then
    trigger_slot_tunnel_self_heal "$_tw_port" "$_tw_prof"
  fi
}

probe_exec(){
  if [ "$IDLE_WARN_SEC" -gt 0 ] && [ -f "${KA_BIN_DIR:-$KA/bin}/kestrel_common.py" ]; then
    if ! "${MCP_PY:-python3}" "${KA_BIN_DIR:-$KA/bin}/kestrel_common.py" probe-code 9>&- > "$KA_TMP" 2>/dev/null || [ ! -s "$KA_TMP" ]; then
      printf 'import time\nprint("ka", time.time())\n' > "$KA_TMP"
    fi
  else
    cat > "$KA_TMP" <<'PY'
import time
print("ka", time.time())
PY
  fi
  : > "$OUT"
  local session="" s_rc=0 s_err
  session=$( exec 9>&-; mcp_ensure_session 2>"$OUT" ) || s_rc=$?
  if [ "$s_rc" -ne 0 ] || [ -z "$session" ]; then
    s_err=$(sanitize_exec_err "$(grep -av '^\s*$' "$OUT" 2>/dev/null | tail -1)")
    [ -z "$s_err" ] && s_err="ensure_session failed (rc=$s_rc)"
    printf 'no session: %s\n' "$s_err" > "$OUT"
    classify_probe_error "$s_rc" "no session: $s_err"
    return $?
  fi
  ( exec 9>&-; mcp_exec "$session" < "$KA_TMP" ) > "$OUT" 2>&1 & cpid=$!
  local rc=0
  wait_bounded "$cpid" 90 15 || rc=$?
  cpid=""
  local out; out=$(grep -a '^ka ' "$OUT" | head -1)
  if [ -n "$out" ]; then echo "$out"; return 0; fi
  local err; err=$(grep -av '^\s*$' "$OUT" | tail -1 | sanitize_log_stream | cut -c1-200)
  classify_probe_error "$rc" "$err"
  return $?
}

note_exec_failure(){
  local err_msg="$1" cur_fails="${FAILS[$M]:-0}"
  printf '%s\n' "$cur_fails" > "$M_EXEC_FAILS"
  chmod 600 "$M_EXEC_FAILS" 2>/dev/null || true
  [ "$cur_fails" -ge "$EXEC_ALERT_NEED" ] || return 0
  local should_notify
  should_notify=$(python3 - "$M_EXEC_ALERT" "$M" "$M_ACCT" "$cur_fails" "$EXEC_ALERT_WINDOW" "$err_msg" 9>&- <<'PY'
import json, os, sys, tempfile, time
alert_p, slot, acct, fails_s, win_s, err_msg = sys.argv[1:7]
err_msg = err_msg.encode("utf-8", errors="replace").decode("utf-8", errors="replace")
fails, win, now = int(fails_s), int(win_s), int(time.time())
prev = {}
if os.path.isfile(alert_p):
    try:
        with open(alert_p, "r", encoding="utf-8") as rf:
            prev = json.load(rf) or {}
    except Exception:
        prev = {}
first_ts = int(prev.get("first_ts") or now)
prev_notify = int(prev.get("last_notify_ts") or 0)
notify = (not prev) or (prev_notify <= 0) or ((now - prev_notify) >= win)
last_notify = now if notify else prev_notify
payload = {
    "slot": slot,
    "account": acct,
    "fails": fails,
    "first_ts": first_ts,
    "updated_ts": now,
    "last_notify_ts": last_notify,
    "last_error": err_msg,
}
parent = os.path.dirname(alert_p)
os.makedirs(parent, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=".exec-alert.", dir=parent)
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        json.dump(payload, wf, ensure_ascii=False, indent=2)
    os.replace(tmp, alert_p)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
print("1" if notify else "0")
PY
  )
  if [ "$should_notify" = "1" ]; then
    log "[$M] ALERT consecutive heartbeat failure (${cur_fails}x): $err_msg"
    notify_tg "⚠️ 实例连接异常（账号 $M_ACCT，已连续失败 ${cur_fails} 次）：内核活跃度未推进，正在尝试恢复"
  fi
}

clear_exec_alert(){
  local send_recovery="${1:-0}" had_alert=0
  [ -f "$M_EXEC_ALERT" ] && had_alert=1
  rm -f "$M_EXEC_ALERT" "$M_EXEC_FAILS"
  if [ "$send_recovery" = "1" ] && [ "$had_alert" -eq 1 ]; then
    log "[$M] heartbeat recovered; exec-alert cleared"
    notify_tg "✅ 实例连接已恢复（账号 $M_ACCT）"
  fi
}

handle_auth(){
  local now; now=$(date +%s)
  local since="" fails=""
  if [ -f "$M_AUTH_STATE" ]; then
    read -r since fails < "$M_AUTH_STATE" || true
  fi
  [ -z "$since" ] && since=$now
  [ -z "$fails" ] && fails=0
  fails=$((fails+1))
  echo "$since $fails" > "$M_AUTH_STATE"
  log "[$M] ALERT AUTH failure ($fails): $1 (backoff ${AUTH_BACKOFF}s; window ${AUTH_WINDOW}s; since=$since)"
  if [ $(( now - since )) -ge "$AUTH_WINDOW" ]; then
    touch "$M_AUTH_STOPPED"
    log "[$M] ALERT AUTH window exhausted (${AUTH_WINDOW}s); auth-stopped set, want KEPT; machine will be skipped until a human fixes the login"
    notify_tg "🔑 登录已失效（账号 $M_ACCT）：请重新执行 bin/kestrel-login 完成登录后再恢复保活"
    return 0
  fi
  ( exec 9>&-; sleep "$AUTH_BACKOFF" ) & cpid=$!; wait "$cpid" 2>/dev/null || true; cpid=""
}

clear_auth_state(){ rm -f "$M_AUTH_STATE"; }

# Suffix for heartbeat logs when the account shares an unexpired 429 backoff
# file ($KA/state/quota-backoff/<acct>.json): emits '; backoff=<N>s' or nothing.
heartbeat_backoff_suffix(){
  local acct="$1" bf until_s now_s rem
  [ -n "$acct" ] || return 0
  bf="$KA/state/quota-backoff/${acct}.json"
  [ -f "$bf" ] || return 0
  until_s=$(python3 -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        print(int(float((json.load(f) or {}).get("until") or 0)))
except Exception:
    print(0)
' "$bf" 9>&- 2>/dev/null || echo 0)
  now_s=$(date +%s)
  rem=$(( ${until_s:-0} - now_s ))
  [ "$rem" -gt 0 ] || return 0
  printf '; backoff=%ds' "$rem"
}

note_unknown(){
  local now; now=$(date +%s)
  [ -z "${UNKNOWN_SINCE[$M]}" ] && UNKNOWN_SINCE[$M]=$now
  log "[$M] UNKNOWN ($1) since=${UNKNOWN_SINCE[$M]} (window ${UNKNOWN_WINDOW}s); keeping want; not stopping VM"
  if [ $(( now - UNKNOWN_SINCE[$M] )) -ge "$UNKNOWN_WINDOW" ]; then
    touch "$M_UNKNOWN_ALERT"
    log "[$M] ALERT UNKNOWN window exhausted (${UNKNOWN_WINDOW}s); unknown-alert set; want KEPT; continuing recovery/backoff (VM NOT stopped)"
    UNKNOWN_SINCE[$M]=$now
  fi
}

confirm_gone_step(){
  # 0=absent_and_probe_failed, 1=abort_or_listed_or_transient, 2=auth_handled, 3=probe_recovered
  local exp_bound="$1" st=0 msg
  if ! slot_binding_unchanged "$exp_bound"; then
    log "[$M] gone-check aborted: want cleared or bound runtime changed"
    GONE_STREAK[$M]=0
    return 1
  fi
  runtime_listed "$exp_bound" >/dev/null || st=$?
  msg=$(sanitize_exec_err "$(tail -1 "$OUT.s" 2>/dev/null)")
  slot_binding_unchanged "$exp_bound" || { GONE_STREAK[$M]=0; return 1; }
  if [ $st -eq 3 ]; then handle_auth "list_runtimes: $msg"; return 2; fi
  if [ $st -eq 2 ]; then note_unknown "list_runtimes transient: $msg"; return 1; fi
  if [ $st -eq 0 ]; then log "[$M] gone-check: runtime listed again"; GONE_STREAK[$M]=0; UNKNOWN_SINCE[$M]=""; return 1; fi
  st=0
  probe_exec >/dev/null || st=$?
  msg=$(sanitize_exec_err "$(tail -1 "$OUT" 2>/dev/null)")
  slot_binding_unchanged "$exp_bound" || { GONE_STREAK[$M]=0; return 1; }
  if [ $st -eq 0 ]; then log "[$M] gone-check: probe ok (false-empty recovered)"; GONE_STREAK[$M]=0; UNKNOWN_SINCE[$M]=""; return 3; fi
  if [ $st -eq 3 ]; then handle_auth "probe: $msg"; return 2; fi
  if [ $st -eq 2 ]; then note_unknown "probe transient"; return 1; fi
  return 0
}

confirm_gone(){
  # Return codes: 0=gone confirmed, 1=not gone/transient/binding-changed, 2=auth handled, 3=probe recovered.
  local exp_bound="$1" i step_rc
  GONE_STREAK[$M]=0
  for i in $(seq 1 "$GONE_NEED"); do
    check_gen
    step_rc=0
    confirm_gone_step "$exp_bound" || step_rc=$?
    [ "$step_rc" -ne 0 ] && return "$step_rc"
    GONE_STREAK[$M]=$((GONE_STREAK[$M]+1))
    log "[$M] gone-check confirm ${GONE_STREAK[$M]}/$GONE_NEED (not listed + probe failed)"
    [ "${GONE_STREAK[$M]}" -ge "$GONE_NEED" ] && return 0
    ( exec 9>&-; sleep "$GONE_PAUSE" ) & cpid=$!; wait "$cpid" 2>/dev/null || true; cpid=""
  done
  return 1
}

mark_dead(){
  local exp_bound="${1:-}"
  if [ -n "$exp_bound" ] && ! slot_binding_unchanged "$exp_bound"; then
    log "[$M] skipping mark_dead: want cleared or bound runtime changed"
    return 0
  fi
  if declare -p FAILS 2>/dev/null | grep -q 'declare -A'; then FAILS[$M]=0; fi
  touch "$M_DEAD"
  rm -f "${M_EXEC_ALERT:-$M_STATE/exec-alert}" "${M_EXEC_FAILS:-$M_STATE/exec-fails}" "$M_STATE/tunnel-fails" "$M_STATE/tunnel-loading-since" "$M_STATE/tunnel-heal.cooldown" "$M_STATE/idle_guard.json" "$M_STATE/mcp_session" "$M_STATE/connection.json"
  if [ -f "$KA/state/tasks/$M.json" ]; then
    python3 - "$KA" "$M" 9>&- <<'PY' >/dev/null 2>&1 || true
import fcntl, json, os, sys, tempfile, time
ka, slot = sys.argv[1], sys.argv[2]
t_dir = os.path.join(ka, "state", "tasks")
t_path = os.path.join(t_dir, f"{slot}.json")
lock_p = os.path.join(ka, "state", "tasks.lock")
os.makedirs(os.path.dirname(lock_p), exist_ok=True)
with open(lock_p, "a+", encoding="utf-8") as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
    if os.path.isfile(t_path):
        with open(t_path, "r", encoding="utf-8") as rf:
            data = json.load(rf) or {}
        if isinstance(data, dict):
            data["status"] = "dead"
            data["last_error"] = "runtime_gone"
            data["updated_at"] = time.time()
            fd, tmp = tempfile.mkstemp(prefix=f".{slot}.", dir=t_dir)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as wf:
                    json.dump(data, wf, ensure_ascii=False, indent=2)
                os.replace(tmp, t_path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
PY
  fi
  log "[$M] ALERT runtime gone (authoritative ${GONE_NEED}x; last ok exec ${LAST_OK[$M]:-none}); dead flag set; NOT restarting — waiting for human/agent re-arm"
  notify_tg "🚨 实例连接已中断（账号 $M_ACCT）：已多次确认无法恢复，已暂停保活，请手动重新启动实例"
}

cu_balance(){
  local acct="$1" mode="${2:-balance}" tf py_bin kr_py raw_u _px=""
  is_valid_acct_name "$acct" || return 0
  tf=$(token_file_of "$acct") || return 0
  [ -n "$tf" ] && [ -f "$tf" ] || return 0
  [ -x "$CC" ] || return 0
  if [ -x "$KA/.venv/bin/python" ]; then
    py_bin="$KA/.venv/bin/python"
  elif [ -x "$KA/venv/bin/python" ]; then
    py_bin="$KA/venv/bin/python"
  else
    py_bin="$(command -v python3 || echo python3)"
  fi
  if declare -F account_proxy_of >/dev/null 2>&1; then
    _px=$(account_proxy_of "$acct" 2>/dev/null) || return 0
  elif [ -f "${KA_BIN_DIR:-$KA/bin}/kestrel_common.py" ]; then
    _px=$("$py_bin" "${KA_BIN_DIR:-$KA/bin}/kestrel_common.py" account-proxy --ka "$KA" --account "$acct" 9>&- 2>/dev/null) || return 0
  elif [ -n "${DEFAULT_KA:-}" ] && [ -f "$DEFAULT_KA/bin/kestrel_common.py" ]; then
    _px=$("$py_bin" "$DEFAULT_KA/bin/kestrel_common.py" account-proxy --ka "$KA" --account "$acct" 9>&- 2>/dev/null) || return 0
  fi
  kr_py="${KA_BIN_DIR:-$KA/bin}/colab_keyring.py"
  if [ ! -f "$kr_py" ] && [ -n "${DEFAULT_KA:-}" ] && [ -f "$DEFAULT_KA/bin/colab_keyring.py" ]; then
    kr_py="$DEFAULT_KA/bin/colab_keyring.py"
  fi
  if [ -f "$kr_py" ]; then
    raw_u=$(timeout -k 10 60 "$py_bin" "$kr_py" exec --token-file "$tf" --proxy "$_px" "$KA" "$acct" "$CC" usage 9>&- 2>/dev/null || true)
  elif [ -n "$_px" ]; then
    raw_u=$(COLAB_CLI_TOKEN="$tf" KESTREL_ACCOUNT_PROXY="$_px" HTTP_PROXY="$_px" http_proxy="$_px" HTTPS_PROXY="$_px" https_proxy="$_px" ALL_PROXY="$_px" all_proxy="$_px" NO_PROXY="127.0.0.1,localhost,::1" no_proxy="127.0.0.1,localhost,::1" timeout -k 10 60 "$CC" usage 9>&- 2>/dev/null || true)
  else
    raw_u=$(env -u KESTREL_ACCOUNT_PROXY -u HTTP_PROXY -u http_proxy -u HTTPS_PROXY -u https_proxy -u ALL_PROXY -u all_proxy COLAB_CLI_TOKEN="$tf" timeout -k 10 60 "$CC" usage 9>&- 2>/dev/null || true)
  fi
  if [ "$mode" = "raw" ]; then
    printf '%s\n' "$raw_u"
  else
    printf '%s\n' "$raw_u" | sed -n 's/^Current balance: *\([0-9][0-9.]*\).*/\1/p' | head -1
  fi
}

tier_of(){
  local a="$1"
  is_valid_acct_name "$a" || return 0
  if [ -f "$KA/profiles.json" ]; then
    python3 -c '
import json, pathlib, sys
raw = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")) or {}
ac = raw.get("accounts")
if isinstance(ac, dict) and isinstance(ac.get(sys.argv[2]), dict):
    print(str(ac[sys.argv[2]].get("tier") or "").strip())
' "$KA/profiles.json" "$a" 9>&- 2>/dev/null || true
  fi
}

machine_wanted_alive(){
  [ -f "$KA/want/$1" ] && [ ! -f "$KA/dead/$1" ]
}

resolve_ka_py(){
  if [ -n "${MCP_PY:-}" ] && [ -x "${MCP_PY}" ]; then
    printf '%s' "$MCP_PY"
  elif [ -x "$KA/.venv/bin/python" ]; then
    printf '%s' "$KA/.venv/bin/python"
  elif [ -x "$KA/venv/bin/python" ]; then
    printf '%s' "$KA/venv/bin/python"
  elif [ -x "$DEFAULT_KA/.venv/bin/python" ]; then
    printf '%s' "$DEFAULT_KA/.venv/bin/python"
  else
    command -v python3 || printf 'python3'
  fi
}

resolve_ka_tg_bot(){
  if [ -f "$KA/scripts/tg_bot.py" ]; then
    printf '%s' "$KA/scripts/tg_bot.py"
  elif [ -f "$DEFAULT_KA/scripts/tg_bot.py" ]; then
    printf '%s' "$DEFAULT_KA/scripts/tg_bot.py"
  else
    printf ''
  fi
}

extract_probe_act_ts(){
  local line="$1"
  if [[ "$line" =~ act=([0-9]+) ]]; then
    printf '%s' "${BASH_REMATCH[1]}"
  else
    printf '0'
  fi
}

extract_probe_remote_now(){
  local line="$1"
  if [[ "$line" =~ ^ka[[:space:]]+([0-9]+) ]]; then
    printf '%s' "${BASH_REMATCH[1]}"
  else
    printf '0'
  fi
}

slot_idle_warned_on_disk(){
  local ig="$KA/state/$1/idle_guard.json"
  [ -f "$ig" ] && grep -Fq '"warned"' "$ig" 2>/dev/null
}

slot_probe_is_due(){
  local s="$1" cur_now="$2" lp="${LAST_PROBE_EPOCH[$1]:-}" nd="${NEXT_IDLE_EPOCH[$1]:-}"
  [ "$ONCE_MODE" -eq 1 ] && return 0
  [ -z "$lp" ] && return 0
  [ $(( cur_now - lp )) -ge "$INT" ] && return 0
  if [ "$IDLE_WARN_SEC" -gt 0 ]; then
    if [ -n "$nd" ]; then
      [ "$cur_now" -ge "$nd" ] && return 0
      return 1
    fi
    slot_idle_warned_on_disk "$s" && return 0
  fi
  return 1
}

quota_backoff_remaining_sec(){
  local acct="$1" bf until_s now_s rem
  [ -n "$acct" ] || { printf '0'; return 0; }
  bf="$KA/state/quota-backoff/${acct}.json"
  [ -f "$bf" ] || { printf '0'; return 0; }
  until_s=$("${MCP_PY:-python3}" -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        print(int(float((json.load(f) or {}).get("until") or 0)))
except Exception:
    print(0)
' "$bf" 9>&- 2>/dev/null || echo 0)
  now_s=$(date +%s)
  rem=$(( ${until_s:-0} - now_s ))
  if [ "$rem" -gt 0 ]; then printf '%s' "$rem"; else printf '0'; fi
}

defer_slot_idle_retry(){
  local s="$1" acct="$2" now_s delay bo_rem cur_nd="${NEXT_IDLE_EPOCH[$1]:-}"
  if [ "$IDLE_WARN_SEC" -le 0 ] || [ ! -f "$KA/want/$s" ] || [ -f "$KA/dead/$s" ] || [ -f "$KA/state/$s/auth-stopped" ]; then
    NEXT_IDLE_EPOCH[$s]=""
    return 0
  fi
  if [ -z "$cur_nd" ] && ! slot_idle_warned_on_disk "$s"; then
    return 0
  fi
  now_s=$(date +%s)
  delay="$IDLE_POLL_SEC"
  bo_rem=$(quota_backoff_remaining_sec "$acct")
  if [ "${bo_rem:-0}" -gt "$delay" ] 2>/dev/null; then
    delay="$bo_rem"
  fi
  [ "$delay" -lt 1 ] && delay=1
  if [ -z "$cur_nd" ] || [ "$cur_nd" -lt $(( now_s + delay )) ]; then
    NEXT_IDLE_EPOCH[$s]=$(( now_s + delay ))
  fi
}

slot_idle_loading_or_deploying(){
  _slot_swap_active && return 0
  local ls_p="$M_STATE/tunnel-loading-since" grace="${KESTREL_TUNNEL_LOADING_GRACE_SEC:-600}" now_ts first_ts
  if [ -f "$ls_p" ]; then
    now_ts=$(date +%s)
    first_ts=$(tr -dc '0-9' < "$ls_p" 2>/dev/null || echo "")
    if [ -n "$first_ts" ] && [ $(( now_ts - first_ts )) -le "$grace" ] 2>/dev/null; then
      return 0
    fi
  fi
  local t_json="$KA/state/tasks/$M.json"
  [ -f "$t_json" ] || return 1
  # F2: a sniping/deploying task older than KESTREL_STATE_STALE_SEC with no live
  # sniper process/unit and no active hot-swap is a stuck leftover. Advance it
  # atomically (under tasks.lock, fd 9 closed) so idle auto-stop and /switch
  # recover instead of being skipped forever.
  local _st_out="" _st_kind="" _st_new=""
  _st_out=$( exec 9>&-; "${MCP_PY:-python3}" "${KA_BIN_DIR:-$KA/bin}/kestrel_common.py" stale-task-eval "$KA" "$M" 2>/dev/null ) || _st_out=""
  if [ -z "$_st_out" ]; then
    # S3 fail-safe: a broken/absent CLI must never fail-open into shutting down
    # a slot that is still sniping/deploying. Fall back to the raw task status.
    if grep -Eq '"status"[[:space:]]*:[[:space:]]*"(sniping|deploying)"' "$t_json" 2>/dev/null; then
      log "[$M] stale-task-eval unavailable; conservatively keeping sniping/deploying task exempt from idle shutdown"
      return 0
    fi
    return 1
  fi
  read -r _st_kind _st_new <<< "$_st_out"
  case "$_st_kind" in
    busy) return 0 ;;
    stale)
      if [ "$_st_new" = "deploy_failed" ]; then
        log "[$M] ALERT stale deploying state exceeded stale timeout; marked deploy_failed (stale_deploy_timeout); releasing idle guard"
        notify_tg "⚠️ 实例部署状态超时（账号 $M_ACCT），已标记为部署失败并恢复闲置保护"
      elif [ "$_st_new" = "online" ]; then
        log "[$M] stale deploying state but the local service answers 200; marked online and releasing idle guard"
      elif [ "$_st_new" = "stopped" ]; then
        log "[$M] stale sniping state exceeded stale timeout; marked stopped (stale_snipe_timeout)"
      else
        log "[$M] stale sniping/deploying state detected (no live sniper/swap); idle guard no longer exempt"
      fi
      return 1 ;;
    *) return 1 ;;
  esac
}

reconcile_slot_orphans(){
  # F1 resident reconciler: clear crash-leftover create-inflight markers and
  # alert (never blind-delete) on unmanaged billable runtimes. Cloud auto-reap
  # only happens with KESTREL_RECONCILE_AUTO_REAP=1.
  [ "$RECONCILE_INTERVAL_SEC" -gt 0 ] 2>/dev/null || return 0
  local now_s; now_s=$(date +%s)
  if [ "$LAST_RECONCILE_EPOCH" -gt 0 ] && [ $(( now_s - LAST_RECONCILE_EPOCH )) -lt "$RECONCILE_INTERVAL_SEC" ]; then
    return 0
  fi
  LAST_RECONCILE_EPOCH=$now_s
  local py_b="${MCP_PY:-python3}" out="" line kind body rc=0 to_s="${KESTREL_RECONCILE_TIMEOUT_SEC:-120}"
  [ -f "${KA_BIN_DIR:-$KA/bin}/kestrel_common.py" ] || return 0
  [ -f "$MCP_ACCT_BIN" ] || return 0
  # S2: bound the whole pass so a hung MCP call can never stall the heartbeat loop.
  case "$to_s" in ''|*[!0-9]*) to_s=120 ;; esac
  [ "$to_s" -gt 0 ] 2>/dev/null || to_s=120
  out=$( exec 9>&-; timeout "$to_s" "$py_b" "${KA_BIN_DIR:-$KA/bin}/kestrel_common.py" reconcile "$KA" "$MCP_ACCT_BIN" 2>/dev/null ) || rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    log "WARN: orphan reconcile timed out after ${to_s}s; skipping this pass"
    return 0
  fi
  if [ "$rc" -ne 0 ] || [ -z "$out" ]; then
    return 0
  fi
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    kind="${line%% *}"
    body="${line#* }"
    [ "$kind" = "$line" ] && body=""
    case "$kind" in
      NOTIFY) notify_tg "$body" ;;
      LOG) log "$body" ;;
    esac
  done <<< "$out"
}

dispatch_idle_tg_warn(){
  local slot="$1" idle_s="$2" grace_s="$3" py_b bot_py idle_m grace_m
  py_b=$(resolve_ka_py)
  bot_py=$(resolve_ka_tg_bot)
  if [ -n "$bot_py" ] && KESTREL_HOME="$KA" KA_DIR="$KA" timeout 20 "$py_b" "$bot_py" --idle-warn "$slot" --idle-sec "$idle_s" --grace-sec "$grace_s" 9>&- >/dev/null 2>&1; then
    return 0
  fi
  idle_m=$(( (idle_s + 59) / 60 ))
  grace_m=$(( (grace_s + 59) / 60 ))
  notify_tg "⏰ 闲置预警（账号 $M_ACCT）：实例已连续闲置约 ${idle_m} 分钟，若 ${grace_m} 分钟内仍无新调用将自动停止计费"
}

dispatch_idle_tg_clear(){
  local slot="$1" mode="$2" msg_id="${3:-0}" py_b bot_py
  py_b=$(resolve_ka_py)
  bot_py=$(resolve_ka_tg_bot)
  if [ -n "$bot_py" ] && KESTREL_HOME="$KA" KA_DIR="$KA" timeout 20 "$py_b" "$bot_py" --idle-clear "$slot" --idle-clear-mode "$mode" --message-id "$msg_id" 9>&- >/dev/null 2>&1; then
    return 0
  fi
  if [ "$mode" = "resumed" ]; then
    notify_tg "🟢 已检测到新调用（账号 $M_ACCT）：实例已恢复活跃，已取消本次自动停止"
  fi
}

cleanup_idle_stopped_ports(){
  local slot="$1" py_b bot_py
  py_b=$(resolve_ka_py)
  bot_py=$(resolve_ka_tg_bot)
  if [ -n "$bot_py" ]; then
    KESTREL_HOME="$KA" KA_DIR="$KA" timeout 15 "$py_b" "$bot_py" --cleanup-slot-ports "$slot" 9>&- >/dev/null 2>&1 || true
  fi
}

while true; do
  check_gen
  discover_machines
  reconcile_slot_orphans
  now=$(date +%s); gap=$(( now - last_loop )); last_loop=$now
  [ $gap -gt $GAPX ] && log "GAP ${gap}s since previous loop (box suspended/frozen? no keepalive exec in that window)"
  declare -A _PASS_PROBED=() _PASS_ACT=() _PASS_RNOW=() _PASS_BOUND=() _ATTEMPTED_PROBE=()

  for _m in $MACHINES; do
    setup_machine "$_m" || continue
    if [ -f "$M_STOP_PENDING" ]; then
      NEXT_IDLE_EPOCH[$M]=""
      log "[$M] stop-pending present; retrying protective stop"
      if protective_stop_machine "pending-retry"; then
        cleanup_idle_stopped_ports "$M"
        log "[$M] stop-pending cleared after successful stop"
      else
        log "[$M] ALERT stop-pending retry FAILED; will retry next loop"
      fi
      continue
    fi
    if [ ! -f "$M_WANT" ]; then
      FAILS[$M]=0
      NEXT_IDLE_EPOCH[$M]=""
      continue
    fi
    if [ -f "$M_DEAD" ] || [ -f "$M_AUTH_STOPPED" ]; then
      NEXT_IDLE_EPOCH[$M]=""
      continue
    fi
    orig_bound=$(read_bound_runtime)
    if [ -z "$orig_bound" ]; then
      NEXT_IDLE_EPOCH[$M]=""
      log "[$M] want set but no bound runtime identity; cannot heartbeat (driver should have written bound/$M)"
      continue
    fi
    slot_probe_is_due "$M" "$(date +%s)" || continue
    if [ ! -f "$M_EXEC_FAILS" ] && [ "${FAILS[$M]:-0}" -gt 0 ]; then
      FAILS[$M]=0
    fi
    prc=0
    _ATTEMPTED_PROBE[$M]=1
    _ka_t0=$(date +%s.%N 2>/dev/null || true)
    case "$_ka_t0" in *N*|'') _ka_t0=$(date +%s) ;; esac
    out=$(probe_exec) || prc=$?
    LAST_PROBE_EPOCH[$M]=$(date +%s)
    _ka_t1=$(date +%s.%N 2>/dev/null || true)
    case "$_ka_t1" in *N*|'') _ka_t1=$(date +%s) ;; esac
    _ka_hb_elapsed=$(LC_ALL=C awk -v t0="$_ka_t0" -v t1="$_ka_t1" 'BEGIN{d=t1-t0; if(d<0)d=0; printf "%.1f", d}' 2>/dev/null || echo "0")
    if [ $prc -ne 0 ] && ! slot_binding_unchanged "$orig_bound"; then
      log "[$M] want cleared or bound runtime changed during probe; skipping failure handling"
      FAILS[$M]=0
      GONE_STREAK[$M]=0
      continue
    fi
    if [ $prc -eq 0 ]; then
      FAILS[$M]=0; clear_auth_state; clear_exec_alert 1; GONE_STREAK[$M]=0; UNKNOWN_SINCE[$M]=""
      rm -f "$M_UNKNOWN_ALERT"
      LAST_OK[$M]=$(date '+%F %T')
      _ka_hb_bo=$(heartbeat_backoff_suffix "$M_ACCT")
      log "[$M] ok (${_ka_hb_elapsed}s)${_ka_hb_bo}"
      irc=0
      verify_bound_identity "$orig_bound" || irc=$?
      if [ $irc -eq 4 ] || [ $irc -eq 5 ]; then
        if slot_binding_unchanged "$orig_bound"; then
          quarantine_identity "healthy probe but identity irc=$irc (bound=$(read_bound_runtime) listed=$(listed_runtimes | tr '\n' ' '))"
        fi
        continue
      fi
      [ $irc -eq 0 ] && rm -f "$M_IDENTITY_ALERT"
      if slot_binding_unchanged "$orig_bound"; then
        check_slot_tunnel_watchdog
        _PASS_PROBED[$M]=1
        _PASS_BOUND[$M]="$orig_bound"
        _PASS_ACT[$M]=$(extract_probe_act_ts "$out")
        _PASS_RNOW[$M]=$(extract_probe_remote_now "$out")
      fi
    elif [ $prc -eq 3 ]; then
      handle_auth "$(sanitize_exec_err "$out")"
    elif [ $prc -eq 2 ]; then
      FAILS[$M]=$((FAILS[$M]+1))
      _clean_err=$(sanitize_exec_err "$out")
      log "[$M] exec transient (${FAILS[$M]}) (network/5xx/timeout; ${_ka_hb_elapsed}s): $_clean_err"
      note_exec_failure "$_clean_err"
    else
      FAILS[$M]=$((FAILS[$M]+1))
      _clean_err=$(sanitize_exec_err "$out")
      log "[$M] exec failed (${FAILS[$M]}; ${_ka_hb_elapsed}s): $_clean_err"
      sst=0
      runtime_listed "$orig_bound" >/dev/null || sst=$?
      if ! slot_binding_unchanged "$orig_bound"; then
        log "[$M] want cleared or bound runtime changed after list_runtimes; skipping"
        FAILS[$M]=0
        continue
      fi
      if [ $sst -eq 3 ]; then handle_auth "list_runtimes after exec fail"; continue; fi
      if [ $sst -eq 2 ]; then
        note_unknown "list_runtimes query failed/timeout"
        note_exec_failure "$_clean_err"
      elif [ $sst -eq 0 ]; then
        rm -f "$M_STATE/mcp_session"
        log "[$M] runtime still listed; cleared cached mcp_session and will retry"
        note_exec_failure "$_clean_err"
      else
        log "[$M] runtime not listed; starting gone confirmation (list+probe, $GONE_NEED x)"
        _cgrc=0
        confirm_gone "$orig_bound" || _cgrc=$?
        if ! slot_binding_unchanged "$orig_bound"; then
          FAILS[$M]=0
          GONE_STREAK[$M]=0
          continue
        fi
        if [ "$_cgrc" -eq 0 ]; then
          mark_dead "$orig_bound"
        elif [ "$_cgrc" -eq 3 ]; then
          FAILS[$M]=0; clear_auth_state; clear_exec_alert 1
          rm -f "$M_UNKNOWN_ALERT"
          LAST_OK[$M]=$(date '+%F %T')
        elif [ "$_cgrc" -ne 2 ]; then
          note_exec_failure "$_clean_err"
        fi
      fi
    fi
  done
  unset KESTREL_ACCOUNT_PROXY

  for _m in $MACHINES; do
    if [ "${_ATTEMPTED_PROBE[$_m]:-0}" = "1" ] && [ "${_PASS_PROBED[$_m]:-0}" != "1" ]; then
      defer_slot_idle_retry "$_m" "$(acct_of "$_m")"
    fi
  done

  declare -A _SEEN_ACCTS=()
  _ACCT_ARR=()
  _CFG_ARR=()
  if [ -f "$KA/profiles.json" ]; then
    mapfile -t _CFG_ARR < <(python3 -c 'import json,pathlib,sys; ac=(json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")) or {}).get("accounts"); [print(str(k).strip()) for k,v in (ac.items() if isinstance(ac,dict) else ()) if isinstance(v,dict)]' "$KA/profiles.json" 9>&- 2>/dev/null || true)
  fi
  for _ca in "${_CFG_ARR[@]}"; do
    if is_valid_acct_name "$_ca" && [ -z "${_SEEN_ACCTS[$_ca]:-}" ]; then
      _SEEN_ACCTS[$_ca]=1
      _ACCT_ARR+=("$_ca")
    fi
  done
  for _m in $MACHINES; do
    _ma=$(acct_of "$_m")
    if is_valid_acct_name "$_ma" && [ -z "${_SEEN_ACCTS[$_ma]:-}" ]; then
      _SEEN_ACCTS[$_ma]=1
      _ACCT_ARR+=("$_ma")
    fi
  done
  _ACCT_LIST="${_ACCT_ARR[*]}"
  for _acct in $_ACCT_LIST; do
    _wanted=0
    for _m in $MACHINES; do
      [ "$(acct_of "$_m")" = "$_acct" ] && machine_wanted_alive "$_m" && _wanted=1
    done
    [ "$_wanted" -eq 1 ] || continue
    _atier=$(tier_of "$_acct" | tr '[:upper:]' '[:lower:]')
    if [ "$_atier" = "free" ] || [ "$_atier" = "subscription_tier_free" ]; then
      ACCT_FREE_EXEMPT[$_acct]=1
      continue
    fi
    _cu_now=$(date +%s)
    _last_cu="${LAST_CU_EPOCH[$_acct]:-}"
    if [ "$ONCE_MODE" -ne 1 ] && [ -n "$_last_cu" ] && [ $(( _cu_now - _last_cu )) -lt "$INT" ]; then
      continue
    fi
    LAST_CU_EPOCH[$_acct]="$_cu_now"
    _U_RAW=$(cu_balance "$_acct" raw)
    _STIER=$(printf '%s\n' "$_U_RAW" | sed -n 's/^Subscription tier: *\([^\r\n]*\).*/\1/p' | head -1)
    if [ -n "$_STIER" ] && printf '%s' "$_STIER" | grep -qiE 'free|none'; then
      ACCT_FREE_EXEMPT[$_acct]=1
      continue
    fi
    B=$(printf '%s\n' "$_U_RAW" | sed -n 's/^Current balance: *\([0-9][0-9.]*\).*/\1/p' | head -1)
    R=$(printf '%s\n' "$_U_RAW" | sed -n 's/^Usage rate: *\([0-9][0-9.]*\).*/\1/p' | head -1)
    A=$(printf '%s\n' "$_U_RAW" | sed -n 's/^Active assignments: *\([0-9][0-9]*\).*/\1/p' | head -1)
    if [ -n "$R" ] && [ -n "$A" ] && awk -v r="$R" -v a="$A" 'BEGIN{exit !(r+0 == 0 && a+0 >= 1)}'; then
      ACCT_FREE_EXEMPT[$_acct]=1
      continue
    fi
    ACCT_FREE_EXEMPT[$_acct]=0
    if [ -n "$B" ] && awk -v b="$B" -v m="$CU_MIN" 'BEGIN{exit !(b+0 < m+0)}'; then
      for _m in $MACHINES; do
        [ "$(acct_of "$_m")" = "$_acct" ] || continue
        machine_wanted_alive "$_m" || continue
        setup_machine "$_m" || continue
        _cu_bound=$(read_bound_runtime)
        irc=0
        verify_bound_identity "$_cu_bound" || irc=$?
        if [ $irc -eq 4 ] || [ $irc -eq 5 ]; then
          _had_id_alert=0
          [ -f "$M_IDENTITY_ALERT" ] && _had_id_alert=1
          quarantine_identity "CU-low but identity irc=$irc; refusing protective stop"
          [ "$_had_id_alert" -eq 0 ] && notify_tg "⚠️ 余额低于保护阈值（当前 $B，阈值 $CU_MIN），停止实例被身份校验阻塞（账号 $M_ACCT），实例仍在计费，将自动重试"
          continue
        fi
        protective_stop_machine "CU $B < $CU_MIN (account $_acct)" || true
      done
      unset KESTREL_ACCOUNT_PROXY
    fi
  done

  if [ "$IDLE_WARN_SEC" -gt 0 ] && [ -f "${KA_BIN_DIR:-$KA/bin}/kestrel_common.py" ]; then
    for _m in $MACHINES; do
      [ "${_PASS_PROBED[$_m]:-0}" = "1" ] || continue
      setup_machine "$_m" || continue
      if [ -f "$M_STOP_PENDING" ] || [ -f "$M_DEAD" ] || ! slot_binding_unchanged "${_PASS_BOUND[$_m]}"; then
        NEXT_IDLE_EPOCH[$M]=""
        continue
      fi
      if slot_idle_loading_or_deploying; then
        if slot_idle_warned_on_disk "$M"; then
          NEXT_IDLE_EPOCH[$M]=$(( $(date +%s) + IDLE_POLL_SEC ))
        else
          NEXT_IDLE_EPOCH[$M]=""
        fi
        continue
      fi
      _id_exempt=0
      if [ "${ACCT_FREE_EXEMPT[$M_ACCT]:-0}" = "1" ]; then
        _id_exempt=1
      fi
      _id_now=$(date +%s)
      _id_res=$("${MCP_PY:-python3}" "${KA_BIN_DIR:-$KA/bin}/kestrel_common.py" idle-eval "$KA" "$M" "${_PASS_BOUND[$_m]}" "$_id_now" "$IDLE_WARN_SEC" "$IDLE_GRACE_SEC" "${_PASS_ACT[$_m]:-0}" "$_id_exempt" "${_PASS_RNOW[$_m]:-0}" 9>&- 2>/dev/null || true)
      [ -n "$_id_res" ] || continue
      read -r _id_act _id_st _id_sec _id_due _id_msg <<< "$_id_res"
      case "$_id_act" in
        warn)
          log "[$M] ALERT idle ${_id_sec}s (>= ${IDLE_WARN_SEC}s); sending Telegram idle warning (${IDLE_GRACE_SEC}s grace)"
          dispatch_idle_tg_warn "$M" "$_id_sec" "$IDLE_GRACE_SEC"
          ;;
        resumed)
          log "[$M] idle activity resumed during warning grace; auto-shutdown cancelled"
          dispatch_idle_tg_clear "$M" "resumed" "$_id_msg"
          ;;
        shutdown)
          log "[$M] idle grace expired (${_id_sec}s idle, grace ${IDLE_GRACE_SEC}s); initiating protective idle shutdown"
          if protective_stop_machine "闲置 $(( (_id_sec + 59) / 60 )) 分钟无调用" "protective_stop_idle_timeout"; then
            NEXT_IDLE_EPOCH[$M]=""
            [ "${_id_msg:-0}" -gt 0 ] 2>/dev/null && dispatch_idle_tg_clear "$M" "stopped" "$_id_msg"
            cleanup_idle_stopped_ports "$M"
            continue
          fi
          _id_due="$IDLE_POLL_SEC"
          ;;
      esac
      if [ "$_id_st" = "warned" ]; then
        _id_step="$IDLE_POLL_SEC"
        if [ "${_id_due:-0}" -gt 0 ] 2>/dev/null && [ "$_id_due" -lt "$_id_step" ]; then
          _id_step="$_id_due"
        fi
        [ "$_id_step" -lt 1 ] && _id_step=1
        NEXT_IDLE_EPOCH[$M]=$(( _id_now + _id_step ))
      elif [ "${_id_due:-0}" -gt 0 ] 2>/dev/null; then
        NEXT_IDLE_EPOCH[$M]=$(( _id_now + _id_due ))
      else
        NEXT_IDLE_EPOCH[$M]=""
      fi
    done
    unset KESTREL_ACCOUNT_PROXY
  fi

  if [ "$ONCE_MODE" -eq 1 ]; then
    break
  fi
  _sleep_sec="$INT"
  if [ "$IDLE_WARN_SEC" -gt 0 ]; then
    _sl_now=$(date +%s)
    for _m in $MACHINES; do
      machine_wanted_alive "$_m" || continue
      _nd="${NEXT_IDLE_EPOCH[$_m]:-}"
      [ -n "$_nd" ] || continue
      _rem=$(( _nd - _sl_now ))
      [ "$_rem" -lt 1 ] && _rem=1
      if [ "$_rem" -lt "$_sleep_sec" ]; then
        _sleep_sec="$_rem"
      fi
    done
  fi
  ( exec 9>&-; sleep "$_sleep_sec" ) & cpid=$!; wait "$cpid" 2>/dev/null || true; cpid=""
done
