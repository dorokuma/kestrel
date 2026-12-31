# MCP transport helpers for the Kestrel unified Colab keepalive. Source only.
#
# Callers must set D (Kestrel home directory) before sourcing:
#  - Direct HTTPS egress to https://colaboratory.googleapis.com/mcp via colab_mcp.py
#  - Per-slot bound runtime & kernel session files are passed via
#    $MCP_BOUND_FILE / $MCP_SESSION_FILE before each slot's calls.
#  - Tokens are never printed; balance/usage checks stay on the Colab CLI.

if [ -z "${D:-}" ]; then
  echo "mcp_lib.sh: caller must set D (Kestrel home) before sourcing" >&2
  return 1 2>/dev/null || exit 1
fi

_MCP_LIB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -z "${MCP_PY:-}" ]; then
  if [ -x "$D/.venv/bin/python" ]; then
    MCP_PY="$D/.venv/bin/python"
  elif [ -x "$D/venv/bin/python" ]; then
    MCP_PY="$D/venv/bin/python"
  elif [ -x "$_MCP_LIB_ROOT/.venv/bin/python" ]; then
    MCP_PY="$_MCP_LIB_ROOT/.venv/bin/python"
  else
    MCP_PY="$(command -v python3 || echo python3)"
  fi
fi
if [ -z "${MCP_BIN:-}" ]; then
  if [ -f "$D/bin/colab_mcp.py" ]; then
    MCP_BIN="$D/bin/colab_mcp.py"
  else
    MCP_BIN="$_MCP_LIB_ROOT/bin/colab_mcp.py"
  fi
fi
MCP_QUOTA_PROJECT="${MCP_QUOTA_PROJECT:-}"
MCP_RUNTIME="${MCP_RUNTIME:-}"
MCP_SESSION="${MCP_SESSION:-}"
MCP_CONN_FILE="${MCP_CONN_FILE:-$D/connection.json}"
MCP_SESSION_FILE="${MCP_SESSION_FILE:-$D/mcp_session}"
MCP_BOUND_FILE="${MCP_BOUND_FILE:-$D/bound-runtime}"

mcp_log() {
  printf '%s [mcp] %s\n' "$(date '+%F %T')" "$*" >&2
}

_mcp_is_transient_err_file() {
  local ef="$1" tname="${2-}"
  [ -f "$ef" ] || return 1
  "$MCP_PY" - "$ef" "$_MCP_LIB_ROOT/bin" "$tname" <<'PY' 2>/dev/null
import pathlib, re, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").strip()
tname = sys.argv[3] if len(sys.argv) > 3 else ""
raw = re.sub(r"^(?:ERROR|ToolError):\s*", "", raw)
sys.path.insert(0, sys.argv[2])
from colab_mcp import is_reattachable_error_text
sys.exit(0 if any(is_reattachable_error_text(re.sub(r"^(?:ERROR|ToolError):\s*", "", ln.strip()), tool_name=tname) for ln in ([raw] + raw.splitlines()) if ln.strip()) else 1)
PY
}

# True when the captured stderr is a rate-limit (429) error: colab_mcp.py has
# already exhausted its in-process 429 backoff budget, so the outer reattach
# loop must NOT amplify the hammering with further blind retries.
_mcp_is_rate_limited_err_file() {
  local ef="$1" tname="${2-}"
  [ -f "$ef" ] || return 1
  "$MCP_PY" - "$ef" "$_MCP_LIB_ROOT/bin" "$tname" <<'PY' 2>/dev/null
import pathlib, re, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").strip()
tname = sys.argv[3] if len(sys.argv) > 3 else ""
sys.path.insert(0, sys.argv[2])
from colab_mcp import is_rate_limit_error_text
sys.exit(0 if any(is_rate_limit_error_text(re.sub(r"^(?:ERROR|ToolError):\s*", "", ln.strip()), tool_name=tname) for ln in ([raw] + raw.splitlines()) if ln.strip()) else 1)
PY
}

# Filter credential-shaped secrets out of text appended to on-disk logs.
_mcp_sanitize_log() {
  sed -E "s/hf_[A-Za-z0-9]{8,}/hf_***/g; s|1//[A-Za-z0-9_-]+|1//***|g; s/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/eyJ***/g; s/bot[0-9]+:[A-Za-z0-9_-]+/bot***/g; s/ya29\.[A-Za-z0-9._-]+/ya29.***/g; s/(token|secret|key|cookie|bearer|password|authorization)([=:\"' ]+)[^ ,\"'\}]+/\1\2***/Ig"
}

_mcp_collect_descendants() {
  local parent="$1" child
  for child in $(pgrep -P "$parent" 2>/dev/null || true); do
    _mcp_collect_descendants "$child"
    printf '%s\n' "$child"
  done
}

_mcp_pid_alive() {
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

_mcp_proc_pgid() {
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

_mcp_any_pid_alive() {
  local p
  for p in "$@"; do
    [ -n "$p" ] && _mcp_pid_alive "$p" && return 0
  done
  return 1
}

_mcp_signal_pid_list() {
  local sig="$1" dpid
  shift
  for dpid in "$@"; do
    if [ -n "$dpid" ]; then
      kill "-$sig" "$dpid" 2>/dev/null || true
    fi
  done
}

_mcp_kill_remaining_descendants() {
  local dpid
  local -a extra=()
  for dpid in "$@"; do
    if [ -n "$dpid" ] && _mcp_pid_alive "$dpid"; then
      mapfile -t extra < <(_mcp_collect_descendants "$dpid")
      if [ "${#extra[@]}" -gt 0 ]; then
        _mcp_signal_pid_list KILL "${extra[@]}"
      fi
    fi
  done
}

_mcp_terminate_tree() {
  local pid="$1" kgrace="${2:-10}"
  [ -n "$pid" ] || return 0
  case "$kgrace" in ''|*[!0-9]*) kgrace=2 ;; esac
  kgrace=$((10#$kgrace))
  local _self_pgid _pgid _pg
  _self_pgid=$(_mcp_proc_pgid "$$" || true)
  local -A _seen=() _target_pgids=()
  local -a all_pids=() extra=() newly=()
  local dpid
  # Collect descendants and their independent PGID leaders BEFORE signaling
  # pid itself so a `setsid -w` wrapper never exits before its child PGID is captured.
  _seen["$pid"]=1
  mapfile -t extra < <(_mcp_collect_descendants "$pid")
  for dpid in ${extra[@]+"${extra[@]}"}; do
    if [ -n "$dpid" ] && [ -z "${_seen[$dpid]:-}" ]; then
      _seen["$dpid"]=1
      all_pids+=("$dpid")
    fi
  done
  all_pids+=("$pid")
  for dpid in "${all_pids[@]}"; do
    _pgid=$(_mcp_proc_pgid "$dpid" || true)
    if [ -n "$_pgid" ] && [ "$_pgid" = "$dpid" ] && [ "$_pgid" != "$_self_pgid" ]; then
      _target_pgids["$_pgid"]=1
    fi
  done
  if [ "${#_target_pgids[@]}" -gt 0 ]; then
    for _pg in "${!_target_pgids[@]}"; do
      [ "$_pg" = "$pid" ] && continue
      kill -TERM "-$_pg" 2>/dev/null || true
    done
  fi
  _mcp_signal_pid_list TERM "${all_pids[@]}"
  if [ -n "${_target_pgids[$pid]:-}" ]; then
    kill -TERM "-$pid" 2>/dev/null || true
  fi
  local kdead_ms=$(( $(date +%s%3N) + kgrace * 1000 ))
  while [ "$(date +%s%3N)" -lt "$kdead_ms" ]; do
    newly=()
    for dpid in "${all_pids[@]}"; do
      if [ -n "$dpid" ] && _mcp_pid_alive "$dpid"; then
        mapfile -t extra < <(_mcp_collect_descendants "$dpid")
        local q
        for q in ${extra[@]+"${extra[@]}"}; do
          if [ -n "$q" ] && [ -z "${_seen[$q]:-}" ]; then
            _seen["$q"]=1
            newly+=("$q")
            _pgid=$(_mcp_proc_pgid "$q" || true)
            if [ -n "$_pgid" ] && [ "$_pgid" = "$q" ] && [ "$_pgid" != "$_self_pgid" ]; then
              _target_pgids["$_pgid"]=1
              kill -TERM "-$_pgid" 2>/dev/null || true
            fi
          fi
        done
      fi
    done
    if [ "${#newly[@]}" -gt 0 ]; then
      _mcp_signal_pid_list TERM "${newly[@]}"
      all_pids=("${newly[@]}" "${all_pids[@]}")
    fi
    if ! _mcp_any_pid_alive "${all_pids[@]}"; then
      break
    fi
    sleep 0.05
  done
  newly=()
  for dpid in "${all_pids[@]}"; do
    if [ -n "$dpid" ] && _mcp_pid_alive "$dpid"; then
      mapfile -t extra < <(_mcp_collect_descendants "$dpid")
      local q
      for q in ${extra[@]+"${extra[@]}"}; do
        if [ -n "$q" ] && [ -z "${_seen[$q]:-}" ]; then
          _seen["$q"]=1
          newly+=("$q")
          _pgid=$(_mcp_proc_pgid "$q" || true)
          if [ -n "$_pgid" ] && [ "$_pgid" = "$q" ] && [ "$_pgid" != "$_self_pgid" ]; then
            _target_pgids["$_pgid"]=1
          fi
        fi
      done
    fi
  done
  if [ "${#newly[@]}" -gt 0 ]; then
    all_pids=("${newly[@]}" "${all_pids[@]}")
  fi
  if [ "${#_target_pgids[@]}" -gt 0 ]; then
    for _pg in "${!_target_pgids[@]}"; do
      kill -KILL "-$_pg" 2>/dev/null || true
    done
  fi
  _mcp_kill_remaining_descendants "${all_pids[@]}"
  _mcp_signal_pid_list KILL "${all_pids[@]}"
}

# wait_bounded <pid> <timeout-sec> <kill-after-sec> -- wait for a background
# job; on timeout terminate its full descendant tree + pid with TERM, wait
# kill-after seconds, then KILL. Returns child's exit code, or 124 on timeout.
wait_bounded() {
  local pid="$1" tmo="${2:-60}" kgrace="${3:-10}"
  local deadline_ms=$(( $(date +%s%3N) + tmo * 1000 ))
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$(date +%s%3N)" -ge "$deadline_ms" ]; then
      _mcp_terminate_tree "$pid" "$kgrace"
      wait "$pid" 2>/dev/null || true
      return 124
    fi
    sleep 0.1
  done
  local wrc=0
  wait "$pid" 2>/dev/null || wrc=$?
  return "$wrc"
}

_mcp_run_child() {
  if ! declare -F "$1" >/dev/null 2>&1 && command -v setsid >/dev/null 2>&1; then
    if [ -z "${_MCP_SETSID_WAIT:-}" ]; then
      if setsid -w -- true >/dev/null 2>&1; then
        _MCP_SETSID_WAIT=1
      else
        _MCP_SETSID_WAIT=0
      fi
    fi
    if [ "$_MCP_SETSID_WAIT" -eq 1 ]; then
      setsid -w -- "$@" &
    else
      setsid "$@" &
    fi
  else
    "$@" &
  fi
  _MCP_CHILD_PID=$!
  local _crc=0
  wait "$_MCP_CHILD_PID" 2>/dev/null || _crc=$?
  _MCP_CHILD_PID=""
  return "$_crc"
}

_mcp_abort_on_sig() {
  local _sig="$1" code="$2"
  trap '' TERM INT
  if [ -n "${_MCP_CHILD_PID:-}" ]; then
    local _grace="${MCP_ABORT_GRACE_SEC:-2}"
    _mcp_terminate_tree "$_MCP_CHILD_PID" "$_grace"
    wait "$_MCP_CHILD_PID" 2>/dev/null || true
    _MCP_CHILD_PID=""
  fi
  exit "$code"
}

# mcp_call <tool> [json-args] -- stdout: tool result JSON; non-zero on error.
mcp_call() {
  local tool="$1" args="${2-}"
  [[ -z "$args" ]] && args="{}"
  COLAB_QUOTA_PROJECT="$MCP_QUOTA_PROJECT" timeout --foreground 700 "$MCP_PY" "$MCP_BIN" call "$tool" "$args"
}

# mcp_call_reattach <tool> [json-args] [max-attempts]
mcp_call_reattach() (
  tool="$1"
  args="${2-}"
  attempts="${3:-20}"
  [[ -z "$args" ]] && args="{}"
  _MCP_CHILD_PID=""
  outf=$(mktemp /tmp/kestrel_mcp_out.XXXXXX)
  errf=$(mktemp /tmp/kestrel_mcp_err.XXXXXX)
  # shellcheck disable=SC2064
  trap "rm -f '$outf' '$errf'" EXIT
  trap '_mcp_abort_on_sig TERM 143' TERM
  trap '_mcp_abort_on_sig INT 130' INT
  t0=$(date +%s)
  for ((i=1; i<=attempts; i++)); do
    rc=0
    _mcp_run_child mcp_call "$tool" "$args" >"$outf" 2>"$errf" || rc=$?
    if [[ $rc -eq 0 ]]; then
      cat "$outf"
      exit 0
    fi
    if [[ $rc -eq 130 || $rc -eq 143 ]]; then
      exit "$rc"
    fi
    if [[ $rc -ne 0 && $rc -ne 124 ]] && _mcp_is_rate_limited_err_file "$errf" "$tool"; then
      # colab_mcp.py already spent its shared/in-process 429 backoff budget;
      # returning the error immediately avoids a 20x sleep-15 outer storm.
      cat "$errf" >&2
      exit "${rc:-1}"
    fi
    if { [[ $rc -eq 124 ]] || _mcp_is_transient_err_file "$errf" "$tool"; } \
       && [[ $(( $(date +%s) - t0 )) -lt 900 ]]; then
      mcp_log "mcp $tool: reattaching ($i/$attempts)"
      _mcp_run_child sleep 15 || true
      continue
    fi
    cat "$errf" >&2
    exit "${rc:-1}"
  done
  mcp_log "mcp $tool: gave up after $attempts reattach attempts"
  exit 1
)

# mcp_exec <session> -- Python code on stdin, run in that kernel session.
mcp_exec() (
  session="$1"
  _MCP_CHILD_PID=""
  code_file=$(mktemp /tmp/kestrel_mcp_exec_code.XXXXXX.py)
  args_file=$(mktemp /tmp/kestrel_mcp_exec_args.XXXXXX.json)
  out_file=$(mktemp /tmp/kestrel_mcp_exec_out.XXXXXX.json)
  errf=$(mktemp /tmp/kestrel_mcp_exec_err.XXXXXX)
  # shellcheck disable=SC2064
  trap "rm -f '$code_file' '$args_file' '$out_file' '$errf'" EXIT
  trap '_mcp_abort_on_sig TERM 143' TERM
  trap '_mcp_abort_on_sig INT 130' INT
  chmod 600 "$code_file" "$args_file" "$out_file" "$errf" 2>/dev/null || true
  cat > "$code_file"
  if ! "$MCP_PY" - "$session" "$code_file" "$args_file" <<'PYEOF'
import json, os, pathlib, sys, uuid
session, code_file, args_file = sys.argv[1], sys.argv[2], sys.argv[3]
code = pathlib.Path(code_file).read_text(encoding="utf-8")
fd = os.open(args_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.fchmod(fd, 0o600)
    wf = os.fdopen(fd, "w", encoding="utf-8")
    fd = -1
    with wf:
        json.dump({"session": session, "code": code, "executionId": str(uuid.uuid4())}, wf)
except BaseException:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass
    raise
PYEOF
  then
    mcp_log "mcp execute_code: failed to serialize args_file"
    exit 1
  fi
  rc=0
  _mcp_run_child env COLAB_QUOTA_PROJECT="$MCP_QUOTA_PROJECT" timeout --foreground 320 "$MCP_PY" "$MCP_BIN" call execute_code --args-file "$args_file" >"$out_file" 2>"$errf" || rc=$?
  if [[ $rc -eq 130 || $rc -eq 143 ]]; then
    exit "$rc"
  fi
  if [[ $rc -ne 0 ]] && { [[ $rc -eq 124 ]] || _mcp_is_transient_err_file "$errf" "execute_code"; }; then
    mcp_log "mcp execute_code timed out; reattaching once with the same executionId"
    rc=0
    _mcp_run_child env COLAB_QUOTA_PROJECT="$MCP_QUOTA_PROJECT" timeout --foreground 320 "$MCP_PY" "$MCP_BIN" call execute_code --args-file "$args_file" >"$out_file" 2>"$errf" || rc=$?
    if [[ $rc -eq 130 || $rc -eq 143 ]]; then
      exit "$rc"
    fi
  fi
  if [[ $rc -ne 0 ]]; then
    cat "$errf" >&2
    exit "$rc"
  fi
  "$MCP_PY" - "$out_file" <<'PYEOF'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
r = json.loads(raw) if raw.strip() else {}
out = (r.get("stdout") or "") + (r.get("stderr") or "")
sys.stdout.write(out)
err = r.get("executionError")
if err:
    print("execute_code executionError:", json.dumps(err, ensure_ascii=False)[:2000], file=sys.stderr)
    sys.exit(1)
PYEOF
)

# Stop ONLY this runtime, never anything else. Needs MCP_RUNTIME set.
mcp_stop_this_vm() {
  local reason="${1:-unspecified}" rc=0 del_args stop_log
  if [ -z "${MCP_RUNTIME:-}" ]; then
    mcp_log "mcp_stop_this_vm refused: empty MCP_RUNTIME (reason=$reason)"
    return 1
  fi
  mkdir -p "$D/logs"
  stop_log="$D/logs/mcp_stop.log"
  del_args=$(MCP_TARGET_RT="$MCP_RUNTIME" "$MCP_PY" -c 'import json, os; print(json.dumps({"name": os.environ["MCP_TARGET_RT"]}))') || return 1
  mcp_log "mcp_stop_this_vm reason=$reason runtime=$MCP_RUNTIME"
  local _del_rc=0
  # Capture PIPESTATUS[0] (mcp_call's rc) regardless of pipefail/set -e: the
  # if/else form never aborts under set -e and always reads the pipeline status.
  if mcp_call delete_runtime "$del_args" 2>&1 | _mcp_sanitize_log >> "$stop_log"; then
    _del_rc=${PIPESTATUS[0]}
  else
    _del_rc=${PIPESTATUS[0]}
  fi
  rc=$_del_rc
  echo "$reason $(date '+%F %T %z') rc=$rc" >> "$stop_log"
  return "$rc"
}

# mcp_list_runtimes -- print runtime resource names (runtimes/...), one per line.
mcp_list_runtimes() (
  rc=0
  _MCP_CHILD_PID=""
  outf=$(mktemp /tmp/kestrel_mcp_list_out.XXXXXX.json)
  errf=$(mktemp /tmp/kestrel_mcp_list_err.XXXXXX)
  # shellcheck disable=SC2064
  trap "rm -f '$outf' '$errf'" EXIT
  trap '_mcp_abort_on_sig TERM 143' TERM
  trap '_mcp_abort_on_sig INT 130' INT
  _mcp_run_child mcp_call list_runtimes >"$outf" 2>"$errf" || rc=$?
  if [ "$rc" -eq 130 ] || [ "$rc" -eq 143 ]; then
    exit "$rc"
  fi
  if [ "$rc" -ne 0 ]; then
    cat "$errf" >&2
    exit 1
  fi
  "$MCP_PY" - "$outf" <<'PYEOF'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
r = json.loads(raw) if raw.strip() else {}
for rt in (r or {}).get("runtimes") or []:
    if isinstance(rt, dict) and rt.get("name"):
        print(rt["name"])
PYEOF
)

# mcp_runtime_present <runtime-name> -- 0 present, 1 listed but absent, 2 query failed.
mcp_runtime_present() {
  local want="$1" names rc=0
  names=$(mcp_list_runtimes) || rc=$?
  [ "$rc" -ne 0 ] && return 2
  [ -z "$names" ] && return 1
  printf '%s\n' "$names" | grep -Fxq -- "$want"
}

# mcp_sanitize_session_id <raw> -- normalize into Colab AIP-122 sessionId.
mcp_sanitize_session_id() {
  local raw="${1-}"
  MCP_RAW_SID="$raw" "${MCP_PY:-python3}" -c '
import hashlib, os, re, sys
orig = os.environ.get("MCP_RAW_SID", "").strip()
s = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9-]+", "-", orig.lower())).strip("-")
if not s:
    s = "k-session"
elif not ("a" <= s[0] <= "z"):
    s = "k-" + s
if len(s) > 63:
    h = hashlib.sha1(orig.encode("utf-8")).hexdigest()[:8]
    s = (s[:54].rstrip("-") or "k") + "-" + h
sys.stdout.write(s)
'
}

mcp_create_named_session() {
  local runtime="$1" sid="$2" create_args out="" rc=0
  create_args=$(MCP_RT="$runtime" MCP_SID="$sid" "$MCP_PY" -c 'import json, os; print(json.dumps({"parent": os.environ["MCP_RT"], "sessionId": os.environ["MCP_SID"]}))') || return 1
  out=$(mcp_call create_session "$create_args") || rc=$?
  if [ "$rc" -ne 0 ]; then
    [ -n "$out" ] && printf '%s\n' "$out" >&2
    return "$rc"
  fi
  printf '%s' "$out" | "$MCP_PY" -c 'import json, sys; print(json.load(sys.stdin)["name"])'
}

mcp_find_existing_session() {
  local runtime="$1" sid="$2" list_args listed
  list_args=$(MCP_RT="$runtime" "$MCP_PY" -c 'import json, os; print(json.dumps({"parent": os.environ["MCP_RT"]}))') || return 1
  listed=$(mcp_call list_sessions "$list_args" 2>/dev/null) || listed=""
  printf '%s' "$listed" | MCP_RT="$runtime" MCP_SID="$sid" "$MCP_PY" -c '
import json, os, sys
raw = sys.stdin.read().strip()
r = json.loads(raw) if raw else {}
want = os.environ["MCP_RT"] + "/sessions/" + os.environ["MCP_SID"]
for s in (r or {}).get("sessions") or []:
    if isinstance(s, dict) and str(s.get("name") or "") == want:
        print(s["name"])
        sys.exit(0)
' 2>/dev/null || true
}

# mcp_ensure_session -- print kernel session name for bound runtime, creating if needed.
mcp_ensure_session() {
  local runtime session=""
  runtime="${MCP_RUNTIME:-$(tr -d '[:space:]' < "$MCP_BOUND_FILE" 2>/dev/null || true)}"
  if [ -z "$runtime" ]; then
    mcp_log "mcp_ensure_session: no bound runtime"
    return 1
  fi
  if [ -f "$MCP_SESSION_FILE" ]; then
    session=$(tr -d '[:space:]' < "$MCP_SESSION_FILE" 2>/dev/null || true)
    if [[ "$session" == "$runtime/sessions/"* ]]; then
      printf '%s' "$session"
      return 0
    fi
    session=""
  fi
  local sid
  sid=$(mcp_sanitize_session_id "${MCP_SESSION_ID:-default-slot-01}")
  [ -z "$sid" ] && sid="k-session"
  session=$(mcp_find_existing_session "$runtime" "$sid") || return 1
  if [ -z "$session" ]; then
    session=$(mcp_create_named_session "$runtime" "$sid") || return $?
  fi
  mkdir -p "$(dirname "$MCP_SESSION_FILE")"
  printf '%s\n' "$session" > "$MCP_SESSION_FILE"
  chmod 600 "$MCP_SESSION_FILE" 2>/dev/null || true
  printf '%s' "$session"
}
