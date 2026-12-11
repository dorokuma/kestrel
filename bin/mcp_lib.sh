# MCP transport helpers for the Kestrel unified Colab keepalive. Source only.
#
# Callers must set D (Kestrel home directory) before sourcing:
#  - Direct HTTPS egress to https://colaboratory.googleapis.com/mcp via colab_mcp.py
#  - Per-slot bound runtime & kernel session files are passed via
#    $MCP_BOUND_FILE / $MCP_SESSION_FILE before each slot's calls.
#  - Tokens are held in memory only and never printed. Balance/usage checks stay
#    on the Colab CLI (the hosted MCP API exposes no usage/balance method).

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

# wait_bounded <pid> <timeout-sec> <kill-after-sec> -- wait for a background
# job (usually a shell function, which `timeout` cannot run); on timeout
# TERM it, wait kill-after seconds, then KILL. Returns the child's exit
# code, or 124 on timeout (the `timeout` convention).
wait_bounded(){
  local pid="$1" tmo="${2:-60}" kgrace="${3:-10}"
  local deadline=$(( $(date +%s) + tmo ))
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$(date +%s)" -ge "$deadline" ]; then
      kill -TERM "$pid" 2>/dev/null || true
      local kdead=$(( $(date +%s) + kgrace ))
      while kill -0 "$pid" 2>/dev/null && [ "$(date +%s)" -lt "$kdead" ]; do sleep 1; done
      kill -KILL "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null
      return 124
    fi
    sleep 1
  done
  wait "$pid" 2>/dev/null
}

# mcp_call <tool> [json-args] -- stdout: tool result JSON; non-zero on error.
mcp_call() {
  local tool="$1" args="${2-}"
  # NOTE: do NOT write the default as ${2:-{}}: bash parses that as
  # ${2:-{} + a literal }, appending a stray } to every non-empty args.
  [[ -z "$args" ]] && args="{}"
  COLAB_QUOTA_PROJECT="$MCP_QUOTA_PROJECT" timeout 700 "$MCP_PY" "$MCP_BIN" call "$tool" "$args"
}

# mcp_call_reattach <tool> [json-args] [max-attempts] -- repeat the IDENTICAL
# call while the endpoint says the work is still in progress (DEADLINE_EXCEEDED
# / UNAVAILABLE): the server-side work continues and the repeat reattaches to
# it instead of starting another. Bounded by attempts and a 900s wall clock.
mcp_call_reattach() {
  local tool="$1" args="${2-}" attempts="${3:-20}"
  [[ -z "$args" ]] && args="{}"
  local t0 i out rc errf
  errf=$(mktemp /tmp/kestrel_mcp_err.XXXX)
  t0=$(date +%s)
  for ((i=1; i<=attempts; i++)); do
    out=$(mcp_call "$tool" "$args" 2>"$errf"); rc=$?
    if [[ $rc -eq 0 ]]; then
      printf '%s' "$out"
      rm -f "$errf"
      return 0
    fi
    if { grep -qE "DEADLINE_EXCEEDED|UNAVAILABLE" "$errf" || [[ $rc -eq 124 ]]; } \
       && [[ $(( $(date +%s) - t0 )) -lt 900 ]]; then
      mcp_log "mcp $tool: reattaching ($i/$attempts)"
      sleep 15
      continue
    fi
    cat "$errf" >&2
    rm -f "$errf"
    return "${rc:-1}"
  done
  mcp_log "mcp $tool: gave up after $attempts reattach attempts"
  rm -f "$errf"
  return 1
}

# mcp_exec <session> -- Python code on stdin, run in that kernel session.
# Prints the code's stdout/stderr to stdout. Fails if the call fails or the
# kernel reports an executionError. A timeout reattaches once with the
# identical call (same executionId): the code keeps running server-side, so
# a blind retry would run it twice.
mcp_exec() {
  local session="$1"
  local code_file args_file errf
  code_file=$(mktemp /tmp/kestrel_mcp_exec_code.XXXX.py)
  args_file=$(mktemp /tmp/kestrel_mcp_exec_args.XXXX.json)
  errf=$(mktemp /tmp/kestrel_mcp_exec_err.XXXX)
  cat > "$code_file"
  "$MCP_PY" - "$session" "$code_file" "$args_file" <<'PYEOF'
import json, pathlib, sys, uuid
session, code_file, args_file = sys.argv[1], sys.argv[2], sys.argv[3]
code = pathlib.Path(code_file).read_text(encoding="utf-8")
with open(args_file, "w", encoding="utf-8") as af:
    json.dump({"session": session, "code": code, "executionId": str(uuid.uuid4())}, af)
PYEOF
  local args out rc
  args=$(cat "$args_file")
  out=$(COLAB_QUOTA_PROJECT="$MCP_QUOTA_PROJECT" timeout 320 "$MCP_PY" "$MCP_BIN" call execute_code "$args" 2>"$errf"); rc=$?
  if [[ $rc -ne 0 ]] && { [[ $rc -eq 124 ]] || grep -qE "DEADLINE_EXCEEDED|UNAVAILABLE" "$errf"; }; then
    mcp_log "mcp execute_code timed out; reattaching once with the same executionId"
    out=$(COLAB_QUOTA_PROJECT="$MCP_QUOTA_PROJECT" timeout 320 "$MCP_PY" "$MCP_BIN" call execute_code "$args" 2>"$errf"); rc=$?
  fi
  if [[ $rc -ne 0 ]]; then
    cat "$errf" >&2
    rm -f "$code_file" "$args_file" "$errf"
    return "$rc"
  fi
  rm -f "$code_file" "$args_file" "$errf"
  "$MCP_PY" -c '
import json, sys
r = json.loads(sys.argv[1])
out = (r.get("stdout") or "") + (r.get("stderr") or "")
sys.stdout.write(out)
err = r.get("executionError")
if err:
    print("execute_code executionError:", json.dumps(err)[:2000], file=sys.stderr)
    sys.exit(1)
' "$out"
}

# Stop ONLY this runtime, never anything else. Needs MCP_RUNTIME set.
# Returns the delete_runtime call's status (callers must not fake success).
mcp_stop_this_vm() {
  local reason="${1:-unspecified}" rc
  mcp_log "mcp_stop_this_vm reason=$reason runtime=$MCP_RUNTIME"
  mcp_call delete_runtime "{\"name\": \"$MCP_RUNTIME\"}" >> "$D/mcp_stop.log" 2>&1; rc=$?
  echo "$reason $(date '+%F %T %z') rc=$rc" >> "$D/mcp_stop.log"
  return "$rc"
}

# mcp_list_runtimes -- print runtime resource names (runtimes/...), one per
# line. Empty output with rc 0 means no runtimes; non-zero means the query
# itself failed (callers must NOT treat that as "none").
mcp_list_runtimes() {
  local out errf
  errf=$(mktemp /tmp/kestrel_mcp_list.XXXXXX)
  if ! out=$(mcp_call list_runtimes 2>"$errf"); then
    cat "$errf" >&2
    rm -f "$errf"
    return 1
  fi
  rm -f "$errf"
  "$MCP_PY" -c '
import json, sys
r = json.loads(sys.argv[1]) or {}
for rt in r.get("runtimes") or []:
    if rt.get("name"):
        print(rt["name"])
' "$out"
}

# mcp_runtime_present <runtime-name> -- 0 present, 1 listed but absent,
# 2 list query failed.
mcp_runtime_present() {
  local want="$1" names
  names=$(mcp_list_runtimes) || return 2
  [ -z "$names" ] && return 1
  printf '%s\n' "$names" | grep -Fxq -- "$want"
}

# mcp_sanitize_session_id <raw> -- normalize arbitrary slot/session string into
# a Colab AIP-122 sessionId matching ^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$.
mcp_sanitize_session_id() {
  local raw="${1-}"
  "${MCP_PY:-python3}" -c '
import hashlib, re, sys
orig = sys.argv[1].strip()
s = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9-]+", "-", orig.lower())).strip("-")
if not s:
    s = "k-session"
elif not ("a" <= s[0] <= "z"):
    s = "k-" + s
if len(s) > 63:
    h = hashlib.sha1(orig.encode("utf-8")).hexdigest()[:8]
    s = (s[:54].rstrip("-") or "k") + "-" + h
sys.stdout.write(s)
' "$raw"
}

# mcp_ensure_session -- print the kernel session name for this runtime,
# creating it (normalized sessionId from $MCP_SESSION_ID) if the local record
# is missing. Needs the bound runtime in $MCP_BOUND_FILE (or MCP_RUNTIME set).
mcp_ensure_session() {
  local runtime session
  runtime="${MCP_RUNTIME:-$(tr -d '[:space:]' < "$MCP_BOUND_FILE" 2>/dev/null)}"
  if [ -z "$runtime" ]; then
    mcp_log "mcp_ensure_session: no bound runtime"
    return 1
  fi
  if [ -f "$MCP_SESSION_FILE" ]; then
    session=$(tr -d '[:space:]' < "$MCP_SESSION_FILE" 2>/dev/null)
    if [ -n "$session" ]; then
      printf '%s' "$session"
      return 0
    fi
  fi
  local raw_sid="${MCP_SESSION_ID:-default-slot-01}"
  local sid
  sid=$(mcp_sanitize_session_id "$raw_sid")
  [ -z "$sid" ] && sid="k-session"
  local listed
  listed=$(mcp_call list_sessions "{\"parent\": \"$runtime\"}" 2>/dev/null) || listed=""
  session=$(MCP_SID="$sid" "$MCP_PY" -c '
import json, os, sys
r = json.loads(sys.argv[1]) if sys.argv[1] else {}
want = "/sessions/" + os.environ["MCP_SID"]
for s in r.get("sessions") or []:
    if (s.get("name") or "").endswith(want):
        print(s["name"])
        sys.exit(0)
' "$listed" 2>/dev/null)
  if [ -z "$session" ]; then
    local out rc
    out=$(mcp_call create_session "{\"parent\": \"$runtime\", \"sessionId\": \"$sid\"}"); rc=$?
    if [ "$rc" -ne 0 ]; then
      [ -n "$out" ] && printf '%s\n' "$out" >&2
      return "$rc"
    fi
    session=$("$MCP_PY" -c 'import json,sys; print(json.loads(sys.argv[1])["name"])' "$out") || return 1
  fi
  printf '%s\n' "$session" > "$MCP_SESSION_FILE"
  chmod 600 "$MCP_SESSION_FILE" 2>/dev/null || true
  printf '%s' "$session"
}
