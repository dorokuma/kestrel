#!/bin/bash
# Multi-slot Colab sniper & auto-deployer (Mode A single / Mode B race / Mode C multi-card).
set -u
set +x

DEFAULT_KA="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KA="${KESTREL_HOME:-${KA_DIR:-$DEFAULT_KA}}"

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

if [ -f "$KA/bin/colab_keyring.py" ]; then
  KA_BIN_DIR="$KA/bin"
else
  KA_BIN_DIR="$DEFAULT_KA/bin"
fi
export KESTREL_BIN_DIR="$KA_BIN_DIR"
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
CU_MIN="${KESTREL_CU_MIN:-${KA_CU_MIN:-5}}"
if ! [[ "$CU_MIN" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
  printf '%s\n' "snipe.sh: invalid CU_MIN value '${CU_MIN}' (KESTREL_CU_MIN/KA_CU_MIN); falling back to safe default 5" >&2
  CU_MIN=5
fi
if [ -n "${MCP_ACCT_BIN:-}" ]; then
  MCP_ACCT="$MCP_ACCT_BIN"
elif [ -x "$KA/bin/mcp_acct.sh" ]; then
  MCP_ACCT="$KA/bin/mcp_acct.sh"
else
  MCP_ACCT="$DEFAULT_KA/bin/mcp_acct.sh"
fi
# opt-4: single-process snipe round helper. When MCP_ACCT_BIN is not overridden
# (test mocks point it at a stub), one Python process per round runs
# list_runtimes (+ CU usage) over a single ColabMCP requests.Session instead of
# a cold mcp_acct.sh / colab_keyring.py process pair each round.
SNIPE_PROBE_HELPER=""
if [ -z "${MCP_ACCT_BIN:-}" ]; then
  if [ -f "$KA/bin/snipe_probe_round.py" ]; then
    SNIPE_PROBE_HELPER="$KA/bin/snipe_probe_round.py"
  elif [ -f "$DEFAULT_KA/bin/snipe_probe_round.py" ]; then
    SNIPE_PROBE_HELPER="$DEFAULT_KA/bin/snipe_probe_round.py"
  fi
fi
if [ -x "$KA/.venv/bin/python" ]; then
  VENV_PY="$KA/.venv/bin/python"
elif [ -x "$KA/venv/bin/python" ]; then
  VENV_PY="$KA/venv/bin/python"
elif [ -x "$DEFAULT_KA/.venv/bin/python" ]; then
  VENV_PY="$DEFAULT_KA/.venv/bin/python"
else
  VENV_PY="$(command -v python3 || echo python3)"
fi
if [ -n "${KA_TG_NOTIFY:-}" ]; then
  TG_NOTIFY="$KA_TG_NOTIFY"
elif [ -x "$KA/bin/tg_notify.sh" ]; then
  TG_NOTIFY="$KA/bin/tg_notify.sh"
else
  TG_NOTIFY="$DEFAULT_KA/bin/tg_notify.sh"
fi
INTERVAL="${SNIPE_INTERVAL:-15}"
RACE_REAPER_DELAYS="${RACE_REAPER_DELAYS:-5 20 50 110}"
SNIPER_UNIT_PREFIX="${KESTREL_SNIPER_UNIT_PREFIX:-kestrel-sniper@}"
KEEPALIVE_UNIT="${KESTREL_KEEPALIVE_UNIT:-kestrel-keepalive.service}"

resolve_systemd_scope() {
  local raw="${KESTREL_SYSTEMD_SCOPE:-auto}"
  raw="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')"
  case "$raw" in
    user) printf 'user'; return 0 ;;
    system) printf 'system'; return 0 ;;
  esac
  local eff_uid="${KESTREL_ASSUME_UID:-$(id -u)}"
  local xdg_cfg="${XDG_CONFIG_HOME:-$HOME/.config}"
  if [ "$eff_uid" -ne 0 ] 2>/dev/null && { [ -f "$xdg_cfg/systemd/user/${SNIPER_UNIT_PREFIX}.service" ] || [ -f "$xdg_cfg/systemd/user/kestrel-sniper@.service" ]; }; then
    printf 'user'
  else
    printf 'system'
  fi
}
SYSTEMD_SCOPE="$(resolve_systemd_scope)"
SYSTEMCTL_ARGS=(--no-ask-password)
if [ "$SYSTEMD_SCOPE" = "user" ]; then
  SYSTEMCTL_ARGS=(--user --no-ask-password)
  _eff_uid="${KESTREL_ASSUME_UID:-$(id -u)}"
  _cand_rt="${KESTREL_RUN_USER_DIR:-/run/user/$_eff_uid}"
  if [ -z "${XDG_RUNTIME_DIR:-}" ] && [ -d "$_cand_rt" ]; then
    export XDG_RUNTIME_DIR="$_cand_rt"
  fi
  if [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ] && [ -e "$XDG_RUNTIME_DIR/bus" ]; then
    export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
  fi
fi
export KESTREL_RESOLVED_SYSTEMD_SCOPE="$SYSTEMD_SCOPE"

CLI_SLOT="${COLAB_SLOT:-}"
PRINT_CONFIG=0
while [ $# -gt 0 ]; do
  case "$1" in
    --slot) CLI_SLOT="${2:-}"; shift 2 || shift ;;
    --slot=*) CLI_SLOT="${1#--slot=}"; shift ;;
    --print-config) PRINT_CONFIG=1; shift ;;
    -h|--help)
      echo "Usage: snipe.sh [--slot <slot_id>] [--print-config]"
      exit 0 ;;
    *) shift ;;
  esac
done

CFG_OUT=$("$VENV_PY" - "$KA" "$CLI_SLOT" "$DEFAULT_KA" <<'PY'
import json, os, re, sys

ka_dir, cli_slot = sys.argv[1], sys.argv[2].strip()
repo_root = sys.argv[3] if len(sys.argv) > 3 else ka_dir
p_path = os.path.join(ka_dir, "profiles.json")
if not os.path.isfile(p_path):
    sys.exit(f"missing profiles.json: {p_path}")
with open(p_path, "r", encoding="utf-8") as f:
    raw = json.load(f)
if not isinstance(raw, dict):
    sys.exit("invalid profiles.json structure")
raw_profiles = raw.get("profiles")
if raw_profiles is None or (isinstance(raw_profiles, dict) and not raw_profiles):
    profiles = {"keepalive-only": {"name": "Kestrel · Colab 算力控制台", "deploy_script": ""}}
elif isinstance(raw_profiles, dict):
    profiles = raw_profiles
else:
    sys.exit("invalid profiles.json structure")

def read_txt(p):
    try:
        with open(p, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""

_kbd = os.environ.get("KESTREL_BIN_DIR", "")
if _kbd and os.path.isfile(os.path.join(_kbd, "kestrel_common.py")):
    sys.path.insert(0, _kbd)
from kestrel_common import normalize_full_slot_stem as norm_full, normalize_slot_id as norm_slot, disambiguate_slot_prefix as disambig_pf

accts = {}
raw_accts = raw.get("accounts")
used_prim = set()
pf_map = {}
if isinstance(raw_accts, dict) and raw_accts:
    for aid, acfg in raw_accts.items():
        if isinstance(acfg, dict) and str(aid).strip():
            k = str(aid).strip()
            m = {mk: str(mv) for mk, mv in acfg.items() if mv is not None}
            raw_s0 = m.get("slot", "").strip()
            raw_p0 = m.get("slot_prefix", "").strip()
            has_exp_slot = bool(raw_s0)
            if not raw_p0:
                raw_p0 = re.sub(r"-[0-9]{2}$", "", raw_s0) if re.search(r"-[0-9]{2}$", raw_s0) else f"{k}-slot"
            m["raw_slot"] = raw_s0
            m["raw_slot_prefix"] = raw_p0
            m["slot_prefix"] = disambig_pf(raw_p0, pf_map)
            m["slot"] = (norm_slot(raw_s0) if raw_s0 else "") or f"{m['slot_prefix']}-01"
            if not has_exp_slot and m["slot"] in used_prim:
                for idx in range(1, len(raw_accts) + 5):
                    cs = f"{m['slot_prefix']}-{idx:02d}"
                    if cs not in used_prim:
                        m["slot"] = cs; break
            used_prim.add(m["slot"])
            accts[k] = m
if not accts:
    sys.exit("profiles.json missing non-empty 'accounts'")

default_cat = {
    "l4": {"label": "NVIDIA L4 (24GB)", "short_label": "L4", "variant": "VARIANT_GPU", "accelerator": "L4", "shape": "SHAPE_STANDARD", "min_tier": "Pro"},
    "g4": {"label": "NVIDIA G4 / RTX PRO 6000 (96GB)", "short_label": "G4", "variant": "VARIANT_GPU", "accelerator": "G4", "shape": "SHAPE_STANDARD", "min_tier": "Pro"},
    "a100": {"label": "NVIDIA A100 (40GB · Standard)", "short_label": "A100", "variant": "VARIANT_GPU", "accelerator": "A100", "shape": "SHAPE_STANDARD", "min_tier": "Pro"},
    "a100-hm": {"label": "NVIDIA A100 (80GB · High-RAM)", "short_label": "A100-80G", "variant": "VARIANT_GPU", "accelerator": "A100", "shape": "SHAPE_HIGHMEM", "min_tier": "Pro"},
    "h100": {"label": "NVIDIA H100 (80GB)", "short_label": "H100", "variant": "VARIANT_GPU", "accelerator": "H100", "shape": "SHAPE_STANDARD", "min_tier": "Ultra"},
    "t4": {"label": "NVIDIA T4 (16GB · Standard)", "short_label": "T4", "variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD", "min_tier": "Free"},
    "t4-hm": {"label": "NVIDIA T4 (16GB · High-RAM)", "short_label": "T4-HM", "variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_HIGHMEM", "min_tier": "Pro"},
    "v6e1": {"label": "TPU v6e-1 (Trillium)", "short_label": "TPU-v6e1", "variant": "VARIANT_TPU", "accelerator": "V6E1", "shape": "SHAPE_STANDARD", "min_tier": "Pro"},
    "v5e1": {"label": "TPU v5e-1", "short_label": "TPU-v5e1", "variant": "VARIANT_TPU", "accelerator": "V5E1", "shape": "SHAPE_STANDARD", "min_tier": "Pro"},
    "cpu-hm": {"label": "CPU (High-RAM)", "short_label": "CPU-HM", "variant": "VARIANT_CPU", "accelerator": "NONE", "shape": "SHAPE_HIGHMEM", "min_tier": "Pro"},
    "cpu": {"label": "CPU (Standard)", "short_label": "CPU", "variant": "VARIANT_CPU", "accelerator": "NONE", "shape": "SHAPE_STANDARD", "min_tier": "Free"},
}
catalog = raw.get("hardware_catalog") if isinstance(raw.get("hardware_catalog"), dict) and raw.get("hardware_catalog") else default_cat

def res_acct(v):
    v = str(v or "").strip()
    if not v:
        return ""
    if v in accts:
        return v
    low = v.lower()
    for aid, acfg in accts.items():
        if aid.lower() == low or str(acfg.get("tier") or "").strip().lower() == low:
            return aid
    return ""

def acct_from_slot(s):
    st_explicit = res_acct(read_txt(os.path.join(ka_dir, "state", s, "account")))
    if st_explicit:
        return st_explicit
    ns = norm_slot(s)
    for aid, acfg in accts.items():
        if s in (acfg.get("slot"), acfg.get("raw_slot")) or (ns and ns == acfg.get("slot")):
            return aid
    prefs = []
    for aid, acfg in accts.items():
        for pf in (str(acfg.get("slot_prefix") or "").strip(), str(acfg.get("raw_slot_prefix") or "").strip()):
            if pf:
                prefs.append((len(pf), pf, aid))
    for _, pref, aid in sorted(prefs, key=lambda x: x[0], reverse=True):
        if s.startswith(pref + "-") or (ns and ns.startswith(pref + "-")):
            return aid
    return ""

task = {}
if cli_slot:
    t_path = os.path.join(ka_dir, "state", "tasks", f"{cli_slot}.json")
    if os.path.isfile(t_path):
        try:
            with open(t_path, "r", encoding="utf-8") as tf:
                loaded = json.load(tf)
            if isinstance(loaded, dict):
                task = loaded
        except Exception as exc:
            sys.exit(f"failed to parse task file {t_path}: {exc}")

env_prof = os.environ.get("COLAB_PROFILE", "").strip()
task_is_keepalive = (str(task.get("deploy_mode") or "").strip() == "keepalive_only" or str(task.get("profile_id") or "").strip() == "keepalive-only") and not os.environ.get("COLAB_SPEC", "").strip()
st_prof = str(task.get("profile_id") or "").strip() or read_txt(os.path.join(ka_dir, "state", "tg_bot_profile"))
if env_prof:
    if env_prof not in profiles:
        sys.exit(f"unknown COLAB_PROFILE: {env_prof}")
    pid = env_prof
    prof = profiles[pid]
elif task_is_keepalive:
    pid = "keepalive-only"
    prof = {"name": "Kestrel · Colab 算力控制台", "deploy_script": "", "local_port": 0}
elif st_prof == "keepalive-only" and os.environ.get("COLAB_SPEC", "").strip():
    d = str(raw.get("default") or "").strip()
    pid = d if d in profiles else next(iter(profiles))
    prof = profiles[pid]
elif st_prof in profiles:
    pid = st_prof
    prof = profiles[pid]
else:
    d = str(raw.get("default") or "").strip()
    pid = d if d in profiles else next(iter(profiles))
    prof = profiles[pid]

env_acct = os.environ.get("COLAB_ACCOUNT", "").strip()
task_acct = res_acct(task.get("account"))
slot_acct = acct_from_slot(cli_slot) if cli_slot else ""
st_acct = res_acct(read_txt(os.path.join(ka_dir, "state", "tg_bot_account")))
if env_acct:
    acct = res_acct(env_acct)
    if not acct:
        sys.exit(f"unknown COLAB_ACCOUNT: {env_acct}")
elif task_acct:
    acct = task_acct
elif slot_acct:
    acct = slot_acct
elif st_acct:
    acct = st_acct
else:
    fb = str(prof.get("default_account") or prof.get("account") or raw.get("default_account") or "")
    acct = res_acct(fb) or next(iter(accts))

acfg = accts[acct]
tier = str(task.get("tier") or acfg.get("tier") or acct).strip()
slot = str(cli_slot or task.get("slot") or acfg.get("slot") or "").strip()
raw_spec = (
    os.environ.get("COLAB_SPEC", "").strip()
    or str(task.get("spec_id") or "").strip()
    or read_txt(os.path.join(ka_dir, "state", "tg_bot_spec"))
    or str(raw.get("default_spec") or "l4").strip()
).lower()
spec_id = raw_spec if raw_spec in catalog else ("l4" if "l4" in catalog else next(iter(catalog)))
scfg = catalog.get(spec_id) or {}

use_task_spec = (not os.environ.get("COLAB_SPEC", "").strip()) and (not env_prof) and (not task.get("spec_id") or str(task.get("spec_id")).strip().lower() == spec_id) and (not task.get("profile_id") or str(task.get("profile_id")).strip() == pid or task_is_keepalive)
t_sp = task if use_task_spec else {}
spec_label = str(t_sp.get("spec_label") or scfg.get("short_label") or prof.get("gpu") or spec_id.upper()).strip()
variant = str(t_sp.get("variant") or scfg.get("variant") or "VARIANT_GPU").strip()
gpu = str(t_sp.get("accelerator") or scfg.get("accelerator") or ("NONE" if variant == "VARIANT_CPU" else (prof.get("gpu") or "L4"))).strip()
if variant == "VARIANT_CPU" and gpu in ("", "ACCELERATOR_NONE"):
    gpu = "NONE"
shape = str(t_sp.get("shape") or scfg.get("shape") or prof.get("shape") or "SHAPE_STANDARD").strip()
raw_dpy = t_sp["deploy_script"] if "deploy_script" in t_sp else prof.get("deploy_script")
deploy_py = str(raw_dpy or "").strip()
if task_is_keepalive and not env_prof:
    deploy_py = ""
elif deploy_py and not any(c in deploy_py for c in "\n\r\0") and not os.path.isabs(deploy_py):
    deploy_py = os.path.normpath(os.path.join(ka_dir, deploy_py))
if deploy_py:
    # M2: resolved deploy_script must stay inside realpath(ka_dir)/repo root
    # (rejects ../ traversal and symlinks pointing outside); empty stays legal.
    real_dep = os.path.realpath(deploy_py)
    _dep_roots = [os.path.realpath(ka_dir), os.path.realpath(repo_root)]
    def _dep_within(p):
        return any(p == r or p.startswith(r.rstrip(os.sep) + os.sep) for r in _dep_roots if r)
    if not _dep_within(real_dep):
        sys.exit(f"invalid deploy_script outside allowed roots: {deploy_py}")
    if os.path.exists(real_dep) and not os.path.isfile(real_dep):
        sys.exit(f"invalid deploy_script (not a regular file): {deploy_py}")
raw_cs = prof.get("compatible_specs")
if isinstance(raw_cs, list):
    comp_specs = [str(x).strip().lower() for x in raw_cs if str(x).strip()]
elif isinstance(raw_cs, str) and raw_cs.strip():
    comp_specs = [x.strip().lower() for x in raw_cs.split(",") if x.strip()]
else:
    comp_specs = []
prof_sup = bool(deploy_py) and ((not comp_specs) or (spec_id in comp_specs))
sup_dep = prof_sup if "supports_deploy" not in t_sp else (bool(t_sp.get("supports_deploy")) and bool(deploy_py))
if not deploy_py:
    sup_dep = False
dep_mode = str(t_sp.get("deploy_mode") or ("deploy" if sup_dep else "keepalive_only")).strip()
if not sup_dep or dep_mode not in ("deploy", "keepalive_only"):
    dep_mode = "keepalive_only" if not sup_dep else "deploy"
if task_is_keepalive and not env_prof:
    sup_dep = False
    dep_mode = "keepalive_only"

if dep_mode == "keepalive_only":
    port = 0
else:
    env_port = os.environ.get("COLAB_LOCAL_PORT", "").strip()
    try:
        prof_has_zero = "local_port" in prof and prof["local_port"] is not None and int(prof["local_port"]) == 0
        task_has_deploy_port = (
            "local_port" in task
            and task["local_port"] is not None
            and str(task.get("deploy_mode") or "deploy") != "keepalive_only"
            and (not env_prof or not prof_has_zero)
        )
        if env_port != "":
            port = int(env_port)
        elif "local_port" in t_sp and t_sp["local_port"] is not None:
            port = int(t_sp["local_port"])
        elif task_has_deploy_port:
            port = int(task["local_port"])
        elif "local_port" in prof and prof["local_port"] is not None:
            port = int(prof["local_port"])
        else:
            port = 18090
    except (TypeError, ValueError):
        sys.exit("invalid local_port")
    if port != 0 and (port < 1024 or port > 65535 or port in (22, 1022)):
        sys.exit(f"invalid LOCAL_PORT: {port}")

race_id = str(t_sp.get("race_id") or "").strip()
raw_peers = t_sp.get("race_peers") or []
if isinstance(raw_peers, str):
    peers = [x for x in raw_peers.split() if x and x != slot]
elif isinstance(raw_peers, list):
    peers = [str(x).strip() for x in raw_peers if str(x).strip() and str(x).strip() != slot]
else:
    peers = []

env_log = os.environ.get("COLAB_LOG_FILE", "").strip()
log_f = str(env_log or task.get("log_file") or os.path.join(ka_dir, "logs", f"sniper_{slot}.log")).strip()

id_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
tok_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
for k, val in (("PROFILE_ID", pid), ("ACCT", acct), ("SLOT", slot), ("SPEC_ID", spec_id)):
    if not val or ".." in val or not id_re.match(val):
        sys.exit(f"invalid {k}: {val!r}")
for k, val in (("TIER", tier), ("VARIANT", variant), ("GPU", gpu), ("SHAPE", shape)):
    if not val or not tok_re.match(val):
        sys.exit(f"invalid {k}: {val!r}")
if race_id and (".." in race_id or not id_re.match(race_id)):
    sys.exit(f"invalid RACE_ID: {race_id!r}")
for pr in peers:
    if ".." in pr or not id_re.match(pr):
        sys.exit(f"invalid peer slot: {pr!r}")
if any(c in deploy_py for c in "\n\r\0") or (dep_mode == "deploy" and not deploy_py):
    sys.exit("invalid DEPLOY_PY")
for k, val in (("LOG", log_f), ("SPEC_LABEL", spec_label)):
    if not val or any(c in val for c in "\n\r\0"):
        sys.exit(f"invalid {k}")

raw_tf = str(acfg.get("token_file") or "").strip()
if raw_tf:
    exp_tf = os.path.expanduser(raw_tf)
    acct_tf = exp_tf if os.path.isabs(exp_tf) else os.path.abspath(os.path.join(ka_dir, exp_tf))
else:
    acct_tf = os.path.join(ka_dir, "accounts", acct, ".config", "colab-cli", "token.json")
if any(c in acct_tf for c in "\n\r\0"):
    sys.exit("invalid token_file")

_llama_cfg = prof.get("llama_server") if isinstance(prof.get("llama_server"), dict) else {}
_krea2_cfg = prof.get("krea2") if isinstance(prof.get("krea2"), dict) else {}
_ps = task.get("profile_snapshot") if isinstance(task.get("profile_snapshot"), dict) else {}
_ps_llama = _ps.get("llama_server") if isinstance(_ps.get("llama_server"), dict) else {}
_ps_krea2 = _ps.get("krea2") if isinstance(_ps.get("krea2"), dict) else {}
def _defers(p_obj):
    if p_obj.get("deferred_health") is not None:
        return bool(p_obj.get("deferred_health"))
    ls = p_obj.get("llama_server")
    if isinstance(ls, dict) and ls.get("deferred_health") is not None:
        return bool(ls.get("deferred_health"))
    k2 = p_obj.get("krea2")
    if isinstance(k2, dict):
        return bool(k2.get("deferred_health", True))
    return False

_health_prof = prof if prof else _ps
_deferred = _defers(_health_prof)
deferred_health = "1" if _deferred else "0"
deferred_health_wait_sec = 20
if _deferred:
    blocks = [_health_prof]
    for sub_key in ("llama_server", "krea2"):
        sub = _health_prof.get(sub_key)
        if isinstance(sub, dict):
            blocks.append(sub)
    base = 0.0
    for blk in blocks:
        for key in ("health_timeout_sec", "startup_timeout_sec"):
            try:
                base = max(base, float(blk.get(key) or 0.0))
            except (TypeError, ValueError):
                continue
    deferred_health_wait_sec = int(max(1200, base))
# Host precedence matches kestrel_common / keepalive / tg_bot. Swap health_path
# requires llama_swap_hook.py; hosts never synthesize hot_swap's /upstream path.
def _hp_norm(v):
    s = str(v or "").strip()
    if not s:
        return ""
    return s if s.startswith("/") else "/" + s
hp = _hp_norm(_health_prof.get("health_path"))
if not hp:
    _ls = _health_prof.get("llama_server")
    if isinstance(_ls, dict):
        hp = _hp_norm(_ls.get("health_path")) or _hp_norm(_ls.get("check_endpoint"))
if not hp:
    _k2 = _health_prof.get("krea2")
    if isinstance(_k2, dict):
        hp = _hp_norm(_k2.get("health_path")) or _hp_norm(_k2.get("check_endpoint"))
if not hp:
    _sw = _health_prof.get("llama_swap")
    _dep = str(_health_prof.get("deploy_script") or "").strip()
    if isinstance(_sw, dict) and os.path.basename(_dep) == "llama_swap_hook.py":
        hp = _hp_norm(_sw.get("health_path"))
health_path = hp or "/health"
if not health_path.startswith("/"):
    health_path = "/" + health_path
if any(c in health_path for c in "\n\r\0"):
    sys.exit("invalid HEALTH_PATH")

extra_ports_list = []
if dep_mode == "deploy":
    extra_blocks = (prof, _llama_cfg, _krea2_cfg) if prof else (task, _ps, _ps_llama, _ps_krea2)
    for blk in extra_blocks:
        raw_ep = blk.get("extra_local_ports") if isinstance(blk, dict) else None
        if not isinstance(raw_ep, (list, tuple)):
            continue
        for item in raw_ep:
            try:
                ep_i = int(item)
            except (TypeError, ValueError):
                continue
            if 1 <= ep_i <= 65535 and ep_i != int(port or 0) and ep_i not in extra_ports_list:
                extra_ports_list.append(ep_i)
extra_local_ports = ",".join(str(p) for p in extra_ports_list)

for x in (pid, acct, tier, slot, spec_id, spec_label, variant, gpu, shape, "1" if sup_dep else "0", dep_mode, str(port), race_id, " ".join(peers), deploy_py, log_f, acct_tf, deferred_health, health_path, extra_local_ports, str(deferred_health_wait_sec)):
    print(x)
PY
)
CFG_RC=$?
if [ "$CFG_RC" -ne 0 ] || [ -z "$CFG_OUT" ]; then
  echo "ERROR: failed to resolve sniper config (rc=${CFG_RC}): ${CFG_OUT}" >&2
  exit 2
fi
mapfile -t _CFG <<< "$CFG_OUT"
if [ "${#_CFG[@]}" -lt 16 ]; then
  echo "ERROR: incomplete sniper config" >&2
  exit 2
fi
DEFERRED_HEALTH="${_CFG[17]:-0}"
PROFILE_ID="${_CFG[0]}"
ACCT="${_CFG[1]}"
TIER="${_CFG[2]}"
SLOT="${_CFG[3]}"
SPEC_ID="${_CFG[4]}"
SPEC_LABEL="${_CFG[5]}"
VARIANT="${_CFG[6]}"
GPU="${_CFG[7]}"
SHAPE="${_CFG[8]}"
SUPPORTS_DEPLOY="${_CFG[9]}"
DEPLOY_MODE="${_CFG[10]}"
LOCAL_PORT="${_CFG[11]}"
RACE_ID="${_CFG[12]}"
RACE_PEERS="${_CFG[13]}"
DEPLOY_PY="${_CFG[14]}"
LOG="${_CFG[15]}"
ACCT_TOKEN_FILE="${_CFG[16]:-$KA/accounts/$ACCT/.config/colab-cli/token.json}"
HEALTH_PATH="${_CFG[18]:-/health}"
EXTRA_LOCAL_PORTS="${_CFG[19]:-}"
DEFERRED_HEALTH_WAIT_SEC="${_CFG[20]:-20}"

if [ "$PRINT_CONFIG" -eq 1 ]; then
  printf 'DEFERRED_HEALTH=%s\nDEFERRED_HEALTH_WAIT_SEC=%s\n' "$DEFERRED_HEALTH" "$DEFERRED_HEALTH_WAIT_SEC"
  printf 'HEALTH_PATH=%s\n' "$HEALTH_PATH"
  printf 'EXTRA_LOCAL_PORTS=%s\n' "$EXTRA_LOCAL_PORTS"
  printf "PROFILE_ID=%s\nACCT=%s\nTIER=%s\nSLOT=%s\nSPEC_ID=%s\nSPEC_LABEL=%s\nVARIANT=%s\nGPU=%s\nSHAPE=%s\nSUPPORTS_DEPLOY=%s\nDEPLOY_MODE=%s\nLOCAL_PORT=%s\nRACE_ID=%s\nRACE_PEERS=%s\nDEPLOY_PY=%s\nLOG=%s\nSYSTEMD_SCOPE=%s\n" \
    "$PROFILE_ID" "$ACCT" "$TIER" "$SLOT" "$SPEC_ID" "$SPEC_LABEL" "$VARIANT" "$GPU" "$SHAPE" "$SUPPORTS_DEPLOY" "$DEPLOY_MODE" "$LOCAL_PORT" "$RACE_ID" "$RACE_PEERS" "$DEPLOY_PY" "$LOG" "$SYSTEMD_SCOPE"
  exit 0
fi

mkdir -p "$KA/logs" "$KA/bound" "$KA/want" "$KA/state/$SLOT" "$KA/state/tasks" "$KA/state/races"
ACCT_TMP="$KA/state/$SLOT/.account.$$"
printf "%s\n" "$ACCT" > "$ACCT_TMP"
chmod 600 "$ACCT_TMP" 2>/dev/null || true
mv -f "$ACCT_TMP" "$KA/state/$SLOT/account"
# opt-4: mirror the CU-guard condition below to decide whether the round's
# helper call also runs `colab usage` in-process (same expression, same order).
_low_tier_probe=$(printf '%s' "$TIER" | tr '[:upper:]' '[:lower:]')
PROBE_WITH_USAGE=0
if [ -n "$SNIPE_PROBE_HELPER" ] && [ "$_low_tier_probe" != "free" ] && [ "$_low_tier_probe" != "subscription_tier_free" ] && [ -x "$CC" ] && [ -n "$ACCT_TOKEN_FILE" ] && [ -f "$ACCT_TOKEN_FILE" ]; then
  PROBE_WITH_USAGE=1
fi
_proc_pgid() {
  local _p="${1:-}" _line="" _rest=""
  local -a _fields=()
  [[ "$_p" =~ ^[0-9]+$ ]] && [ "$_p" -gt 0 ] 2>/dev/null || return 1
  { read -r _line < "/proc/$_p/stat"; } 2>/dev/null || return 1
  _rest="${_line##*) }"
  read -r -a _fields <<< "$_rest"
  local _pgid="${_fields[2]:-}"
  [[ "$_pgid" =~ ^[0-9]+$ ]] && [ "$_pgid" -gt 1 ] 2>/dev/null || return 1
  printf '%s\n' "$_pgid"
}
_is_verified_sniper_pid() {
  local _p="${1:-}" _target_slot="${2:-}"
  [[ "$_p" =~ ^[0-9]+$ ]] && [ "$_p" -gt 1 ] 2>/dev/null || return 1
  [ -r "/proc/$_p/cmdline" ] || return 1
  local -a _argv=()
  mapfile -d '' -t _argv < "/proc/$_p/cmdline" 2>/dev/null || return 1
  [ "${#_argv[@]}" -gt 0 ] || return 1
  local _norm_target="$_target_slot"
  _norm_target="${_norm_target#"${_norm_target%%[![:space:]]*}"}"
  _norm_target="${_norm_target%"${_norm_target##*[![:space:]]}"}"
  _norm_target="${_norm_target,,}"
  [ -n "$_norm_target" ] || return 1
  local _has_snipe=0 _has_slot_arg=0 _last_slot="" _i=0 _tok=""
  for (( _i=0; _i<${#_argv[@]}; _i++ )); do
    _tok="${_argv[$_i]}"
    case "$_tok" in
      snipe.sh|*/snipe.sh) _has_snipe=1 ;;
      --slot)
        _has_slot_arg=1
        if [ $((_i + 1)) -lt "${#_argv[@]}" ]; then
          _last_slot="${_argv[$((_i + 1))]}"
          _i=$((_i + 1))
        else
          _last_slot=""
        fi
        ;;
      --slot=*)
        _has_slot_arg=1
        _last_slot="${_tok#--slot=}"
        ;;
    esac
  done
  [ "$_has_snipe" -eq 1 ] || return 1
  # Explicit CLI --slot overrides COLAB_SLOT (last occurrence wins); only fall back when omitted.
  if [ "$_has_slot_arg" -eq 1 ]; then
    _last_slot="${_last_slot#"${_last_slot%%[![:space:]]*}"}"
    _last_slot="${_last_slot%"${_last_slot##*[![:space:]]}"}"
    [ "${_last_slot,,}" = "$_norm_target" ] && return 0
    return 1
  fi
  if [ -r "/proc/$_p/environ" ]; then
    local -a _env=()
    local _kv="" _ev=""
    mapfile -d '' -t _env < "/proc/$_p/environ" 2>/dev/null || return 1
    for _kv in ${_env[@]+"${_env[@]}"}; do
      case "$_kv" in
        COLAB_SLOT=*)
          _ev="${_kv#COLAB_SLOT=}"
          _ev="${_ev#"${_ev%%[![:space:]]*}"}"
          _ev="${_ev%"${_ev##*[![:space:]]}"}"
          [ "${_ev,,}" = "$_norm_target" ] && return 0
          ;;
      esac
    done
  fi
  return 1
}
_sync_own_sniper_pid() {
  local _spf="$KA/state/$SLOT/sniper.pid" _cur=""
  if [ -f "$_spf" ]; then
    _cur=$(tr -d '[:space:]' < "$_spf" 2>/dev/null || true)
  fi
  if [ -z "$_cur" ] || [ "$_cur" = "$$" ] || ! kill -0 "$_cur" 2>/dev/null || ! _is_verified_sniper_pid "$_cur" "$SLOT"; then
    printf "%s\n" "$$" > "$KA/state/$SLOT/.sniper.pid.$$" && mv -f "$KA/state/$SLOT/.sniper.pid.$$" "$_spf"
  fi
}
_sync_own_sniper_pid
INFLIGHT_FILE="$KA/state/$SLOT/create-inflight"
CHILD_PID=""
IN_CREATE_RPC=0
LIST_TMP=""
CREATE_TMP=""
INFLIGHT_TMP=""
DEPLOY_PROF_TMP=""
DEPLOY_COMPAT_TMP=""
REBOUND_SAME_RUNTIME=0

log() {
  local line
  line="[$(date "+%Y-%m-%d %H:%M:%S %Z")] [${SLOT}] $*"
  printf "%s\n" "$line"
  printf "%s\n" "$line" >> "$LOG"
}

notify_tg() {
  [ -x "$TG_NOTIFY" ] && "$TG_NOTIFY" "$1" >/dev/null 2>&1 || true
}

# User-facing short model name for Telegram pushes (full technical detail stays in $LOG).
profile_short_name() {
  "$VENV_PY" - "$KA/profiles.json" "${PROFILE_ID:-}" <<'PY' 2>/dev/null || true
import json, sys
try:
    raw = json.load(open(sys.argv[1], encoding="utf-8")) or {}
    profs = raw.get("profiles") if isinstance(raw.get("profiles"), dict) else {}
    p = profs.get(sys.argv[2]) or {}
    v = str(p.get("short_name") or p.get("name") or "").strip()
    print(v or (sys.argv[2] or "模型"))
except Exception:
    print(sys.argv[2] or "模型")
PY
}

sanitize_one_line() {
  local max_chars="${2:-360}"
  "$VENV_PY" - "$1" "$max_chars" <<'PY' 2>/dev/null || true
import re, sys
raw = sys.argv[1].encode("utf-8", errors="replace").decode("utf-8", errors="replace")
limit = int(sys.argv[2])
s = re.sub(r"\s+", " ", raw.replace("\r", " ").replace("\n", " ")).strip()
s = re.sub(r"(?i)(token|secret|key|cookie|bearer|password|authorization)([=:\"' ]+)[^ ,\"'\}]+", r"\1\2***", s)
s = re.sub(r"\bhf_[A-Za-z0-9]{8,}\b", "hf_***", s)
s = re.sub(r"ya29\.[A-Za-z0-9._-]+", "ya29.***", s)
s = re.sub(r"1//[A-Za-z0-9_-]+", "1//***", s)
s = re.sub(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "eyJ***", s)
s = re.sub(r"bot[0-9]+:[A-Za-z0-9_-]+", "bot***", s)
print(s[-limit:] if len(s) > limit else s, end="")
PY
}

RL_HITS=0
_maybe_rate_sleep() {
  local txt="${1:-}" base="$INTERVAL" w ri
  if [ -n "$txt" ] && printf '%s' "$txt" | grep -qiE 'HTTP 429|too many requests|rate[-_ ]?limit|requests per|per[-_ ]minute|execute code requests'; then
    RL_HITS=$((RL_HITS + 1))
  else
    RL_HITS=0
  fi
  if [ "$RL_HITS" -eq 0 ]; then
    interruptible_sleep "$INTERVAL"
    return 0
  fi
  # M4: on 429/rate-limit do not blind-hammer at fixed INTERVAL; wait at least
  # max(INTERVAL, 30) with growth, or honor the account shared backoff file.
  [ "${base:-0}" -lt 30 ] 2>/dev/null && base=30
  w=$(( base * RL_HITS ))
  [ "$w" -gt 180 ] && w=180
  local bf="$KA/state/quota-backoff/${ACCT}.json"
  if [ -f "$bf" ]; then
    ri=$("$VENV_PY" - "$bf" <<'PY' 2>/dev/null || echo 0
import json, sys, time
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        d = json.load(f) or {}
    print(max(0, int(float(d.get("until") or 0) - time.time())))
except Exception:
    print(0)
PY
    )
    [ "${ri:-0}" -gt "$w" ] && w="$ri"
    [ "$w" -gt 180 ] && w=180
  fi
  interruptible_sleep "$w"
}

update_task_json() {
  local t_slot="$1" t_status="$2" t_rt="${3:-}" t_err="${4:-}"
  "$VENV_PY" - "$KA" "$t_slot" "$t_status" "$t_rt" "$t_err" "$PROFILE_ID" "$ACCT" "$TIER" "$SPEC_ID" "$SPEC_LABEL" "$VARIANT" "$GPU" "$SHAPE" "$DEPLOY_MODE" "$LOCAL_PORT" "$RACE_ID" "$RACE_PEERS" "$LOG" "$SLOT" "$SUPPORTS_DEPLOY" "$DEPLOY_PY" "$EXTRA_LOCAL_PORTS" <<'PY' >/dev/null 2>&1 || true
import fcntl, json, os, sys, tempfile, time
clean_args = [a.encode("utf-8", errors="replace").decode("utf-8", errors="replace") for a in sys.argv[1:23]]
(ka, t_slot, t_status, t_rt, t_err, pid, acct, tier, sid, slbl, var, gpu, shp, dmode, port, rid, peers, logf, own_slot, sup_dep, dpy, extra_ports_csv) = clean_args
if dmode == "keepalive_only" or pid == "keepalive-only":
    pid = "keepalive-only"
    dmode = "keepalive_only"
    dpy = ""
    port = "0"
    sup_dep = "0"
tasks_dir = os.path.join(ka, "state", "tasks")
os.makedirs(tasks_dir, exist_ok=True)
lock_p = os.path.join(ka, "state", "tasks.lock")
t_path = os.path.join(tasks_dir, f"{t_slot}.json")
with open(lock_p, "a+", encoding="utf-8") as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
    data = {}
    if os.path.isfile(t_path):
        try:
            with open(t_path, "r", encoding="utf-8") as rf:
                data = json.load(rf) or {}
        except Exception:
            data = {}
    if not data:
        data = {"slot": t_slot, "created_at": time.time()}
    if not data.get("spec_id") or t_slot == own_slot:
        ep_list = []
        if dmode == "deploy":
            for tok in (extra_ports_csv or "").replace(",", " ").split():
                try:
                    pi = int(tok)
                except ValueError:
                    continue
                if 1 <= pi <= 65535 and pi != int(port or 0) and pi not in ep_list:
                    ep_list.append(pi)
        data.update({
            "slot": t_slot, "profile_id": pid, "account": acct, "tier": tier,
            "spec_id": sid, "spec_label": slbl, "variant": var, "accelerator": gpu,
            "shape": shp, "supports_deploy": (sup_dep == "1"),
            "deploy_mode": dmode, "deploy_script": dpy, "local_port": int(port or 0),
            "extra_local_ports": ep_list,
            "race_id": rid, "race_peers": peers.split() if peers else [], "log_file": logf,
        })
    if dmode == "keepalive_only":
        data["profile_snapshot"] = None
    elif dmode == "deploy":
        try:
            with open(os.path.join(ka, "profiles.json"), encoding="utf-8") as pf:
                cfg = json.load(pf)
        except (OSError, ValueError):
            cfg = {}
        profiles = cfg.get("profiles") if isinstance(cfg, dict) else None
        live_prof = profiles.get(pid) if isinstance(profiles, dict) else None
        if isinstance(live_prof, dict) and live_prof:
            data["profile_snapshot"] = dict(live_prof)
    data["status"] = t_status
    data["updated_at"] = time.time()
    if t_rt:
        data["runtime_name"] = t_rt
    elif t_status in ("stopped", "quota_capped", "entitlement_error"):
        data.pop("runtime_name", None)
    if t_err:
        data["last_error"] = t_err
    elif t_status in ("online", "starting", "deploying"):
        data.pop("last_error", None)
    fd, tmp = tempfile.mkstemp(prefix=f".{t_slot}.", dir=tasks_dir)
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

_cleanup_sniper_ephemeral() {
  [ -n "${LIST_TMP:-}" ] && rm -f "$LIST_TMP"
  [ -n "${CREATE_TMP:-}" ] && rm -f "$CREATE_TMP"
  [ -n "${INFLIGHT_TMP:-}" ] && rm -f "$INFLIGHT_TMP"
  [ -n "${DEPLOY_PROF_TMP:-}" ] && rm -f "$DEPLOY_PROF_TMP"
  [ -n "${DEPLOY_COMPAT_TMP:-}" ] && rm -f "$DEPLOY_COMPAT_TMP"
  rm -f "$KA/state/$SLOT/.sniper.pid.$$"
  local _spid_f="$KA/state/$SLOT/sniper.pid"
  if [ -f "$_spid_f" ]; then
    local _rec_pid
    _rec_pid=$(tr -d '[:space:]' < "$_spid_f" 2>/dev/null || true)
    if [ -z "$_rec_pid" ] || [ "$_rec_pid" = "$$" ] || ! kill -0 "$_rec_pid" 2>/dev/null || ! _is_verified_sniper_pid "$_rec_pid" "$SLOT"; then
      rm -f "$_spid_f"
    fi
  fi
}

_on_exit() {
  _cleanup_sniper_ephemeral 0
}

_snipe_pid_alive() {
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
_snipe_collect_desc() {
  local parent="$1" child
  for child in $(pgrep -P "$parent" 2>/dev/null || true); do
    _snipe_collect_desc "$child"
    printf '%s\n' "$child"
  done
}
_snipe_terminate_tree() {
  local pid="$1" grace="${2:-5}"
  [ -n "$pid" ] || return 0
  case "$grace" in ''|*[!0-9]*) grace=2 ;; esac
  grace=$((10#$grace))
  local _self_pgid _target_pgid _use_pg=0
  _self_pgid=$(_proc_pgid "$$" || true)
  _target_pgid=$(_proc_pgid "$pid" || true)
  if [ -n "$_target_pgid" ] && [ "$_target_pgid" = "$pid" ] && [ "$_target_pgid" != "$_self_pgid" ]; then
    _use_pg=1
  fi
  local -A _seen=()
  local -a all_pids=() extra=() newly=()
  local p q alive=0
  _seen["$pid"]=1
  mapfile -t extra < <(_snipe_collect_desc "$pid")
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
      if [ -n "$p" ] && _snipe_pid_alive "$p"; then
        mapfile -t extra < <(_snipe_collect_desc "$p")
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
      [ -n "$p" ] && _snipe_pid_alive "$p" && { alive=1; break; }
    done
    [ "$alive" -eq 0 ] && break
    [ "$(date +%s%3N)" -ge "$dead_ms" ] && break
    sleep 0.05
  done
  newly=()
  for p in "${all_pids[@]}"; do
    if [ -n "$p" ] && _snipe_pid_alive "$p"; then
      mapfile -t extra < <(_snipe_collect_desc "$p")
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
_on_term() {
  trap '' SIGTERM SIGINT
  if [ -n "$CHILD_PID" ]; then
    # Recursively terminate the full child process tree (bounded wait + KILL
    # escalation) instead of only the direct child, so grandchildren die too.
    _snipe_terminate_tree "$CHILD_PID" 5
    wait "$CHILD_PID" 2>/dev/null || true
    CHILD_PID=""
  fi
  _cleanup_sniper_ephemeral 1
  log "received termination signal; exiting"
  exit 0
}
trap '_on_exit' EXIT
trap '_on_term' SIGTERM SIGINT

append_inflight_field() {
  # M2: atomically append one `key=value` token to create-inflight (same-dir
  # temp + mv -f), preserving the existing record verbatim. No-op when the file
  # is absent or already carries the field.
  local field="${1:-}" val="${2:-}" rec
  [ -n "$field" ] && [ -n "$val" ] || return 0
  [ -f "$INFLIGHT_FILE" ] || return 0
  rec=$(tr -d '\r' < "$INFLIGHT_FILE" | head -n1 | sed -E 's/^[[:space:]]+//;s/[[:space:]]+$//')
  [ -n "$rec" ] || return 0
  case " $rec " in
    *" ${field}="*) return 0 ;;
  esac
  INFLIGHT_TMP="${INFLIGHT_FILE}.tmp.$$"
  printf '%s %s=%s\n' "$rec" "$field" "$val" > "$INFLIGHT_TMP"
  chmod 640 "$INFLIGHT_TMP"
  mv -f "$INFLIGHT_TMP" "$INFLIGHT_FILE"
  INFLIGHT_TMP=""
}

interruptible_sleep() {
  local dur="$1"
  sleep "$dur" &
  CHILD_PID=$!
  wait "$CHILD_PID" 2>/dev/null || true
  CHILD_PID=""
}

check_race_lost_or_stop() {
  if [ -n "$RACE_ID" ] && [ -f "$KA/state/races/${RACE_ID}.winner" ]; then
    local win_slot
    win_slot=$(tr -d '[:space:]' < "$KA/state/races/${RACE_ID}.winner" 2>/dev/null || true)
    if [ -n "$win_slot" ] && [ "$win_slot" != "$SLOT" ]; then
      rm -f "$INFLIGHT_FILE"
      update_task_json "$SLOT" "stopped"
      log "race ${RACE_ID} already won by ${win_slot}; stopping"
      exit 0
    fi
  fi
}

is_port_claimed_by_other_slot() {
  local check_port="${1:-0}"
  [ "$check_port" -gt 0 ] 2>/dev/null || return 1
  "$VENV_PY" - "$KA" "$SLOT" "$check_port" "$RACE_ID" <<'PY'
import json, os, sys
ka, my_slot, want_p, my_race = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4].strip()
t_dir = os.path.join(ka, "state", "tasks")
if not os.path.isdir(t_dir):
    sys.exit(1)
_bin = os.environ.get("KESTREL_BIN_DIR") or os.path.join(ka, "bin")
if _bin and os.path.isfile(os.path.join(_bin, "kestrel_common.py")):
    sys.path.insert(0, _bin)
try:
    from kestrel_common import task_extra_local_ports
except ImportError:
    task_extra_local_ports = None
profs = {}
try:
    with open(os.path.join(ka, "profiles.json"), "r", encoding="utf-8") as pf:
        _cfg = json.load(pf)
    if isinstance(_cfg, dict) and isinstance(_cfg.get("profiles"), dict):
        profs = _cfg["profiles"]
except Exception:
    profs = {}

def slot_ports(td):
    ports = set()
    try:
        lp = int(td.get("local_port") or 0)
    except (TypeError, ValueError):
        lp = 0
    if 1 <= lp <= 65535:
        ports.add(lp)
    extras = task_extra_local_ports(td, ka_dir=ka, profiles=profs) if task_extra_local_ports else td.get("extra_local_ports")
    if isinstance(extras, list):
        for item in extras:
            try:
                ep = int(item)
            except (TypeError, ValueError):
                continue
            if 1 <= ep <= 65535:
                ports.add(ep)
    return ports

for fn in os.listdir(t_dir):
    if not fn.endswith(".json") or fn.startswith(".") or fn == f"{my_slot}.json":
        continue
    other = fn[:-5]
    try:
        with open(os.path.join(t_dir, fn), "r", encoding="utf-8") as rf:
            td = json.load(rf) or {}
    except Exception:
        continue
    if not isinstance(td, dict) or want_p not in slot_ports(td):
        continue
    if my_race and str(td.get("race_id") or "").strip() == my_race:
        continue
    st = str(td.get("status") or "").strip()
    if st in ("sniping", "deploying", "online") or os.path.isfile(os.path.join(ka, "want", other)) or os.path.isfile(os.path.join(ka, "bound", other)):
        sys.exit(0)
sys.exit(1)
PY
}

allocate_or_confirm_deploy_port() {
  [ "$DEPLOY_MODE" = "deploy" ] || return 0
  if [ "${LOCAL_PORT:-0}" -le 0 ] 2>/dev/null; then
    LOCAL_PORT=0
    return 0
  fi
  if [ -n "${COLAB_LOCAL_PORT:-}" ]; then
    return 0
  fi
  local alloc_out
  alloc_out=$("$VENV_PY" - "$KA" "$SLOT" "$LOCAL_PORT" "$RACE_ID" "$PROFILE_ID" "$ACCT" "$TIER" "$SPEC_ID" "$SPEC_LABEL" "$VARIANT" "$GPU" "$SHAPE" "$DEPLOY_MODE" "$RACE_PEERS" "$LOG" "$SUPPORTS_DEPLOY" "$DEPLOY_PY" "$EXTRA_LOCAL_PORTS" <<'PY'
import fcntl, json, os, pathlib, re, subprocess, sys, tempfile, time
(ka, slot, cur_p_s, race_id, pid, acct, tier, sid, slbl, var, gpu, shp, dmode, peers, logf, sup_dep, dpy) = sys.argv[1:18]
extra_ports_csv = sys.argv[18] if len(sys.argv) > 18 else ""
cur_p = int(cur_p_s or 0)
p_path = os.path.join(ka, "profiles.json")
raw = json.loads(pathlib.Path(p_path).read_text(encoding="utf-8")) if os.path.isfile(p_path) else {}
raw_pool = raw.get("port_pool") if isinstance(raw, dict) else None
pool = [int(x) for x in raw_pool if 1024 <= int(x) <= 65535 and int(x) not in (22, 1022)] if isinstance(raw_pool, list) and raw_pool else []
if not pool:
    pool = list(range(18090, 18106))


def _profile_extras(prof_obj):
    blocks = [prof_obj] if isinstance(prof_obj, dict) else []
    for sub_key in ("llama_server", "krea2"):
        sub = prof_obj.get(sub_key) if isinstance(prof_obj, dict) else None
        if isinstance(sub, dict):
            blocks.append(sub)
    out = []
    for blk in blocks:
        raw_e = blk.get("extra_local_ports")
        if not isinstance(raw_e, (list, tuple)):
            continue
        for item in raw_e:
            try:
                ep = int(item)
            except (TypeError, ValueError):
                continue
            if 1 <= ep <= 65535 and ep not in out:
                out.append(ep)
    return out


_raw_profs = raw.get("profiles") if isinstance(raw, dict) else None
prof_extras = _profile_extras(_raw_profs.get(pid) if isinstance(_raw_profs, dict) else None)


def _task_extras(td):
    """Task's extra_local_ports, falling back to its profile for v0.4.2 tasks.

    M3: a task written by v0.4.2 carries no `extra_local_ports` key while its
    dual-mode secondary tunnel is already listening; fall back to
    `profile_snapshot` and then to `profiles[profile_id]` so those ports stay
    recognised as owned instead of being reported as a conflict.
    """
    if not isinstance(td, dict):
        return []
    raw_e = td.get("extra_local_ports")
    if isinstance(raw_e, (list, tuple)):
        out = []
        for item in raw_e:
            try:
                ep = int(item)
            except (TypeError, ValueError):
                continue
            if 1 <= ep <= 65535 and ep not in out:
                out.append(ep)
        return out  # Explicit empty lists are authoritative too.
    if "extra_local_ports" in td and raw_e is not None:
        return []
    snap = td.get("profile_snapshot")
    if isinstance(snap, dict):
        ex = _profile_extras(snap)
        if ex:
            return ex
    pid0 = str(td.get("profile_id") or "").strip()
    if pid0 and isinstance(_raw_profs, dict):
        return _profile_extras(_raw_profs.get(pid0))
    return []

def listening_ports():
    ports = set()
    try:
        out = subprocess.run(["ss", "-ltn"], capture_output=True, text=True, timeout=5, check=False).stdout or ""
    except Exception:
        return ports
    for ln in out.splitlines():
        for m in re.findall(r":(\d{4,5})(?:\s|$)", ln):
            ports.add(int(m))
    return ports

tasks_dir = os.path.join(ka, "state", "tasks")
os.makedirs(tasks_dir, exist_ok=True)
lock_p = os.path.join(ka, "state", "tasks.lock")
t_path = os.path.join(tasks_dir, f"{slot}.json")
bound_p = os.path.join(ka, "bound", slot)
own_bound = os.path.isfile(bound_p) and os.path.getsize(bound_p) > 0

with open(lock_p, "a+", encoding="utf-8") as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
    my_td = {}
    if os.path.isfile(t_path):
        try:
            my_td = json.loads(pathlib.Path(t_path).read_text(encoding="utf-8")) or {}
        except Exception:
            my_td = {}
    claimed = set()
    for fn in os.listdir(tasks_dir):
        if not fn.endswith(".json") or fn.startswith(".") or fn == f"{slot}.json":
            continue
        other = fn[:-5]
        try:
            otd = json.loads(pathlib.Path(tasks_dir, fn).read_text(encoding="utf-8")) or {}
        except Exception:
            continue
        if not isinstance(otd, dict):
            continue
        o_ports = set()
        try:
            olp = int(otd.get("local_port") or 0)
        except (TypeError, ValueError):
            olp = 0
        if 1 <= olp <= 65535:
            o_ports.add(olp)
        for oep in _task_extras(otd):
            o_ports.add(oep)
        if not o_ports:
            continue
        if race_id and str(otd.get("race_id") or "").strip() == race_id:
            continue
        ost = str(otd.get("status") or "").strip()
        if ost in ("sniping", "deploying", "online") or os.path.isfile(os.path.join(ka, "want", other)) or os.path.isfile(os.path.join(ka, "bound", other)):
            claimed |= o_ports

    listen = listening_ports()
    pre_port = int(my_td.get("local_port") or 0) if isinstance(my_td, dict) else 0
    my_st = str(my_td.get("status") or "").strip() if isinstance(my_td, dict) else ""
    # M3: this slot's own existing extras (falling back to its profile for a
    # v0.4.2 task) are exempt while it is still bound, so a redeploy in place
    # never conflicts with its own listening secondary tunnel.
    my_extras_prev = _task_extras(my_td) if own_bound else []
    target_extras = []
    for tok in (extra_ports_csv or "").replace(",", " ").split():
        try:
            pi = int(tok)
        except ValueError:
            continue
        if 1 <= pi <= 65535 and pi not in target_extras:
            target_extras.append(pi)
    if not target_extras:
        target_extras = list(prof_extras)
    # S4: a profile's secondary tunnel ports are as exclusive as its primary one.
    for ep in target_extras:
        if ep in claimed:
            sys.stderr.write(f"extra_local_ports conflict: port {ep} is claimed by another active slot\n")
            sys.exit(3)
        if ep in listen and not (own_bound and ep in my_extras_prev):
            sys.stderr.write(f"extra_local_ports conflict: port {ep} is already in local use\n")
            sys.exit(3)
    forbidden = set(prof_extras) | set(target_extras)
    chosen = 0
    if pre_port > 0 and pre_port not in forbidden and my_st in ("sniping", "deploying", "online", "deploy_failed") and pre_port not in claimed and (own_bound or pre_port not in listen or bool(race_id)):
        chosen = pre_port
    else:
        cands = ([cur_p] if cur_p > 0 and cur_p not in forbidden else []) + [p for p in pool if p != cur_p and p not in forbidden]
        for cand in cands:
            if cand not in claimed and (own_bound and cand == cur_p or cand not in listen):
                chosen = cand
                break
    if chosen <= 0:
        sys.exit(1)

    if not isinstance(my_td, dict) or not my_td:
        my_td = {"slot": slot, "created_at": time.time()}
    keep_st = my_st if (own_bound and my_st == "online") else "sniping"
    persisted_extras = list(target_extras) if chosen > 0 else []
    my_td.update({
        "slot": slot, "profile_id": pid, "account": acct, "tier": tier,
        "spec_id": sid, "spec_label": slbl, "variant": var, "accelerator": gpu,
        "shape": shp, "supports_deploy": (sup_dep == "1"),
        "deploy_mode": dmode, "deploy_script": dpy, "local_port": chosen,
        "extra_local_ports": persisted_extras,
        "race_id": race_id, "race_peers": peers.split() if peers else [], "log_file": logf,
        "status": keep_st, "updated_at": time.time(),
    })
    live_prof = _raw_profs.get(pid) if isinstance(_raw_profs, dict) else None
    if dmode == "deploy" and isinstance(live_prof, dict) and live_prof:
        my_td["profile_snapshot"] = dict(live_prof)
    fd, tmp = tempfile.mkstemp(prefix=f".{slot}.", dir=tasks_dir)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            json.dump(my_td, wf, ensure_ascii=False, indent=2)
        os.replace(tmp, t_path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    print(chosen)
PY
  ) || {
    _alloc_rc=$?
    if [ "$_alloc_rc" -eq 3 ]; then
      echo "ERROR: target profile extra_local_ports conflict for slot ${SLOT}" >&2
    else
      echo "ERROR: local tunnel port pool exhausted for slot ${SLOT}" >&2
    fi
    exit 2
  }
  if [ -n "$alloc_out" ]; then
    LOCAL_PORT="$alloc_out"
  fi
}

probe_local_http_health() {
  local p="${1:-0}" max_t="${2:-3}" path="${3:-/health}" extra="${4:-}"
  [[ "$path" == /* ]] || path="/$path"
  [ "$p" -gt 0 ] 2>/dev/null || return 1
  "${VENV_PY:-python3}" - "$p" "$max_t" "$path" "$extra" <<'PY'
import json, sys, urllib.error, urllib.request
primary = int(sys.argv[1])
to_s = max(0.5, float(sys.argv[2]))
path = sys.argv[3]
extra_raw = sys.argv[4] if len(sys.argv) > 4 else ""
ports = [primary]
for tok in extra_raw.replace(",", " ").split():
    try:
        pi = int(tok)
    except ValueError:
        continue
    if 1 <= pi <= 65535 and pi not in ports:
        ports.append(pi)
for port in ports:
    url = f"http://127.0.0.1:{port}{path}"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=to_s) as resp:
            if int(resp.status) != 200:
                sys.exit(1)
            body = resp.read(65536).decode("utf-8", errors="replace").strip()
    except urllib.error.HTTPError as he:
        fatal = ""
        if int(he.code) == 503:
            try:
                parsed = json.loads(he.read(8192).decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    fatal = str(parsed.get("load_error") or "").strip()
            except Exception:
                fatal = ""
        he.close()
        if fatal:
            sys.stderr.write(fatal[:240] + "\n")
            sys.exit(42)
        sys.exit(1)
    except Exception:
        sys.exit(1)
    if body:
        try:
            parsed = json.loads(body)
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            fatal = str(parsed.get("load_error") or "").strip()
            if fatal:
                sys.stderr.write(fatal[:240] + "\n")
                sys.exit(42)
            if "loaded" in parsed and parsed.get("loaded") is not True:
                sys.exit(1)
sys.exit(0)
PY
}

is_local_tunnel_http_responsive() {
  local p="${1:-0}" max_t="${2:-2}" _code=""
  [ "$p" -gt 0 ] 2>/dev/null || return 1
  _code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$max_t" "http://127.0.0.1:${p}/health" 2>/dev/null || echo "000")
  case "$_code" in
    [2-5][0-9][0-9]) return 0 ;;
    *) return 1 ;;
  esac
}

cleanup_stale_host_relay_port() {
  local p="${1:-0}" hs_dir="$DEFAULT_KA/scripts"
  [ "$p" -gt 0 ] 2>/dev/null || return 0
  [ -f "$KA/scripts/hot_swap.py" ] && hs_dir="$KA/scripts"
  "$VENV_PY" -c 'import sys; sys.path.insert(0, sys.argv[1]); import hot_swap; hot_swap._cleanup_host_relay_port(sys.argv[2], sys.argv[3], int(sys.argv[4]))' "$hs_dir" "$KA" "$SLOT" "$p" >/dev/null 2>&1 || true
}

read_prev_task_status() {
  local tf="$KA/state/tasks/$SLOT.json"
  [ -f "$tf" ] || return 0
  "$VENV_PY" - "$tf" <<'PY' 2>/dev/null || true
import json, pathlib, sys
try:
    d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")) or {}
    if isinstance(d, dict):
        print(str(d.get("status") or "").strip())
except Exception:
    pass
PY
}

should_force_rebound_tunnel_heal() {
  [ "${REBOUND_SAME_RUNTIME:-0}" -eq 1 ] || return 1
  [ "${PREV_TASK_STATUS:-}" = "deploy_failed" ] && return 0
  if [ "${LOCAL_PORT:-0}" -gt 0 ] 2>/dev/null && [ "${KESTREL_SKIP_LOCAL_HEALTH:-0}" != "1" ]; then
    is_local_tunnel_http_responsive "$LOCAL_PORT" 2 || return 0
  fi
  return 1
}

guard_race_shared_port_ready() {
  [ -n "$RACE_ID" ] || return 0
  [ "${LOCAL_PORT:-0}" -gt 0 ] 2>/dev/null || return 0
  probe_local_http_health "$LOCAL_PORT" 3 "$HEALTH_PATH" "$EXTRA_LOCAL_PORTS" >/dev/null 2>&1 || return 0
  local win_slot=""
  [ -f "$KA/state/races/${RACE_ID}.winner" ] && win_slot=$(tr -d '[:space:]' < "$KA/state/races/${RACE_ID}.winner" 2>/dev/null || true)
  if [ "$win_slot" != "$SLOT" ] || [ ! -s "$KA/bound/$SLOT" ]; then
    [ "${CREATED_BY_SELF:-0}" -eq 0 ] && rm -f "$INFLIGHT_FILE"
    update_task_json "$SLOT" "stopped"
    log "共享端口 127.0.0.1:${LOCAL_PORT}${HEALTH_PATH} 已由其他槽位就绪，本竞速槽位停止退出"
    exit 0
  fi
}

guard_existing_service() {
  check_race_lost_or_stop
  if [ "$DEPLOY_MODE" = "deploy" ] && [ "${LOCAL_PORT:-0}" -gt 0 ]; then
    guard_race_shared_port_ready
    if [ -s "$KA/bound/$SLOT" ] && [ "${CREATED_BY_SELF:-0}" -eq 0 ] && ! is_port_claimed_by_other_slot "$LOCAL_PORT"; then
      if probe_local_http_health "$LOCAL_PORT" 3 "$HEALTH_PATH" "$EXTRA_LOCAL_PORTS" >/dev/null 2>&1; then
        log "已检测到 127.0.0.1:${LOCAL_PORT}${HEALTH_PATH} 正常，跳过重复抢机/部署"
        update_task_json "$SLOT" "online"
        exit 0
      fi
    fi
  fi
}

try_claim_bound_runtime() {
  local cand_rt="$1"
  [ -n "$cand_rt" ] || return 1
  if [ -n "${SNIPE_PRE_CLAIM_SLEEP:-}" ]; then
    sleep "$SNIPE_PRE_CLAIM_SLEEP"
  fi
  "$VENV_PY" - "$KA" "$SLOT" "$cand_rt" <<'PY'
import errno, fcntl, json, os, sys, tempfile
ka, my_slot, cand = sys.argv[1:4]
b_dir, st_dir = os.path.join(ka, "bound"), os.path.join(ka, "state")
os.makedirs(b_dir, exist_ok=True)
os.makedirs(st_dir, exist_ok=True)
with open(os.path.join(st_dir, "bound_claim.lock"), "a+", encoding="utf-8") as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
    for fn in os.listdir(b_dir):
        if fn == my_slot or fn.startswith("."):
            continue
        try:
            with open(os.path.join(b_dir, fn), "r", encoding="utf-8") as bf:
                if bf.read().strip() == cand:
                    sys.exit(1)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                sys.exit(1)
    t_dir = os.path.join(st_dir, "tasks")
    if os.path.isdir(t_dir):
        for fn in os.listdir(t_dir):
            if not fn.endswith(".json") or fn == f"{my_slot}.json" or fn.startswith("."):
                continue
            if not os.path.isfile(os.path.join(ka, "want", fn[:-5])):
                continue
            try:
                with open(os.path.join(t_dir, fn), "r", encoding="utf-8") as tf:
                    td = json.load(tf) or {}
                if td.get("status") in ("online", "deploying") and str(td.get("runtime_name") or "").strip() == cand:
                    sys.exit(1)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    sys.exit(1)
            except Exception:
                sys.exit(1)
    fd, tmp = tempfile.mkstemp(prefix=f".{my_slot}.", dir=b_dir)
    os.chmod(tmp, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        wf.write(cand + "\n")
    os.replace(tmp, os.path.join(b_dir, my_slot))
sys.exit(0)
PY
}

is_protected_by_other_slot() {
  local target_rt="$1"
  "$VENV_PY" - "$KA" "$SLOT" "$target_rt" <<'PY'
import fcntl, os, sys
ka, my_slot, target = sys.argv[1:4]
b_dir, st_dir = os.path.join(ka, "bound"), os.path.join(ka, "state")
os.makedirs(st_dir, exist_ok=True)
with open(os.path.join(st_dir, "bound_claim.lock"), "a+", encoding="utf-8") as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
    if os.path.isdir(b_dir):
        for fn in os.listdir(b_dir):
            if fn == my_slot or fn.startswith("."):
                continue
            try:
                with open(os.path.join(b_dir, fn), "r", encoding="utf-8") as bf:
                    if bf.read().strip() == target:
                        sys.exit(0)
            except OSError:
                sys.exit(0)
sys.exit(1)
PY
}

spawn_peer_late_reaper() {
  local peer="$1" exp_inf="$2"
  [ -n "$peer" ] && [ -n "$exp_inf" ] || return 0
  local reaper_py
  reaper_py=$(cat <<'RPY'
import errno, fcntl, json, os, pathlib, subprocess, sys, time
ka, mcp_bin, peer, exp_inf, delays_raw, dis_sys = sys.argv[1:7]
sys_scope = (sys.argv[7] if len(sys.argv) > 7 else os.environ.get("KESTREL_RESOLVED_SYSTEMD_SCOPE", "system")).strip().lower()
inf_p = os.path.join(ka, "state", peer, "create-inflight")
stopped_st = {"inactive", "failed", "not-found", "none", "unknown", ""}

def read_peer_acct():
    ap = os.path.join(ka, "state", peer, "account")
    if os.path.isfile(ap):
        return pathlib.Path(ap).read_text(encoding="utf-8").strip()
    tp = os.path.join(ka, "state", "tasks", f"{peer}.json")
    if os.path.isfile(tp):
        return str((json.loads(pathlib.Path(tp).read_text(encoding="utf-8")) or {}).get("account") or "").strip()
    if len(exp_inf.split()) >= 2: return exp_inf.split()[1]
    pf = os.path.join(ka, "profiles.json")
    if os.path.isfile(pf):
        try:
            ac = (json.loads(pathlib.Path(pf).read_text(encoding="utf-8")) or {}).get("accounts") or {}
            if isinstance(ac, dict) and ac:
                _kbd = os.environ.get("KESTREL_BIN_DIR", "")
                if _kbd and os.path.isfile(os.path.join(_kbd, "kestrel_common.py")):
                    sys.path.insert(0, _kbd)
                from kestrel_common import normalize_full_slot_stem as _nf, normalize_slot_id as _ns, disambiguate_slot_prefix as _dpf
                np, pf_map, prefs = _ns(peer), {}, []
                for a, c in ac.items():
                    if not isinstance(c, dict): continue
                    sl0 = str(c.get("slot") or "").strip()
                    dp = f"{a}-slot"
                    pf0 = str(c.get("slot_prefix") or (sl0[:-3] if len(sl0) > 3 and sl0[-3] == "-" and sl0[-2:].isdigit() else dp)).strip()
                    nsl0, npf0 = _ns(sl0), _dpf(pf0, pf_map)
                    if peer in (sl0, nsl0) or (np and np == nsl0):
                        return a
                    if npf0: prefs.append((len(npf0), npf0, a))
                    if pf0 and pf0 != npf0: prefs.append((len(pf0), pf0, a))
                for _, pfx, a in sorted(prefs, key=lambda item: item[0], reverse=True):
                    if peer.startswith(pfx + "-") or (np and np.startswith(pfx + "-")):
                        return a
                return ""
        except Exception:
            pass
    return ""

p_acct = read_peer_acct()
if not p_acct:
    sys.exit(0)

# P1-4: never delete a runtime that already existed before this create round
# (pre=...) and skip entries whose runtimeSpec clearly contradicts the target.
_inf_parts = exp_inf.split()
_pre_rts = set()
_rt_name = ""
for _tok in _inf_parts[5:]:
    if _tok.startswith("pre="):
        _pv = _tok[4:].strip()
        if _pv and _pv != "-":
            _pre_rts = {x for x in _pv.split(",") if x}
    elif _tok.startswith("rt="):
        _rt_name = _tok[3:].strip()
_t_var = _inf_parts[3] if len(_inf_parts) >= 4 else ""
_t_gpu = _inf_parts[4] if len(_inf_parts) >= 5 else ""

def _spec_ok(rt):
    spec = rt.get("runtimeSpec") or {}
    var = str(spec.get("variant") or "").strip()
    acc = str(spec.get("accelerator") or "").strip()
    if not var and not acc:
        return True
    if _t_var == "VARIANT_CPU":
        cpu_accs = ("", "NONE", "ACCELERATOR_NONE") if _t_gpu in ("NONE", "ACCELERATOR_NONE", "") else ("", _t_gpu)
        if var and var != "VARIANT_CPU":
            return False
        return (not acc) or acc in cpu_accs
    if _t_var and var and var != _t_var:
        return False
    if _t_gpu and acc:
        if _t_gpu in ("NONE", "ACCELERATOR_NONE"):
            return acc in ("NONE", "ACCELERATOR_NONE")
        return acc == _t_gpu
    return True

def snapshot_guard():
    if os.path.isfile(os.path.join(ka, "want", peer)):
        return "abort", set()
    try:
        with open(inf_p, "r", encoding="utf-8") as f:
            cur_inf = f.read().strip()
    except OSError:
        return "abort", set()
    if not cur_inf or cur_inf != exp_inf:
        return "abort", set()
    lock_p = os.path.join(ka, "state", "bound_claim.lock")
    os.makedirs(os.path.dirname(lock_p), exist_ok=True)
    prot = set(_pre_rts)
    with open(lock_p, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        b_dir = os.path.join(ka, "bound")
        if os.path.isdir(b_dir):
            for fn in os.listdir(b_dir):
                if fn == peer or fn.startswith("."): continue
                try:
                    with open(os.path.join(b_dir, fn), "r", encoding="utf-8") as bf:
                        v = bf.read().strip()
                        if v: prot.add(v)
                except OSError as exc:
                    if exc.errno != errno.ENOENT: return "defer", set()
        t_dir = os.path.join(ka, "state", "tasks")
        if os.path.isdir(t_dir):
            for fn in os.listdir(t_dir):
                if not fn.endswith(".json") or fn == f"{peer}.json" or fn.startswith("."): continue
                sib = fn[:-5]
                try:
                    with open(os.path.join(t_dir, fn), "r", encoding="utf-8") as tf:
                        td = json.load(tf) or {}
                except OSError as exc:
                    if exc.errno != errno.ENOENT: return "defer", set()
                    continue
                except Exception:
                    return "defer", set()
                if td.get("status") in ("online", "deploying") and td.get("runtime_name"):
                    prot.add(str(td["runtime_name"]).strip())
                elif td.get("account") == p_acct and td.get("status") == "sniping" and not os.path.isfile(os.path.join(ka, "bound", sib)):
                    sib_pf = os.path.join(ka, "state", sib, "sniper.pid")
                    if os.path.isfile(sib_pf):
                        try:
                            os.kill(int(pathlib.Path(sib_pf).read_text(encoding="utf-8").strip()), 0)
                            return "defer", set()
                        except Exception:
                            pass
                    if dis_sys != "1":
                        u_pref = os.environ.get("KESTREL_SNIPER_UNIT_PREFIX", "kestrel-sniper@").strip() or "kestrel-sniper@"
                        s_cmd = (
                            ["systemctl", "--user", "--no-ask-password", "is-active", f"{u_pref}{sib}.service"]
                            if sys_scope == "user"
                            else ["systemctl", "--no-ask-password", "is-active", f"{u_pref}{sib}.service"]
                        )
                        try:
                            sp = subprocess.run(s_cmd, capture_output=True, text=True, timeout=5)
                            st = (sp.stdout or "").splitlines()[0].strip() if sp.stdout else ""
                        except Exception:
                            st = ""
                        if st not in stopped_st: return "defer", set()
                    elif (time.time() - float(td.get("updated_at") or 0)) <= 60:
                        return "defer", set()
        st_dir = os.path.join(ka, "state")
        if os.path.isdir(st_dir):
            for fn in os.listdir(st_dir):
                if fn in (peer, "tasks", "races") or not os.path.isdir(os.path.join(st_dir, fn)): continue
                sib_inf = os.path.join(st_dir, fn, "create-inflight")
                if os.path.isfile(sib_inf) and not os.path.isfile(os.path.join(ka, "bound", fn)):
                    try:
                        parts = pathlib.Path(sib_inf).read_text(encoding="utf-8").strip().split()
                        if len(parts) >= 2 and parts[1] == p_acct and (time.time() - float(parts[0])) <= 210:
                            return "defer", set()
                    except Exception:
                        return "defer", set()
    return "ok", prot

for d_str in delays_raw.split():
    d = float(d_str) if d_str else 0.0
    if d > 0: time.sleep(d)
    st1, prot1 = snapshot_guard()
    if st1 == "abort": sys.exit(0)
    if st1 == "defer": continue
    proc = subprocess.run([mcp_bin, p_acct, "list_runtimes"], capture_output=True, text=True, timeout=30)
    if proc.returncode != 0: continue
    try: rts = (json.loads(proc.stdout or "{}") or {}).get("runtimes") or []
    except Exception: continue
    st2, prot2 = snapshot_guard()
    if st2 == "abort": sys.exit(0)
    if st2 == "defer": continue
    protected = prot1 | prot2
    if _rt_name:
        # M2: an exact rt= credential beats spec matching, so only the runtime
        # this round created can ever be deleted.
        cands = [
            str(r.get("name") or "").strip()
            for r in rts
            if r.get("name") and str(r.get("name")).strip() == _rt_name
            and _rt_name not in protected
        ]
    else:
        cands = [
            str(r.get("name") or "").strip()
            for r in rts
            if r.get("name") and str(r.get("name")).strip() not in protected and _spec_ok(r)
        ]
    if cands:
        all_ok, deferred = True, False
        for rn in cands:
            st3, prot3 = snapshot_guard()
            if st3 == "abort": sys.exit(0)
            if st3 == "defer" or rn in prot3:
                deferred = True; break
            dp = subprocess.run([mcp_bin, p_acct, "delete_runtime", json.dumps({"name": rn})], capture_output=True, text=True, timeout=20)
            if dp.returncode != 0: all_ok = False
        if not deferred and all_ok:
            try:
                if pathlib.Path(inf_p).read_text(encoding="utf-8").strip() == exp_inf: os.unlink(inf_p)
            except OSError: pass
            sys.exit(0)
try:
    if os.path.isfile(inf_p) and pathlib.Path(inf_p).read_text(encoding="utf-8").strip() == exp_inf: os.unlink(inf_p)
except OSError: pass
RPY
)
  if [ "${SNIPE_RUN_REAPER_SYNC:-0}" = "1" ]; then
    "$VENV_PY" -c "$reaper_py" "$KA" "$MCP_ACCT" "$peer" "$exp_inf" "$RACE_REAPER_DELAYS" "${DISABLE_SYSTEMD_STOP:-0}" "$SYSTEMD_SCOPE"
    return 0
  fi
  if [ "$SYSTEMD_SCOPE" = "user" ] && [ "${DISABLE_SYSTEMD_RUN:-0}" != "1" ] && command -v systemd-run >/dev/null 2>&1; then
    systemd-run --user --no-ask-password --setenv=KESTREL_RESOLVED_SYSTEMD_SCOPE=user --unit="kestrel-race-reap-${peer}-$$" --collect "$VENV_PY" -c "$reaper_py" "$KA" "$MCP_ACCT" "$peer" "$exp_inf" "$RACE_REAPER_DELAYS" "${DISABLE_SYSTEMD_STOP:-0}" "$SYSTEMD_SCOPE" >/dev/null 2>&1 && return 0
  fi
  if command -v setsid >/dev/null 2>&1; then
    setsid "$VENV_PY" -c "$reaper_py" "$KA" "$MCP_ACCT" "$peer" "$exp_inf" "$RACE_REAPER_DELAYS" "${DISABLE_SYSTEMD_STOP:-0}" "$SYSTEMD_SCOPE" >/dev/null 2>&1 </dev/null &
  else
    nohup "$VENV_PY" -c "$reaper_py" "$KA" "$MCP_ACCT" "$peer" "$exp_inf" "$RACE_REAPER_DELAYS" "${DISABLE_SYSTEMD_STOP:-0}" "$SYSTEMD_SCOPE" >/dev/null 2>&1 </dev/null &
  fi
}

PREV_TASK_STATUS=$(read_prev_task_status)
check_race_lost_or_stop
allocate_or_confirm_deploy_port
guard_existing_service

update_task_json "$SLOT" "sniping"
log "kestrel-sniper started (profile=${PROFILE_ID}, account=${ACCT}/${TIER}, slot=${SLOT}, spec=${SPEC_ID}/${SPEC_LABEL}, target=${VARIANT}/${GPU}/${SHAPE}, mode=${DEPLOY_MODE}, port=${LOCAL_PORT}${RACE_ID:+, race=${RACE_ID}}, interval=${INTERVAL}s)"

mark_peer_stopped() {
  local p_slot="$1"
  "$VENV_PY" - "$KA" "$p_slot" <<'PY' >/dev/null 2>&1 || true
import fcntl, json, os, sys, tempfile, time
ka, p_slot = sys.argv[1], sys.argv[2]
t_dir = os.path.join(ka, "state", "tasks")
t_path = os.path.join(t_dir, f"{p_slot}.json")
if not os.path.isfile(t_path):
    sys.exit(0)
lock_p = os.path.join(ka, "state", "tasks.lock")
with open(lock_p, "a+", encoding="utf-8") as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
    try:
        with open(t_path, "r", encoding="utf-8") as rf:
            data = json.load(rf) or {}
    except Exception:
        sys.exit(0)
    data["status"] = "stopped"
    data["updated_at"] = time.time()
    data.pop("runtime_name", None)
    fd, tmp = tempfile.mkstemp(prefix=f".{p_slot}.", dir=t_dir)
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

arm_slot_keepalive() {
  local _prev_bound="" _cur_sess=""
  [ -f "$KA/bound/$SLOT" ] && _prev_bound=$(tr -d '[:space:]' < "$KA/bound/$SLOT" 2>/dev/null || true)
  REBOUND_SAME_RUNTIME=0
  if [ -n "$_prev_bound" ] && [ "$_prev_bound" = "$RUNTIME_NAME" ]; then
    REBOUND_SAME_RUNTIME=1
  fi
  if ! try_claim_bound_runtime "$RUNTIME_NAME"; then
    rm -f "$INFLIGHT_FILE"
    log "WARN: runtime ${RUNTIME_NAME} already claimed by another slot; retrying snipe loop"
    return 1
  fi
  rm -f "$KA/dead/$SLOT" \
    "$INFLIGHT_FILE" \
    "$KA/state/$SLOT/auth-stopped" \
    "$KA/state/$SLOT/auth-state" \
    "$KA/state/$SLOT/exec-alert" \
    "$KA/state/$SLOT/exec-fails" \
    "$KA/state/$SLOT/tunnel-heal.cooldown" \
    "$KA/state/$SLOT/connection.json" \
    "$KA/state/$SLOT/stop-pending" \
    "$KA/state/$SLOT/identity-alert" \
    "$KA/state/$SLOT/unknown-alert"
  if [ "$REBOUND_SAME_RUNTIME" -eq 0 ]; then
    rm -f "$KA/state/$SLOT/tunnel-fails" "$KA/state/$SLOT/tunnel-loading-since" "$KA/state/$SLOT/idle_guard.json"
  fi
  if [ -f "$KA/state/$SLOT/mcp_session" ]; then
    _cur_sess=$(tr -d '[:space:]' < "$KA/state/$SLOT/mcp_session" 2>/dev/null || true)
    if [ "$REBOUND_SAME_RUNTIME" -eq 0 ] || [[ "$_cur_sess" != "${RUNTIME_NAME}/sessions/"* ]]; then
      rm -f "$KA/state/$SLOT/mcp_session"
    fi
  fi
  touch "$KA/want/$SLOT"
  return 0
}

ATTEMPT=0
PENDING_REQ_ID=""
RUNTIME_NAME=""
CREATED_BY_SELF=0

while true; do
  RUNTIME_NAME=""
  CREATED_BY_SELF=0
  CREATE_OUT=""
  USAGE_OUT=""
  if [ -n "$RACE_ID" ] && [ -f "$KA/state/races/${RACE_ID}.winner" ]; then
    WIN_SLOT=$(tr -d '[:space:]' < "$KA/state/races/${RACE_ID}.winner" 2>/dev/null || true)
    if [ -n "$WIN_SLOT" ] && [ "$WIN_SLOT" != "$SLOT" ]; then
      rm -f "$INFLIGHT_FILE"
      update_task_json "$SLOT" "stopped"
      log "race ${RACE_ID} already won by ${WIN_SLOT}; stopping"
      exit 0
    fi
  fi

  guard_existing_service
  ATTEMPT=$((ATTEMPT + 1))

  LIST_TMP=$(mktemp /tmp/snipe_list.XXXXXX)
  if [ -n "$SNIPE_PROBE_HELPER" ]; then
    if [ "$PROBE_WITH_USAGE" = "1" ]; then
      timeout --foreground 45 "$VENV_PY" "$SNIPE_PROBE_HELPER" --ka "$KA" --acct "$ACCT" --token-file "$ACCT_TOKEN_FILE" --colab-bin "$CC" probe --with-usage >"$LIST_TMP" 2>&1 &
    else
      timeout --foreground 45 "$VENV_PY" "$SNIPE_PROBE_HELPER" --ka "$KA" --acct "$ACCT" probe >"$LIST_TMP" 2>&1 &
    fi
  else
    timeout --foreground 45 "$MCP_ACCT" "$ACCT" list_runtimes >"$LIST_TMP" 2>&1 &
  fi
  CHILD_PID=$!
  LIST_RC=0
  wait "$CHILD_PID" || LIST_RC=$?
  CHILD_PID=""
  if [ -n "$SNIPE_PROBE_HELPER" ]; then
    USAGE_OUT=$(awk 'BEGIN{u=0} /^===SNIPE-PROBE-USAGE===$/{u=1;next} u{print}' "$LIST_TMP")
    LIST_OUT=$(awk 'BEGIN{u=0} /^===SNIPE-PROBE-USAGE===$/{u=1;next} !u{print}' "$LIST_TMP")
  else
    LIST_OUT=$(cat "$LIST_TMP" 2>/dev/null || true)
  fi
  rm -f "$LIST_TMP"
  LIST_TMP=""

  if [ "$LIST_RC" -ne 0 ]; then
    log "attempt=${ATTEMPT} list_runtimes failed (rc=${LIST_RC}): $(sanitize_one_line "$LIST_OUT")"
    _maybe_rate_sleep "$LIST_OUT"
    continue
  fi

  PARSED_LIST=$("$VENV_PY" - "$KA" "$SLOT" "$LIST_OUT" "$VARIANT" "$GPU" "$SHAPE" "$ACCT" <<'PY' 2>&1
import errno, fcntl, json, os, re, subprocess, sys, time
ka, my_slot, list_raw, t_var, t_gpu, t_shp, my_acct = sys.argv[1:8]
try:
    data = json.loads(list_raw) or {}
except Exception as e:
    print("PARSE_ERR:" + str(e))
    sys.exit(0)

st_dir = os.path.join(ka, "state")
b_dir = os.path.join(ka, "bound")
t_dir = os.path.join(st_dir, "tasks")
os.makedirs(st_dir, exist_ok=True)
stopped_st = {"inactive", "failed", "not-found", "none", "unknown", ""}
mock_active = set(os.environ.get("SNIPE_MOCK_ACTIVE_SLOTS", "").split())
now = time.time()
own_recorded = set()
sib_bound = set()
sib_inflight = False

def read_trimmed(fp):
    try:
        with open(fp, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return ""
        raise

try:
    with open(os.path.join(st_dir, "bound_claim.lock"), "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if os.path.isdir(b_dir):
            for fn in os.listdir(b_dir):
                if fn.startswith("."):
                    continue
                v = read_trimmed(os.path.join(b_dir, fn))
                if not v:
                    continue
                if fn == my_slot:
                    own_recorded.add(v)
                else:
                    sib_bound.add(v)
        tasks_map = {}
        if os.path.isdir(t_dir):
            for fn in os.listdir(t_dir):
                if not fn.endswith(".json") or fn.startswith("."):
                    continue
                try:
                    with open(os.path.join(t_dir, fn), "r", encoding="utf-8") as tf:
                        td = json.load(tf) or {}
                except Exception:
                    td = {}
                if isinstance(td, dict):
                    tasks_map[fn[:-5]] = td
        my_td = tasks_map.get(my_slot) or {}
        if my_td.get("runtime_name") and my_td.get("status") not in ("stopped", "quota_capped", "entitlement_error"):
            own_recorded.add(str(my_td["runtime_name"]).strip())
        sib_cands = set(tasks_map.keys())
        for fn in os.listdir(st_dir):
            if fn not in ("tasks", "races") and not fn.startswith(".") and os.path.isdir(os.path.join(st_dir, fn)):
                sib_cands.add(fn)
        sib_cands.discard(my_slot)
        for sib in sib_cands:
            td = tasks_map.get(sib) or {}
            if td.get("status") in ("online", "deploying") and td.get("runtime_name"):
                sib_bound.add(str(td["runtime_name"]).strip())
            if sib_inflight:
                continue
            s_acct = read_trimmed(os.path.join(st_dir, sib, "account")) or str(td.get("account") or "").strip()
            inf_p = os.path.join(st_dir, sib, "create-inflight")
            inf_parts = read_trimmed(inf_p).split() if os.path.isfile(inf_p) else []
            if not s_acct and len(inf_parts) >= 2:
                s_acct = inf_parts[1]
            if not s_acct:
                pf = os.path.join(ka, "profiles.json")
                if os.path.isfile(pf):
                    try:
                        with open(pf, "r", encoding="utf-8") as pff:
                            ac_m = (json.load(pff) or {}).get("accounts") or {}
                        if isinstance(ac_m, dict) and ac_m:
                            _kbd2 = os.environ.get("KESTREL_BIN_DIR", "")
                            if _kbd2 and os.path.isfile(os.path.join(_kbd2, "kestrel_common.py")):
                                sys.path.insert(0, _kbd2)
                            from kestrel_common import normalize_full_slot_stem as _nf2, normalize_slot_id as _ns2, disambiguate_slot_prefix as _dpf2
                            nsib, pf_map2, prefs2 = _ns2(sib), {}, []
                            s_acct = "__NONE__"
                            for a, c in ac_m.items():
                                if not isinstance(c, dict): continue
                                sl0 = str(c.get("slot") or "").strip()
                                dp = f"{a}-slot"
                                pf0 = str(c.get("slot_prefix") or (sl0[:-3] if len(sl0) > 3 and sl0[-3] == "-" and sl0[-2:].isdigit() else dp)).strip()
                                nsl0, npf0 = _ns2(sl0), _dpf2(pf0, pf_map2)
                                if sib in (sl0, nsl0) or (nsib and nsib == nsl0):
                                    s_acct = a; break
                                if npf0: prefs2.append((len(npf0), npf0, a))
                                if pf0 and pf0 != npf0: prefs2.append((len(pf0), pf0, a))
                            if s_acct == "__NONE__":
                                for _, pfx2, a in sorted(prefs2, key=lambda item: item[0], reverse=True):
                                    if sib.startswith(pfx2 + "-") or (nsib and nsib.startswith(pfx2 + "-")):
                                        s_acct = a; break
                    except Exception:
                        pass
                if s_acct == "__NONE__":
                    s_acct = ""

            if s_acct and s_acct != my_acct:
                continue
            if os.path.isfile(os.path.join(st_dir, sib, "race-self-deleting")):
                sib_inflight = True
                continue
            if os.path.isdir(b_dir) and read_trimmed(os.path.join(b_dir, sib)):
                continue
            if os.path.isfile(inf_p):
                try:
                    age = now - (float(inf_parts[0]) if inf_parts else os.path.getmtime(inf_p))
                except Exception:
                    age = 0.0
                inf_acct = inf_parts[1] if len(inf_parts) >= 2 else s_acct
                if (not inf_acct or inf_acct == my_acct) and age <= 210:
                    sib_inflight = True
                    continue
            if s_acct == my_acct and str(td.get("status") or "").strip() == "sniping":
                if sib in mock_active:
                    sib_inflight = True
                    continue
                sib_pf = os.path.join(st_dir, sib, "sniper.pid")
                if os.path.isfile(sib_pf):
                    try:
                        os.kill(int(read_trimmed(sib_pf)), 0)
                        sib_inflight = True; continue
                    except Exception:
                        pass
                try:
                    u_pref = os.environ.get("KESTREL_SNIPER_UNIT_PREFIX", "kestrel-sniper@").strip() or "kestrel-sniper@"
                    s_cmd = (
                        ["systemctl", "--user", "--no-ask-password", "is-active", f"{u_pref}{sib}.service"]
                        if os.environ.get("KESTREL_RESOLVED_SYSTEMD_SCOPE") == "user"
                        else ["systemctl", "--no-ask-password", "is-active", f"{u_pref}{sib}.service"]
                    )
                    sp = subprocess.run(s_cmd, capture_output=True, text=True, timeout=5)
                    st = (sp.stdout or "").splitlines()[0].strip() if sp.stdout else ""
                    if st not in stopped_st:
                        sib_inflight = True
                except Exception:
                    pass
except OSError as exc:
    print("PARSE_ERR:bound_io:" + str(exc))
    sys.exit(0)

matched = ""
others = []
for rt in data.get("runtimes") or []:
    name = str(rt.get("name") or "").strip()
    if not name:
        continue
    if name in sib_bound:
        others.append(f"{name}(sibling-bound)")
        continue
    spec = rt.get("runtimeSpec") or {}
    var = str(spec.get("variant") or "").strip()
    acc = str(spec.get("accelerator") or "").strip()
    shp = str(spec.get("shape") or "").strip()
    shape_ok = (not t_shp) or (not shp) or (shp == t_shp)
    if t_var == "VARIANT_CPU":
        cpu_accs = ("", "NONE", "ACCELERATOR_NONE") if t_gpu in ("NONE", "ACCELERATOR_NONE", "") else ("", t_gpu)
        spec_ok = (var == "VARIANT_CPU") and (acc in cpu_accs) and shape_ok
    else:
        spec_ok = (var == t_var or (not var and t_var == "VARIANT_GPU")) and (acc == t_gpu) and shape_ok
    if spec_ok and sib_inflight and (name not in own_recorded):
        others.append(f"{name}(sibling-inflight)")
        continue
    if spec_ok and not matched:
        matched = name
    else:
        others.append(f"{name}({var}/{acc}/{shp})")
print(f"MATCHED={matched}")
print("OTHERS=" + ",".join(others))
print("PRE=" + (",".join(
    str(rt.get("name") or "").strip()
    for rt in (data.get("runtimes") or [])
    if isinstance(rt, dict) and str(rt.get("name") or "").strip()
) or "-"))
PY
)

  if printf "%s\n" "$PARSED_LIST" | grep -q "^PARSE_ERR:"; then
    log "attempt=${ATTEMPT} list_runtimes parse error: $(sanitize_one_line "$PARSED_LIST")"
    interruptible_sleep "$INTERVAL"
    continue
  fi

  EXISTING_RT=$(printf "%s\n" "$PARSED_LIST" | sed -n "s/^MATCHED=//p" | head -n1)
  OTHER_RTS=$(printf "%s\n" "$PARSED_LIST" | sed -n "s/^OTHERS=//p" | head -n1)
  # P1-4: runtimes that already existed for this account before this create round.
  # They are user-owned (hand-started Colab); any later reaper must never delete them.
  PRE_RTS=$(printf "%s\n" "$PARSED_LIST" | sed -n "s/^PRE=//p" | head -n1)
  [ -n "$PRE_RTS" ] || PRE_RTS="-"

  if [ -n "$EXISTING_RT" ]; then
    if is_protected_by_other_slot "$EXISTING_RT"; then
      log "attempt=${ATTEMPT} existing runtime ${EXISTING_RT} claimed by sibling slot; continuing"
      interruptible_sleep 1
      continue
    fi
    RUNTIME_NAME="$EXISTING_RT"
    CREATED_BY_SELF=0
    log "attempt=${ATTEMPT} found existing ${SPEC_LABEL} runtime in list_runtimes: ${RUNTIME_NAME}"
  fi

  if [ -z "$RUNTIME_NAME" ]; then
    if [ -n "$RACE_ID" ] && [ -f "$KA/state/races/${RACE_ID}.winner" ]; then
      WIN_SLOT=$(tr -d '[:space:]' < "$KA/state/races/${RACE_ID}.winner" 2>/dev/null || true)
      if [ -n "$WIN_SLOT" ] && [ "$WIN_SLOT" != "$SLOT" ]; then
        rm -f "$INFLIGHT_FILE"
        update_task_json "$SLOT" "stopped"
        log "race ${RACE_ID} already won by ${WIN_SLOT}; stopping before create_runtime"
        exit 0
      fi
    fi

    if [ -n "$PENDING_REQ_ID" ]; then
      REQ_ID="$PENDING_REQ_ID"
    else
      _low_tier=$(printf '%s' "$TIER" | tr '[:upper:]' '[:lower:]')
      if [ "$_low_tier" != "free" ] && [ "$_low_tier" != "subscription_tier_free" ] && [ -x "$CC" ] && [ -n "$ACCT_TOKEN_FILE" ] && [ -f "$ACCT_TOKEN_FILE" ]; then
        if [ -n "$SNIPE_PROBE_HELPER" ] && [ "$PROBE_WITH_USAGE" = "1" ]; then
          _u_raw="$USAGE_OUT"
        else
          _u_raw=$(timeout -k 5 25 "$VENV_PY" "$KA_BIN_DIR/colab_keyring.py" exec --token-file "$ACCT_TOKEN_FILE" "$KA" "$ACCT" "$CC" usage 2>/dev/null || true)
        fi
        if [ -n "$_u_raw" ]; then
          _sub_tier=$(printf '%s\n' "$_u_raw" | sed -n 's/^Subscription tier: *\([^\r\n]*\).*/\1/p' | head -1)
          if [ -z "$_sub_tier" ] || ! printf '%s' "$_sub_tier" | grep -qiE 'free|none'; then
            _bal=$(printf '%s\n' "$_u_raw" | sed -n 's/^Current balance: *\([0-9][0-9.]*\).*/\1/p' | head -1)
            if [ -n "$_bal" ] && awk -v b="$_bal" -v m="$CU_MIN" 'BEGIN{exit !(b+0 < m+0)}'; then
              if awk -v b="$_bal" 'BEGIN{exit !(b+0 <= 0)}' && { [ "$SPEC_ID" = "cpu" ] || [ "$SPEC_ID" = "t4" ]; }; then
                log "pre-create CU balance=${_bal} (<=0) on ${ACCT}/${TIER}; allowing free-fallback spec ${SPEC_ID}"
              else
                rm -f "$INFLIGHT_FILE"
                update_task_json "$SLOT" "stopped" "" "low_cu_guard:${_bal}<${CU_MIN}"
                log "LOW_CU_GUARD (${ACCT}/${TIER}): balance ${_bal} < ${CU_MIN} for spec=${SPEC_ID}; aborting snipe"
                notify_tg "🛑 ${TIER} 账号余额不足（低于保护阈值 ${CU_MIN}），已停止启动 ${SPEC_LABEL} 实例；可点「硬件与日志」查看详情"
                exit 75
              fi
            fi
          fi
        fi
      fi
      REQ_ID=$("$VENV_PY" -c "import uuid; print(uuid.uuid4())")
    fi

    EFF_ACCEL="$GPU"
    if [ "$VARIANT" = "VARIANT_CPU" ] && { [ -z "$EFF_ACCEL" ] || [ "$EFF_ACCEL" = "ACCELERATOR_NONE" ]; }; then
      EFF_ACCEL="NONE"
    fi
    CREATE_ARGS="{\"runtime\":{\"runtimeSpec\":{\"variant\":\"${VARIANT}\",\"accelerator\":\"${EFF_ACCEL}\",\"shape\":\"${SHAPE}\"}},\"requestId\":\"${REQ_ID}\"}"

    INFLIGHT_TMP="${INFLIGHT_FILE}.tmp.$$"
    printf "%s %s %s %s %s pre=%s\n" "$(date +%s)" "$ACCT" "$REQ_ID" "$VARIANT" "$GPU" "$PRE_RTS" > "$INFLIGHT_TMP"
    chmod 640 "$INFLIGHT_TMP"
    mv -f "$INFLIGHT_TMP" "$INFLIGHT_FILE"
    INFLIGHT_TMP=""

    CREATE_TMP=$(mktemp /tmp/snipe_create.XXXXXX)
    IN_CREATE_RPC=1
    if [ -n "$SNIPE_PROBE_HELPER" ]; then
      timeout --foreground 180 "$VENV_PY" "$SNIPE_PROBE_HELPER" --ka "$KA" --acct "$ACCT" call create_runtime "$CREATE_ARGS" >"$CREATE_TMP" 2>&1 &
    else
      timeout --foreground 180 "$MCP_ACCT" "$ACCT" create_runtime "$CREATE_ARGS" >"$CREATE_TMP" 2>&1 &
    fi
    CHILD_PID=$!
    CREATE_RC=0
    wait "$CHILD_PID" || CREATE_RC=$?
    CHILD_PID=""
    IN_CREATE_RPC=0
    if [ "$CREATE_RC" -eq 0 ]; then
      trap '' SIGTERM SIGINT
    fi
    CREATE_OUT=$(cat "$CREATE_TMP" 2>/dev/null || true)
    rm -f "$CREATE_TMP"
    CREATE_TMP=""

    if [ "$CREATE_RC" -eq 0 ]; then
      NEW_RT=$(printf '%s' "$CREATE_OUT" | "$VENV_PY" -c '
import json, sys
try:
    d = json.loads(sys.stdin.read()) or {}
    print(d.get("name", ""))
except Exception:
    print("")
')
      if [ -n "$NEW_RT" ] && [[ "$NEW_RT" == runtimes/* ]]; then
        RUNTIME_NAME="$NEW_RT"
        CREATED_BY_SELF=1
        PENDING_REQ_ID=""
        # M2: bind the marker to the exact runtime this round created, before
        # entering RACE_LOCK / arm_slot_keepalive, so a later auto-reap deletes
        # only this runtime and never a same-spec manual instance.
        append_inflight_field rt "$NEW_RT"
        log "attempt=${ATTEMPT} ACQUIRED ${SPEC_LABEL} runtime: ${RUNTIME_NAME} (requestId=${REQ_ID})"
      else
        PENDING_REQ_ID=""
        rm -f "$INFLIGHT_FILE"
        trap '_on_term' SIGTERM SIGINT
        log "attempt=${ATTEMPT} create_runtime rc=0 but no runtime name returned; retrying in ${INTERVAL}s"
      fi
    else
      ERR_LINE=$(sanitize_one_line "$CREATE_OUT")
      if printf "%s" "$CREATE_OUT" | grep -qiE "too many (active |concurrent )?(runtimes|assignments|sessions)|maximum .*(runtimes|assignments|sessions)|runtime limit|concurrency limit|session limit|already have the maximum"; then
        PENDING_REQ_ID=""
        rm -f "$INFLIGHT_FILE"
        update_task_json "$SLOT" "quota_capped" "" "$ERR_LINE"
        log "QUOTA_CAPPED (${ACCT}/${TIER} ${SPEC_LABEL}): ${ERR_LINE}"
        notify_tg "⚠️ 已达 Colab 并发上限，已停止启动 ${SPEC_LABEL} 实例（不影响其它在线实例）"
        exit 75
      elif printf "%s" "$CREATE_OUT" | grep -qiE "PERMISSION_DENIED|not eligible|ineligible"; then
        PENDING_REQ_ID=""
        rm -f "$INFLIGHT_FILE"
        update_task_json "$SLOT" "entitlement_error" "" "$ERR_LINE"
        log "ENTITLEMENT_ERROR (${ACCT}/${TIER} ${SPEC_LABEL}): ${ERR_LINE}"
        notify_tg "⚠️ 当前账号无 ${SPEC_LABEL} 卡型权限，已停止启动实例"
        exit 75
      elif [ "$CREATE_RC" -eq 124 ] || printf "%s" "$CREATE_OUT" | grep -qE "DEADLINE_EXCEEDED|UNAVAILABLE"; then
        PENDING_REQ_ID="$REQ_ID"
        log "attempt=${ATTEMPT} create_runtime pending/transient (rc=${CREATE_RC}, keep requestId=${REQ_ID}): ${ERR_LINE}"
      else
        PENDING_REQ_ID=""
        rm -f "$INFLIGHT_FILE"
        log "attempt=${ATTEMPT} create_runtime ${SPEC_LABEL} failed (rc=${CREATE_RC}${OTHER_RTS:+, others=$OTHER_RTS}): ${ERR_LINE}"
      fi
    fi
  fi

  if [ -n "$RUNTIME_NAME" ]; then
    trap '' SIGTERM SIGINT
    if [ -n "$RACE_ID" ]; then
      RACE_LOCK="$KA/state/races/${RACE_ID}.lock"
      RACE_WIN_FILE="$KA/state/races/${RACE_ID}.winner"
      exec 8>"$RACE_LOCK"
      flock -x 8
      CUR_WIN=""
      if [ -f "$RACE_WIN_FILE" ]; then
        CUR_WIN=$(tr -d '[:space:]' < "$RACE_WIN_FILE" 2>/dev/null || true)
      fi
      if [ -z "$CUR_WIN" ] || [ "$CUR_WIN" = "$SLOT" ]; then
        if ! arm_slot_keepalive; then
          flock -u 8
          exec 8>&-
          RUNTIME_NAME=""
          CREATED_BY_SELF=0
          trap '_on_term' SIGTERM SIGINT
          interruptible_sleep 1
          continue
        fi
        WIN_TMP="${RACE_WIN_FILE}.tmp.$$"
        printf "%s\n" "$SLOT" > "$WIN_TMP"
        mv -f "$WIN_TMP" "$RACE_WIN_FILE"
        NEXT_ST="deploying"
        if [ "$DEPLOY_MODE" = "keepalive_only" ] || [ "$SUPPORTS_DEPLOY" = "0" ]; then
          NEXT_ST="online"
        fi
        update_task_json "$SLOT" "$NEXT_ST" "$RUNTIME_NAME"
        ACCT_TMP="$KA/state/.tg_bot_account.tmp.$$"
        printf "%s\n" "$ACCT" > "$ACCT_TMP"
        mv -f "$ACCT_TMP" "$KA/state/tg_bot_account"
        log "RACE_WINNER=${ACCT}/${TIER} acquired ${SPEC_LABEL}: ${RUNTIME_NAME}"
        flock -u 8
        exec 8>&-
        for PEER in $RACE_PEERS; do
          [ "$PEER" = "$SLOT" ] && continue
          rm -f "$KA/want/$PEER"
          for _w in 1 2 3 4 5 6 7 8 9 10; do
            [ -f "$KA/state/$PEER/race-self-deleting" ] || break
            sleep 0.3
          done
          if [ -n "${SNIPE_PEER_STOP_CMD:-}" ]; then
            bash -c "$SNIPE_PEER_STOP_CMD" _ "$PEER" >/dev/null 2>&1 || true
          else
            if [ -f "$KA/state/$PEER/sniper.pid" ]; then
              _ppid=$(tr -d '[:space:]' < "$KA/state/$PEER/sniper.pid" 2>/dev/null || true)
              if [ -n "$_ppid" ] && [ "$_ppid" -gt 1 ] 2>/dev/null && [ "$_ppid" != "$$" ] && _is_verified_sniper_pid "$_ppid" "$PEER"; then
                _self_pgid=$(_proc_pgid "$$" || true)
                _peer_pgid=$(_proc_pgid "$_ppid" || true)
                if [ -n "$_peer_pgid" ] && [ "$_peer_pgid" -gt 1 ] 2>/dev/null && [ "$_peer_pgid" = "$_ppid" ] && [ "$_peer_pgid" != "$_self_pgid" ]; then
                  kill -TERM "-$_peer_pgid" 2>/dev/null || kill -TERM "$_ppid" 2>/dev/null || true
                else
                  kill -TERM "$_ppid" 2>/dev/null || true
                fi
              fi
              rm -f "$KA/state/$PEER/sniper.pid"
            fi
            if [ "${DISABLE_SYSTEMD_STOP:-0}" != "1" ] && command -v systemctl >/dev/null 2>&1; then
              systemctl "${SYSTEMCTL_ARGS[@]}" stop "${SNIPER_UNIT_PREFIX}${PEER}.service" >/dev/null 2>&1 || true
            fi
          fi
          mark_peer_stopped "$PEER"
          PEER_INF=""
          if [ -f "$KA/state/$PEER/create-inflight" ]; then
            PEER_INF=$(tr -d '\r' < "$KA/state/$PEER/create-inflight" | head -n1 | sed -E 's/^[[:space:]]+//;s/[[:space:]]+$//')
          fi
          if [ -n "$PEER_INF" ]; then
            spawn_peer_late_reaper "$PEER" "$PEER_INF"
          fi
        done
        trap '_on_term' SIGTERM SIGINT
        break
      else
        if [ "$CREATED_BY_SELF" -eq 1 ]; then
          SELF_DEL_FLAG="$KA/state/$SLOT/race-self-deleting"
          touch "$SELF_DEL_FLAG"
          rm -f "$KA/bound/$SLOT"
          flock -u 8
          exec 8>&-
          log "race tie-break lost (winner=${CUR_WIN}); deleting redundant runtime ${RUNTIME_NAME}"
          _del_ok=0
          if is_protected_by_other_slot "$RUNTIME_NAME"; then
            _del_ok=1
          else
            _DEL_ARGS=$("$VENV_PY" -c 'import json, sys; print(json.dumps({"name": sys.argv[1]}))' "$RUNTIME_NAME")
            for _try in 1 2; do
              if timeout 30 "$MCP_ACCT" "$ACCT" delete_runtime "$_DEL_ARGS" >/dev/null 2>&1; then
                log "redundant runtime ${RUNTIME_NAME} deleted (attempt=${_try})"
                _del_ok=1
                break
              fi
              [ "$_try" -lt 2 ] && sleep 1
            done
          fi
          if [ "$_del_ok" -eq 1 ]; then
            rm -f "$INFLIGHT_FILE" "$KA/want/$SLOT" "$KA/bound/$SLOT" "$SELF_DEL_FLAG"
          else
            rm -f "$KA/want/$SLOT" "$KA/bound/$SLOT" "$SELF_DEL_FLAG"
            # M2: the kept marker must name the exact redundant runtime so the
            # late reaper deletes only it.
            append_inflight_field rt "$RUNTIME_NAME"
            SELF_INF=""
            if [ -f "$INFLIGHT_FILE" ]; then
              SELF_INF=$(tr -d '\r' < "$INFLIGHT_FILE" | head -n1 | sed -E 's/^[[:space:]]+//;s/[[:space:]]+$//')
            fi
            log "WARN: failed to delete redundant runtime ${RUNTIME_NAME}; keeping create-inflight and spawning late reaper"
            [ -n "$SELF_INF" ] && spawn_peer_late_reaper "$SLOT" "$SELF_INF"
          fi
        else
          rm -f "$KA/bound/$SLOT"
          flock -u 8
          exec 8>&-
          log "race tie-break lost (winner=${CUR_WIN}); skipping delete_runtime for non-self-created runtime ${RUNTIME_NAME}"
          rm -f "$INFLIGHT_FILE" "$KA/want/$SLOT" "$KA/bound/$SLOT"
        fi
        update_task_json "$SLOT" "stopped"
        exit 0
      fi
    else
      if ! arm_slot_keepalive; then
        RUNTIME_NAME=""
        CREATED_BY_SELF=0
        trap '_on_term' SIGTERM SIGINT
        interruptible_sleep 1
        continue
      fi
      trap '_on_term' SIGTERM SIGINT
      break
    fi
  fi

  _maybe_rate_sleep "$CREATE_OUT"
done

log "keepalive armed: bound/${SLOT}=${RUNTIME_NAME}, want/${SLOT} created, dead/auth-stopped cleared"

if [ "$DEPLOY_MODE" = "keepalive_only" ] || [ "$SUPPORTS_DEPLOY" = "0" ]; then
  rm -f "$KA/state/$SLOT/tunnel-fails" "$KA/state/$SLOT/tunnel-loading-since"
  update_task_json "$SLOT" "online" "$RUNTIME_NAME"
  log "keepalive-only runtime ready (${SPEC_LABEL}); skipping model deploy"
  if [ "$REBOUND_SAME_RUNTIME" -eq 0 ]; then
    notify_tg "✅ 已分配实例（${TIER} · ${SPEC_LABEL}），当前为仅保活（未加载模型）"
  fi
  exit 0
fi

update_task_json "$SLOT" "deploying" "$RUNTIME_NAME"
if [ "$REBOUND_SAME_RUNTIME" -eq 0 ]; then
  notify_tg "⏳ 已分配实例（${TIER} · ${SPEC_LABEL}），正在启动 $(profile_short_name)，预计 2–3 分钟后可用…"
fi

check_race_lost_or_stop
log "starting auto-deploy on ${RUNTIME_NAME} (account=${ACCT}, slot=${SLOT}, spec=${SPEC_LABEL}, port=${LOCAL_PORT})"
DEPLOY_PROF_TMP=$(mktemp /tmp/snipe_pjson.XXXXXX)
DEPLOY_COMPAT_TMP=$(mktemp /tmp/snipe_cjson.XXXXXX)
DEPLOY_ENV_RC=0
"$VENV_PY" - "$KA" "$PROFILE_ID" "$SPEC_ID" "$DEPLOY_PROF_TMP" "$DEPLOY_COMPAT_TMP" <<'PY' || DEPLOY_ENV_RC=$?
import json, pathlib, sys
ka, pid, sid, prof_out, compat_out = sys.argv[1:6]
p = pathlib.Path(ka, "profiles.json")
raw = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
profs = raw.get("profiles") if isinstance(raw.get("profiles"), dict) else {}
cur = dict(profs.get(pid) or {"id": pid})
cur["id"] = pid
compat = {}
for k, v in profs.items():
    if not isinstance(v, dict) or not str(v.get("deploy_script") or "").strip():
        continue
    cs = v.get("compatible_specs")
    comp = [str(x).strip().lower() for x in cs if str(x).strip()] if isinstance(cs, list) else ([x.strip().lower() for x in cs.split(",") if x.strip()] if isinstance(cs, str) else [])
    if not comp or sid.lower() in comp:
        d = dict(v)
        d["id"] = str(k).strip()
        compat[d["id"]] = d
pathlib.Path(prof_out).write_text(json.dumps(cur, ensure_ascii=False), encoding="utf-8")
pathlib.Path(compat_out).write_text(json.dumps(compat, ensure_ascii=False), encoding="utf-8")
PY
mkdir -p "$KA/state/$SLOT"
exec 8>"$KA/state/$SLOT/switch.lock"
flock -x 8

DEPLOY_RC=0
DEPLOY_ERR_TAG=""
if [ "$DEPLOY_ENV_RC" -ne 0 ]; then
  DEPLOY_RC="$DEPLOY_ENV_RC"
  DEPLOY_ERR_TAG="deploy_env_json_failed:rc=${DEPLOY_ENV_RC}"
  rm -f "$DEPLOY_PROF_TMP" "$DEPLOY_COMPAT_TMP"
  DEPLOY_PROF_TMP=""
  DEPLOY_COMPAT_TMP=""
else
  export KESTREL_PROFILE_ID="$PROFILE_ID"
  export KESTREL_SPEC_ID="$SPEC_ID"
  export KESTREL_DEPLOY_PHASE="full"
  export KESTREL_PROFILE_JSON
  export KESTREL_COMPATIBLE_PROFILES_JSON
  export KESTREL_COMPATIBLE_PROFILES_FILE=""
  KESTREL_PROFILE_JSON=$(cat "$DEPLOY_PROF_TMP")
  rm -f "$DEPLOY_PROF_TMP"
  DEPLOY_PROF_TMP=""
  _compat_bytes=$(wc -c < "$DEPLOY_COMPAT_TMP" 2>/dev/null || echo 0)
  if [ "${_compat_bytes:-0}" -gt 100000 ] 2>/dev/null; then
    chmod 600 "$DEPLOY_COMPAT_TMP" 2>/dev/null || true
    KESTREL_COMPATIBLE_PROFILES_JSON=""
    KESTREL_COMPATIBLE_PROFILES_FILE="$DEPLOY_COMPAT_TMP"
  else
    KESTREL_COMPATIBLE_PROFILES_JSON=$(cat "$DEPLOY_COMPAT_TMP")
    rm -f "$DEPLOY_COMPAT_TMP"
    DEPLOY_COMPAT_TMP=""
  fi
  _FORCE_REBOUND_HEAL=0
  if should_force_rebound_tunnel_heal; then
    _FORCE_REBOUND_HEAL=1
    cleanup_stale_host_relay_port "$LOCAL_PORT"
  fi
  _EXTRA_DEPLOY_ARGS=()
  if grep -q "KESTREL_SUPPORTS_DEPLOY_PHASES" "$DEPLOY_PY" 2>/dev/null; then
    _EXTRA_DEPLOY_ARGS=(--profile "$PROFILE_ID" --phase full)
    if [ "$_FORCE_REBOUND_HEAL" -eq 1 ]; then
      _EXTRA_DEPLOY_ARGS+=(--force)
    fi
  elif [ "$_FORCE_REBOUND_HEAL" -eq 1 ] && grep -q -- "--force" "$DEPLOY_PY" 2>/dev/null; then
    _EXTRA_DEPLOY_ARGS+=(--force)
  fi
  _DEPLOY_ACCT_PROXY=""
  _DEPLOY_PROXY_RC=0
  _DEPLOY_KC_PY=""
  for _d in "${KESTREL_BIN_DIR:-}" "${KA_BIN_DIR:-}" "$KA/bin" "${DEFAULT_KA:-}/bin"; do
    if [ -n "$_d" ] && [ -f "$_d/kestrel_common.py" ]; then
      _DEPLOY_KC_PY="$_d/kestrel_common.py"
      break
    fi
  done
  if [ -n "$_DEPLOY_KC_PY" ]; then
    _DEPLOY_PROXY_ERR="$(mktemp /tmp/kestrel-deploy-px.XXXXXX 2>/dev/null)" || _DEPLOY_PROXY_ERR=""
    _DEPLOY_ACCT_PROXY=$("$VENV_PY" "$_DEPLOY_KC_PY" account-proxy --ka "$KA" --account "$ACCT" 8>&- 2>"${_DEPLOY_PROXY_ERR:-/dev/null}") || _DEPLOY_PROXY_RC=$?
    if [ "$_DEPLOY_PROXY_RC" -ne 0 ]; then
      _px_msg=""
      [ -n "$_DEPLOY_PROXY_ERR" ] && [ -s "$_DEPLOY_PROXY_ERR" ] && _px_msg="$(tr '\r\n' '  ' < "$_DEPLOY_PROXY_ERR" | head -c 180)"
      [ -n "$_DEPLOY_PROXY_ERR" ] && rm -f "$_DEPLOY_PROXY_ERR"
      DEPLOY_RC="$_DEPLOY_PROXY_RC"
      DEPLOY_ERR_TAG="account_proxy_invalid:rc=${_DEPLOY_PROXY_RC}"
      log "ERROR: failed to resolve account proxy for $ACCT${_px_msg:+: $_px_msg}; refusing deploy"
    else
      [ -n "$_DEPLOY_PROXY_ERR" ] && rm -f "$_DEPLOY_PROXY_ERR"
    fi
  elif [ -f "$KA/profiles.json" ]; then
    DEPLOY_RC=1
    DEPLOY_ERR_TAG="account_proxy_helper_missing"
    log "ERROR: kestrel_common.py missing while resolving account proxy for $ACCT; refusing deploy"
  fi
  if [ "$DEPLOY_RC" -eq 0 ]; then
    if [ -n "$_DEPLOY_ACCT_PROXY" ]; then
      env KESTREL_HOME="$KA" KESTREL_ACCOUNT_PROXY="$_DEPLOY_ACCT_PROXY" "$VENV_PY" "$DEPLOY_PY" "$RUNTIME_NAME" --account "$ACCT" --slot "$SLOT" --spec-label "$SPEC_LABEL" --local-port "$LOCAL_PORT" --log-file "$LOG" "${_EXTRA_DEPLOY_ARGS[@]}" 8>&- &
    else
      env -u KESTREL_ACCOUNT_PROXY KESTREL_HOME="$KA" "$VENV_PY" "$DEPLOY_PY" "$RUNTIME_NAME" --account "$ACCT" --slot "$SLOT" --spec-label "$SPEC_LABEL" --local-port "$LOCAL_PORT" --log-file "$LOG" "${_EXTRA_DEPLOY_ARGS[@]}" 8>&- &
    fi
    CHILD_PID=$!
    wait "$CHILD_PID" || DEPLOY_RC=$?
    CHILD_PID=""
  fi
  if [ -n "${DEPLOY_COMPAT_TMP:-}" ]; then
    rm -f "$DEPLOY_COMPAT_TMP"
    DEPLOY_COMPAT_TMP=""
    KESTREL_COMPATIBLE_PROFILES_FILE=""
  fi
fi

if [ "$DEPLOY_RC" -eq 0 ] && [ "${LOCAL_PORT:-0}" -gt 0 ] 2>/dev/null && [ "${KESTREL_SKIP_LOCAL_HEALTH:-0}" != "1" ]; then
  if [ -n "${KESTREL_SNIPE_HEALTH_WAIT_SEC:-}" ]; then
    _hw_sec="$KESTREL_SNIPE_HEALTH_WAIT_SEC"
  elif [ "$DEFERRED_HEALTH" = "1" ]; then
    _hw_sec="$DEFERRED_HEALTH_WAIT_SEC"
  else
    _hw_sec=20
  fi
  _hw_dead_ms=$(( $(date +%s%3N) + _hw_sec * 1000 ))
  _hw_ok=0
  _hw_fatal=""
  while true; do
    _hw_rc=0
    _hw_err=$(probe_local_http_health "$LOCAL_PORT" 3 "$HEALTH_PATH" "$EXTRA_LOCAL_PORTS" 2>&1) || _hw_rc=$?
    if [ "$_hw_rc" -eq 0 ]; then
      _hw_ok=1
      break
    elif [ "$_hw_rc" -eq 42 ]; then
      _hw_fatal="$(printf '%s' "$_hw_err" | tr '\r\n' ' ' | head -c 200)"
      break
    fi
    [ "$(date +%s%3N)" -ge "$_hw_dead_ms" ] && break
    interruptible_sleep 0.5
  done
  if [ "$_hw_ok" -ne 1 ]; then
    DEPLOY_RC=69
    if [ -n "$_hw_fatal" ]; then
      DEPLOY_ERR_TAG="remote_load_error:${_hw_fatal}"
      log "ERROR: remote service reported fatal load_error on 127.0.0.1:${LOCAL_PORT}${HEALTH_PATH}: ${_hw_fatal}"
    else
      DEPLOY_ERR_TAG="local_health_unreachable:${LOCAL_PORT}"
      log "ERROR: deploy script exited 0 but local tunnel 127.0.0.1:${LOCAL_PORT}${HEALTH_PATH} (extra=${EXTRA_LOCAL_PORTS:-none}) failed within ${_hw_sec}s"
    fi
  fi
fi

if [ "$DEPLOY_RC" -eq 0 ]; then
  rm -f "$KA/state/$SLOT/tunnel-fails" "$KA/state/$SLOT/tunnel-loading-since" "$KA/state/$SLOT/idle_guard.json"
  _DEPLOY_READY=0
  if [ -f "$KA/want/$SLOT" ]; then
    update_task_json "$SLOT" "online" "$RUNTIME_NAME"
    _DEPLOY_READY=1
  fi
  exec 8>&-
  log "deployment completed and verified; sniper exiting cleanly (keepalive held by ${KEEPALIVE_UNIT})"
  if [ "$_DEPLOY_READY" -eq 1 ]; then
    notify_tg "✅ $(profile_short_name) 服务已就绪，现在可以直接开始对话"
  fi
  exit 0
else
  if [ -f "$KA/want/$SLOT" ]; then
    update_task_json "$SLOT" "deploy_failed" "$RUNTIME_NAME" "${DEPLOY_ERR_TAG:-rc=${DEPLOY_RC}}"
    exec 8>&-
    log "ERROR: deployment failed (${DEPLOY_ERR_TAG:-rc=${DEPLOY_RC}})"
    notify_tg "🔴 $(profile_short_name) 部署失败，实例已保留；可点「硬件与日志」查看详情"
    _fail_cd="${KESTREL_DEPLOY_FAIL_COOLDOWN_SEC:-45}"
    if ! [[ "$_fail_cd" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
      log "WARN: invalid KESTREL_DEPLOY_FAIL_COOLDOWN_SEC '${_fail_cd}'; falling back to 45"
      _fail_cd=45
    fi
    if awk -v c="$_fail_cd" 'BEGIN{exit !(c+0 > 0)}' 2>/dev/null; then
      log "cooling down ${_fail_cd}s before sniper exit to prevent restart storm"
      interruptible_sleep "$_fail_cd"
    fi
  else
    exec 8>&-
    log "deployment exited after want/${SLOT} cleared (rc=${DEPLOY_RC})"
  fi
  exit "$DEPLOY_RC"
fi
