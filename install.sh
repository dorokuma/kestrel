#!/bin/bash
# Bootstrap Kestrel virtualenv, local configuration files, and optional systemd units.
set -euo pipefail

_ka_nl=$'\n'
_ka_dir="$(dirname -- "${BASH_SOURCE[0]}" && printf x)"
_ka_dir="${_ka_dir%"${_ka_nl}x"}"
KA="$(cd -- "$_ka_dir" && pwd && printf x)"
KA="${KA%"${_ka_nl}x"}"
unset _ka_nl _ka_dir
INSTALL_SYSTEMD=0
INSTALL_SYSTEMD_USER=0
SYSTEMD_DIR=""
SYSTEMD_DIR_EXPLICIT=0
CLI_SERVICE_USER=""
HAS_CLI_SERVICE_USER=0
POLKIT_DIR="/etc/polkit-1/rules.d"
POLKIT_DIR_EXPLICIT=0
NO_VENV=0
SKIP_PIP=0
UPGRADE_PIP=0
PY_CMD="${PYTHON:-python3}"

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --no-venv               Skip creating .venv (use system python3).
  --skip-pip              Create .venv (unless --no-venv) without running pip install.
  --upgrade-pip           Force pip install/upgrade even when .venv/bin/colab already exists.
  --systemd               Render systemd service files (system scope as root, or user scope as non-root).
  --systemd-user          Render user-scoped systemd --user units without sudo.
  --systemd-dir <dir>     Target directory for rendered unit files.
  --service-user <user>   Service User= for system-scoped units (default: SUDO_USER or current user).
  --polkit-dir <dir>      Target directory for 49-kestrel.rules in non-root system mode (default: /etc/polkit-1/rules.d).
  -h, --help              Show this help message and exit.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --no-venv) NO_VENV=1; shift ;;
    --skip-pip) SKIP_PIP=1; shift ;;
    --upgrade-pip) UPGRADE_PIP=1; shift ;;
    --systemd) INSTALL_SYSTEMD=1; shift ;;
    --systemd-user) INSTALL_SYSTEMD=1; INSTALL_SYSTEMD_USER=1; shift ;;
    --systemd-dir) SYSTEMD_DIR="${2:?missing dir for --systemd-dir}"; SYSTEMD_DIR_EXPLICIT=1; shift 2 ;;
    --systemd-dir=*) SYSTEMD_DIR="${1#--systemd-dir=}"; SYSTEMD_DIR_EXPLICIT=1; shift ;;
    --service-user)
      if [ $# -lt 2 ]; then
        echo "ERROR: missing user for --service-user" >&2
        exit 2
      fi
      CLI_SERVICE_USER="$2"
      HAS_CLI_SERVICE_USER=1
      shift 2
      ;;
    --service-user=*) CLI_SERVICE_USER="${1#--service-user=}"; HAS_CLI_SERVICE_USER=1; shift ;;
    --polkit-dir) POLKIT_DIR="${2:?missing dir for --polkit-dir}"; POLKIT_DIR_EXPLICIT=1; shift 2 ;;
    --polkit-dir=*) POLKIT_DIR="${1#--polkit-dir=}"; POLKIT_DIR_EXPLICIT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

EFF_UID="${KESTREL_ASSUME_UID:-$(id -u)}"
EFF_USER="${KESTREL_ASSUME_USER:-$(id -un 2>/dev/null || true)}"
USER_SYSTEMD_DEFAULT="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
SYSTEMD_SCOPE=""

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
  if [ "$INSTALL_SYSTEMD_USER" -eq 1 ]; then
    SYSTEMD_SCOPE="user"
  elif [ "$EFF_UID" -ne 0 ] && { [ "$SYSTEMD_DIR_EXPLICIT" -eq 0 ] || [[ "$SYSTEMD_DIR" != /etc/* ]]; }; then
    echo "Non-root user detected; switching --systemd to user-scoped systemd (--systemd-user)."
    SYSTEMD_SCOPE="user"
  else
    SYSTEMD_SCOPE="system"
  fi
  if [ "$SYSTEMD_DIR_EXPLICIT" -eq 0 ]; then
    if [ "$SYSTEMD_SCOPE" = "user" ]; then
      SYSTEMD_DIR="$USER_SYSTEMD_DEFAULT"
    else
      SYSTEMD_DIR="/etc/systemd/system"
    fi
  fi
fi

if [ "$HAS_CLI_SERVICE_USER" -eq 1 ]; then
  SVC_USER="$CLI_SERVICE_USER"
else
  SVC_USER="${SERVICE_USER:-${SUDO_USER:-$EFF_USER}}"
fi
_is_valid_ascii_svc_user() {
  LC_ALL=C
  [[ -n "$1" && "$1" =~ ^[A-Za-z_][A-Za-z0-9._-]{0,31}$ ]]
}
if [ "$HAS_CLI_SERVICE_USER" -eq 1 ] || { [ "$INSTALL_SYSTEMD" -eq 1 ] && [ "$SYSTEMD_SCOPE" = "system" ]; } || [ -n "$SVC_USER" ]; then
  if ! ( _is_valid_ascii_svc_user "$SVC_USER" ); then
    echo "ERROR: invalid service user name: '$SVC_USER'" >&2
    exit 2
  fi
fi
if [ "$SYSTEMD_SCOPE" = "system" ] && [ "$(id -u)" -eq 0 ] && [ -z "${KESTREL_ASSUME_UID:-}" ]; then
  if ! id -u "$SVC_USER" >/dev/null 2>&1; then
    echo "ERROR: service user '$SVC_USER' does not exist." >&2
    exit 1
  fi
fi

if ! command -v "$PY_CMD" >/dev/null 2>&1; then
  echo "ERROR: $PY_CMD not found. Install Python 3.12+ first." >&2
  exit 1
fi

"$PY_CMD" - <<'PY'
import sys
if sys.version_info < (3, 12):
    sys.exit(
        f"ERROR: Python 3.12+ is required by google-colab-cli (detected Python {sys.version_info.major}.{sys.version_info.minor})."
    )
PY

if [ "$NO_VENV" -eq 0 ]; then
  TARGET_PY="$KA/.venv/bin/python"
else
  TARGET_PY="$(command -v "$PY_CMD")"
fi

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
  TARGET_PY="$("$PY_CMD" - "$KA" "$TARGET_PY" <<'PY'
import os, sys

ka, py_raw = sys.argv[1], sys.argv[2]
py_bin = os.path.abspath(py_raw) if py_raw else ""

for label, val in (("KESTREL_HOME", ka), ("TARGET_PY", py_bin)):
    if not val or not val.startswith("/"):
        sys.stderr.write(f"ERROR: {label} must be an absolute path starting with '/': {val!r}\n")
        sys.exit(2)
    if any(ord(c) < 32 or ord(c) == 127 for c in val):
        sys.stderr.write(f"ERROR: {label} contains forbidden ASCII control characters: {val!r}\n")
        sys.exit(2)
    if val[-1].isspace() or val.endswith("\\"):
        sys.stderr.write(f"ERROR: {label} must not end with whitespace or a trailing backslash: {val!r}\n")
        sys.exit(2)

sys.stdout.write(py_bin)
PY
)"
fi

if [ "$NO_VENV" -eq 0 ] && [ ! -x "$KA/.venv/bin/python" ]; then
  echo "Creating virtual environment at $KA/.venv ..."
  "$PY_CMD" -m venv "$KA/.venv"
fi

if [ "$SKIP_PIP" -eq 0 ]; then
  if [ "$INSTALL_SYSTEMD" -eq 1 ] && [ "$UPGRADE_PIP" -eq 0 ] && [ -x "$KA/.venv/bin/colab" ]; then
    echo "Detected existing $KA/.venv/bin/colab; skipping redundant pip install (pass --upgrade-pip to force)."
  else
    echo "Installing Python dependencies from requirements.txt ..."
    "$TARGET_PY" -m pip install --upgrade pip >/dev/null
    "$TARGET_PY" -m pip install -r "$KA/requirements.txt"
  fi
fi

mkdir -p "$KA/accounts" "$KA/logs" "$KA/state/tasks" "$KA/state/races" "$KA/want" "$KA/bound" "$KA/dead"
chmod 700 "$KA/accounts" "$KA/state"
for _exec_rel in keepalive.sh bin/kestrel-login bin/mcp_acct.sh bin/tg_notify.sh scripts/snipe.sh scripts/tg_bot.py scripts/hot_swap.py scripts/release-check.sh examples/post_boot_hook.py examples/llama_server_hook.py examples/llama_swap_hook.py; do
  if [ -f "$KA/$_exec_rel" ]; then
    chmod 755 "$KA/$_exec_rel"
  fi
done

if [ ! -f "$KA/.env" ]; then
  cp "$KA/.env.example" "$KA/.env"
  chmod 600 "$KA/.env"
  echo "Created $KA/.env (mode 0600) from .env.example."
fi

if [ "$INSTALL_SYSTEMD" -eq 1 ] && [ -f "$KA/.env" ]; then
  "$PY_CMD" - "$KA/.env" "$SYSTEMD_SCOPE" <<'PY'
import os, pathlib, re, sys, tempfile
env_path, scope = sys.argv[1], sys.argv[2]
p = pathlib.Path(env_path)
lines = p.read_text(encoding="utf-8").splitlines()
pat = re.compile(r"^[ \t]*(?:export[ \t]+)?KESTREL_SYSTEMD_SCOPE=")
out = []
replaced = False
for ln in lines:
    if pat.match(ln):
        if not replaced:
            out.append(f"KESTREL_SYSTEMD_SCOPE={scope}")
            replaced = True
    else:
        out.append(ln)
if not replaced:
    if out and out[-1].strip():
        out.append("")
    out.append(f"KESTREL_SYSTEMD_SCOPE={scope}")
fd, tmp = tempfile.mkstemp(prefix=".env.", dir=str(p.parent))
os.fchmod(fd, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as wf:
    wf.write("\n".join(out) + "\n")
os.replace(tmp, env_path)
os.chmod(env_path, 0o600)
PY
fi

if [ ! -f "$KA/profiles.json" ]; then
  cp "$KA/profiles.example.json" "$KA/profiles.json"
  chmod 600 "$KA/profiles.json"
  echo "Created $KA/profiles.json (mode 0600) from profiles.example.json."
fi

# Preserve non-root workspace ownership under sudo / --service-user so user CLI commands never hit PermissionError
if [ "$(id -u)" -eq 0 ] && [ -n "$SVC_USER" ] && [ "$SVC_USER" != "root" ] && id -u "$SVC_USER" >/dev/null 2>&1; then
  SVC_GRP="$(id -gn "$SVC_USER")"
  for p in "$KA/.venv" "$KA/.env" "$KA/profiles.json" "$KA/accounts" "$KA/state" "$KA/logs" "$KA/want" "$KA/bound" "$KA/dead"; do
    if [ -e "$p" ]; then
      chown -R "$SVC_USER:$SVC_GRP" "$p"
    fi
  done
fi

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
  mkdir -p "$SYSTEMD_DIR"
  for unit in kestrel-keepalive.service kestrel-bot.service kestrel-sniper@.service; do
    "$PY_CMD" - "$KA/deploy/systemd/$unit" "$SYSTEMD_DIR/$unit" "$KA" "$TARGET_PY" "$SYSTEMD_SCOPE" "$SVC_USER" <<'PY'
import os, pathlib, re, sys, tempfile

src, dst, ka, py_raw, scope, svc_user = sys.argv[1:7]
py_bin = os.path.abspath(py_raw) if py_raw else ""
for label, val in (("KESTREL_HOME", ka), ("TARGET_PY", py_bin)):
    if not val or not val.startswith("/"):
        sys.stderr.write(f"ERROR: {label} must be an absolute path starting with '/': {val!r}\n")
        sys.exit(2)
    if any(ord(c) < 32 or ord(c) == 127 for c in val):
        sys.stderr.write(f"ERROR: {label} contains forbidden ASCII control characters: {val!r}\n")
        sys.exit(2)
    if val[-1].isspace() or val.endswith("\\"):
        sys.stderr.write(f"ERROR: {label} must not end with whitespace or a trailing backslash: {val!r}\n")
        sys.exit(2)


def _esc_path(val: str) -> str:
    return val.replace("%", "%%")


def _esc_envfile(val: str) -> str:
    return re.sub(r"([\\*?\[])", r"\\\1", val).replace("%", "%%")


def _esc_dq(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")


def _esc_exec_arg(val: str) -> str:
    return _esc_dq(val).replace("$", "$$")


text = pathlib.Path(src).read_text(encoding="utf-8")
if scope == "user":
    text = text.replace("@KESTREL_UNIT_DEPS@\n", "").replace("@KESTREL_UNIT_DEPS@", "")
    text = text.replace("@KESTREL_USER_DIRECTIVE@\n", "").replace("@KESTREL_USER_DIRECTIVE@", "")
    unit_deps = ""
    user_directive = ""
    wanted_by = "default.target"
else:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9._-]{0,31}", svc_user, re.ASCII):
        sys.stderr.write(f"ERROR: invalid service user name: {svc_user!r}\n")
        sys.exit(2)
    unit_deps = "After=network-online.target\nWants=network-online.target"
    user_directive = f"User={svc_user}"
    wanted_by = "multi-user.target"

repl = {
    "@KESTREL_UNIT_DEPS@": unit_deps,
    "@KESTREL_USER_DIRECTIVE@": user_directive,
    "@KESTREL_HOME_PATH@": _esc_path(ka),
    "@KESTREL_HOME_ENVFILE@": _esc_envfile(ka),
    "@KESTREL_HOME_ENV@": _esc_dq(ka),
    "@KESTREL_HOME_EXEC_ARG@": _esc_exec_arg(ka),
    "@KESTREL_PYTHON_EXEC_ARG@": _esc_exec_arg(py_bin),
    "@KESTREL_SYSTEMD_SCOPE@": scope,
    "@KESTREL_WANTED_BY@": wanted_by,
}
text = re.sub(r"@KESTREL_[A-Z0-9_]+@", lambda m: repl[m.group(0)], text)
dst_p = pathlib.Path(dst)
fd, tmp = tempfile.mkstemp(prefix=".kestrel-unit-", suffix=".tmp", dir=str(dst_p.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        wf.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, dst)
finally:
    if os.path.exists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass
PY
    if [ "$SYSTEMD_SCOPE" = "user" ]; then
      echo "Rendered $SYSTEMD_DIR/$unit (scope=user)"
    else
      echo "Rendered $SYSTEMD_DIR/$unit (scope=system, User=$SVC_USER)"
    fi
  done

  if [ "$SYSTEMD_SCOPE" = "user" ]; then
    if [ "$SYSTEMD_DIR" = "$USER_SYSTEMD_DEFAULT" ] && command -v systemctl >/dev/null 2>&1; then
      if [ -z "${XDG_RUNTIME_DIR:-}" ] && [ -d "/run/user/$EFF_UID" ]; then
        export XDG_RUNTIME_DIR="/run/user/$EFF_UID"
      fi
      if [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ] && [ -e "$XDG_RUNTIME_DIR/bus" ]; then
        export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
      fi
      systemctl --user --no-ask-password daemon-reload >/dev/null 2>&1 || true
    fi
    LINGER_DIR="${KESTREL_LINGER_DIR:-/var/lib/systemd/linger}"
    if [ -n "$EFF_USER" ] && [ ! -f "$LINGER_DIR/$EFF_USER" ]; then
      echo "Tip: run 'loginctl enable-linger $EFF_USER' (if permitted) so user services stay running after SSH logout."
    fi
  else
    if [ "$SVC_USER" != "root" ]; then
      if [ "$POLKIT_DIR_EXPLICIT" -eq 1 ]; then
        mkdir -p "$POLKIT_DIR"
      fi
      if [ -d "$POLKIT_DIR" ]; then
        POLKIT_RULE="$POLKIT_DIR/49-kestrel.rules"
        "$PY_CMD" - "$POLKIT_RULE" "$SVC_USER" <<'PY'
import os, pathlib, sys, tempfile
dst, svc_user = sys.argv[1:3]
rule = f"""// Generated by Kestrel install.sh for non-root system service unit management.
polkit.addRule(function(action, subject) {{
    if (action.id === "org.freedesktop.systemd1.manage-units" &&
        subject.user === "{svc_user}") {{
        var unit = action.lookup("unit") || "";
        if (unit === "kestrel-bot.service" ||
            unit === "kestrel-keepalive.service" ||
            /^kestrel-sniper@[A-Za-z0-9._-]+\\.service$/.test(unit)) {{
            return polkit.Result.YES;
        }}
    }}
}});
"""
dst_p = pathlib.Path(dst)
fd, tmp = tempfile.mkstemp(prefix=".kestrel-polkit-", suffix=".tmp", dir=str(dst_p.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        wf.write(rule)
    os.chmod(tmp, 0o644)
    os.replace(tmp, dst)
finally:
    if os.path.exists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass
PY
        echo "Rendered $POLKIT_RULE (Polkit unit permission for $SVC_USER)"
      fi
    fi
    if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ] && command -v systemctl >/dev/null 2>&1; then
      systemctl --no-ask-password daemon-reload || true
    fi
  fi
fi

echo "Kestrel setup complete. Next steps:"
echo "  1. Edit .env and profiles.json with your Telegram credentials and GCP quota_project."
echo "  2. Authenticate each Colab account: ./bin/kestrel-login primary_pro"
if [ "$SYSTEMD_SCOPE" = "user" ]; then
  echo "  3. Enable user services: systemctl --user enable --now kestrel-keepalive.service kestrel-bot.service"
fi
