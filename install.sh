#!/bin/bash
# Bootstrap Kestrel virtualenv, local configuration files, and optional systemd units.
set -euo pipefail

KA="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SYSTEMD=0
SYSTEMD_DIR="/etc/systemd/system"
NO_VENV=0
SKIP_PIP=0
UPGRADE_PIP=0
PY_CMD="${PYTHON:-python3}"

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --no-venv             Skip creating .venv (use system python3).
  --skip-pip            Create .venv (unless --no-venv) without running pip install.
  --upgrade-pip         Force pip install/upgrade even when .venv/bin/colab already exists.
  --systemd             Render systemd service files from deploy/systemd/*.
  --systemd-dir <dir>   Target directory for rendered unit files (default: /etc/systemd/system).
  -h, --help            Show this help message and exit.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --no-venv) NO_VENV=1; shift ;;
    --skip-pip) SKIP_PIP=1; shift ;;
    --upgrade-pip) UPGRADE_PIP=1; shift ;;
    --systemd) INSTALL_SYSTEMD=1; shift ;;
    --systemd-dir) SYSTEMD_DIR="${2:?missing dir for --systemd-dir}"; shift 2 ;;
    --systemd-dir=*) SYSTEMD_DIR="${1#--systemd-dir=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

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
  if [ ! -x "$KA/.venv/bin/python" ]; then
    echo "Creating virtual environment at $KA/.venv ..."
    "$PY_CMD" -m venv "$KA/.venv"
  fi
  TARGET_PY="$KA/.venv/bin/python"
else
  TARGET_PY="$(command -v "$PY_CMD")"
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

if [ ! -f "$KA/.env" ]; then
  cp "$KA/.env.example" "$KA/.env"
  chmod 600 "$KA/.env"
  echo "Created $KA/.env (mode 0600) from .env.example."
fi

if [ ! -f "$KA/profiles.json" ]; then
  cp "$KA/profiles.example.json" "$KA/profiles.json"
  chmod 600 "$KA/profiles.json"
  echo "Created $KA/profiles.json (mode 0600) from profiles.example.json."
fi

# Preserve non-root workspace ownership under sudo so user CLI commands (kestrel-login) never hit PermissionError
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ] && id -u "$SUDO_USER" >/dev/null 2>&1; then
  SUDO_GRP="$(id -gn "$SUDO_USER")"
  for p in "$KA/.venv" "$KA/.env" "$KA/profiles.json" "$KA/accounts" "$KA/state" "$KA/logs" "$KA/want" "$KA/bound" "$KA/dead"; do
    if [ -e "$p" ]; then
      chown -R "$SUDO_USER:$SUDO_GRP" "$p"
    fi
  done
fi

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
  mkdir -p "$SYSTEMD_DIR"
  for unit in kestrel-keepalive.service kestrel-bot.service kestrel-sniper@.service; do
    "$PY_CMD" - "$KA/deploy/systemd/$unit" "$SYSTEMD_DIR/$unit" "$KA" "$TARGET_PY" <<'PY'
import pathlib, sys
src, dst, ka, py_bin = sys.argv[1:5]
text = pathlib.Path(src).read_text(encoding="utf-8")
text = text.replace("@KESTREL_HOME@", ka).replace("@KESTREL_PYTHON@", py_bin)
pathlib.Path(dst).write_text(text, encoding="utf-8")
PY
    echo "Rendered $SYSTEMD_DIR/$unit (User=root)"
  done
  if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
  fi
fi

echo "Kestrel setup complete. Next steps:"
echo "  1. Edit .env and profiles.json with your Telegram credentials and GCP quota_project."
echo "  2. Authenticate each Colab account: ./bin/kestrel-login primary_pro"
