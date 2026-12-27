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
UPGRADE_MODE=0
UPGRADE_NO_RESTART=0
UPGRADE_TARGET_DIR=""
UPGRADE_FROM=""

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
  --upgrade               Non-destructive incremental upgrade of an existing install (see below).
  --dir <target>          Target Kestrel directory for --upgrade (default: this script's directory).
  --from <src>            Upgrade source for --upgrade: a source directory or .tar.gz bundle
                         (a same-named .sha256 is verified when present). Default: this script's
                         directory.
  --no-restart            Skip the smooth systemctl restart after --upgrade.
  -h, --help              Show this help message and exit.

--upgrade copies ONLY the upstream-managed files over an existing installation.
It never deletes anything and never touches .env, profiles.json, accounts/, keys/,
state/, want/, bound/, dead/, logs/, .venv/, or any user-defined scripts. Managed
files that already exist in the target are backed up first to
<target>/backups/pre-upgrade-<old_ver>-to-<new_ver>-<timestamp>.tar.gz (mode 0600).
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
    --upgrade) UPGRADE_MODE=1; shift ;;
    --dir) UPGRADE_TARGET_DIR="${2:?missing dir for --dir}"; shift 2 ;;
    --dir=*) UPGRADE_TARGET_DIR="${1#--dir=}"; shift ;;
    --from) UPGRADE_FROM="${2:?missing path for --from}"; shift 2 ;;
    --from=*) UPGRADE_FROM="${1#--from=}"; shift ;;
    --no-restart) UPGRADE_NO_RESTART=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# ---------------------------------------------------------------------------
# --upgrade: lossless incremental upgrade (upstream-managed files only).
# ---------------------------------------------------------------------------
if [ "$UPGRADE_MODE" -eq 1 ]; then
  UPGRADE_MANAGED_FILES=(
    bin/kestrel_common.py examples/_hook_common.py
    VERSION CHANGELOG.md README.md README.zh-CN.md AGENTS.md Makefile requirements.txt
    .env.example profiles.example.json LICENSE
    keepalive.sh install.sh
    bin/colab_keyring.py bin/colab_mcp.py bin/colab_token.py bin/snipe_probe_round.py
    bin/mcp_lib.sh bin/mcp_acct.sh bin/tg_notify.sh bin/kestrel-login
    scripts/snipe.sh scripts/tg_bot.py scripts/hot_swap.py scripts/check_docs.py scripts/release-check.sh
    scripts/bootstrap_qwen4_g4_basalt_dual.py scripts/prepull/krea2-nsfw-l4.sh
    examples/post_boot_hook.py examples/llama_server_hook.py examples/llama_swap_hook.py
    examples/image_server_hook.py examples/remote/krea2_server.py
    deploy/systemd/kestrel-keepalive.service deploy/systemd/kestrel-bot.service deploy/systemd/kestrel-sniper@.service
    .github/workflows/ci.yml
    assets/hero-dark.svg assets/hero-light.svg assets/logo-dark.svg assets/logo-light.svg
    tests/test_kestrel.py
  )

  UPGRADE_TMPDIR=""
  run_upgrade() {
    local src="$UPGRADE_FROM" _inner tarball=""
    if [ -z "$src" ]; then
      src="$KA"
    fi
    if [ -f "$src" ] && [[ "$src" == *.tar.gz ]]; then
      tarball="$src"
      src="$(cd -- "$(dirname -- "$tarball")" && pwd -P)/$(basename -- "$tarball")"
    elif [ -d "$src" ]; then
      src="$(cd -- "$src" && pwd -P)"
    else
      echo "ERROR: upgrade source does not exist: $src" >&2
      exit 1
    fi
    if [ -n "$tarball" ]; then
      if [ -f "${tarball}.sha256" ]; then
        # Strict binding: the manifest line whose filename is EXACTLY the
        # tarball basename (no leading '/', no '..', no extra path components)
        # must match the sha256 of the tarball body itself. A bare
        # 'sha256sum -c' would happily verify an unrelated file instead.
        if ! "$PY_CMD" - "$tarball" "${tarball}.sha256" <<'PY'
import hashlib, os, sys

tarball, manifest = sys.argv[1], sys.argv[2]
base = os.path.basename(tarball)
expected = None
with open(manifest, encoding="utf-8", errors="replace") as fh:
    for line in fh:
        parts = line.split()
        if len(parts) < 2:
            continue
        digest, name = parts[0].lower(), parts[1]
        if name.startswith("*"):
            name = name[1:]
        if name.startswith("./"):
            name = name[2:]
        if name != base:
            continue  # rejects leading '/', '..' and extra path components
        expected = digest
if expected is None:
    sys.stderr.write(f"ERROR: {manifest} has no entry for {base}\n")
    sys.exit(1)
h = hashlib.sha256()
with open(tarball, "rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
if h.hexdigest() != expected:
    sys.stderr.write("ERROR: tarball sha256 does not match manifest entry\n")
    sys.exit(1)
print(f"SHA-256 verified: {manifest} -> {base}")
PY
        then
          echo "ERROR: SHA-256 verification failed for $tarball" >&2
          exit 1
        fi
      fi
      # Pre-unpack member validation: regular files and directories only, no
      # symlinks/hardlinks/devices/fifos, no absolute or '..' path traversal.
      if ! "$PY_CMD" - "$tarball" <<'PY'
import sys, tarfile

path = sys.argv[1]
with tarfile.open(path, "r:gz") as tf:
    for m in tf.getmembers():
        if m.issym() or m.islnk():
            sys.stderr.write(f"ERROR: tarball member is a link: {m.name!r}\n")
            sys.exit(1)
        if not (m.isreg() or m.isdir()):
            sys.stderr.write(f"ERROR: tarball member is not a regular file or directory: {m.name!r}\n")
            sys.exit(1)
        n = m.name
        if n.startswith("/") or any(part == ".." for part in n.split("/")):
            sys.stderr.write(f"ERROR: tarball member path traversal: {n!r}\n")
            sys.exit(1)
PY
      then
        echo "ERROR: unsafe tarball rejected: $tarball" >&2
        exit 1
      fi
      UPGRADE_TMPDIR=$(mktemp -d /tmp/kestrel-upgrade.XXXXXX)
      trap 'if [ -n "${UPGRADE_TMPDIR:-}" ]; then rm -rf "$UPGRADE_TMPDIR"; fi' EXIT
      tar -xzf "$tarball" -C "$UPGRADE_TMPDIR" || { echo "ERROR: failed to unpack $tarball" >&2; exit 1; }
      if [ -f "$UPGRADE_TMPDIR/keepalive.sh" ] || [ -f "$UPGRADE_TMPDIR/VERSION" ]; then
        src="$UPGRADE_TMPDIR"
      else
        _inner=$(find "$UPGRADE_TMPDIR" -mindepth 1 -maxdepth 1 -type d | head -1)
        if [ -n "$_inner" ] && { [ -f "$_inner/keepalive.sh" ] || [ -f "$_inner/VERSION" ]; }; then
          src="$_inner"
        else
          echo "ERROR: $tarball does not contain a Kestrel tree" >&2; exit 1
        fi
      fi
    fi
    if [ ! -f "$src/keepalive.sh" ] && [ ! -f "$src/VERSION" ]; then
      echo "ERROR: source does not look like a Kestrel tree: $src" >&2
      exit 1
    fi

    local target="$UPGRADE_TARGET_DIR"
    [ -n "$target" ] || target="$KA"
    if [ ! -d "$target" ]; then
      echo "ERROR: target directory does not exist: $target" >&2
      exit 1
    fi
    target="$(cd -- "$target" && pwd -P)"
    if [ ! -f "$target/keepalive.sh" ] && [ ! -f "$target/VERSION" ]; then
      echo "ERROR: target is not an existing Kestrel installation: $target" >&2
      exit 1
    fi
    if [ "$src" = "$target" ]; then
      echo "ERROR: refusing self-upgrade: source and target resolve to the same directory: $target" >&2
      exit 1
    fi

    local old_ver new_ver ts backup=""
    # Managed files absent from the target before this upgrade (recorded at
    # backup time) and those actually created during the copy loop; a mid-copy
    # failure removes the created ones before restoring the backup so the
    # managed set rolls back atomically.
    local NEW_UPGRADE_FILES=() CREATED_UPGRADE_FILES=()
    upgrade_rollback() {
      echo "ERROR: upgrade failed; restoring $target from backup" >&2
      local _rm_new
      for _rm_new in "${CREATED_UPGRADE_FILES[@]-}"; do
        if [ -n "$_rm_new" ]; then rm -f -- "$target/$_rm_new" 2>/dev/null || true; fi
      done
      if [ -n "$backup" ] && [ -f "$backup" ]; then
        tar -xzf "$backup" -C "$target" || echo "ERROR: rollback restore from $backup failed" >&2
      fi
      exit 1
    }
    old_ver=$(tr -d '[:space:]' < "$target/VERSION" 2>/dev/null || echo unknown)
    new_ver=$(tr -d '[:space:]' < "$src/VERSION" 2>/dev/null || echo unknown)
    # Sanitize the fragments used in the mktemp backup path template below:
    # strip everything outside [A-Za-z0-9._-] and fall back to "unknown" on a
    # path separator, traversal, or empty result, so no intermediate path
    # component can ever appear in the backup filename.
    old_ver=$(printf '%s' "$old_ver" | tr -cd 'A-Za-z0-9._-')
    new_ver=$(printf '%s' "$new_ver" | tr -cd 'A-Za-z0-9._-')
    case "$old_ver" in ''|*/*|*..*) old_ver=unknown ;; esac
    case "$new_ver" in ''|*/*|*..*) new_ver=unknown ;; esac
    ts=$(date +%Y%m%d-%H%M%S)
    # $backup stays empty until the archive is exclusively created via mktemp
    # (O_CREAT|O_EXCL) at backup time; no predictable name is ever assumed.

    # Read-only pre-flight BEFORE any backup tarball is created: for every
    # managed file, refuse symlinked source/target leaves, source paths that
    # escape $src, and target intermediate directories that are symlinks or
    # escape $target. A refusal here exits before the backup exists, so the
    # rollback path can never be triggered (and can never write through a
    # symlinked target path into an out-of-tree file).
    local _pf_f _pf_dir _pf_chk _pf_rp
    for _pf_f in "${UPGRADE_MANAGED_FILES[@]}"; do
      if [ -e "$src/$_pf_f" ] || [ -L "$src/$_pf_f" ]; then
        if [ -L "$src/$_pf_f" ]; then
          echo "ERROR: refusing symlinked managed file: $_pf_f" >&2
          exit 1
        fi
        _pf_rp="$(realpath -- "$src/$_pf_f" 2>/dev/null || true)"
        case "$_pf_rp" in
          "$src"/*) ;;
          *) echo "ERROR: source file escapes $src: $_pf_f" >&2; exit 1 ;;
        esac
      fi
      if [ -L "$target/$_pf_f" ]; then
        echo "ERROR: refusing symlinked managed file: $_pf_f" >&2
        exit 1
      fi
      _pf_dir="$(dirname -- "$_pf_f")"
      while [ "$_pf_dir" != "." ] && [ -n "$_pf_dir" ]; do
        _pf_chk="$target/$_pf_dir"
        if [ -L "$_pf_chk" ]; then
          echo "ERROR: refusing symlinked intermediate directory for managed file: $_pf_dir" >&2
          exit 1
        fi
        _pf_rp="$(realpath -m -- "$_pf_chk" 2>/dev/null || true)"
        case "$_pf_rp" in
          "$target"/*) ;;
          *) echo "ERROR: intermediate directory escapes $target: $_pf_dir" >&2; exit 1 ;;
        esac
        _pf_dir="$(dirname -- "$_pf_dir")"
      done
    done

    # Pre-flight for the backup directory itself: refuse a symlinked or
    # non-directory $target/backups BEFORE any chmod/tar can write through
    # it (a predictable backup name over a symlinked directory would let the
    # tarball land outside the tree).
    local _bk_rp
    if [ -L "$target/backups" ]; then
      echo "ERROR: refusing symlinked backups directory: $target/backups" >&2
      exit 1
    fi
    if [ -e "$target/backups" ] && [ ! -d "$target/backups" ]; then
      echo "ERROR: refusing non-directory backups path: $target/backups" >&2
      exit 1
    fi
    if [ -d "$target/backups" ]; then
      _bk_rp="$(realpath -- "$target/backups" 2>/dev/null || true)"
      if [ "$_bk_rp" != "$target/backups" ]; then
        echo "ERROR: refusing backups directory not resolving to itself: $target/backups" >&2
        exit 1
      fi
    fi

    # Backup every upstream-managed file that exists in the target (would be overwritten).
    local existing=() f mode s1 s2
    for f in "${UPGRADE_MANAGED_FILES[@]}"; do
      if [ -f "$src/$f" ] && [ -e "$target/$f" ]; then
        existing+=("$f")
      fi
    done
    if [ "${#existing[@]}" -gt 0 ]; then
      mkdir -p "$target/backups"
      chmod 700 "$target/backups" 2>/dev/null || true
      # Unpredictable, exclusively created (O_CREAT|O_EXCL) archive name:
      # a pre-existing symlink at this path can never be written through.
      backup="$(mktemp "$target/backups/pre-upgrade-${old_ver}-to-${new_ver}-${ts}.XXXXXX.tar.gz")"
      chmod 600 "$backup"
      ( cd "$target" && tar -czf "$backup" "${existing[@]}" ) || { echo "ERROR: backup creation failed" >&2; exit 1; }
      echo "Backup created: $backup (${#existing[@]} files, mode 0600)"
    else
      echo "No existing managed files to back up."
    fi

    # Record managed files present in the source but absent from the target
    # before this upgrade; the copy loop marks each of them as created so a
    # rollback can delete it again.
    local _nf
    for _nf in "${UPGRADE_MANAGED_FILES[@]}"; do
      if [ -f "$src/$_nf" ] && [ ! -e "$target/$_nf" ]; then
        NEW_UPGRADE_FILES+=("$_nf")
      fi
    done

    # Incremental copy of upstream-managed files only (never --delete; never touch user state).
    local copied=() skipped=() f mode s1 s2 rp_src rel_dir chk rp_chk
    for f in "${UPGRADE_MANAGED_FILES[@]}"; do
      if [ ! -f "$src/$f" ]; then
        skipped+=("$f")
        continue
      fi
      # Anti-symlink copy: refuse links on either side and require the real
      # source path to stay inside the (already canonicalized) $src root.
      if [ -L "$src/$f" ] || [ -L "$target/$f" ]; then
        echo "ERROR: refusing symlinked managed file: $f" >&2
        upgrade_rollback
      fi
      rp_src="$(realpath -- "$src/$f" 2>/dev/null || true)"
      case "$rp_src" in
        "$src"/*) ;;
        *) echo "ERROR: source file escapes $src: $f" >&2; upgrade_rollback ;;
      esac
      # Intermediate-directory guard: every parent of the target path (from
      # $target down) must be a real directory whose realpath stays strictly
      # inside $target, so a symlinked intermediate dir cannot write through.
      rel_dir="$(dirname -- "$f")"
      while [ "$rel_dir" != "." ] && [ -n "$rel_dir" ]; do
        chk="$target/$rel_dir"
        if [ -L "$chk" ]; then
          echo "ERROR: refusing symlinked intermediate directory for managed file: $rel_dir" >&2
          upgrade_rollback
        fi
        if [ -e "$chk" ] && [ ! -d "$chk" ]; then
          echo "ERROR: intermediate path for managed file is not a directory: $rel_dir" >&2
          upgrade_rollback
        fi
        rp_chk="$(realpath -m -- "$chk" 2>/dev/null || true)"
        case "$rp_chk" in
          "$target"/*) ;;
          *) echo "ERROR: intermediate directory escapes $target: $rel_dir" >&2; upgrade_rollback ;;
        esac
        rel_dir="$(dirname -- "$rel_dir")"
      done
      # Record newly created managed files before copying so a mid-copy
      # failure can remove them again (atomic managed-set rollback).
      if [[ " ${NEW_UPGRADE_FILES[*]-} " == *" $f "* ]]; then
        CREATED_UPGRADE_FILES+=("$f")
      fi
      mkdir -p "$target/$(dirname -- "$f")" || { echo "ERROR: failed to create directory for $f" >&2; upgrade_rollback; }
      cp --remove-destination --no-dereference "$src/$f" "$target/$f" || { echo "ERROR: failed to copy $f" >&2; upgrade_rollback; }
      mode=$(stat -c '%a' "$src/$f" 2>/dev/null || echo 644)
      chmod "$mode" "$target/$f" 2>/dev/null || true
      copied+=("$f")
    done

    # Byte-level verification of every copied file.
    for f in "${copied[@]}"; do
      s1=$(sha256sum "$src/$f" | cut -d ' ' -f1)
      s2=$(sha256sum "$target/$f" | cut -d ' ' -f1)
      if [ "$s1" != "$s2" ]; then
        echo "ERROR: SHA-256 mismatch after copy: $f" >&2
        upgrade_rollback
      fi
    done
    echo "Upgrade complete: ${#copied[@]} managed files updated in $target (v${old_ver} -> v${new_ver}); all SHA-256 verified."
    if [ "${#skipped[@]}" -gt 0 ]; then
      echo "Note: not present in source, left untouched: ${skipped[*]}"
    fi

    # Smooth restart of active services unless --no-restart. Only units whose
    # WorkingDirectory / KESTREL_HOME match the canonicalized $target are
    # restarted, so upgrading some other directory never touches production.
    if [ "$UPGRADE_NO_RESTART" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
      local scope_flags=() unit wd envline ok tok
      if [ "$INSTALL_SYSTEMD_USER" -eq 1 ]; then
        scope_flags=(--user)
      elif systemctl --user is-active --quiet kestrel-keepalive.service 2>/dev/null \
        || systemctl --user is-active --quiet kestrel-bot.service 2>/dev/null; then
        scope_flags=(--user)
      fi
      for unit in kestrel-keepalive.service kestrel-bot.service; do
        if ! systemctl "${scope_flags[@]}" is-active --quiet "$unit" 2>/dev/null; then
          continue
        fi
        ok=0
        wd=$(systemctl "${scope_flags[@]}" show "$unit" --property=WorkingDirectory --value 2>/dev/null || true)
        envline=$(systemctl "${scope_flags[@]}" show "$unit" --property=Environment --value 2>/dev/null || true)
        [ "$wd" = "$target" ] && ok=1
        # Exact-token match only: a bare substring match would wrongly restart
        # when the unit carries KESTREL_HOME=/opt/kestrel-prod (or a
        # NOTKESTREL_HOME=/opt/kestrel token) for a different install.
        for tok in $envline; do
          if [ "$tok" = "KESTREL_HOME=$target" ] || [ "$tok" = "\"KESTREL_HOME=$target\"" ]; then
            ok=1
            break
          fi
        done
        if [ "$ok" -ne 1 ]; then
          echo "Skipping restart of $unit: its WorkingDirectory/KESTREL_HOME does not match upgrade target $target."
          continue
        fi
        echo "Restarting $unit ..."
        systemctl "${scope_flags[@]}" restart "$unit" || { echo "ERROR: failed to restart $unit" >&2; exit 1; }
        if systemctl "${scope_flags[@]}" is-active --quiet "$unit" 2>/dev/null; then
          echo "$unit is active after restart."
        else
          echo "ERROR: $unit is not active after restart" >&2
          exit 1
        fi
      done
    else
      echo "Service restart skipped (--no-restart or systemctl unavailable)."
    fi
  }

  run_upgrade
  exit 0
fi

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
for _exec_rel in install.sh keepalive.sh bin/kestrel-login bin/mcp_acct.sh bin/tg_notify.sh bin/snipe_probe_round.py scripts/snipe.sh scripts/tg_bot.py scripts/hot_swap.py scripts/release-check.sh scripts/bootstrap_qwen4_g4_basalt_dual.py scripts/prepull/krea2-nsfw-l4.sh examples/post_boot_hook.py examples/llama_server_hook.py examples/llama_swap_hook.py examples/image_server_hook.py examples/remote/krea2_server.py; do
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
