#!/bin/bash
# Pre-release, CI integrity audit, and deterministic tarball builder for Kestrel.
set -euo pipefail

CI_MODE=0
OUT_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --ci) CI_MODE=1; shift ;;
    --out) OUT_DIR="${2:?missing directory for --out}"; shift 2 ;;
    --out=*) OUT_DIR="${1#--out=}"; shift ;;
    -h|--help)
      echo "Usage: scripts/release-check.sh [--ci] [--out <dir>]"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VER="$(tr -d '[:space:]' < VERSION)"
if [[ ! "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "FAIL: invalid SemVer in VERSION: '$VER'" >&2
  exit 1
fi

if ! grep -Fq "## [$VER]" CHANGELOG.md; then
  echo "FAIL: CHANGELOG.md missing section '## [$VER]'" >&2
  exit 1
fi

REQ_FILES=(
  LICENSE
  VERSION
  CHANGELOG.md
  README.md
  README.zh-CN.md
  AGENTS.md
  Makefile
  requirements.txt
  install.sh
  keepalive.sh
  .env.example
  profiles.example.json
  .github/workflows/ci.yml
  bin/colab_keyring.py
  bin/colab_mcp.py
  bin/colab_token.py
  bin/kestrel_common.py
  bin/snipe_probe_round.py
  bin/mcp_lib.sh
  bin/mcp_acct.sh
  bin/tg_notify.sh
  bin/kestrel-login
  scripts/snipe.sh
  scripts/tg_bot.py
  scripts/hot_swap.py
  scripts/check_docs.py
  scripts/release-check.sh
  scripts/bootstrap_qwen4_g4_basalt_dual.py
  scripts/prepull/krea2-nsfw-l4.sh
  examples/post_boot_hook.py
  examples/llama_server_hook.py
  examples/llama_swap_hook.py
  examples/_hook_common.py
  examples/image_server_hook.py
  examples/remote/krea2_server.py
  deploy/systemd/kestrel-keepalive.service
  deploy/systemd/kestrel-bot.service
  deploy/systemd/kestrel-sniper@.service
  assets/hero-dark.svg
  assets/hero-light.svg
  assets/logo-dark.svg
  assets/logo-light.svg
  tests/test_kestrel.py
)

for f in "${REQ_FILES[@]}"; do
  if [ ! -f "$f" ]; then
    echo "FAIL: missing required repository file: $f" >&2
    exit 1
  fi
done

EXEC_FILES=(
  install.sh
  keepalive.sh
  bin/kestrel-login
  bin/mcp_acct.sh
  bin/tg_notify.sh
  bin/snipe_probe_round.py
  scripts/snipe.sh
  scripts/tg_bot.py
  scripts/hot_swap.py
  scripts/release-check.sh
  examples/post_boot_hook.py
  examples/llama_server_hook.py
  examples/llama_swap_hook.py
  examples/image_server_hook.py
)

for f in "${EXEC_FILES[@]}"; do
  if [ ! -x "$f" ]; then
    echo "FAIL: file must be executable (+x): $f" >&2
    exit 1
  fi
done

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  TRACKED_FORBIDDEN="$(git ls-files | grep -E '(^|/)(profiles\.json|\.env|token\.json)$|\.bak' || true)"
  if [ -n "$TRACKED_FORBIDDEN" ]; then
    echo "FAIL: forbidden runtime/credential/backup files tracked by git:" >&2
    echo "$TRACKED_FORBIDDEN" >&2
    exit 1
  fi
fi

# Verify no real credential tokens exist in release source files.
# Never read runtime/credential/cache trees or follow links into them; diagnostics
# contain locations only, not the matching source line or token.
python3 - <<'PY'
import os
from pathlib import Path
import re
import sys

release_dirs = {"bin", "scripts", "tests", "examples", "docs", "deploy", "assets", ".github"}
excluded_dirs = {
    "accounts", "state", "logs", "keys", "backups", "cache", ".cache", ".venv", "venv",
    "bound", "want", "dead", "__pycache__", ".git", "node_modules", "vendor", "third_party",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
}
source_suffixes = {".py", ".sh", ".md", ".rst", ".txt", ".json", ".yaml", ".yml", ".toml",
                   ".ini", ".cfg", ".conf", ".service", ".svg", ".js", ".ts", ".css", ".html"}
source_names = {"LICENSE", "VERSION", "Makefile", "Dockerfile"}
pattern = re.compile(
    r"ya29\.[A-Za-z0-9_-]{50,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|"
    r"sk-[A-Za-z0-9]{20,}|-----BEGIN (RSA |EC )?PRIVATE KEY-----|"
    r"(?i:Bearer)[ \t]+[A-Za-z0-9._~+/-]{20,}=*"
)
hits = []
for directory, subdirs, files in os.walk(".", followlinks=False):
    base = Path(directory)
    subdirs[:] = sorted(
        name for name in subdirs
        if name not in excluded_dirs and not (base / name).is_symlink()
        and (base != Path(".") or name in release_dirs)
    )
    for name in sorted(files):
        path = base / name
        if (path.is_symlink() or name.startswith((".env", "profiles.json"))
                or name == "token.json" or ".bak-" in name):
            continue
        if not (path.suffix in source_suffixes or name in source_names
                or (base == Path("bin") and not path.suffix)):
            continue
        try:
            with path.open(encoding="utf-8", errors="replace") as source:
                for number, line in enumerate(source, 1):
                    if pattern.search(line):
                        hits.append(f"{path.as_posix()}:{number}")
        except OSError:
            print(f"FAIL: credential scan could not read: {path.as_posix()}", file=sys.stderr)
            sys.exit(1)
if hits:
    print("FAIL: credential token pattern detected:", file=sys.stderr)
    print("\n".join(hits), file=sys.stderr)
    sys.exit(1)
PY

if [ "$CI_MODE" -eq 0 ]; then
  if [ -n "$(git status --porcelain)" ]; then
    echo "FAIL: working tree is not clean" >&2
    exit 1
  fi
fi

if [ -n "$OUT_DIR" ]; then
  mkdir -p "$OUT_DIR"
  OUT_ABS="$(cd "$OUT_DIR" && pwd)"
  TARBALL="kestrel-${VER}.tar.gz"
  SHA_FILE="${TARBALL}.sha256"
  LC_ALL=C git ls-files -z \
    | LC_ALL=C sort -z \
    | tar --null --no-recursion --owner=0 --group=0 --numeric-owner \
        --mtime='UTC 2026-01-01' --transform="s,^,kestrel-${VER}/," -T - -cf - \
    | gzip -n > "$OUT_ABS/$TARBALL"
  (
    cd "$OUT_ABS"
    sha256sum "$TARBALL" > "$SHA_FILE"
    sha256sum -c "$SHA_FILE" >/dev/null
  )
  cp -p "$ROOT/install.sh" "$OUT_ABS/install.sh"
  chmod 755 "$OUT_ABS/install.sh"
  echo "packaged release bundle at $OUT_ABS: $TARBALL, $SHA_FILE, install.sh"
fi

echo "release-check OK (version v$VER, mode=$([ "$CI_MODE" -eq 1 ] && echo ci || echo release))."
