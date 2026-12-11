#!/bin/bash
# Pre-release and CI integrity audit for Kestrel.
set -euo pipefail

CI_MODE=0
for arg in "$@"; do
  case "$arg" in
    --ci) CI_MODE=1 ;;
    -h|--help)
      echo "Usage: scripts/release-check.sh [--ci]"
      exit 0
      ;;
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
  bin/colab_mcp.py
  bin/colab_token.py
  bin/mcp_lib.sh
  bin/mcp_acct.sh
  bin/tg_notify.sh
  bin/kestrel-login
  scripts/snipe.sh
  scripts/tg_bot.py
  scripts/check_docs.py
  scripts/release-check.sh
  examples/post_boot_hook.py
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
  scripts/snipe.sh
  scripts/tg_bot.py
  scripts/release-check.sh
  examples/post_boot_hook.py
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

# Verify no real credential tokens exist in repository source files
CRED_HITS="$(grep -rnE --exclude-dir=.git --exclude-dir=.venv --exclude-dir=__pycache__ \
  'ya29\.[A-Za-z0-9_-]{50,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk-[A-Za-z0-9]{20,}|-----BEGIN (RSA |EC )?PRIVATE KEY-----' . || true)"
if [ -n "$CRED_HITS" ]; then
  echo "FAIL: credential token pattern detected:" >&2
  echo "$CRED_HITS" >&2
  exit 1
fi

if [ "$CI_MODE" -eq 0 ]; then
  if [ -n "$(git status --porcelain)" ]; then
    echo "FAIL: working tree is not clean" >&2
    exit 1
  fi
fi

echo "release-check OK (version v$VER, mode=$([ "$CI_MODE" -eq 1 ] && echo ci || echo release))."
