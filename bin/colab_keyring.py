#!/usr/bin/env python3
"""Per-account file-backed Keyring backend for google-colab-cli (0.7.x and 0.8.x+).

Starting in google-colab-cli 0.8.x, OAuth credentials are persisted through the
Python `keyring` library instead of writing `~/.config/colab-cli/token.json`
directly. When `PYTHON_KEYRING_BACKEND=colab_keyring.AccountFileKeyring` (with
`bin/` on `PYTHONPATH`) is exported for `colab` CLI subprocesses, all keyring
reads and writes map deterministically to the isolated per-account `token.json`
with `0700` directory and `0600` atomic file permissions.
"""

from __future__ import annotations

import os
import pathlib
import tempfile

try:
    from keyring.backend import KeyringBackend  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - fallback when keyring is not installed globally

    class KeyringBackend:  # type: ignore[no-redef]
        """Minimal compatibility base when imported outside the project virtualenv."""

        priority = 10


def resolve_target_token_path() -> pathlib.Path:
    """Resolve target token.json path: COLAB_CLI_TOKEN / COLAB_TOKEN_FILE -> XDG_CONFIG_HOME -> HOME."""
    explicit = (os.environ.get("COLAB_CLI_TOKEN") or os.environ.get("COLAB_TOKEN_FILE") or "").strip()
    if explicit:
        return pathlib.Path(explicit).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return (pathlib.Path(xdg).expanduser() / "colab-cli" / "token.json")
    home = os.environ.get("HOME", "").strip()
    if home:
        return (pathlib.Path(home).expanduser() / ".config" / "colab-cli" / "token.json")
    return pathlib.Path("~/.config/colab-cli/token.json").expanduser()


class AccountFileKeyring(KeyringBackend):
    """Atomic 0600 file-backed keyring backend scoped to the active Colab account."""

    priority = 10

    def _token_path(self) -> pathlib.Path:
        return resolve_target_token_path()

    def get_password(self, service: str, username: str) -> str | None:
        _ = (service, username)
        target = self._token_path()
        if not target.is_file():
            return None
        try:
            return target.read_text(encoding="utf-8")
        except OSError:
            return None

    def set_password(self, service: str, username: str, password) -> None:
        _ = (service, username)
        payload = str(password)
        target = self._token_path()
        parent = target.parent
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        fd, tmp_path = tempfile.mkstemp(prefix=".token.", suffix=".tmp", dir=str(parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as wf:
                wf.write(payload)
                wf.flush()
                os.fsync(wf.fileno())
            os.replace(tmp_path, str(target))
            os.chmod(target, 0o600)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def delete_password(self, service: str, username: str) -> None:
        _ = (service, username)
        target = self._token_path()
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
