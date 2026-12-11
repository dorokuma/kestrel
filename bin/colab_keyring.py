#!/usr/bin/env python3
"""Per-account file-backed Keyring backend and UID-isolated Colab CLI runner.

Upstream `google-colab-cli 0.8.x+` computes `LEGACY_TOKEN_PATH` from
`~/.config/colab-cli/token.json` and calls `os.remove(LEGACY_TOKEN_PATH)` right
after every keyring read or write. If `HOME` points directly to
`accounts/<id>`, that self-delete unlinks the canonical `token.json` that
`AccountFileKeyring` just wrote, and root `colab usage` runs also leave
`root:root` files inside `~/.config/colab-cli/`.

To isolate both versions (`0.7.x` file-only and `0.8.x+` keyring + legacy
self-delete) across UIDs while keeping Kestrel's canonical credential path at
`accounts/<id>/.config/colab-cli/token.json`:
  - `COLAB_CLI_TOKEN` points `AccountFileKeyring` to the canonical `token.json`.
  - `HOME` and `XDG_CONFIG_HOME` point the `colab` subprocess to a per-UID
    scratch directory `accounts/<id>/.cli-home-<uid>` (`0700`).
  - Before `colab` runs, any existing canonical `token.json` is copied (`0600`)
    into the scratch directory for `0.7.x` compatibility; if `0.8.x+` deletes
    the scratch copy via `_remove_legacy_token()`, the canonical `token.json`
    remains untouched. If `0.7.x` writes or updates the scratch copy, it is
    atomically synced back (`0600`) to the canonical `token.json` on exit.
"""

from __future__ import annotations

import dataclasses
import os
import pathlib
import re
import subprocess
import sys
import tempfile

SAFE_ID_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")

try:
    from keyring.backend import KeyringBackend  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - fallback when keyring is not installed globally

    class KeyringBackend:  # type: ignore[no-redef]
        """Minimal compatibility base when imported outside the project virtualenv."""

        priority = 10


def _ensure_dir_0700(path: pathlib.Path) -> None:
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _atomic_write_0600(target: pathlib.Path, data: bytes) -> None:
    parent = target.parent
    _ensure_dir_0700(parent)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as wf:
            wf.write(data)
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


def resolve_target_token_path() -> pathlib.Path:
    """Resolve target token.json path: COLAB_CLI_TOKEN / COLAB_TOKEN_FILE -> XDG_CONFIG_HOME -> HOME."""
    explicit = (os.environ.get("COLAB_CLI_TOKEN") or os.environ.get("COLAB_TOKEN_FILE") or "").strip()
    if explicit:
        return pathlib.Path(explicit).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return pathlib.Path(xdg).expanduser() / "colab-cli" / "token.json"
    home = os.environ.get("HOME", "").strip()
    if home:
        return pathlib.Path(home).expanduser() / ".config" / "colab-cli" / "token.json"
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
        _atomic_write_0600(self._token_path(), str(password).encode("utf-8"))

    def delete_password(self, service: str, username: str) -> None:
        _ = (service, username)
        try:
            self._token_path().unlink(missing_ok=True)
        except OSError:
            pass


@dataclasses.dataclass(frozen=True)
class ColabCliSyncContext:
    canonical_token: pathlib.Path
    scratch_token: pathlib.Path
    cli_home: pathlib.Path
    pre_scratch_bytes: bytes | None


def _sync_oauth_client_config(acct_home: pathlib.Path, cli_home: pathlib.Path, caller_home: str) -> None:
    acct_oauth = acct_home / ".colab-cli-oauth-config.json"
    if not acct_oauth.is_file() and caller_home:
        caller_oauth = pathlib.Path(caller_home).expanduser() / ".colab-cli-oauth-config.json"
        if caller_oauth.is_file():
            try:
                _atomic_write_0600(acct_oauth, caller_oauth.read_bytes())
            except OSError:
                pass
    if acct_oauth.is_file():
        try:
            _atomic_write_0600(cli_home / ".colab-cli-oauth-config.json", acct_oauth.read_bytes())
        except OSError:
            pass


def prepare_colab_cli_env(
    ka_dir: str,
    acct: str,
    token_file: str = "",
    base_env: dict[str, str] | None = None,
    uid: int | None = None,
) -> tuple[dict[str, str], ColabCliSyncContext]:
    """Prepare UID-isolated scratch HOME and environment for a `colab` CLI invocation."""
    acct_clean = str(acct or "").strip()
    if not acct_clean or not SAFE_ID_RE.match(acct_clean):
        raise ValueError(f"invalid account id: {acct!r}")

    src_env = dict(os.environ if base_env is None else base_env)
    caller_home = src_env.get("HOME", "").strip()
    eff_uid = os.geteuid() if uid is None else int(uid)

    ka_path = pathlib.Path(ka_dir).expanduser().resolve()
    acct_home = ka_path / "accounts" / acct_clean
    acct_xdg = acct_home / ".config"
    acct_cfg = acct_xdg / "colab-cli"
    for d in (acct_home, acct_xdg, acct_cfg):
        _ensure_dir_0700(d)

    canonical_token = (
        pathlib.Path(token_file).expanduser()
        if str(token_file or "").strip()
        else (acct_cfg / "token.json")
    )
    _ensure_dir_0700(canonical_token.parent)

    cli_home = acct_home / f".cli-home-{eff_uid}"
    scratch_xdg = cli_home / ".config"
    scratch_cfg = scratch_xdg / "colab-cli"
    for d in (cli_home, scratch_xdg, scratch_cfg):
        _ensure_dir_0700(d)

    _sync_oauth_client_config(acct_home, cli_home, caller_home)

    scratch_token = scratch_cfg / "token.json"
    pre_scratch_bytes: bytes | None = None
    if canonical_token.is_file():
        raw = canonical_token.read_bytes()
        _atomic_write_0600(scratch_token, raw)
        pre_scratch_bytes = raw
    elif scratch_token.exists():
        try:
            scratch_token.unlink()
        except OSError:
            pass

    bin_dir = str(pathlib.Path(__file__).resolve().parent)
    ka_bin = ka_path / "bin"
    if (ka_bin / "colab_keyring.py").is_file():
        bin_dir = str(ka_bin)

    env = dict(src_env)
    env.pop("COLAB_TOKEN_FILE", None)
    env.pop("COLAB_CLI_CONFIG_DIR", None)
    env["HOME"] = str(cli_home)
    env["XDG_CONFIG_HOME"] = str(scratch_xdg)
    env["COLAB_CLI_TOKEN"] = str(canonical_token)
    env["PYTHON_KEYRING_BACKEND"] = "colab_keyring.AccountFileKeyring"
    cur_pp = env.get("PYTHONPATH", "").strip()
    env["PYTHONPATH"] = f"{bin_dir}:{cur_pp}" if cur_pp else bin_dir

    ctx = ColabCliSyncContext(
        canonical_token=canonical_token,
        scratch_token=scratch_token,
        cli_home=cli_home,
        pre_scratch_bytes=pre_scratch_bytes,
    )
    return env, ctx


def finalize_colab_cli_sync(ctx: ColabCliSyncContext) -> None:
    """Sync token written directly to scratch HOME by google-colab-cli 0.7.x back to canonical path."""
    if not ctx.scratch_token.is_file():
        return
    try:
        post_bytes = ctx.scratch_token.read_bytes()
    except OSError:
        return
    if not post_bytes:
        return
    if (not ctx.canonical_token.is_file()) or (post_bytes != ctx.pre_scratch_bytes):
        _atomic_write_0600(ctx.canonical_token, post_bytes)


def run_colab_cli(
    ka_dir: str,
    acct: str,
    colab_bin: str,
    args: list[str] | None = None,
    token_file: str = "",
    base_env: dict[str, str] | None = None,
    uid: int | None = None,
    capture_output: bool = False,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run `colab` inside UID-isolated scratch HOME while persisting canonical token.json."""
    env, ctx = prepare_colab_cli_env(ka_dir, acct, token_file=token_file, base_env=base_env, uid=uid)
    try:
        return subprocess.run(
            [colab_bin, *(args or [])],
            env=env,
            capture_output=capture_output,
            text=True,
            timeout=timeout,
            check=False,
        )
    finally:
        finalize_colab_cli_sync(ctx)


def _usage_text() -> str:
    return (
        "Usage: colab_keyring.py exec [--token-file <path>] [--uid <uid>] "
        "<ka_dir> <account_id> <colab_bin> [colab_args...]"
    )


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if not raw_args or raw_args[0] in ("-h", "--help"):
        print(_usage_text())
        return 0
    if raw_args[0] != "exec":
        print(_usage_text(), file=sys.stderr)
        return 2

    idx = 1
    tok_override = ""
    uid_override: int | None = None
    while idx < len(raw_args):
        cur = raw_args[idx]
        if cur == "--token-file" and idx + 1 < len(raw_args):
            tok_override = raw_args[idx + 1]
            idx += 2
        elif cur.startswith("--token-file="):
            tok_override = cur.split("=", 1)[1]
            idx += 1
        elif cur == "--uid" and idx + 1 < len(raw_args):
            uid_override = int(raw_args[idx + 1])
            idx += 2
        elif cur == "--":
            idx += 1
            break
        else:
            break

    if len(raw_args) - idx < 3:
        print(_usage_text(), file=sys.stderr)
        return 2

    ka_dir, acct, colab_bin = raw_args[idx], raw_args[idx + 1], raw_args[idx + 2]
    cli_args = raw_args[idx + 3 :]
    try:
        proc = run_colab_cli(
            ka_dir=ka_dir,
            acct=acct,
            colab_bin=colab_bin,
            args=cli_args,
            token_file=tok_override,
            uid=uid_override,
            capture_output=False,
        )
        return proc.returncode
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
