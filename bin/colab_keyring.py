#!/usr/bin/env python3
"""Per-account file-backed Keyring backend and concurrency-safe Colab CLI runner.

Upstream `google-colab-cli 0.8.x+` computes `LEGACY_TOKEN_PATH` from
`~/.config/colab-cli/token.json` and calls `os.remove(LEGACY_TOKEN_PATH)` right
after every keyring read or write. If `HOME` points directly to `accounts/<id>`,
that self-delete unlinks the canonical `token.json` that `AccountFileKeyring`
just wrote, and concurrent same-UID `colab usage` runs sharing a static scratch
directory can delete each other's staged tokens or clobber a newer token.

To isolate both `0.7.x` (file-only) and `0.8.x+` (keyring + legacy self-delete)
across UIDs AND concurrent same-UID invocations:
  - Acquire `fcntl.flock(LOCK_EX)` on `<canonical_token>.lock` (`0600`) for the
    full prepare -> subprocess -> finalize lifecycle.
  - Create a unique per-invocation scratch directory
    `accounts/<id>/.cli-home-<uid>-<rand>` (`0700`) exporting `HOME`,
    `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, and `XDG_STATE_HOME`.
  - Sync any `0.7.x` scratch token updates back (`0600`) to `canonical_token`,
    remove the temporary scratch directory, and release `<canonical_token>.lock`.
"""

from __future__ import annotations

import dataclasses
import fcntl
import io
import ipaddress
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

_BIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)
import kestrel_common  # noqa: E402

SAFE_ID_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
)
_LOCAL_NO_PROXY = "127.0.0.1,localhost,::1"
_SCRATCH_CLI_SETTINGS_BYTES = b'{"enable_update_check": false}\n'

try:
    from keyring.backend import KeyringBackend  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover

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
        return pathlib.Path(os.path.abspath(os.path.expanduser(explicit)))
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return pathlib.Path(os.path.abspath(os.path.expanduser(xdg))) / "colab-cli" / "token.json"
    home = os.environ.get("HOME", "").strip()
    if home:
        return pathlib.Path(os.path.abspath(os.path.expanduser(home))) / ".config" / "colab-cli" / "token.json"
    return pathlib.Path(os.path.abspath(os.path.expanduser("~/.config/colab-cli/token.json")))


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

    def set_password(self, service: str, username: str, credential_payload) -> None:
        _ = (service, username)
        _atomic_write_0600(self._token_path(), str(credential_payload).encode("utf-8"))

    def delete_password(self, service: str, username: str) -> None:
        _ = (service, username)
        try:
            self._token_path().unlink(missing_ok=True)
        except OSError:
            pass


_CLI_HOME_LOCK_NAME = ".active.lock"
_CLI_SWEEP_LOCK_NAME = ".active-cli-sweep.lock"


@dataclasses.dataclass(frozen=True)
class ColabCliSyncContext:
    canonical_token: pathlib.Path
    scratch_token: pathlib.Path
    cli_home: pathlib.Path
    pre_scratch_bytes: bytes | None
    lock_fp: io.TextIOWrapper | None = None
    dir_lock_fp: io.TextIOWrapper | None = None


ColabCliEnvContext = ColabCliSyncContext


def _acquire_regular_lock(lock_path: pathlib.Path) -> io.TextIOWrapper:
    _ensure_dir_0700(lock_path.parent)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return os.fdopen(fd, "a+", encoding="utf-8")


def _try_lock_stale_cli_home(entry_path: pathlib.Path) -> io.TextIOWrapper | None:
    lock_path = entry_path / _CLI_HOME_LOCK_NAME
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None
    try:
        return os.fdopen(fd, "a+", encoding="utf-8")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _acquire_canonical_token_lock(canonical_token: pathlib.Path) -> io.TextIOWrapper:
    return _acquire_regular_lock(pathlib.Path(f"{canonical_token}.lock"))


def _release_canonical_token_lock(lock_fp: io.TextIOWrapper | None) -> None:
    if lock_fp is None or lock_fp.closed:
        return
    try:
        fcntl.flock(lock_fp.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        lock_fp.close()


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


def _cleanup_stale_cli_homes(acct_home: pathlib.Path, exclude: pathlib.Path | None = None) -> int:
    """Remove leftover unlocked `.cli-home-*` scratch directories.

    Acquires a non-blocking per-dir `.active.lock` (`O_NOFOLLOW`) before removing
    each candidate so concurrent invocations using different token files never
    delete each other's active scratch directory. Never follows symlinks.
    """
    removed = 0
    excl_name = exclude.name if exclude is not None else None
    try:
        entries = list(os.scandir(acct_home))
    except OSError:
        return 0
    for entry in entries:
        if not entry.name.startswith(".cli-home-"):
            continue
        if excl_name is not None and entry.name == excl_name:
            continue
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        dir_lock_fp = _try_lock_stale_cli_home(pathlib.Path(entry.path))
        if dir_lock_fp is None:
            continue
        try:
            shutil.rmtree(entry.path, ignore_errors=True)
            if not os.path.lexists(entry.path):
                removed += 1
        except OSError:
            pass
        finally:
            _release_canonical_token_lock(dir_lock_fp)
    return removed


def _create_invocation_scratch_home(acct_home: pathlib.Path, eff_uid: int) -> tuple[pathlib.Path, dict[str, str]]:
    cli_home = pathlib.Path(tempfile.mkdtemp(prefix=f".cli-home-{eff_uid}-", dir=str(acct_home)))
    scratch_xdg = cli_home / ".config"
    scratch_cfg = scratch_xdg / "colab-cli"
    scratch_data = cli_home / ".local" / "share"
    scratch_cache = cli_home / ".cache"
    scratch_state = cli_home / ".local" / "state"
    for d in (cli_home, scratch_xdg, scratch_cfg, scratch_data, scratch_cache, scratch_state):
        _ensure_dir_0700(d)
    _atomic_write_0600(scratch_cfg / "settings.json", _SCRATCH_CLI_SETTINGS_BYTES)
    xdg_env = {
        "HOME": str(cli_home),
        "XDG_CONFIG_HOME": str(scratch_xdg),
        "XDG_DATA_HOME": str(scratch_data),
        "XDG_CACHE_HOME": str(scratch_cache),
        "XDG_STATE_HOME": str(scratch_state),
    }
    return cli_home, xdg_env


def _resolve_account_paths(
    ka_dir: str, acct: str, token_file: str
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    acct_clean = str(acct or "").strip()
    if not acct_clean or not SAFE_ID_RE.match(acct_clean):
        raise ValueError(f"invalid account id: {acct!r}")
    ka_path = pathlib.Path(ka_dir).expanduser().resolve()
    acct_home = ka_path / "accounts" / acct_clean
    acct_cfg = acct_home / ".config" / "colab-cli"
    for d in (acct_home, acct_home / ".config", acct_cfg):
        _ensure_dir_0700(d)
    raw_tok = str(token_file or "").strip()
    canonical_token = (
        pathlib.Path(os.path.abspath(os.path.expanduser(raw_tok)))
        if raw_tok
        else (acct_cfg / "token.json")
    )
    _ensure_dir_0700(canonical_token.parent)
    return ka_path, acct_home, canonical_token


_FALLBACK_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_FALLBACK_IPV6_NETLOC_RE = re.compile(r"^\[([^\]]+)\]:([0-9]{1,5})$")
_FALLBACK_HOST_NETLOC_RE = re.compile(r"^([^:\[\]/\s]+):([0-9]{1,5})$")


def _fallback_validate_proxy_host(host: str, *, is_bracketed_ipv6: bool) -> str:
    if is_bracketed_ipv6:
        if "%" in host:
            raise ValueError("account proxy IPv6 host must not include zone id")
        try:
            addr6 = ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError("invalid IPv6 address in account proxy") from exc
        if addr6.is_unspecified or (addr6.ipv4_mapped is not None and addr6.ipv4_mapped.is_unspecified):
            raise ValueError("account proxy host must not be an unspecified address")
        return f"[{host}]"
    labels = host.split(".")
    if all(lbl.isdigit() for lbl in labels if lbl):
        try:
            addr4 = ipaddress.IPv4Address(host)
        except ValueError as exc:
            raise ValueError("invalid IPv4 address in account proxy") from exc
        if addr4.is_unspecified:
            raise ValueError("account proxy host must not be an unspecified address")
        return host
    try:
        addr4 = ipaddress.IPv4Address(host)
        if addr4.is_unspecified:
            raise ValueError("account proxy host must not be an unspecified address")
        return host
    except ValueError:
        pass
    if len(host) > 253 or not labels or any(not _FALLBACK_HOST_LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError("invalid hostname in account proxy")
    if len(labels) > 1 and labels[-1].isdigit():
        raise ValueError("invalid top-level label in account proxy hostname")
    return host


def _fallback_validate_proxy(raw_proxy: object) -> str:
    if raw_proxy is None:
        return ""
    if not isinstance(raw_proxy, str):
        raise ValueError("account proxy must be a string")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_proxy):
        raise ValueError("account proxy must not contain control or newline characters")
    s = raw_proxy.strip(" ")
    if not s:
        return ""
    if any(ch.isspace() for ch in s):
        raise ValueError("account proxy must not contain whitespace")
    if "@" in s:
        raise ValueError("account proxy must not contain embedded userinfo credentials")
    if "?" in s or "#" in s:
        raise ValueError("account proxy must match http(s)://<host>:<port> without path, query, or fragment")
    if "://" not in s:
        raise ValueError("account proxy must start with http:// or https://")
    parts = urllib.parse.urlsplit(s)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported account proxy scheme {scheme!r}; expected http:// or https://")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("account proxy must not contain embedded userinfo credentials")
    if parts.path or parts.query or parts.fragment:
        raise ValueError("account proxy must match http(s)://<host>:<port> without path, query, or fragment")
    m6 = _FALLBACK_IPV6_NETLOC_RE.match(parts.netloc)
    if m6:
        raw_host, port_s, is_v6 = m6.group(1), m6.group(2), True
    else:
        mh = _FALLBACK_HOST_NETLOC_RE.match(parts.netloc)
        if not mh:
            raise ValueError("account proxy must include an explicit host and numeric port (1..65535)")
        raw_host, port_s, is_v6 = mh.group(1), mh.group(2), False
    port = int(port_s)
    if not (1 <= port <= 65535):
        raise ValueError("account proxy port out of range (1..65535)")
    host_out = _fallback_validate_proxy_host(raw_host, is_bracketed_ipv6=is_v6)
    return f"{scheme}://{host_out}:{port}"


def _redact_err(exc: object) -> str:
    fn = getattr(kestrel_common, "redact_secrets_text", None)
    return fn(exc) if callable(fn) else str(exc)


def _validate_proxy_strict(raw_proxy: object) -> str:
    fn = getattr(kestrel_common, "validate_account_proxy", None)
    return fn(raw_proxy) if callable(fn) else _fallback_validate_proxy(raw_proxy)


def _load_accounts_strict(profiles_path: str) -> dict[str, object]:
    fn = getattr(kestrel_common, "_load_accounts_map_strict", None)
    if callable(fn):
        return fn(profiles_path)
    try:
        raw_text = pathlib.Path(profiles_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(_redact_err(f"failed to read profiles.json at {profiles_path}: {exc}")) from exc
    try:
        parsed = json.loads(raw_text)
    except ValueError as exc:
        raise ValueError(_redact_err(f"corrupted JSON in {profiles_path}: {exc}")) from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"profiles.json root at {profiles_path} must be a JSON object")
    accts = parsed.get("accounts")
    if accts is None:
        return {}
    if not isinstance(accts, dict):
        raise ValueError(f"profiles.json 'accounts' at {profiles_path} must be a JSON object")
    return accts


def _resolve_cli_account_proxy(
    ka_path: pathlib.Path,
    acct: str,
    canonical_token: pathlib.Path,
    src_env: dict[str, str],
    proxy: str | None,
) -> str:
    if proxy is not None:
        return _validate_proxy_strict(proxy)
    acct_clean = str(acct or "").strip()
    env_pf = src_env.get("KA_PROFILES_FILE", "").strip()
    profiles_path = os.path.expanduser(env_pf) if env_pf else str(ka_path / "profiles.json")
    if os.path.exists(profiles_path):
        accts = _load_accounts_strict(profiles_path)
        if acct_clean in accts:
            entry = accts[acct_clean]
            if not isinstance(entry, dict):
                raise ValueError(f"invalid account entry for {acct_clean!r} in {profiles_path}")
            return _validate_proxy_strict(entry.get("proxy"))
        res_fn = getattr(kestrel_common, "resolve_account_proxy", None)
        if callable(res_fn):
            by_tf = res_fn(
                ka_dir=str(ka_path),
                account=acct_clean,
                token_file=str(canonical_token),
                profiles_path=profiles_path,
            )
            if by_tf:
                return by_tf
    eff_fn = getattr(kestrel_common, "resolve_effective_account_proxy", None)
    if callable(eff_fn):
        return eff_fn(
            None,
            ka_dir=str(ka_path),
            account=acct_clean,
            token_file=str(canonical_token),
            profiles_path=profiles_path if os.path.exists(profiles_path) else None,
            env=src_env,
        )
    raw_env_px = src_env.get("KESTREL_ACCOUNT_PROXY")
    return _validate_proxy_strict(raw_env_px) if raw_env_px else ""


def _build_cli_exec_env(
    ka_path: pathlib.Path,
    src_env: dict[str, str],
    xdg_env: dict[str, str],
    canonical_token: pathlib.Path,
    eff_proxy: str = "",
) -> dict[str, str]:
    bin_dir = str(pathlib.Path(__file__).resolve().parent)
    if (ka_path / "bin" / "colab_keyring.py").is_file():
        bin_dir = str(ka_path / "bin")
    env = dict(src_env)
    env.pop("COLAB_TOKEN_FILE", None)
    env.pop("COLAB_CLI_CONFIG_DIR", None)
    if eff_proxy:
        env["KESTREL_ACCOUNT_PROXY"] = eff_proxy
        for key in _PROXY_ENV_KEYS:
            env[key] = eff_proxy
        env["NO_PROXY"] = _LOCAL_NO_PROXY
        env["no_proxy"] = _LOCAL_NO_PROXY
    else:
        env.pop("KESTREL_ACCOUNT_PROXY", None)
        for key in _PROXY_ENV_KEYS:
            env.pop(key, None)
    env.update(xdg_env)
    env["COLAB_CLI_TOKEN"] = str(canonical_token)
    env["PYTHON_KEYRING_BACKEND"] = "colab_keyring.AccountFileKeyring"
    cur_pp = env.get("PYTHONPATH", "").strip()
    env["PYTHONPATH"] = f"{bin_dir}:{cur_pp}" if cur_pp else bin_dir
    return env


def prepare_colab_cli_env(
    ka_dir: str,
    acct: str,
    token_file: str = "",
    base_env: dict[str, str] | None = None,
    uid: int | None = None,
    proxy: str | None = None,
) -> tuple[dict[str, str], ColabCliSyncContext]:
    """Lock `<canonical_token>.lock` and prepare an isolated per-invocation scratch HOME."""
    src_env = dict(os.environ if base_env is None else base_env)
    eff_uid = os.geteuid() if uid is None else int(uid)
    ka_path, acct_home, canonical_token = _resolve_account_paths(ka_dir, acct, token_file)
    eff_proxy = _resolve_cli_account_proxy(ka_path, acct, canonical_token, src_env, proxy)

    lock_fp = _acquire_canonical_token_lock(canonical_token)
    cli_home: pathlib.Path | None = None
    dir_lock_fp: io.TextIOWrapper | None = None
    try:
        # Strict lock ordering: canonical_token.lock -> sweep.lock (microsecond) -> cli_home/.active.lock
        sweep_lock_fp = _acquire_regular_lock(acct_home / _CLI_SWEEP_LOCK_NAME)
        try:
            cli_home, xdg_env = _create_invocation_scratch_home(acct_home, eff_uid)
            dir_lock_fp = _acquire_regular_lock(cli_home / _CLI_HOME_LOCK_NAME)
            _cleanup_stale_cli_homes(acct_home, exclude=cli_home)
        finally:
            _release_canonical_token_lock(sweep_lock_fp)
        _sync_oauth_client_config(acct_home, cli_home, src_env.get("HOME", "").strip())

        scratch_token = cli_home / ".config" / "colab-cli" / "token.json"
        pre_scratch_bytes: bytes | None = None
        if canonical_token.is_file():
            pre_scratch_bytes = canonical_token.read_bytes()
            _atomic_write_0600(scratch_token, pre_scratch_bytes)

        env = _build_cli_exec_env(ka_path, src_env, xdg_env, canonical_token, eff_proxy=eff_proxy)
        ctx = ColabCliSyncContext(
            canonical_token=canonical_token,
            scratch_token=scratch_token,
            cli_home=cli_home,
            pre_scratch_bytes=pre_scratch_bytes,
            lock_fp=lock_fp,
            dir_lock_fp=dir_lock_fp,
        )
        return env, ctx
    except BaseException:
        if cli_home is not None:
            shutil.rmtree(cli_home, ignore_errors=True)
        _release_canonical_token_lock(dir_lock_fp)
        _release_canonical_token_lock(lock_fp)
        raise


def _sync_scratch_token_if_updated(ctx: ColabCliSyncContext) -> None:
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


def finalize_colab_cli_sync(ctx: ColabCliSyncContext) -> None:
    """Sync 0.7.x scratch token updates, delete per-invocation scratch dir, and release locks."""
    try:
        _sync_scratch_token_if_updated(ctx)
    finally:
        try:
            shutil.rmtree(ctx.cli_home, ignore_errors=True)
        finally:
            _release_canonical_token_lock(ctx.dir_lock_fp)
            _release_canonical_token_lock(ctx.lock_fp)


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
    proxy: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run `colab` inside locked per-invocation scratch HOME while persisting canonical token.json."""
    env, ctx = prepare_colab_cli_env(
        ka_dir,
        acct,
        token_file=token_file,
        base_env=base_env,
        uid=uid,
        proxy=proxy,
    )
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
        "Usage: colab_keyring.py exec [--token-file <path>] [--uid <uid>] [--proxy <url>] "
        "<ka_dir> <account_id> <colab_bin> [colab_args...]"
    )


def _parse_exec_options(raw_args: list[str]) -> tuple[int, str, int | None, str | None]:
    idx = 1
    tok_override = ""
    uid_override: int | None = None
    proxy_override: str | None = None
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
        elif cur == "--proxy":
            if idx + 1 >= len(raw_args):
                raise ValueError("missing URL for --proxy")
            proxy_override = raw_args[idx + 1]
            idx += 2
        elif cur.startswith("--proxy="):
            proxy_override = cur.split("=", 1)[1]
            idx += 1
        elif cur == "--":
            idx += 1
            break
        else:
            break
    return idx, tok_override, uid_override, proxy_override


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if not raw_args or raw_args[0] in ("-h", "--help"):
        print(_usage_text())
        return 0
    if raw_args[0] != "exec":
        print(_usage_text(), file=sys.stderr)
        return 2

    try:
        idx, tok_override, uid_override, proxy_override = _parse_exec_options(raw_args)
    except ValueError as exc:
        print(f"ERROR: {_redact_err(exc)}", file=sys.stderr)
        return 2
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
            proxy=proxy_override,
        )
        return proc.returncode
    except ValueError as exc:
        print(f"ERROR: {_redact_err(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
