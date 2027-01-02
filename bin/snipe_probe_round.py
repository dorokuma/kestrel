#!/usr/bin/env python3
"""Single-process snipe-round helper for scripts/snipe.sh (opt-4: connection reuse).

One Python process replaces the per-round cold-start pair
(`mcp_acct.sh <acct> list_runtimes` + `colab_keyring.py exec ... usage`):
a single `ColabMCP` instance (one `requests.Session`, one TLS handshake to the
Colab MCP endpoint) serves the round's `list_runtimes`, and `colab usage` runs
in-process through `colab_keyring.run_colab_cli` (no second interpreter boot,
no re-resolved scratch HOME). Credential resolution, the account-level shared
429 backoff file, stdout payloads and exit codes mirror `bin/mcp_acct.sh` +
`bin/colab_mcp.py` exactly, so snipe.sh's parsing, timeout protection, quota
backoff and log formats stay byte-compatible.

Usage:
    snipe_probe_round.py [--ka DIR] --acct ACCT [--token-file PATH]
                         [--colab-bin PATH] probe [--with-usage]
    snipe_probe_round.py [--ka DIR] --acct ACCT [--token-file PATH]
                         call <tool> [json_args]

Modes:
    probe   list_runtimes via MCP; with --with-usage also runs `colab usage`
            in the same process. stdout framing (snipe.sh splits on the marker):
                <list_runtimes JSON, json.dumps(indent=2), verbatim>
                ===SNIPE-PROBE-USAGE===
                <colab usage stdout, verbatim; empty on failure>
            Exit codes: 0 = list ok (usage result framed regardless),
            1 = ToolError/ColabTokenError ("ERROR: ..." on stderr, sanitized),
            2 = unknown account / bad arguments.

    call    one MCP RPC (e.g. create_runtime). stdout =
            json.dumps(result, indent=2, ensure_ascii=False), exactly like
            `colab_mcp.py call`; stderr "ERROR: ..." + exit 1 on
            ToolError/ColabTokenError; exit 2 on usage errors.

    --ka defaults to $KESTREL_HOME / $KA_DIR or the repo root (the parent of
    bin/). --token-file overrides the profiles.json token_file for both the
    MCP bearer token and the `colab usage` CLI. Tokens are never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

import requests

_BIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)
import kestrel_common  # noqa: E402

USAGE_MARKER = "===SNIPE-PROBE-USAGE==="
_ACCT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")


def _default_ka() -> str:
    raw = (os.environ.get("KESTREL_HOME") or os.environ.get("KA_DIR") or "").strip()
    if raw:
        return os.path.abspath(os.path.expanduser(raw))
    return os.path.dirname(_BIN_DIR)


def _resolve_account_bundle(
    ka_dir: str,
    acct: str,
    profiles_path: str,
    token_override: str,
) -> tuple[str, str, str]:
    """Resolve (token_file, quota_project, proxy) fail-closed like bin/mcp_acct.sh.

    Returns ("", "", "") for an unknown account so the caller can emit
    mcp_acct.sh's `unknown account: <acct>` + exit 2, while raising ValueError
    when profiles.json is corrupted or the account's `proxy` is invalid.
    """
    if ".." in acct or not _ACCT_RE.match(acct):
        return "", "", ""
    raw_entry: object = None
    if profiles_path and os.path.isfile(profiles_path):
        accts = kestrel_common._load_accounts_map_strict(profiles_path)
        cand = accts.get(acct)
        if cand is not None and not isinstance(cand, dict):
            raise ValueError(f"invalid account entry for {acct!r} in {profiles_path}")
        raw_entry = cand
    if not isinstance(raw_entry, dict) or not raw_entry:
        return "", "", ""
    acct_proxy = kestrel_common.validate_account_proxy(raw_entry.get("proxy"))
    raw_tf = os.path.expanduser(str(raw_entry.get("token_file") or "").strip())
    if token_override.strip():
        token_file = os.path.abspath(os.path.expanduser(token_override.strip()))
    elif not raw_tf:
        token_file = os.path.abspath(os.path.join(ka_dir, "accounts", acct, ".config", "colab-cli", "token.json"))
    elif not os.path.isabs(raw_tf):
        token_file = os.path.abspath(os.path.join(ka_dir, raw_tf))
    else:
        token_file = os.path.abspath(raw_tf)
    quota_project = str(raw_entry.get("quota_project") or "").strip()
    if not token_file or not quota_project or "\n" in token_file or "\n" in quota_project:
        return "", "", ""
    return token_file, quota_project, acct_proxy


def _resolve_credentials(ka_dir: str, acct: str, profiles_path: str, token_override: str) -> tuple[str, str]:
    token_file, quota_project, _proxy = _resolve_account_bundle(ka_dir, acct, profiles_path, token_override)
    return token_file, quota_project


def _resolve_backoff_file(ka_dir: str, acct: str) -> str | None:
    """Account-level shared 429 backoff file, honoring mcp_acct.sh's export rule."""
    explicit = os.environ.get("KESTREL_QUOTA_BACKOFF_FILE", "").strip()
    if explicit:
        return explicit
    qbf_dir = os.path.join(ka_dir, "state", "quota-backoff")
    try:
        os.makedirs(qbf_dir, exist_ok=True)
        if os.access(qbf_dir, os.W_OK):
            try:
                os.chmod(qbf_dir, 0o700)
            except OSError:
                pass
            return os.path.join(qbf_dir, f"{acct}.json")
    except OSError:
        pass
    return None


def _default_colab_bin(ka_dir: str) -> str:
    for cand in (os.path.join(ka_dir, ".venv", "bin", "colab"), os.path.join(ka_dir, "venv", "bin", "colab")):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return "colab"


def _open_mcp_and_proxy(ka_dir: str, acct: str, token_override: str):
    from colab_mcp import ColabMCP

    env_pf = os.environ.get("KA_PROFILES_FILE", "").strip()
    profiles_path = os.path.expanduser(env_pf) if env_pf else os.path.join(ka_dir, "profiles.json")
    token_file, quota_project, acct_proxy = _resolve_account_bundle(ka_dir, acct, profiles_path, token_override)
    if not token_file or not quota_project:
        print(f"unknown account: {acct}", file=sys.stderr)
        raise SystemExit(2)
    mcp = ColabMCP(
        token_file=token_file,
        quota_project=quota_project,
        backoff_file=_resolve_backoff_file(ka_dir, acct),
        proxy=acct_proxy,
    )
    return mcp, acct_proxy


def _open_mcp(ka_dir: str, acct: str, token_override: str):
    mcp, _proxy = _open_mcp_and_proxy(ka_dir, acct, token_override)
    return mcp


def _run_usage_in_process(
    ka_dir: str,
    acct: str,
    token_file: str,
    colab_bin: str,
    proxy: str = "",
) -> str:
    """`colab usage` stdout through colab_keyring's locked scratch-HOME runner.

    Failures yield "" (snipe.sh then skips the CU guard), mirroring the old
    `colab_keyring.py exec ... usage 2>/dev/null || true` behaviour.
    """
    try:
        import colab_keyring

        proc = colab_keyring.run_colab_cli(
            ka_dir=ka_dir,
            acct=acct,
            colab_bin=colab_bin,
            args=["usage"],
            token_file=token_file,
            capture_output=True,
            timeout=25,
            proxy=proxy,
        )
        return proc.stdout or ""
    except Exception:
        return ""


def _emit_list_error(exc: object) -> int:
    from colab_mcp import sanitize_error_text

    print(f"ERROR: {sanitize_error_text(exc)}", file=sys.stderr)
    return 1


def cmd_probe(args: argparse.Namespace) -> int:
    import threading

    from colab_mcp import ToolError
    from colab_token import ColabTokenError

    usage_box: dict[str, str] = {"text": ""}
    usage_thread = None
    try:
        mcp, acct_proxy = _open_mcp_and_proxy(args.ka, args.acct, args.token_file)
    except (ColabTokenError, ToolError, ValueError, requests.exceptions.RequestException) as exc:
        return _emit_list_error(exc)
    try:
        # The `colab usage` CLI subprocess is independent of the MCP session:
        # run it in a worker thread while list_runtimes travels over the
        # single requests.Session, so one round costs max(list, usage) instead
        # of their sum. Output stays framed list-JSON -> marker -> usage.
        if args.with_usage:
            colab_bin = args.colab_bin or _default_colab_bin(args.ka)
            token_file = args.token_file.strip() or str(getattr(mcp, "token_file", "") or "")

            def _usage_worker() -> None:
                usage_box["text"] = _run_usage_in_process(
                    args.ka,
                    args.acct,
                    token_file,
                    colab_bin,
                    proxy=acct_proxy,
                )

            usage_thread = threading.Thread(target=_usage_worker, name="snipe-usage", daemon=True)
            usage_thread.start()
        try:
            result = mcp.call("list_runtimes", {})
        except (ColabTokenError, ToolError, ValueError, requests.exceptions.RequestException) as exc:
            return _emit_list_error(exc)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.stdout.flush()
        if args.with_usage:
            if usage_thread is not None:
                usage_thread.join(timeout=30)
            print(USAGE_MARKER)
            sys.stdout.flush()
            sys.stdout.write(usage_box.get("text", ""))
            sys.stdout.flush()
        return 0
    finally:
        # Reap the usage worker on every exit path (including the early
        # _emit_list_error return above) so colab_keyring.run_colab_cli can
        # finish its .cli-home-* scratch cleanup before the process ends.
        if usage_thread is not None:
            usage_thread.join(timeout=30)
        mcp.close()


def cmd_call(args: argparse.Namespace) -> int:
    from colab_mcp import ToolError
    from colab_token import ColabTokenError

    if not args.tool:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    call_args: dict = {}
    if args.json_args:
        try:
            loaded = json.loads(args.json_args)
        except ValueError as exc:
            print(f"ERROR: invalid json arguments: {exc}", file=sys.stderr)
            return 1
        if not isinstance(loaded, dict):
            print("ERROR: json arguments must be an object", file=sys.stderr)
            return 1
        call_args = loaded
    try:
        mcp, _acct_proxy = _open_mcp_and_proxy(args.ka, args.acct, args.token_file)
    except (ColabTokenError, ToolError, ValueError, requests.exceptions.RequestException) as exc:
        return _emit_list_error(exc)
    try:
        try:
            result = mcp.call(args.tool, call_args)
        except (ColabTokenError, ToolError, ValueError, requests.exceptions.RequestException) as exc:
            return _emit_list_error(exc)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    finally:
        mcp.close()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="snipe_probe_round.py", add_help=True)
    ap.add_argument("--ka", default="", help="Kestrel home (default $KESTREL_HOME/$KA_DIR or repo root)")
    ap.add_argument("--acct", default="", help="Account id from profiles.json['accounts']")
    ap.add_argument("--token-file", default="", help="Override token.json path (MCP bearer + colab CLI)")
    ap.add_argument("--colab-bin", default="", help="colab CLI binary for the in-process `usage` check")
    sub = ap.add_subparsers(dest="mode", required=True)
    probe_p = sub.add_parser("probe", help="one round: list_runtimes (+ usage in the same process)")
    probe_p.add_argument("--with-usage", action="store_true", help="also run `colab usage` in-process")
    call_p = sub.add_parser("call", help="one MCP RPC, colab_mcp.py-compatible output")
    call_p.add_argument("tool", nargs="?", default="")
    call_p.add_argument("json_args", nargs="?", default="")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    args.ka = args.ka.strip() or _default_ka()
    if not args.acct.strip():
        print("unknown account: (empty)", file=sys.stderr)
        return 2
    args.acct = args.acct.strip()
    if args.mode == "probe":
        return cmd_probe(args)
    return cmd_call(args)


if __name__ == "__main__":
    raise SystemExit(main())