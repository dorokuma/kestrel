# Changelog

All notable changes to Kestrel are documented in this file.

## [Unreleased]

## [0.1.1] - 2026-12-10

### Added
- Native rootless `systemd --user` service installation (`./install.sh --systemd-user`, plus automatic user-mode fallback when non-root users run `./install.sh --systemd`) and `KESTREL_SYSTEMD_SCOPE` (`auto` | `user` | `system`) dual-scope orchestration across `scripts/tg_bot.py` and `scripts/snipe.sh`.
- Non-root system service rendering (`--service-user` / `SUDO_USER`) with automatic Polkit unit-management rule generation (`49-kestrel.rules`) and `KillMode=process` on `kestrel-bot.service`.

### Changed
- Removed hardcoded `User=root` from `deploy/systemd/*.service` templates and expanded `scripts/tg_bot.py` systemd error fallback detection (`Access denied`, `Permission denied`, `Operation not permitted`, `Authentication is required`) so restricted Polkit-less hosts fall back cleanly to local background sniper management.

### Fixed
- Normalized Colab `create_session` `sessionId` values to AIP-122 (`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`) across `bin/mcp_lib.sh`, `scripts/tg_bot.py` (`/hw`), and `examples/post_boot_hook.py`, and normalized `slot_prefix` / `slot` identifiers on load (`s-` prefix for leading-digit names, hyphen normalization for uppercase, underscores, and dots) while preserving active in-flight legacy slots without orphaning live runtimes.
- Preserved and classified `mcp_ensure_session` `stderr` errors (`auth` vs `transient` vs deterministic failure) in `keepalive.sh`, added consecutive heartbeat failure alerting (`state/<slot>/exec-alert`, `KESTREL_EXEC_ALERT_THRESHOLD=3`) with automatic recovery notifications, and surfaced `⚠️ 心跳异常` degraded status on the Telegram panel instead of false-green health indicators.

## [0.1.0] - 2026-12-11

### Added
- Multi-slot Google Colab accelerator sniper (`scripts/snipe.sh`) supporting single-account, multi-account race, and multi-card concurrent modes across all 11 official GPU, TPU, and CPU runtime specifications.
- Heartbeat keepalive daemon (`keepalive.sh`) with live compute-unit balance checks and automatic low-balance shutdown protection.
- Telegram Bot console (`scripts/tg_bot.py`) with inline cards, single-slot and full shutdown controls, live hardware telemetry (`/hw`), and merged timeline logs (`/logs`).
- Streamable HTTP Colab MCP client (`bin/colab_mcp.py`), OAuth token refresher (`bin/colab_token.py`), per-account `google-colab-cli` 0.7.x/0.8.x+ file-backed keyring (`bin/colab_keyring.py`), account wrapper (`bin/mcp_acct.sh`), optional post-boot hook template (`examples/post_boot_hook.py`), and `systemd` unit templates (`deploy/systemd/`).
