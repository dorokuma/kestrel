# Changelog

All notable changes to Kestrel are documented in this file.

## [Unreleased]

## [0.4.3] - 2026-12-26

### Changed
- Productized user-facing Telegram bot copy and documentation (`scripts/tg_bot.py`, `keepalive.sh`, `scripts/snipe.sh`, `scripts/hot_swap.py`, `README.md`, `README.zh-CN.md`), hiding raw internal port numbers and slot identifiers from user messages.

### Fixed
- `install.sh`: added `bin/snipe_probe_round.py`, `examples/image_server_hook.py`, `examples/remote/krea2_server.py`, `scripts/bootstrap_qwen4_g4_basalt_dual.py`, and `scripts/prepull/krea2-nsfw-l4.sh` to `UPGRADE_MANAGED_FILES` and ensured executable permissions (`0755`) are applied across all managed scripts during upgrades.
- `scripts/hot_swap.py`: included `image_server_hook.py` in bidirectional cross-hook transition cleanup (including extra local ports) and added `/content/krea2` plus `uvicorn`/`krea2/server.py` cleanup to remote rollback.
- `scripts/tg_bot.py` & `scripts/snipe.sh`: persisted, claimed, protected, and cleaned up `extra_local_ports` consistently across cold-start sniping, port allocation, slot shutdown, and fallback cleanup.
- `examples/llama_server_hook.py` & `scripts/snipe.sh`: hardened startup health probes to reject `loaded: false`, cover all extra ports, and fail fast (exit code `42`) on `503` `load_error` responses.
- `examples/image_server_hook.py` & `examples/remote/krea2_server.py`: enabled `deferred_health` (default `True`) and fail-fast on `503` `load_error`, released `_params` in `_run_job`'s `finally` block, and bounded in-memory `_jobs` history to 200 entries (`MAX_JOB_HISTORY`).
- Expanded `tests/test_kestrel.py` with `Stage3AuditHardeningRegressionTest` covering upgrade manifests, cross-hook cleanup, multi-port persistence/release, health probe fail-fast, and Krea2 job pruning.

## [0.4.2] - 2026-12-23

### Added
- Two-stage idle runtime warning and automatic protective shutdown (`bin/kestrel_common.py`, `keepalive.sh`, `scripts/tg_bot.py`, `scripts/snipe.sh`, `scripts/hot_swap.py`): piggybacks a lock-guarded in-kernel activity sampler (`KESTREL_IDLE_SAMPLER`, polling NVML/GPU compute utilization, real inference `POST` log lines while ignoring `/health`, `/v1/models`, and `/running` probes, plus sustained non-GPU compute) onto existing keepalive heartbeats with zero extra Colab MCP calls and clock-skew-safe remote elapsed mapping; sends an interactive Telegram warning card with `⏳ 续期 1 小时` (`idle_ext:<slot>` / `idle_ext_h:<sha1_12>`) and `🛑 立即关机` (`idle_off:<slot>` / `idle_off_h:<sha1_12>`) buttons after `KESTREL_IDLE_WARN_SEC` (default `3600`s, `0` to disable), tightens polling on warned slots during the `KESTREL_IDLE_SHUTDOWN_GRACE_SEC` (default `300`s) countdown with quota-backoff-aware retry deferral, cancels automatically on resumed traffic or manual 1-hour snooze, preserves idle timers across background tunnel self-heals, and safely stops identity-verified runtimes on expiry while exempting `Free` tier accounts and `0.00/hr` free-quota assignments and pausing during active deployments, hot-swaps, and model loading windows.

## [0.4.1] - 2026-12-23

### Fixed
- `scripts/tg_bot.py`: the Telegram "confirm shutdown and release GPU" card no longer renders the default profile's model, GPU and tier. `build_down_confirm_text(profile, slot_states)` and `build_down_confirm_markup(slot_states)` now take the real active slot states (defaulting to `discover_slot_states(profile)` so existing callers keep working): with active slots the card shows an active-slot count header plus one line per slot (slot, tier, spec, model badge or profile short name or a dash placeholder, port or keepalive-only, state) followed by the unchanged CU and in-flight connection warnings, and the `down_ask` / `down_all_ask` callbacks pass `discover_slot_states(profile)` through.
- With zero active slots the confirm card shows an idle notice stating that no slot is open and no GPU needs to be released, mentions the all-account fallback sweep below, and renders no model name, GPU type or account; the confirm button switches to the fallback-sweep wording (same `down_confirm` callback, cancel button unchanged), and `down_confirm` answers with the fallback-sweep toast instead of the release toast.
- Expanded `tests/test_kestrel.py` with `DownConfirmDynamicSlotTest` (2 tests): two active slots on different accounts/models render their own slot names, model badges and ports without the default profile's model name, and the zero-slot card carries the idle notice plus the fallback-sweep button with no model/GPU/account text.

## [0.4.0] - 2026-12-23

### Added
- Added `examples/image_server_hook.py`: a Colab MCP deploy hook for image-generation workloads that runs `prepull` / `cutover` / `rollback` phases, prepares the Krea 2 Turbo FP8 cache (venv/deps, `pipeline.py`, LoRA/SNOFS handling, base-model FP8 quantization with the SNOFS LoKr merged into the transformer via `scripts/prepull/krea2-nsfw-l4.sh`), and serves an image MCP endpoint on the slot's local port.
- Added `examples/remote/krea2_server.py`: a FastAPI server exposing the Krea 2 Turbo FP8 pipeline behind an MCP `/mcp` endpoint for remote image generation.
- Added `scripts/prepull/krea2-nsfw-l4.sh`: idempotent prepull script that builds the Krea 2 Turbo FP8 + SNOFS v1.6 merged-quantization cache under `/content/krea2-cache` (skips work whose marker files already exist).

### Fixed
- `scripts/hot_swap.py` now retries `prepull` and `cutover` hook phases when the Colab control plane returns transient errors (matched against the hook stderr tail for markers such as `unavailable`, `deadline_exceeded`, `too many requests`, `429`, `502`, `503`, `connection reset`, `timed out`): up to 5 retries by default (`KESTREL_PREPULL_RETRIES`), with a 15/30/60/90/120 second backoff ladder scaled by `KESTREL_PREPULL_RETRY_BASE_SEC` (default `15`) and capped by `KESTREL_PREPULL_RETRY_MAX_SEC` (default `120`), plus ±20% jitter. Non-transient failures are not retried, and the previous model keeps serving until the first retry is exhausted; Telegram is notified only on the first retry, and automatic rollback still triggers only after the final failure.
- Expanded `tests/test_kestrel.py` with 5 tests covering prepull retry-then-success, non-transient no-retry, retry exhaustion, cutover retry-then-success without rollback, and non-transient cutover failure rolling back without retry.

## [0.3.4] - 2026-12-22

### Fixed
- Prevented `E2BIG` (`Argument list too long`, exit code `126`) in `scripts/snipe.sh` when `KESTREL_COMPATIBLE_PROFILES_JSON` exceeds Linux's 128 KiB single-env-var limit: payloads larger than 100,000 bytes now spill to the `0600` temp file passed via `KESTREL_COMPATIBLE_PROFILES_FILE` (matching `scripts/hot_swap.py`) with `KESTREL_COMPATIBLE_PROFILES_JSON` cleared, and the spill file is removed right after the deploy hook returns and on exit traps.
- Added `resolve_prepull_cmd` in `examples/_hook_common.py` (used by `examples/llama_server_hook.py` and `examples/llama_swap_hook.py`) so profiles can keep large bootstrap scripts in external files via `prepull_cmd_file` (validated inside `realpath(KESTREL_HOME)` / repo root) instead of inlining tens of kilobytes of base64 into `profiles.json` and task snapshots.
- Added `PrepullFileAndSnipeSpillTest` in `tests/test_kestrel.py`.

## [0.3.3] - 2026-12-22

### Fixed
- Fixed one-click launch silently degrading a deployable profile to keepalive-only on the wrong accelerator in `scripts/tg_bot.py`: switching the active model (`set_active_profile`, used by the `use:` console callback and `/model`) left the independent default spec (`state/tg_bot_spec`) untouched, so a G4-only profile selected for an Ultra account still inherited a stale `l4` spec, `bind_profile_account` bound it to L4, and `launch_slot_task` fell back to `keepalive_only` without any warning. Profile switches now run `_sync_spec_for_profile`, which moves an incompatible default spec to the profile's own `gpu` (or the first compatible, account-eligible spec), surfaces the change as an alert/panel note, and logs `ACTION=switch_spec reason=profile_switch`; when the account cannot use any compatible spec the switch warns instead of guessing.
- Added a launch-time guard `check_profile_spec_mismatch`: `start_sniper_for_profile`, the `🚀 一键开机` keyboard button, `/up`, and the panel `up` callback now refuse to start a deployable profile on a spec outside its `compatible_specs`, replying with the reason plus `spec:<id>` switch buttons and `/spec <id>` hints instead of acquiring a runtime that would only be kept alive. Keepalive-only profiles (no `deploy_script`) and profiles without `compatible_specs` are unaffected.
- Expanded `tests/test_kestrel.py` with `ProfileSpecSyncTest` (resync on switch, compatible spec preserved, launch blocked on mismatch without starting a task, no-eligible-spec warning).

## [0.3.2] - 2026-12-21

### Changed
- Routed `bin/tg_notify.sh` alerts through the unified `postbox` CLI when available (`KESTREL_USE_POSTBOX` defaults to `auto`, `${POSTBOX_BIN}` override): credentials pass only via `POSTBOX_TG_TOKEN` / `POSTBOX_TG_CHAT_ID` environment variables, the redacted body streams over stdin without the 3900-character truncation, and optional `TG_PROXY` / `POSTBOX_PROXY`, `TG_TOPIC`, and `POSTBOX_PROFILE` values are read safely from `.env` or the environment and forwarded as `--proxy` / `--topic` / `--profile`; `KESTREL_USE_POSTBOX=0` or a missing `postbox` binary falls back to the legacy 3900-character `curl -K -` path unchanged.
- Expanded `tests/test_kestrel.py` with `test_tg_notify_routes_via_postbox_when_available` (postbox routing, environment-only token, proxy/topic/profile forwarding, untruncated redacted long body, and curl fallback) and pinned the existing `tg_notify.sh` redaction test to the curl fallback path.

## [0.3.1] - 2026-12-20

### Changed
- Auto-resolve latest Basalt GitHub Release in `scripts/bootstrap_qwen4_g4_basalt_dual.py`: updated built-in fallback `V090_ARCHIVE` / `GITHUB_RELEASE_URL` from `v0.9.0` to verified `v0.10.0` (supporting `KESTREL_BASALT_RELEASE_URL` with backward-compatible `KESTREL_BASALT_V090_URL`), added `resolve_latest_basalt_release()` (resolving `/releases/latest` 302 tag + `release.json` `linux-x64` asset with strict filename/size/sha256 validation and fallback to built-in `v0.10.0` on transient failures), and enabled atomic in-place upgrades in `ensure_v090_runtime()` only when an existing non-symlink runtime carries a valid previous SHA-256 stamp (still refusing unstamped or symlinked directories).

## [0.3.0] - 2026-12-20

### Added
- Single-process snipe probe round helper (`bin/snipe_probe_round.py`): when `MCP_ACCT_BIN` is not overridden, `scripts/snipe.sh` runs `list_runtimes` and the CU usage probe over one `ColabMCP` `requests.Session` in a single Python process per round instead of spawning a cold `mcp_acct.sh` / `colab_keyring.py` process pair on every poll.
- Multi-engine hook support in `examples/llama_server_hook.py`, `scripts/hot_swap.py`, `scripts/snipe.sh`, and `profiles.example.json`: `vllm`, `sglang`, and `basalt` processes are recognized alongside llama/flyx engines for liveness, legacy retirement, and rollback targeting; `deferred_health` profiles return from the hook once the engine process survives startup while the host keeps polling `/health` (including extra tunnel ports); prepull forwards `HF_TOKEN` from the host environment, `.env`, or HF token files without serializing it into profiles; oversized compatible-profile JSON is passed via a slot-local `0600` file.
- Dual-model Basalt bootstrap and supervision (`scripts/bootstrap_qwen4_g4_basalt_dual.py`, `profiles.example.json`, `examples/llama_server_hook.py`, `scripts/hot_swap.py`, `keepalive.sh`): regenerated dual-engine supervisor wrapper, bounded per-side restart/health gating, disk guard, and multi-port tunnel watchdog in `keepalive.sh` that probes primary plus `extra_local_ports`, treats HTTP `503`, `200 {"loaded": false}`, and an unbound secondary port during primary loading as loading inside a bounded `KESTREL_TUNNEL_LOADING_GRACE_SEC` window, and strikes once the grace expires.
- `uv venv` priority bootstrap: `ensure_hf` in `scripts/bootstrap_qwen4_g4_basalt_dual.py` prefers `uv venv --clear` and `uv pip install --python` when `uv` is available (discarding partial or symlinked venvs) and falls back to `python -m venv` and `pip`.

### Changed
- Extended `SAFE_ID_RE` and related slot/profile ID validation from 32 to 64 characters across `examples/llama_server_hook.py`, `examples/llama_swap_hook.py`, `examples/post_boot_hook.py`, `scripts/hot_swap.py`, and `scripts/snipe.sh`.
- Hardened `scripts/release-check.sh`: added `bin/snipe_probe_round.py` to required/executable files and replaced the credential scan with a Python source-tree walker that skips runtime/credential/cache trees and symlinks, reports locations only, and also detects Bearer tokens.
- Expanded `tests/test_kestrel.py` regression coverage for the snipe helper, hook engines, dual-model Basalt supervision/watchdog/disk guard, and `uv venv` bootstrap.

### Fixed
- Process-tree cleanup hardening: `keepalive.sh` signal trap (`TERM`/`INT`/`HUP`) now recursively collects `$cpid` descendants, sends `SIGTERM`, waits a bounded 3s grace, escalates survivors to `SIGKILL`, and reaps the child before exiting 0 (ignoring further signals while cleaning) instead of sending a single `SIGTERM` and exiting immediately with orphaned grandchildren; `tests/test_kestrel.py` registers LIFO `addCleanup` process-tree and process-group reclamation (`_terminate_test_procs`: `SIGTERM` bounded wait, `SIGKILL` escalation, reap, `/proc` marker fallback) for `setsid` and daemon fixtures (`orphan_p`, `wrapper_pid`, `engine_pid`, `KESTREL_TUNNEL_SUPERVISOR`, `fake_tunnel.py`, `fake_engine.py`, `g_pid`, dual-wrapper and keepalive tests) so mid-test assertion failures no longer leak processes.

## [0.2.9] - 2026-12-17

### Changed
- Extended remote `/proc/<pid>/cmdline` retirement and rollback-target filters across `examples/llama_server_hook.py`, `examples/llama_swap_hook.py`, and `scripts/hot_swap.py` to recognize `flyx` / `flyx-server` serving processes (including `run_flyx.sh` / `run_flyx_server.sh` wrapper scripts and interpreter-invoked scripts matched via target `argv[0..3]`), so stale Flyx processes are retired during legacy cleanup, tunnel heals, and swap cutover/rollback.

### Fixed
- Unified host-side health probing across `scripts/snipe.sh`, `keepalive.sh`, `scripts/tg_bot.py`, and `scripts/hot_swap.py` to honor profile-defined `llama_server.health_path` / `check_endpoint` (preferring a non-empty `health_path`, falling back to `/health`), accept any HTTP `200` JSON response without requiring an `"ok"` body marker, harden the `keepalive.sh` tunnel watchdog probe against malformed profile/task JSON, and restrict `scripts/tg_bot.py` `check_account_busy` port probing to active slots with per-slot resolved probe paths.

## [0.2.8] - 2026-12-16

### Changed
- Simplified the Telegram main console (`scripts/tg_bot.py`, `scripts/snipe.sh`, `scripts/hot_swap.py`) to focus on live model names, tier/accelerator summary, and remaining CU hours while moving secondary controls and diagnostics into dedicated `⚙️ 偏好 / 开机配置` (`prefs`) and `📊 硬件与日志` (`hwlogs`) views, and tightened remote `/proc/<pid>/cmdline` retirement filters across `examples/llama_server_hook.py`, `examples/llama_swap_hook.py`, and `scripts/hot_swap.py` to match target `argv[0..3]` binaries and scripts rather than arbitrary prompt arguments.

### Fixed
- Eliminated a post-shutdown ghost-online panel regression in `scripts/tg_bot.py` (`_resolve_snapshot_primary_port`, `render_panel_text`, `build_panel_card`, `build_panel_markup`) where `collect_snapshot` probed `:18090/health` on stopped slots and a dying Colab container's `KESTREL_TUNNEL_SUPERVISOR` briefly reconnected `ssh -R 127.0.0.1:18090` during container teardown: stopped slots without active liveness flags or legacy sniper units now skip health probing (`port = 0`), panel title/body/keyboard transitions derive strictly from discovered slot states, sniper activity, and live Colab account runtimes, and unmanaged live Colab runtimes surface an explicit billing warning (`🟠 发现未纳管实例`) with `🛑 关机停费` (`down_menu`) access without exposing internal runtime or account IDs.

## [0.2.7] - 2026-12-13

### Changed
- Decoupled Telegram read/write locking in `scripts/tg_bot.py`: slow read-only collections (`/hw`, `/status`, ...) run through a lightweight thread-safe TTL cache (default `5s`, `KESTREL_READ_CACHE_TTL_SEC`, cleared on every completed write) with monotonic generation counters that discard stale in-flight reads, plus a bounded concurrency semaphore for fire-and-forget read-only workers, so status queries never block or serialize behind write operations.
- Added `install.sh --upgrade` lossless incremental upgrade mode: SHA-256-verified source tarball, read-only pre-flight (symlink/escape refusals), exclusive `mktemp` `0600` pre-upgrade backup with automatic rollback on failure, managed-file-only replacement that preserves user scripts, `.env`, and `profiles.json`; `keepalive.sh` gained heartbeat timing duration and shared-account 429 backoff suffix logging (`; backoff=<N>s`).
- Converged duplicated logic into shared stdlib-only modules: `bin/kestrel_common.py` (slot-name normalization, credential-shaped redaction, safe atomic writes, deploy_script whitelist resolution; usable as a shell CLI) and `examples/_hook_common.py` (single-source embedded tunnel supervisor and prepull worker bodies for both llama hooks), shrinking `llama_server_hook.py` / `llama_swap_hook.py` and `snipe.sh` / `hot_swap.py` / `tg_bot.py` duplication while preserving behavior byte-for-byte.

## [0.2.6] - 2026-12-13

### Fixed
- Extended credential redaction (M1): new `sanitize_error_text` in `bin/colab_mcp.py` masks HuggingFace `hf_*` tokens, Google refresh tokens (`1//...`), JWTs, Telegram bot tokens, bearer values, URL userinfo, and secret key/value pairs in every HTTP/RPC/tool error path before stderr or logs; `keepalive.sh` gained a shared `sanitize_log_stream` filter applied to stop-command output, `mcp_stop_this_vm`/`delete_runtime` logs, and gone-check messages; `scripts/snipe.sh` and `scripts/tg_bot.py` extended masking to `hf_*`, `1//...`, `eyJ...` JWT, and `bot<N>:...` shapes.
- Constrained `deploy_script` resolution (M2): `scripts/snipe.sh` config resolution and `scripts/tg_bot.py` (`_resolve_profile_deploy_script` / `profile_supports_spec_deploy`) reject scripts resolving outside `realpath(KA_DIR)`/repo root via `../` traversal or symlinks, and non-regular files.
- Numeric validation for `CU_MIN` and fail-closed comparisons (M3): invalid `KESTREL_CU_MIN`/`KA_CU_MIN` in `keepalive.sh` and `scripts/snipe.sh` falls back to safe default `5` with a warning, invalid `KESTREL_DEPLOY_FAIL_COOLDOWN_SEC` falls back to `45`, and all balance/threshold comparisons now pass values via `awk -v` instead of interpolating them into awk programs.
- Account-level shared 429 backoff (M4/S5): `bin/colab_mcp.py` records per-account backoff windows in a `0600` flock-guarded JSON file (`KESTREL_QUOTA_BACKOFF_FILE`, auto-exported by `bin/mcp_acct.sh` under `$KA/state/quota-backoff/<acct>.json`) so concurrent processes honor each other's rate-limit windows; absurd future-dated windows self-heal against clock skew and are cleared only under the shared lock when expired; `scripts/snipe.sh` honors the same file with escalating backoff (min `30s`, cap `180s`) instead of blind hammering at fixed interval; `bin/mcp_lib.sh` returns rate-limited errors immediately instead of amplifying them with outer reattach retries.
- Hot-swap lifecycle hardening (S1/S9): `keepalive.sh` verifies `switch.pid` against `/proc/<pid>/cmdline` before treating a slot as swapping (reused PIDs no longer block self-heal forever), clears stale swap markers under the exclusive `switch.lock`, skips tunnel self-heal while the slot lock is busy, and double-forks the heal dispatch to avoid zombies.
- Telegram authorization fail-closed (S2): `scripts/tg_bot.py` always requires the chat ID to match `TG_CHAT_ID` and enforces an optional `TG_ALLOWED_USER_IDS` sender whitelist, rejecting group/supergroup/channel senders.
- Protective-stop binding safety (S3/S10): `keepalive.sh` performs want/bound/state cleanup under `bound_claim.lock` and aborts cleanup when `bound/<slot>` was replaced concurrently (re-armed), protecting the new binding.
- `mcp_stop_this_vm` (S4): captures `delete_runtime` rc via `PIPESTATUS[0]` regardless of pipefail/`set -e` and pipes stop logs through the sanitizer.
- Interrupted-swap handling (S8): `scripts/hot_swap.py` clears any stale `skip-swap-rollback` marker under the slot lock at swap start and honors it only for the in-flight swap; `scripts/tg_bot.py` `/down` writes the marker with a `10s` grace so the swap observes SIGTERM and skips remote rollback, always removing it after exit.
- Hot-swap observability and shutdown hygiene: background hot-swap stderr is captured into sanitized `logs/hot_swap_<slot>.log` with a user notification on `EXIT_LOCK_BUSY` (rc `73`), and `scripts/snipe.sh` shutdown recursively terminates the full child process tree with bounded wait and KILL escalation.
- Fixed file-descriptor leaks in atomic write helpers (`examples/llama_server_hook.py`, `examples/llama_swap_hook.py`, `scripts/hot_swap.py`): no double-close after `fdopen` takes ownership, and temp files are unlinked on any error path.

### Added
- `LLAMA_SWAP_SHA256` integrity verification for the `llama-swap` binary: `examples/llama_swap_hook.py` (also `profile["llama_swap_sha256"]`) computes SHA-256 of the extracted binary, refuses installation on mismatch, and passes the expected digest through to remote cutover payloads.

### Changed
- Aligned token-persistence documentation (`AGENTS.md`, `README.md`, `README.zh-CN.md`): `colab_token.py` may write rotated OAuth credentials back to the `0600` `token.json` atomically under an exclusive file lock for multi-process session sharing, but never prints credentials to stdout, logs, or notifications.

## [0.2.5] - 2026-12-12

### Added
- Native direct `llama-server` workload hook (`examples/llama_server_hook.py`, `KESTREL_SUPPORTS_DEPLOY_PHASES = 1`) serving directly on remote `127.0.0.1:18080` without an intermediate proxy process: reads `profile["llama_server"]` (with `profile["llama_swap"]` fallback), reuses live `plan_sha256` detached download workers with `45s` remote long-polling (`KESTREL_PREPULL_LONGPOLL_SEC`), short-circuits `min_free_gb` free-disk rejection when `<path>.sha256` cache stamps already verify (while still enforcing `realpath` non-`tmpfs`/`ramfs` mount safety), resumes interrupted transfers via deterministic `<path>.part` HTTP `Range` (`206` strict `Content-Range` check and `HTTP 416` SHA-256 instant promotion) with HuggingFace-domain-scoped `HF_TOKEN` bearer auth and 64 MiB `POSIX_FADV_DONTNEED` page-cache eviction, preserves healthy same-command `llama-server` processes across `--force` tunnel heals (`KESTREL_FORCE_SERVER_RESTART=1` override), runs a signal-safe `PR_SET_PDEATHSIG` process-group reverse SSH tunnel supervisor, retires legacy `llama-swap` and stray `:18081` `llama-server` processes with an `8.0s` CUDA VRAM release grace window (`legacy_swap_dir`), and rolls back cleanly via `active_spec.prev.json`.
- Telegram `/redeploy [slot]` command and `🩹 原机重部署` inline panel recovery action (`rd_menu` / `rd_slot:<slot>`), plus a 2-strike local `127.0.0.1:<local_port>/health` tunnel watchdog in `keepalive.sh` (`HTTP 200` / `HTTP 503` loading-aware, covering both `online` and `deploy_failed` slots) that dispatches background `scripts/hot_swap.py --force` self-healing under `KESTREL_TUNNEL_HEAL_COOLDOWN_SEC` (default `180s`) without releasing bound runtimes.

### Changed
- Changed `examples/llama_swap_hook.py` to emit single-model `config.yaml` files with `includeAliasesInList: false` by default (`# kestrel-pins` header without multi-model `profiles: default`, skipping `PUT /api/profiles/active` when `profiles:` is omitted) so `GET /v1/models` exposes only the active model ID; added opt-in `expose_all_compatible_models: true` and `include_aliases_in_list: true`, plus `legacy_direct_dir` (`/content/kestrel-direct`) cross-hook `llama-server` retirement with `8.0s` VRAM release grace, signal-safe `--force` tunnel supervision, deterministic `.part` HTTP `Range` resume + `HTTP 416` promotion, HuggingFace-domain-allowlisted `HF_TOKEN` auth, `POSIX_FADV_DONTNEED` eviction, cache-first `.sha256` checks, and `45s` long-polling.

### Fixed
- Added explicit per-minute rate-limit HTTP `429` (`Retry-After`) and `RESOURCE_EXHAUSTED` exponential backoff (`30s -> 45s -> 67.5s -> 90s` within a shared `1800s` `quota_deadline` budget) across `bin/colab_mcp.py`, `bin/mcp_lib.sh`, and `keepalive.sh`: preserves `requestId`/`executionId` across `call()` and `call_reattaching()` retries, keeps `state/<slot>/mcp_session` intact during rate-limit bursts while excluding bare `quota exceeded`, `create_runtime` accelerator/capacity stockouts, `GPU_UNAVAILABLE`/`TPU_UNAVAILABLE`, and `FAILED_PRECONDITION:` denials, and treats case-insensitive `service/temporarily unavailable` and empty SSE stream disconnects as transient.
- Hardened `scripts/snipe.sh`, `scripts/hot_swap.py`, and `scripts/tg_bot.py`: serialized initial `snipe.sh` `DEPLOY_PY` execution under `state/<slot>/switch.lock` and rejected `"deploying"` slots in `hot_swap.py`/`tg_bot.py`, cleaned stale host `sshd` relay listeners on same-port `--force` or unhealthy tunnel cutovers, fixed `${_DEPLOY_ENV_JSON[0]:-{}}` JSON corruption via checked temp-file parsing and `json.dumps` `delete_runtime` payloads, cleared stale `last_error` fields on `"online"`/`"starting"`/`"deploying"` transitions, accepted both JSON `{"status":"ok"}` and plain `OK` HTTP `200` `/health` responses, gated post-deploy `LOCAL_PORT > 0` readiness (`KESTREL_SNIPE_HEALTH_WAIT_SEC`) into explicit `deploy_failed` (`local_health_unreachable:<port>`) with `KESTREL_DEPLOY_FAIL_COOLDOWN_SEC` backoff and same-runtime `mcp_session` preservation, protected `"tunnel_down"` and `"deploy_failed"` ports during unused-port sweeps, skipped `"starting"`/`"loading"` entries during `/running` noop checks (`⏳ 加载中`), excluded `swap-*` sessions from `_find_hw_session`, and surfaced bound degraded slots as `🟠 部署失败（保卡中）` / `🟠 隧道失联（实例在线）` instead of false-positive `🟢 运行中`.

## [0.2.4] - 2026-12-12

### Fixed
- Fixed `systemd` unit syntax, specifier/glob/quote/dollar escaping, `umask 0077` atomic `0644` permissions, and path/user validation across `deploy/systemd/*.service` and `install.sh`: removed invalid outer double quotes from `WorkingDirectory=` and `EnvironmentFile=-`, split unit substitutions into single-pass `@KESTREL_HOME_PATH@`, `@KESTREL_HOME_ENVFILE@` (escaping POSIX `glob(3)` metacharacters `\`, `*`, `?`, `[` plus `%%`), `@KESTREL_HOME_ENV@`, `@KESTREL_HOME_EXEC_ARG@`, and `@KESTREL_PYTHON_EXEC_ARG@` placeholders with FHS `/bin/bash` and `/bin/sh -c 'exec "$$1" "$$2"'` entrypoints so `systemd-analyze verify` and runtime `execve`/`EnvironmentFile=` loading succeed even when installation or `.venv` paths contain spaces, quotes, backslashes, brackets/wildcards, `%` specifiers, or `$` tokens, enforced atomic `0644` writes for `.service` and Polkit rules, and rejected non-ASCII/empty `--service-user` values (`LC_ALL=C`), ASCII control characters, trailing whitespace, and trailing backslashes with exit code `2`.

## [0.2.3] - 2026-12-11

### Fixed
- Eliminated a pre-`execve` `/proc/<pid>/cmdline` race and process-group split in `scripts/tg_bot.py` (`_start_local_sniper_fallback` / `_stop_local_sniper_fallback`) where asynchronous `setsid` shell wrappers returned a forked PID before `execve` populated the `--slot` argument vector (`os.posix_spawn` under single-core contention); local sniper fallback launches now spawn `["bash", snipe_sh, "--slot", slot]` directly (`proc.pid == $$ == PGID`) under per-slot lock serialization with post-spawn `execve` `/proc/<pid>/cmdline` visibility confirmation, tracked-process lookup precedence, match-guarded atomic PID-file cleanup across `keepalive.sh` and `scripts/snipe.sh`, and full-PGID liveness polling with `SIGKILL` escalation.

## [0.2.2] - 2026-12-11

### Fixed
- Hardened OAuth credential locking, atomic `0600` token persistence, and Streamable HTTP Colab MCP transport across `bin/colab_token.py`, `bin/colab_mcp.py`, and `bin/colab_keyring.py`: added `<token>.lock` `flock` serialization with 5-minute expiry caching, per-invocation isolated `.cli-home-<uid>-<rand>` XDG scratch directories, automatic `HTTP 401` force-refresh retry, explicit UTF-8 multi-line SSE framing with immediate terminal close, accurate transient vs. permanent `ToolError.reattach` classification, and safe non-executing `.env` parsing plus `curl -K -` credential masking in `bin/tg_notify.sh`.
- Closed multi-slot race conditions and signal-window edge cases in `keepalive.sh`, `scripts/snipe.sh`, and `scripts/tg_bot.py`: moved daemon state/lock files under `$KA/state/`, added `/proc/<pid>/cmdline` + non-zombie PID-recycling verification, masked `SIGTERM`/`SIGINT` across post-`create_runtime` winner/loser election, preserved `create-inflight` snapshots across `/down` unit shutdown with final-sweep expiration and `NOT_FOUND` tolerance, unified deterministic 28-character `slot_prefix` collision disambiguation, made `_TasksFileLock` thread-safe and re-entrant, guaranteed 64-byte `callback_data` digests (`ln_sp_h` / `ln_go_h`), and added HTML-entity/tag-safe Telegram message sanitization and truncation.
- Hardened `scripts/hot_swap.py`, `examples/llama_swap_hook.py`, and `examples/post_boot_hook.py` for long-lived Colab runtimes: replaced raw remote `Popen` launches with zombie-free double-fork daemons and `<pid> <starttime>` PID-reuse guards, added dead prepull worker detection, fast `tunnel.err` exit checks, bounded `llama-swap.tgz` streaming verification, cross-hook cleanup between `llama-swap` and custom hooks, `profile_snapshot` rollback resilience when `profiles.json` is edited or deleted on disk, active-profile precedence on shared `model_id` entries, and temporary MCP session/socket cleanup.

## [0.2.1] - 2026-12-11

### Added
- On-demand cold-start model runner (`bin/kestrel_model_runner.py` materialized by `examples/llama_swap_hook.py` with versioned `model_specs.json` + `.prev` rollback snapshots) enabling direct API `"model": "<model_id>"` requests to lazily pull uncached GGUF weights and run `prepull_cmd` under per-model and per-weight `flock` (with `Content-Length` truncation validation and `SIGTERM` process-group/partial-file cleanup) while serving asymptotic `HTTP 503` `{"progress": ..., "message": ...}` heartbeats on `127.0.0.1:${PORT}/health` to extend `llama-swap` `healthCheckTimeout` without dropping queued requests, using `<path>.sha256` `(size, mtime_ns, sha256)` stamps for `<50ms` warm fast-path `os.execvp` handoff.
- Bidirectional live VRAM state synchronization across `scripts/tg_bot.py` and `scripts/hot_swap.py` via `GET http://127.0.0.1:<local_port>/running`: Telegram panel and `🔄 原机换模` menus render dual-state `[默认:<Default> · 在跑:<Live>]` (`📌 默认路由` / `🟢 当前在跑`) badges when API traffic switches models directly, and `/switch <slot> <Profile A>` (without `--force`) detects live model drift and executes `cutover` back to `Profile A` instead of false-positive no-op short-circuiting.

## [0.2.0] - 2026-12-11

### Added
- In-place zero-teardown workload hot-swap engine (`scripts/hot_swap.py`) with three-phase `prepull` -> `cutover` -> `rollback` orchestration, per-slot non-blocking `switch.lock`, isolated `swap-<slot>` Colab MCP kernel sessions (preventing `keepalive.sh` blockage and reclaiming `jupyter-children` kernel RAM via `delete_session`), dynamic `keepalive_only` (`0` -> `18090..18099`) port upgrades, and automatic rollback that never drops `bound/<slot>`.
- Reference `mostlygeek/llama-swap` (`v280`) multi-model router hook (`examples/llama_swap_hook.py`) generating deterministic injection-safe quoted YAML (`globalTTL: 0`, `disableKeepAlives: true`, `pins.default`) decoupled from dynamic active profile state (zero unnecessary `-watch-config` proxy reloads), guarding against direct or symlinked `tmpfs`/`ramfs` weight downloads (`realpath` + `/proc/mounts`), polling `run_id`-isolated detached downloads under Colab MCP's 300-second ceiling, managing reverse tunnels via `tunnel.pid` + `tunnel.spec`, and switching active profiles via `PUT /api/profiles/active` (`{"name": ...}`) + `GET /upstream/<model>/health` with FIFO request queuing.
- Telegram `/switch` command and `🔄 原机换模` two-step inline menu (`sw_menu` / `sw_slot:<slot>` / `sw_go:<digest12>`, strictly within the 64-byte `callback_data` budget), non-blocking background `hot_swap.py` dispatch, live panel model/hot-swap phase badges, and coordinated `execute_slot_down` abort handling.

### Changed
- Upgraded `examples/post_boot_hook.py` and `scripts/snipe.sh` to support `--profile`, `--phase`, `KESTREL_SUPPORTS_DEPLOY_PHASES`, and exported `KESTREL_PROFILE_JSON` / `KESTREL_COMPATIBLE_PROFILES_JSON` metadata on initial runtime provisioning.

## [0.1.1] - 2026-12-11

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
