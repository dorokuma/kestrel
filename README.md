<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="Kestrel" src="assets/hero-light.svg" width="100%">
  </picture>

  <p><strong>Multi-account, multi-slot Google Colab runtime sniper, MCP kernel keepalive, and Telegram console.</strong></p>

  <p>
    <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-0f766e?style=flat-square&labelColor=18181b"></a>
    <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-2563eb?style=flat-square&labelColor=18181b">
    <img alt="Transport: Colab MCP" src="https://img.shields.io/badge/Transport-Colab_MCP-0284c7?style=flat-square&labelColor=18181b">
    <img alt="Release: v0.4.6" src="https://img.shields.io/badge/Release-v0.4.6-10b981?style=flat-square&labelColor=18181b">
  </p>

  <p>English | <a href="README.zh-CN.md">简体中文</a></p>
</div>

## Overview

Running long training, interactive SSH, or inference jobs on Google Colab hits three recurring operational problems:

1. **Scarce accelerator pools**: High-memory GPUs and TPUs (`L4`, `G4`, `A100`, `H100`, `TPU v6e-1`) often reject interactive allocation requests until capacity opens up.
2. **Kernel idle reclamation**: Keeping an HTTP server or reverse tunnel open inside a Colab VM does not count as notebook activity. Without periodic kernel execution, Colab reclaims the runtime.
3. **Orphan runtimes and balance drain**: Retrying timed-out creation requests or switching across accounts can leave unmonitored runtimes burning Compute Units in the background.

**Kestrel** turns a Linux machine into a self-hosted Colab compute console for `1..N` accounts across Free, Pro, and Ultra tiers. It connects directly to Google Colab's hosted MCP endpoint (`https://colaboratory.googleapis.com/mcp`) for runtime allocation, kernel heartbeats, and hardware telemetry. It pairs isolated `google-colab-cli` OAuth credentials for live Compute Unit checks and manages all slots from one Telegram panel.

## Core Capabilities

- **Adaptive `1..N` Account Scaling**: Works out of the box with a single Free, Pro, or Ultra account, and scales to multiple accounts. Single-account setups hide multi-account race buttons automatically. Two or more accounts unlock first-win racing (where the first winner stops peers and cleans up late in-flight allocations) and parallel multi-card allocation.
- **Streamable HTTP Colab MCP Transport**: `bin/colab_mcp.py` speaks JSON-RPC and SSE streaming. On `DEADLINE_EXCEEDED`, `UNAVAILABLE`, HTTP `429` rate limits, or local timeout responses, it backs off and reattaches with the same `requestId` or `executionId` so runtimes and kernel snippets are never duplicated.
- **Verified Kernel Keepalive, Tunnel Self-Healing, Idle & Balance Guard**: `keepalive.sh` runs a lightweight kernel heartbeat every 240 seconds, confirms real disconnects across repeated checks before marking a slot offline, and heals broken local `/health` reverse tunnels automatically via `scripts/hot_swap.py --force`. When a paid runtime has no real inference or compute activity for `KESTREL_IDLE_WARN_SEC` (default `3600` seconds, `0` to disable), Kestrel sends a Telegram warning with one-tap 1-hour extend and immediate shutdown buttons, then safely releases the bound runtime if no activity arrives within `KESTREL_IDLE_SHUTDOWN_GRACE_SEC` (default `300` seconds). Live balance checks via `colab usage` also stop verified runtimes below `KESTREL_CU_MIN` (default `5` CU); `Free` tier accounts and `0.00/hr` free-quota runtimes are automatically exempted from both guards.
- **Decoupled Hardware & Workload Profiles**: Queries `list_runtime_specs` per account across all 11 official Colab GPU, TPU, and CPU specs without hardcoded rate guesses. Run pure keepalive by default, or attach a post-boot hook (`deploy_script` such as `examples/llama_server_hook.py`, `examples/llama_swap_hook.py`, or `examples/post_boot_hook.py`) with automatic local port pooling (`18090..18099`).
- **Native Direct `llama-server` Hot-Swap & Optional Queuing**: Switch models in place on an already-bound GPU via `/switch`, `/redeploy`, or `scripts/hot_swap.py` without releasing the Colab runtime or dropping `keepalive.sh` heartbeats. Use `examples/llama_server_hook.py` for direct zero-proxy `llama-server` serving on `:18080` with resumable HTTP `Range` weight caching and auto-reconnecting SSH tunnels, or `examples/llama_swap_hook.py` when you want `llama-swap` FIFO request queuing during swaps.
- **Rootless User `systemd`, System Services, or Foreground Mode**: Run without `sudo` under `systemd --user` (`kestrel-keepalive.service`, `kestrel-bot.service`, `kestrel-sniper@.service`), install as non-root system services, or run directly in foreground containers with automatic background process fallback.

## Prerequisites

- **Linux host** with `bash`, `curl`, `flock`, and **Python 3.12+** (required by `google-colab-cli`).
- **Google Cloud quota project** with the Colab API enabled:
  ```bash
  gcloud services enable colaboratory.googleapis.com --project YOUR_PROJECT_ID
  ```
- **Telegram Bot token** from `@BotFather` and your numeric `TG_CHAT_ID` (messages from any other chat ID are ignored).

## Quick Start

### 1. Initialize virtualenv and configuration

```bash
git clone https://github.com/dorokuma/kestrel.git
cd kestrel
./install.sh
```

`install.sh` checks for Python `3.12+`, creates `.venv`, installs `requirements.txt`, and generates `.env` and `profiles.json` (`0600`) from the repository templates.

### 2. Configure Telegram and accounts

Edit `.env` with your bot credentials:

```ini
TG_BOT_TOKEN=1234567890:replace_with_your_botfather_token
TG_CHAT_ID=123456789
KESTREL_INTERVAL=240
KESTREL_CU_MIN=5
KESTREL_IDLE_WARN_SEC=3600
KESTREL_IDLE_SHUTDOWN_GRACE_SEC=300
```

Edit `profiles.json` to list one or more accounts (Free, Pro, or Ultra) and set each account's `quota_project`. Built-in defaults cover the 11-spec hardware catalog and the `keepalive-only` profile, so this minimal file works directly:

```json
{
  "default_account": "primary_pro",
  "default_spec": "l4",
  "accounts": {
    "primary_pro": {
      "tier": "Pro",
      "slot_prefix": "pro-slot",
      "slot": "pro-slot-01",
      "quota_project": "your-gcp-project-id",
      "max_slots": 4
    }
  }
}
```

Keep `slot_prefix` and `slot` lowercase with letters, digits, and hyphens, starting with a letter (if a name starts with a digit or includes underscores, Kestrel normalizes it automatically into a valid Colab session ID).

An account entry may also set an optional `"proxy": "http://127.0.0.1:13128"` (`http://` or `https://` without embedded credentials) to route all Google OAuth, Colab MCP, and `colab usage` requests for that account through an HTTP proxy (aborting on proxy errors instead of falling back to direct), while accounts without `proxy`, local `127.0.0.1` health checks, and Telegram API calls connect directly.

### 3. Sign in to isolated Colab OAuth sessions

Run `bin/kestrel-login` once per configured account ID. Each account stores its own `0600` OAuth token under `accounts/<account_id>/.config/colab-cli/token.json` across `google-colab-cli` `0.7.x` and `0.8.x+`:

```bash
./bin/kestrel-login primary_pro
```

Access tokens are used in memory only; when OAuth refreshes, `colab_token.py` writes the rotated credentials back to that `0600` `token.json` atomically under an exclusive file lock so concurrent processes share one session, and it never prints credentials to stdout, logs, or notifications.

### 4. Start Kestrel

For rootless `systemd --user` sessions (recommended, no `sudo` needed):

```bash
./install.sh --systemd-user
systemctl --user enable --now kestrel-keepalive.service kestrel-bot.service
loginctl enable-linger "$USER"  # optional: keep user services running after SSH logout
```

For system-wide `systemd` services (runs under your invoking user account, not `root`):

```bash
sudo ./install.sh --systemd
sudo systemctl enable --now kestrel-keepalive.service kestrel-bot.service
```

For foreground or container use without `systemd`:

```bash
./keepalive.sh &
./.venv/bin/python scripts/tg_bot.py --push-panel
./.venv/bin/python scripts/tg_bot.py
```

## Supported Colab Runtime Specifications

Kestrel queries `list_runtime_specs` per account (caching live `eligible` results for 30 minutes) and falls back to `min_tier` filtering only when offline:

| Spec ID | Accelerator | Variant | Wire Accelerator | Wire Shape | Offline Fallback Tier |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `l4` | NVIDIA L4 (24GB) | `VARIANT_GPU` | `L4` | `SHAPE_STANDARD` | `Pro` |
| `g4` | NVIDIA G4 / RTX PRO 6000 (96GB) | `VARIANT_GPU` | `G4` | `SHAPE_STANDARD` | `Pro` |
| `a100` | NVIDIA A100 (40GB · Standard) | `VARIANT_GPU` | `A100` | `SHAPE_STANDARD` | `Pro` |
| `a100-hm` | NVIDIA A100 (80GB · High-RAM) | `VARIANT_GPU` | `A100` | `SHAPE_HIGHMEM` | `Pro` |
| `h100` | NVIDIA H100 (80GB) | `VARIANT_GPU` | `H100` | `SHAPE_STANDARD` | `Ultra` |
| `t4` | NVIDIA T4 (16GB · Standard) | `VARIANT_GPU` | `T4` | `SHAPE_STANDARD` | `Free` |
| `t4-hm` | NVIDIA T4 (16GB · High-RAM) | `VARIANT_GPU` | `T4` | `SHAPE_HIGHMEM` | `Pro` |
| `v6e1` | TPU v6e-1 (Trillium) | `VARIANT_TPU` | `V6E1` | `SHAPE_STANDARD` | `Pro` |
| `v5e1` | TPU v5e-1 | `VARIANT_TPU` | `V5E1` | `SHAPE_STANDARD` | `Pro` |
| `cpu-hm` | CPU (High-RAM) | `VARIANT_CPU` | `NONE` | `SHAPE_HIGHMEM` | `Pro` |
| `cpu` | CPU (Standard) | `VARIANT_CPU` | `NONE` | `SHAPE_STANDARD` | `Free` |

## Telegram Console Commands

Daily operations work straight from the `/panel` buttons, backed by these commands:

| Command | Description |
| :--- | :--- |
| `/panel` | Send or refresh the multi-instance control panel |
| `/up` | Start a new instance with the default account and spec |
| `/race [spec]` | Start the same spec concurrently on all eligible accounts; the first winner keeps, peers cancel automatically |
| `/down [all\|instance]` | Stop instances and billing (`all` by default, or one instance id from Hardware and Logs, Technical details) |
| `/status` | Show live instance states, unmanaged runtimes, and Compute Unit balances |
| `/hw` | Concurrently query GPU VRAM, power, host RAM, disk, and TPU status across active instances |
| `/logs` | View merged multi-instance timeline milestones and redacted debug tails |
| `/spec [spec]` | View or switch the default hardware spec (alias `/specs`) |
| `/switch [instance] [profile]` | Switch the model in place on an active instance (instance kept); instance ids are listed under Hardware and Logs, Technical details |
| `/redeploy [instance]` | Redeploy remote model serving and the reverse tunnel (instance kept); instance ids are listed under Hardware and Logs, Technical details |
| `/account [id]` | Switch default account with busy-runtime handover confirmation |
| `/help` | Show command summary and active profile settings |

## Post-Boot Hooks & In-Place Model Hot-Swap

Hardware specs stay decoupled from workloads. When a profile in `profiles.json` sets `"deploy_script"` (and optional `"compatible_specs"`), `scripts/snipe.sh` arms `keepalive.sh` first and runs the hook with `<runtime_name> --account <id> --slot <slot> --spec-label <label> --local-port <port> --log-file <path>`.

Once an instance is running, you can switch models in place from the panel (`🔄 切换模型`), via `/switch`, or from the CLI without giving up the instance:

```bash
./.venv/bin/python scripts/hot_swap.py --slot pro-slot-01 --profile llama-direct-reasoning --notify-tg
```

- **Three-stage swap with rollback & `/redeploy` recovery**: `scripts/hot_swap.py` runs `prepull` in a separate `swap-<slot>` MCP kernel session while the existing model keeps serving traffic, switches during `cutover`, verifies local `/health` HTTP `200`, and rolls back to the previous model on failure while keeping `bound/<slot>` intact. If a hook fails or a tunnel drops, the panel marks the slot `🟠` and offers one-tap `🩹 重新部署服务` (`/redeploy`).
- **Direct `llama-server` hook (default) & optional `llama-swap` router**: `examples/llama_server_hook.py` runs `llama-server` directly on `127.0.0.1:18080` inside the Colab container with zero intermediate proxy, verifies non-`tmpfs` disk mounts, resumes partial GGUF downloads via deterministic `.part` HTTP `Range` requests (`HF_TOKEN` supported) with `.sha256` cache stamps, and supervises an auto-reconnecting reverse SSH tunnel. When you prefer FIFO request queuing or multi-model routing (`expose_all_compatible_models: true`), `examples/llama_swap_hook.py` provides an optional `mostlygeek/llama-swap` wrapper with live `/running` panel sync.

## Repository Layout & Development

- `keepalive.sh`: Unified multi-instance MCP heartbeat, tunnel watchdog, and low-balance shutdown daemon.
- `scripts/snipe.sh`: Single-slot, multi-account race, and multi-card sniper engine.
- `scripts/hot_swap.py`: In-place model hot-swap orchestrator with per-instance lock and automatic rollback.
- `scripts/tg_bot.py`: Authorized Telegram console and late-allocation cleanup worker.
- `bin/`: Streamable HTTP `colab_mcp.py`, lock-guarded `colab_token.py` (atomic `0600` token refresh under per-token file lock), per-account `colab_keyring.py`, `mcp_lib.sh`, `mcp_acct.sh`, `kestrel-login`, and `tg_notify.sh` (one-way alerts routed through `postbox` when available, with `curl` fallback).
- `examples/`: Reference `llama_server_hook.py` (direct `llama-server`), `llama_swap_hook.py`, `image_server_hook.py` (Krea 2 Turbo FP8 image MCP serving with `prepull`/`cutover`/`rollback` phases), and `post_boot_hook.py` workload hooks over Colab MCP.

Run the full syntax, documentation, packaging, and unit test checks locally:

```bash
make check
```

## License

Released under the [MIT License](LICENSE).
