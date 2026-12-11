<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="Kestrel" src="assets/hero-dark.svg" width="840">
  </picture>

  <p><strong>Multi-account, multi-slot Google Colab runtime sniper, MCP kernel keepalive, and Telegram control plane.</strong></p>

  <p>
    <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-0f766e.svg?style=flat-square"></a>
    <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-1d4ed8.svg?style=flat-square">
    <img alt="Protocol: Colab MCP" src="https://img.shields.io/badge/Transport-Colab_MCP-334155.svg?style=flat-square">
    <img alt="Release v0.1.0" src="https://img.shields.io/badge/Release-v0.1.0-475569.svg?style=flat-square">
  </p>

  <p>English | <a href="README.zh-CN.md">简体中文</a></p>
</div>

## Overview

Keeping scarce Google Colab accelerators online across long training, interactive SSH, or inference jobs runs into three recurring operational headaches:

1. **Scarce GPU and TPU pools**: High-memory accelerators (`L4`, `G4`, `A100`, `H100`, `TPU v6e-1`) frequently reject interactive requests until capacity opens up.
2. **Kernel-level idle reclamation**: Running an HTTP server or background tunnel inside a Colab VM does not count as notebook activity; without periodic kernel execution, Colab reclaims the VM.
3. **Orphan runtimes and balance drain**: Retrying timed-out allocations or running multiple accounts without strict ownership locks can leave unmonitored runtimes burning Compute Units in the background.

**Kestrel** turns any Linux host into a self-hosted control plane for `1..N` Google Colab accounts across Free, Pro, and Ultra tiers. It talks directly to Google Colab's hosted MCP endpoint (`https://colaboratory.googleapis.com/mcp`) for runtime allocation, kernel heartbeats, and live telemetry, pairs isolated `google-colab-cli` OAuth sessions for live Compute Unit balance checks, and exposes everything through a single Telegram inline console.

## Core Capabilities

- **Adaptive `1..N` Account Scaling**: Works out of the box with a single Free, Pro, or Ultra account, and scales cleanly to multiple accounts. Single-account setups automatically hide multi-account race controls; two or more accounts unlock first-win racing (Mode B, where losing peers abort and reap late in-flight allocations under `flock` generation locks) and parallel multi-card sniping (Mode C).
- **Streamable HTTP Colab MCP Transport**: `bin/colab_mcp.py` implements JSON-RPC and SSE streaming with automatic `requestId` and `executionId` reattachment on `DEADLINE_EXCEEDED` and `UNAVAILABLE` responses, preventing duplicate VM creation or double code execution.
- **Identity-Gated Kernel Keepalive & Balance Guard**: `keepalive.sh` executes a lightweight kernel heartbeat every 240 seconds, debounces transient API outages (`GONE_NEED` + `UNKNOWN_WINDOW`), and checks live balances via `colab usage`, stopping only runtimes verified against their bound slot identity when an account drops below `KESTREL_CU_MIN` (default `5` CU).
- **Decoupled Hardware & Workload Profiles**: Probes live per-account eligibility across all 11 official Colab GPU, TPU, and CPU specs via `list_runtime_specs` (without hardcoded rate guesses). Run pure keepalive by default, or attach a post-boot hook (`deploy_script` such as `examples/post_boot_hook.py`) with automatic local port pooling (`18090..18099`).
- **Systemd or Foreground Execution**: Deploy as supervised `systemd` units (`kestrel-keepalive.service`, `kestrel-bot.service`, `kestrel-sniper@.service`), or run directly in non-root environments where `scripts/tg_bot.py` falls back to managed local PID files (`state/<slot>/sniper.pid`).

## Prerequisites

- **Linux host** with `bash`, `curl`, `flock`, and **Python 3.12+** (required by `google-colab-cli`).
- **Google Cloud quota project** with the Colab API enabled:
  ```bash
  gcloud services enable colaboratory.googleapis.com --project YOUR_PROJECT_ID
  ```
- **Telegram Bot token** from `@BotFather` and your numeric `TG_CHAT_ID` (Kestrel silently drops updates from any other chat ID).

## Quick Start

### 1. Bootstrap virtualenv and configuration

```bash
git clone https://github.com/dorokuma/kestrel.git
cd kestrel
./install.sh
```

`install.sh` verifies Python `3.12+`, creates `.venv`, installs `requirements.txt`, and initializes `.env` and `profiles.json` (mode `0600`) from the tracked templates.

### 2. Configure Telegram and accounts

Edit `.env` with your bot credentials:

```ini
TG_BOT_TOKEN=1234567890:replace_with_your_botfather_token
TG_CHAT_ID=123456789
KESTREL_INTERVAL=240
KESTREL_CU_MIN=5
```

Edit `profiles.json` to declare one or more accounts (Free, Pro, or Ultra) and set each account's `quota_project`:

```json
{
  "default": "keepalive-only",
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

### 3. Authenticate isolated Colab OAuth sessions

Run `bin/kestrel-login` once per configured account ID. Each account receives an isolated credential directory under `accounts/<account_id>/.config/colab-cli/token.json` (`0700`) with null keyring isolation:

```bash
./bin/kestrel-login primary_pro
```

### 4. Start Kestrel

For `systemd` servers:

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

Kestrel dynamically queries `list_runtime_specs` per account (caching live `eligible` results for 30 minutes) and falls back to static `min_tier` filtering only when offline:

| Spec ID | Accelerator | Variant | Wire Accelerator | Wire Shape | Static Fallback Tier |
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

Most operations run directly from the inline panel buttons (`/panel`), backed by slash commands:

| Command | Description |
| :--- | :--- |
| `/panel` | Send or refresh the multi-slot inline control card |
| `/up` | Allocate a new runtime slot using the active default account and spec |
| `/race [spec]` | Race all eligible accounts for one shared spec; first winner stops peers |
| `/down [all\|slot]` | Release runtimes and stop billing (`all` by default, or a single slot) |
| `/status` | Render live slot states, unbound runtimes, and Compute Unit balances |
| `/hw` | Concurrently sample GPU VRAM, power, host RAM, disk, and TPU status across active slots |
| `/logs` | View merged multi-slot timeline milestones and sanitized debug tails |
| `/spec [spec]` | Inspect or switch the default hardware spec (alias `/specs`) |
| `/account [id]` | Switch default account with busy-runtime handover confirmation |
| `/help` | Show command reference and current active profile summary |

## Custom Post-Boot Hooks

Hardware specs stay decoupled from workloads. When a profile in `profiles.json` sets `"deploy_script": "examples/post_boot_hook.py"` (and optional `"compatible_specs"`), `scripts/snipe.sh` arms `keepalive.sh` first and then invokes the hook with `<runtime_name> --account <id> --slot <slot> --spec-label <label> --local-port <port> --log-file <path>`. See `examples/post_boot_hook.py` for an MCP `execute_code` template.

## Repository Layout & Verification

- `keepalive.sh`: Unified multi-slot MCP heartbeat and low-balance shutdown daemon.
- `scripts/snipe.sh`: Single-slot, multi-account race, and multi-card sniper engine.
- `scripts/tg_bot.py`: Authorized Telegram Bot inline console and orphan-runtime reaper.
- `bin/`: Streamable HTTP `colab_mcp.py`, in-memory `colab_token.py`, `mcp_lib.sh`, `mcp_acct.sh`, `kestrel-login`, and `tg_notify.sh`.
- `examples/post_boot_hook.py`: Reference post-boot workload hook over Colab MCP.

Run the full lint, documentation contract, release gate, and unit test suite locally:

```bash
make check
```

## License

Released under the [MIT License](LICENSE).
