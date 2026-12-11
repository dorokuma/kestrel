<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="Kestrel" src="assets/hero-dark.svg" width="840">
  </picture>

  <p><strong>面向 Google Colab 的多账号多槽位算力抢占、MCP 内核级保活与 Telegram 控制平面。</strong></p>

  <p>
    <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-0f766e.svg?style=flat-square"></a>
    <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-1d4ed8.svg?style=flat-square">
    <img alt="Protocol: Colab MCP" src="https://img.shields.io/badge/Transport-Colab_MCP-334155.svg?style=flat-square">
    <img alt="Release v0.1.0" src="https://img.shields.io/badge/Release-v0.1.0-475569.svg?style=flat-square">
  </p>

  <p><a href="README.md">English</a> | 简体中文</p>
</div>

## 项目简介

在 Google Colab 上长时间运行训练、交互式 SSH 开发或推理任务时，通常会遇到三个工程痛点：

1. **紧俏卡型放卡随机**：`L4`、`G4`、`A100`、`H100` 与 `TPU v6e-1` 等高规格实例经常库存紧缺，手动反复刷新既耗时又容易错过窗口。
2. **仅靠端口流量无法防回收**：Colab 按内核执行活跃度判定空闲状态，即使容器内跑着 HTTP 服务或反向隧道，长期无内核执行依然会被系统回收。
3. **超时重连与多号孤儿实例漏费**：`create_runtime` 在网关超时后服务端往往仍在后台建机，盲目重试或多账号切换极易产生无人看管的孤儿实例持续消耗计算单元（CU）。

**Kestrel** 将任意 Linux 主机变为自托管的 Colab 算力编排控制台，原生兼容 `1..N` 个任意订阅档位（Free / Pro / Ultra）账号。系统直接对接 Google Colab 官方托管 MCP 端点（`https://colaboratory.googleapis.com/mcp`）完成建机、内核心跳与硬件遥测，配合账号隔离的 `google-colab-cli` 会话实时巡检 CU 余额，并通过单张 Telegram 内联卡片实现零命令交互管控。

## 核心特性

- **`1..N` 账号自适应编排**：单账号（仅 Free、仅 Pro 或仅 Ultra）开箱即用，面板自动隐藏多号竞速入口，界面清爽无冗余；配置 2 个及以上账号时自动解锁多号竞速同抢 1 张卡（Mode B，`flock` 仲裁先胜者保留、败者自毁并回收飞行中晚到实例）与多槽位并发同开（Mode C）。
- **官方 Colab MCP 流式协议直连**：`bin/colab_mcp.py` 完整支持 JSON-RPC 与 SSE 事件流，在收到 `DEADLINE_EXCEEDED` 或 `UNAVAILABLE` 时复用相同 `requestId` / `executionId` 原地重连附着，杜绝重复建机与代码二次执行。
- **身份门控内核保活与低余额停机保护**：`keepalive.sh` 默认每 240 秒发送一次轻量 `execute_code` 内核心跳，内置连续失联确认（`GONE_NEED` + `UNKNOWN_WINDOW`）防误判，并通过 `colab usage` 按账号独立巡检余额；低于阈值 `KESTREL_CU_MIN`（默认 `5` CU）时先校验绑定实例身份，仅关停该低余额账号名下槽位。
- **硬件目录与任务负载彻底解耦**：通过 `list_runtime_specs` 动态探测账号对全部 11 种官方 GPU / TPU / CPU 规格的真实可用权限，不写死任何静态费率估算。默认提供纯抢卡保活模式，也可按需在 `profiles.json` 挂载自定义启动后钩子（`deploy_script`，如 `examples/post_boot_hook.py`）并自动分配 `18090..18099` 本地端口池。
- **支持 `systemd` 托管与无特权前台运行**：既可渲染为标准 `systemd` 服务（`kestrel-keepalive.service`、`kestrel-bot.service`、`kestrel-sniper@.service`），也可在容器或非 root 环境下直接前台运行，`scripts/tg_bot.py` 会自动回退至本地 `state/<slot>/sniper.pid` 进程管理。

## 环境要求

- **Linux 主机**：具备 `bash`、`curl`、`flock` 以及 **Python 3.12+**（`google-colab-cli` 运行要求）。
- **已启用 Colab API 的 Google Cloud 配额项目**：
  ```bash
  gcloud services enable colaboratory.googleapis.com --project YOUR_PROJECT_ID
  ```
- **Telegram Bot 凭证**：通过 `@BotFather` 创建的 `TG_BOT_TOKEN` 及授权操作的数字 `TG_CHAT_ID`（非白名单会话消息会被静默丢弃）。

## 快速上手

### 1. 初始化虚拟环境与配置文件

```bash
git clone https://github.com/dorokuma/kestrel.git
cd kestrel
./install.sh
```

`install.sh` 会自动检查 Python `3.12+` 版本、创建 `.venv` 并安装 `requirements.txt` 依赖，同时从模板生成权限为 `0600` 的 `.env` 与 `profiles.json`。

### 2. 填写 Telegram 与账号配置

编辑 `.env` 填入机器人凭证：

```ini
TG_BOT_TOKEN=1234567890:replace_with_your_botfather_token
TG_CHAT_ID=123456789
KESTREL_INTERVAL=240
KESTREL_CU_MIN=5
```

编辑 `profiles.json`，按实际持有的账号配置 `1..N` 个条目并填入对应的 `quota_project`：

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

### 3. 完成账号隔离的 Colab OAuth 登录

对每个已配置账号执行一次 `bin/kestrel-login`。凭证将独立保存在 `accounts/<account_id>/.config/colab-cli/token.json`（目录权限 `0700`，自动注入空 Keyring 后端互不干扰）：

```bash
./bin/kestrel-login primary_pro
```

### 4. 启动服务

使用 `systemd` 常驻部署：

```bash
sudo ./install.sh --systemd
sudo systemctl enable --now kestrel-keepalive.service kestrel-bot.service
```

无 `systemd` 环境直接前台启动：

```bash
./keepalive.sh &
./.venv/bin/python scripts/tg_bot.py --push-panel
./.venv/bin/python scripts/tg_bot.py
```

## 支持的 11 种官方硬件规格

Kestrel 按账号动态调用 `list_runtime_specs` 缓存 30 分钟内的真实 `eligible` 权限，仅在离线时按 `min_tier` 静态回退：

| 规格 ID | 硬件名称 | Variant | Wire Accelerator | Wire Shape | 离线回退档位 |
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

## Telegram 控制台指令

日常操作均可通过 `/panel` 内联按钮点击完成，同时支持以下斜杠指令：

| 指令 | 功能说明 |
| :--- | :--- |
| `/panel` | 发送或刷新多槽位内联控制面板卡片 |
| `/up` | 使用当前默认账号与默认卡型新增开抢 1 个槽位 |
| `/race [卡型]` | 多账号并发竞速同抢 1 张交集卡，先抢到者保留并立即停抢其余槽位 |
| `/down [all\|槽位]` | 释放云端实例并停止计费（默认全部关停，或指定单槽位关停） |
| `/status` | 查看全部槽位状态、未绑槽在线实例及各账号实时 CU 余额 |
| `/hw` | 并发采集全部在线槽位的 GPU 显存、功耗、主机内存、磁盘与 TPU 状态 |
| `/logs` | 查看多槽位归并时间线里程碑与脱敏调试日志 |
| `/spec [卡型]` | 查看或切换默认目标硬件规格（兼容别名 `/specs`） |
| `/account [账号]` | 查看或切换默认 Colab 账号（运行中自动弹出防漏费交接确认） |
| `/help` | 查看指令说明与当前激活配置摘要 |

## 自定义启动后钩子（Post-Boot Hook）

硬件规格与业务负载完全分离。当 `profiles.json` 中的 Profile 配置了 `"deploy_script": "examples/post_boot_hook.py"`（以及可选的 `"compatible_specs"` 白名单）时，`scripts/snipe.sh` 会在抢到实例并写入保活绑定后自动调用该脚本，传入 `<runtime_name> --account <id> --slot <slot> --spec-label <label> --local-port <port> --log-file <path>`。可参考 `examples/post_boot_hook.py` 扩展 SSH 反向隧道、模型推理服务、ComfyUI 或训练脚本。

## 目录结构与开发自检

- `keepalive.sh`：统一多槽位 MCP 内核保活与低余额保护守护脚本。
- `scripts/snipe.sh`：支持单号开抢、多号竞速与多卡并发的算力抢占引擎。
- `scripts/tg_bot.py`：Telegram 内联控制平面与飞行中孤儿实例回收器。
- `bin/`：`colab_mcp.py`、`colab_token.py`、`mcp_lib.sh`、`mcp_acct.sh`、`kestrel-login` 与 `tg_notify.sh`。
- `examples/post_boot_hook.py`：基于 Colab MCP `execute_code` 的启动后钩子参考实现。

在本地运行完整语法检查、文档契约校验、发版门禁与单元测试：

```bash
make check
```

## 开源许可

本项目基于 [MIT License](LICENSE) 开源发布。
