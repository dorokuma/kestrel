<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="Kestrel" src="assets/hero-light.svg" width="100%">
  </picture>

  <p><strong>面向 Google Colab 的多账号多实例管理、MCP 内核保活与 Telegram 算力控制台。</strong></p>

  <p>
    <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-0f766e?style=flat-square&labelColor=18181b"></a>
    <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-2563eb?style=flat-square&labelColor=18181b">
    <img alt="Transport: Colab MCP" src="https://img.shields.io/badge/Transport-Colab_MCP-0284c7?style=flat-square&labelColor=18181b">
    <img alt="Release: v0.4.6" src="https://img.shields.io/badge/Release-v0.4.6-10b981?style=flat-square&labelColor=18181b">
  </p>

  <p><a href="README.md">English</a> | 简体中文</p>
</div>

## 项目简介

在 Google Colab 上长时间跑训练、SSH 远程开发或推理任务，常会遇到三个实际问题：

1. **高规格卡型放卡随机**：`L4`、`G4`、`A100`、`H100` 和 `TPU v6e-1` 经常缺货，手动盯盘刷新费时又容易错过放卡窗口。
2. **只挂服务仍会被空闲回收**：Colab 按内核代码执行判定活跃度。即使机器里开着 HTTP 服务或反向隧道，长期无内核执行一样会被断开。
3. **超时重试与多号残留易漏费**：建机请求超时后服务端可能仍在后台分配机器，盲目重连或切换账号容易留下孤儿实例白白消耗计算单元（CU）。

**Kestrel** 把任意 Linux 主机变成自托管的 Colab 算力控制台，原生支持 `1..N` 个 Free、Pro 或 Ultra 账号。它直接通过 Google Colab 官方 MCP 接口（`https://colaboratory.googleapis.com/mcp`）完成实例分配、内核心跳和硬件状态采集，结合账号隔离的 `google-colab-cli` 会话实时巡检 CU 余额，并集中到一套 Telegram 面板按钮中管理。

## 核心特性

- **`1..N` 账号自适应管理**：单账号（仅 Free、仅 Pro 或仅 Ultra）开箱即用，面板自动隐藏多账号并发按钮。配置 2 个及以上账号时自动开启多账号并发启动（首个成功者保留，其余并发启动任务自动取消并清理后台在途创建）与多实例并行启动。
- **官方 Colab MCP 流式直连与限流退避**：`bin/colab_mcp.py` 支持 JSON-RPC 与 SSE 事件流。遇到 `DEADLINE_EXCEEDED`、`UNAVAILABLE`、HTTP `429` 速率限制或本地等待超时时，自动退避并携带原 `requestId` 或 `executionId` 重连，避免重复开出多台机器或二次执行代码。
- **实例身份校验保活、连接自愈、闲置与低余额保护**：`keepalive.sh` 默认每 240 秒发送一次轻量内核心跳，经多轮复核确认真掉线，并在本地 `/health` 服务连续失联时后台触发 `scripts/hot_swap.py --force` 自动恢复连接。付费实例连续无真实推理或算力调用满 `KESTREL_IDLE_WARN_SEC`（默认 `3600` 秒，设为 `0` 可关闭）时，会自动向 Telegram 推送带续期 1 小时与立即停止按钮的提示，满 `KESTREL_IDLE_SHUTDOWN_GRACE_SEC`（默认 `300` 秒）仍无调用则校验绑定实例身份后自动停止计费。余额巡检基于 `colab usage` 按账号独立运行，低于 `KESTREL_CU_MIN`（默认 `5` CU）时同样经身份核验后安全停止实例；`Free` 档位账号与 `0.00/hr` 免费配额实例自动豁免闲置与低余额停止。
- **硬件规格与业务任务分离**：通过 `list_runtime_specs` 动态探测各账号对 11 种官方 GPU / TPU / CPU 规格的真实可用权限，不写死任何静态费率估算。默认提供仅保活模式，也可在 `profiles.json` 中配置 `deploy_script`（如 `examples/llama_server_hook.py`、`examples/llama_swap_hook.py` 或 `examples/post_boot_hook.py`）实现启动实例后自动拉起服务并分配 `18090..18099` 本地端口。
- **原生 `llama-server` 直连换模与可选排队路由**：对已绑定的在线实例，可通过 `/switch`、`/redeploy`、面板按钮或 `scripts/hot_swap.py` 在原机器上直接切换模型或重新部署服务，无需释放重建实例，也不影响 `keepalive.sh` 心跳。默认推荐 `examples/llama_server_hook.py` 在 `:18080` 零代理直连 `llama-server`（支持 `.part` 断点续传与反向连接断线自动重连），需要切模期间按序挂起请求时也可切换为 `examples/llama_swap_hook.py`。
- **免 `sudo` 用户级守护与前台直跑**：原生支持普通用户 `systemd --user` 常驻（`kestrel-keepalive.service`、`kestrel-bot.service`、`kestrel-sniper@.service`），也支持安装为非 `root` 系统级服务，或在容器及无 `systemd` 环境下直接前台运行。

## 环境要求

- **Linux 主机**：安装有 `bash`、`curl`、`flock` 以及 **Python 3.12+**（`google-colab-cli` 运行要求）。
- **已开启 Colab API 的 Google Cloud 配额项目**：
  ```bash
  gcloud services enable colaboratory.googleapis.com --project YOUR_PROJECT_ID
  ```
- **Telegram 机器人凭证**：从 `@BotFather` 获取的 `TG_BOT_TOKEN` 以及允许操作的数字 `TG_CHAT_ID`（其他会话发来的消息会被直接忽略）。

## 快速开始

### 1. 初始化运行环境与配置文件

```bash
git clone https://github.com/dorokuma/kestrel.git
cd kestrel
./install.sh
```

`install.sh` 会校验 Python `3.12+` 版本，创建 `.venv` 并安装 `requirements.txt` 依赖，同时从模板复制生成权限为 `0600` 的 `.env` 和 `profiles.json`。

### 2. 填写 Telegram 与账号信息

编辑 `.env` 填入机器人凭证：

```ini
TG_BOT_TOKEN=1234567890:replace_with_your_botfather_token
TG_CHAT_ID=123456789
KESTREL_INTERVAL=240
KESTREL_CU_MIN=5
KESTREL_IDLE_WARN_SEC=3600
KESTREL_IDLE_SHUTDOWN_GRACE_SEC=300
```

编辑 `profiles.json` 填入你实际持有的 `1..N` 个账号与对应的 `quota_project`。系统已内置 11 种硬件目录和默认仅保活配置，下面这段极简配置可直接启动：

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

建议 `slot_prefix` 与 `slot` 以小写字母开头，仅使用小写字母、数字和连字符（若以数字开头或含下划线，Kestrel 会自动规整为合法的 Colab 会话 ID）。

账号条目还可按需填写可选字段 `"proxy": "http://127.0.0.1:13128"`（仅支持不含账号密码的 `http://` 或 `https://` 地址），使该账号的 Google OAuth 刷新、Colab MCP 与 `colab usage` 请求全部经由指定 HTTP 代理转发（代理异常或配置错误时直接中止报错，不会回退直连），未配置 `proxy` 的其他账号、本地 `127.0.0.1` 健康探测与 Telegram 接口请求仍保持原生直连。

### 3. 登录各账号的独立 Colab OAuth 会话

对每个账号执行一次 `bin/kestrel-login`。兼容 `google-colab-cli` `0.7.x` 与 `0.8.x+`，各账号令牌会独立保存至 `accounts/<account_id>/.config/colab-cli/token.json`（权限 `0600`）：

```bash
./bin/kestrel-login primary_pro
```

访问令牌仅在内存中用于本次调用；OAuth 刷新时 `colab_token.py` 会在独占文件锁下以 `0600` 权限原子写回该 `token.json`，供多进程共享会话并保存旋转后的 Refresh Token，绝不会将凭证输出到标准输出、日志或通知。

### 4. 启动服务

免 `sudo` 普通用户 `systemd --user` 常驻（推荐）：

```bash
./install.sh --systemd-user
systemctl --user enable --now kestrel-keepalive.service kestrel-bot.service
loginctl enable-linger "$USER"  # 可选：退出 SSH 后继续保持用户级服务后台运行
```

系统级 `systemd` 常驻（默认以当前普通用户身份运行，不绑定 `root`）：

```bash
sudo ./install.sh --systemd
sudo systemctl enable --now kestrel-keepalive.service kestrel-bot.service
```

容器或无 `systemd` 环境直接前台运行：

```bash
./keepalive.sh &
./.venv/bin/python scripts/tg_bot.py --push-panel
./.venv/bin/python scripts/tg_bot.py
```

## 支持的 11 种官方硬件规格

Kestrel 按账号调用 `list_runtime_specs` 缓存 30 分钟内的实时 `eligible` 权限，仅在离线时按 `min_tier` 回退：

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

## Telegram 控制台命令

日常操作点按 `/panel` 面板按钮即可完成，同时也支持直接发送命令：

| 命令 | 功能说明 |
| :--- | :--- |
| `/panel` | 发送或刷新多实例控制面板 |
| `/up` | 用当前默认账号和默认卡型启动 1 个实例 |
| `/race [卡型]` | 多账号并发启动同一规格实例，首个成功者保留并自动取消其余并发启动任务 |
| `/down [all\|实例]` | 停止实例并停止计费（默认全部停止，也可指定单个实例标识，在「硬件与日志 → 技术详情」查看） |
| `/status` | 查看各实例状态、未纳管在线实例及各账号实时 CU 余额 |
| `/hw` | 并发采集所有在线实例的 GPU 显存、功耗、内存、磁盘与 TPU 状态 |
| `/logs` | 查看多实例归并时间线与脱敏调试日志 |
| `/spec [卡型]` | 查看或切换默认目标硬件规格（兼容 `/specs`） |
| `/switch [实例] [配置]` | 在线切换模型（保留实例）；实例标识在「硬件与日志 → 技术详情」查看 |
| `/redeploy [实例]` | 重新部署远端推理进程与本地反向连接（保留实例）；实例标识在「硬件与日志 → 技术详情」查看 |
| `/account [账号]` | 查看或切换默认 Colab 账号（运行中会弹出账号切换确认） |
| `/help` | 查看命令说明与当前生效配置摘要 |

## 启动后脚本与在线切换模型

若需要在启动实例后自动部署业务进程，可在 `profiles.json` 的对应配置项中指定 `"deploy_script"`（支持通过 `"compatible_specs"` 限定适用卡型）。`scripts/snipe.sh` 会在绑定保活后自动调用该脚本，并传入 `<runtime_name> --account <id> --slot <slot> --spec-label <label> --local-port <port> --log-file <path>`。

实例在线期间如需更换模型，可直接点击面板 `🔄 切换模型`、发送 `/switch`，或在命令行调用 `scripts/hot_swap.py`，全程保留当前实例：

```bash
./.venv/bin/python scripts/hot_swap.py --slot pro-slot-01 --profile llama-direct-reasoning --notify-tg
```

- **三阶段切换、自动回滚与 `/redeploy` 自愈**：`scripts/hot_swap.py` 使用独立的 `swap-<slot>` MCP 内核会话执行后台预拉取（`prepull`），期间原模型继续正常对外服务；预拉完成后切换服务（`cutover`）并校验本地 `/health` 返回 HTTP `200`，若切换或探活失败则自动回滚至原模型，绝不删除 `bound/<slot>` 释放实例。若首次部署失败或连接中断，面板会标出 `🟠` 告警并提供 `🩹 重新部署服务`（`/redeploy`）一键修复。
- **原生 `llama-server` 直连（推荐）与可选 `llama-swap` 路由**：`examples/llama_server_hook.py` 在 Colab 容器内 `127.0.0.1:18080` 直接拉起 `llama-server`，不经过中间代理层，内置非 `tmpfs` 磁盘挂载校验、`.part` HTTP `Range` 断点续传（支持 `HF_TOKEN`）、`.sha256` 权重缓存免重下以及反向 SSH 连接守护重连。若业务需要切模期间请求排队或按模型名多路复用（`expose_all_compatible_models: true`），也可选用 `examples/llama_swap_hook.py` 并通过面板实时同步 `/running` 当前运行状态。

## 目录结构与本地验证

- `keepalive.sh`：多实例 MCP 内核心跳保活、本地连接巡检自愈与低余额保护守护脚本。
- `scripts/snipe.sh`：支持单账号启动、多账号并发与多实例并发的启动引擎。
- `scripts/hot_swap.py`：支持单实例锁、预拉不断服与失败自动回滚的在线切换模型引擎。
- `scripts/tg_bot.py`：Telegram 算力控制台与后台残留实例回收器。
- `bin/`：`colab_mcp.py`、`colab_token.py`、`colab_keyring.py`、`mcp_lib.sh`、`mcp_acct.sh`、`kestrel-login` 与 `tg_notify.sh`（单向告警优先经 `postbox` 发送，未安装时回退 `curl`）。
- `examples/`：`llama_server_hook.py`（原生 `llama-server` 直连）、`llama_swap_hook.py`、`image_server_hook.py`（Krea 2 Turbo FP8 图像 MCP 服务，支持 `prepull`/`cutover`/`rollback` 三阶段）与 `post_boot_hook.py` 启动后脚本示例。

在本地运行完整语法校验、文档检查、打包校验与单元测试：

```bash
make check
```

## 开源许可

本项目基于 [MIT License](LICENSE) 开源发布。
