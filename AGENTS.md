# AGENTS.md

档位：L2

## 检查
- `make check`：Python 语法编译（`py_compile`）、Shell 语法校验（`bash -n`）、双语文档与硬件目录契约校验（`scripts/check_docs.py`）、发版自检（`scripts/release-check.sh --ci`）及全量单元测试（`unittest`）。

## 铁律
- 线协议保真：`bin/colab_mcp.py` 必须对接官方 `https://colaboratory.googleapis.com/mcp`，`create_runtime` 使用嵌套 `runtime.runtimeSpec` + `requestId`，`execute_code` 携带 `executionId` 并从 `stdout` / `executionError` 解析输出，余额查询走 `google-colab-cli` 的 `colab usage`。
- 账号与负载解耦：源码与默认硬件目录严禁写死任何私人账号、GCP 项目号、静态费率估算或特定负载标签；系统须自适应 `0..N` 个任意订阅档位（Free / Pro / Ultra）账号及可选 `deploy_script` 钩子。
- 凭证零落盘泄露：OAuth Access Token 仅在内存刷新使用，`colab_token.py` 拒绝向标准输出打印凭证，所有日志与 Telegram 消息必须经过脱敏过滤。允许 `colab_token.py` 在 `flock` 下以 `0600` 原子写回隔离 `token.json`（供多进程共享与保存旋转 Refresh Token），但严禁将凭证输出到 stdout/日志/通知。

## 关联
- 决策与踩坑：`.agents/notes/`
