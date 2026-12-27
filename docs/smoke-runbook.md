# HarnessX 冒烟执行手册（回环冒烟已实跑 / 公网冒烟待所有者确认）

> 更新日期：2026-12-27（`M1.5-batch4`）
> 当前版本：`0.1.0-dev.1`（未打 tag、未改版本号）
> 状态口径：**本地回环冒烟已实跑通过；公网付费端点实 key 冒烟尚未执行（严格遵循零付费请求禁令，待所有者提供端点/key 并确认额度后一键触发）。**

## 1. 本地回环冒烟（零公网、零付费、CI 可复现）

回环冒烟使用临时目录真实磁盘 `cordis.yml` + `cordis.patch.yml`、`LiveHost` 编码工具（`fs_write`/`fs_read`/`shell`）、真实磁盘 `JsonlLog`（`sessions/smoke.jsonl`）以及本地 `127.0.0.1:0` `TcpListener` mock Messages SSE 端点：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo test -p harness-cli --test loopback_smoke -- --nocapture
```

验证项：
1. `loopback_smoke_disk_config_messages_provider_coding_task_enforces_invariants_1_and_2`：
   - 经 `LiveDiskConfigHost`（`LiveHost` `FsCap` + `harness-config`）读取磁盘 `cordis.yml` + `cordis.patch.yml` 并通过 `Loader::plan` 拓扑校验；
   - 经 env 装配 `harness_transport::MessagesProvider` 跑完 5 轮真实 TCP/HTTP/SSE 编码任务（第 1 次未授权 `fs_write` 被 `CapabilityGate::deny_all` + `ApprovalOutcome::Rejected` 拦截且不落盘 -> 随后 `AllowedOnce` 依次放行 `fs_write`/`fs_read`/`shell`，不写永久 `Grant`）；
   - 线级不变式 #1 断言：mock 端点在每次 HTTP 请求响应前直读 `sessions/smoke.jsonl`，验证所有模型可见消息已先落盘；
   - 断言产物 `artifacts/hello.txt` 落盘，且脱敏报告 `SmokeReport::render_redacted()` 仅含 `endpoint_host`/`model`/`http_status`/`elapsed_ms`/事件计数，即便模型回显 synthetic key 也零泄漏。
2. `harnessx_binary_smoke_live_loopback_end_to_end_with_disk_config_and_workspace`：
   - 直接起 `harnessx --smoke-live --config cordis.yml --patch override.patch.yml --workspace <tmp>` 子进程打本地回环 `TcpListener`；
   - 断言未授权 `fs_write` 被默认 `deny_all` 拦截（不写盘）、`sessions/smoke.jsonl` 先落盘、stdout 脱敏输出且 exit 0。
3. `harnessx_binary_smoke_live_fails_closed_without_env_or_key_and_default_refuses_public_url`：
   - 缺 env / 缺 key 时 `--smoke-live` 零网络 fail-closed；
   - 未传 `--smoke-live` 时，即使环境变量指向公网 HTTPS 端点也直接拒绝（`CAPABILITY_DENIED`），默认永不发公网请求。

## 2. 公网实 key 冒烟（一键入口，待所有者确认）

### 2.1 待所有者确认清单（缺一不执行）

| # | 确认项 | 示例 / 说明 | 当前状态 |
|---|---|---|---|
| 1 | 目标端点 URL（必须 `https://`） | `HARNESSX_LLM_BASE_URL=https://api.deepseek.com/anthropic`（或 `DEEPSEEK_BASE_URL`） | **待所有者确认** |
| 2 | 目标模型 ID | `HARNESSX_LLM_MODEL=deepseek-chat`（或 `deepseek-flash`） | **待所有者确认** |
| 3 | API Key 环境变量名与导出 | `HARNESSX_LLM_API_KEY_ENV=DEEPSEEK_API_KEY`，并在当前 shell 导出 `DEEPSEEK_API_KEY`（**禁止写入仓库、CLI 参数、配置文件或任务卡**） | **待所有者提供** |
| 4 | 额度与消费上限确认 | 单轮有界冒烟（`max_turns=4`，默认 `CapabilityGate::deny_all` 无工具写盘/执行） | **待所有者确认** |

### 2.2 一键执行命令（所有者确认后在本地终端执行）

方式 A — 直接调用 `harnessx` 二进制：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export HARNESSX_LLM_BASE_URL="https://api.deepseek.com/anthropic"
export HARNESSX_LLM_MODEL="deepseek-chat"
export HARNESSX_LLM_API_KEY_ENV="DEEPSEEK_API_KEY"
export DEEPSEEK_API_KEY="<所有者本地导出，勿入历史/仓库>"

cargo run -q -p harness-cli --bin harnessx -- --smoke-live
# 可选叠加磁盘配置与工作区：
# cargo run -q -p harness-cli --bin harnessx -- --smoke-live --config ./cordis.yml --patch ./cordis.patch.yml --workspace /tmp/harnessx-smoke-ws
```

方式 B — 经门控脚本执行：

```bash
./tools/smoke/run-live-smoke.sh [--config <path>] [--patch <path>] [--workspace <dir>]
```

## 3. 输出脱敏契约（`crates/harness-cli/src/smoke.rs`）

- 仅打印结构化元数据：`smoke_mode`、`endpoint_host`、`provider_id`、`model`、`api_key_env`（仅变量名）、`http_status`、`elapsed_ms`、`preset`、`loader_plan`、`turns_run`、`turn_steps`、`session_events`、`tool_records`、`approval_events`、`final_text_bytes`。
- 禁止输出：API key 明文、`x-api-key` 请求头、原始模型响应文本。
- 失败路径经 `harness-transport` 脱敏 + `harness_llm::redact_secrets` 二次清洗，key 明文零出现。
- TLS 证书校验始终由 `rustls` + `webpki-roots` 强制启用，无关闭开关。
