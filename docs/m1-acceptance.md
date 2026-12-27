# M1 / HarnessX 0.1.0 阶段门验收清单（如实复核 — M1.5 batch4 收口后）

> 核对日期：2026-12-27（M1.5 batch1/batch2/batch3/batch4 收口复核）
> 当前构建：`0.1.0-dev.1`（**未打 tag、未改版本号**；正式 `0.1.0` 发版仍待 Muse 审核、Gemini 最高模型复核与所有者拍板）
> 对齐基线：DSH `0.4.0rc1`（tag `dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`）
> 工作区现状：11 crates，**211 测试全绿**（`cargo test --workspace`），跨进程 DSH `0.4.0rc1` Cordis 契约 diff **45/45 行一致**（`./tools/contract-diff/run-diff.sh` exit 0），本地回环冒烟（磁盘 `cordis.yml` + `MessagesProvider` + `LiveHost` 编码工具 + 线级不变式 #1 校验）已实跑通过（`cargo test -p harness-cli --test loopback_smoke` exit 0）。
> 核对依据：`docs/harnessx-plan-v3.md` §3 P0 对照表、§6 M1 验收标准、§7 验证闭环；`AGENTS.md` §4 四条不变式；`docs/tasks/M1.5-batch{1,2,3,4}.yaml`。

## 1. plan §6 M1 四项核心验收逐项复核

| # | plan §6 M1 验收项 | 状态 | 已落地证据路径 | 真实缺口（未粉饰） |
|---|---|---|---|---|
| 1 | 端到端真实编码任务跑通 | **基本满足（本地回环端到端冒烟已实跑通过；公网实 key 冒烟待所有者提供 key/确认额度后执行）** | `crates/harness-caps/src/live.rs` & `crates/harness-cli/src/host.rs`（`LiveHost` 真实 `FsCap`/`ClockCap`/`ProcessCap` + 符号链接/工作区逃逸拦截 + 子进程 `env_clear`/超时/截断）；`crates/harness-cli/src/tools.rs`（`fs_read`/`fs_write`/`fs_edit`/`shell` 声明 caps 编码工具）；`crates/harness-cli/tests/live_coding_e2e.rs`（3 测试）；`crates/harness-transport/src/{config,provider,serialize,translate,error}.rs` & `tests/loopback_integration.rs`（`ureq` 3 + `rustls` 0.23 `ring` + `webpki-roots` 真实 TLS HTTP/SSE `MessagesProvider`，19 测试）；`crates/harness-cli/src/{provider_wiring,smoke,boot}.rs` & `crates/harness-cli/tests/loopback_smoke.rs`（3 集成测试实跑本地 `127.0.0.1` `TcpListener` mock Messages SSE + 磁盘 `--config`/`--patch` + `LiveHost` `fs_write`/`fs_read`/`shell` 门禁 + 每次请求前线级校验 `sessions/smoke.jsonl` 已落盘 + 脱敏输出 + `harnessx --smoke-live` 二进制实跑）；`docs/smoke-runbook.md` & `tools/smoke/run-live-smoke.sh`（一键公网冒烟门控入口，默认拒绝公网请求、缺 env/key fail-closed） | ① 遵循「不烧付费额度 / 零真实公网付费请求」约束，公网付费 DeepSeek 端点实 key 联网冒烟尚未执行，已备好 `--smoke-live` 与 `docs/smoke-runbook.md` 待所有者确认端点/模型/key/额度后一键运行；② `harness-cli` 当前为无交互一次性/冒烟入口，完整交互式 TUI / 用户自定义 prompt 子命令排在后续批次；③ OS 级沙盒后端（bwrap/Landlock/Seatbelt）与持久 PTY 排在 M2 |
| 2 | 未授权工具必被拦截 | **已满足** | `crates/harness-caps/src/gate.rs`（`CapabilityGate::deny_all`）；`crates/harness-caps/src/approval.rs`（`ApprovalService` 默认 fail-closed、`allowed-once` 不写永久 `Grant`、1:1 `asked`/`decided`）；`crates/harness-core/src/tools/registry.rs`（`ToolsService::dispatch_classified` 门禁拦截 + `PreToolDecision::Deny`/`ToolGuard` 先于审批弹窗）；`crates/harness-core/src/agent_loop/driver.rs`（拦截回填 `is_error=true`，审计 sink 故障直接中止 turn）；`crates/harness-cli/tests/contract_e2e.rs`（6 测试）；`crates/harness-cli/tests/live_coding_e2e.rs`（3 测试）；`crates/harness-cli/tests/loopback_smoke.rs`（实测 `harnessx --smoke-live --workspace` 未授权 `fs_write` 不写盘、默认调用拒绝公网端点） | 无阻塞缺口（注：M2 引入 OS 沙盒后端与持久 PTY 后仍需补沙盒逃逸专项验证） |
| 3 | `cordis.yml` 预设可加载 | **基本满足（CLI `--config`/`--patch`/`--dump-config` 磁盘加载 -> `harness-config` -> `Loader::plan` 全链路已接线实测；`!!js` 显式拒绝与动态 HMR 排在后续）** | `crates/harness-config/src/{yaml_safe,patch,include,bridge}.rs` & `tests/config_loader_integration.rs`（唯一 `yaml-rust2` 依赖方：事件级有界 YAML 1.2 解析 <=1MiB / 深度<=64 / alias<=64 / 展开节点<=65536；多层 `cordis.patch.yml` 按 `id` 合并/覆盖/disabled；`cordis:include` 经注入 `FsCap` 展开+环检测+预算限制；桥接 `PresetDefinition`/`EntryGroup`/`Loader::plan`，7 集成测试）；`crates/harness-cli/src/{launcher,config_wiring,boot,main}.rs`（新增 `--config <path>` + 既有可重复 `--patch <path>` argv 顺序接线，经 `LiveDiskConfigHost`/`LiveHost` `FsCap` 读盘，库模块零直接 `std::fs`；`--dump-config` 确定性脱敏摘要；文件缺失/畸形 YAML/`!!js`/不存在 patch id/include 环/依赖环均 fail-closed 结构化报错 exit 非零不回退默认预设）；`crates/harness-cli/tests/disk_config_e2e.rs`（4 二进制端到端集成测试） | ① 显式结构化拒绝 YAML `!!js` 标签表达式（不内嵌 JS 求值器，作为静态安全边界登记于 `M1.5-batch1.yaml` & `M1.5-batch4.yaml` `known_differences`）；② 未实现运行期真实插件动态实例化、文件监听（HMR）与 `reconcile/routeJournal` 双向写回 |
| 4 | 契约对照测试对 rc1 基线通过 | **部分（Cordis 跨进程 rc1 自动 diff 45/45 通过；全量 AgentLoop/66 事件跨进程 diff 与 proptest 待续）** | `tools/contract-diff/{hooks.mjs,register.mjs,dsh-cordis-scenario.ts,run-diff.sh}`（Node v24 `--experimental-transform-types` + module hooks 直跑只读 `upstream/dsh/vendor/cordis/src/*.ts`，不改 `upstream/`、不装包）；`crates/harness-cli/src/contract_diff.rs` & `harnessx --contract-diff`（Rust 同场景输出 canonical JSONL，纯 Rust 快照单测不依赖 Node）；实跑 `./tools/contract-diff/run-diff.sh` **45/45 行字节级一致（exit 0）**；`crates/harness-cli/tests/contract_e2e.rs`（内存端到端 P0 脊柱与确定性回放）；`crates/harness-log/src/log.rs` & `crates/harness-caps/src/live.rs`（`SimHost` 与真实临时目录契约双跑） | ① 跨进程 Node 自动 diff 目前覆盖 `vendor/cordis` 核心运行时语义（尚未覆盖完整 `AgentLoop` + DSH v4 66 事件 `SessionEventMap` 跨进程会话回放 diff，因 DSH 全量 app 需完整依赖安装与多包引导）；② Cordis 已知语义差异已如实登记于 `docs/tasks/M1.5-batch3.yaml`；③ `proptest` 属性缩减与 `harness-verify` 尚未引入 |

## 2. plan §3 P0 脊柱对照表覆盖核对（10 组）

| DSH P0 包组 | 目标 crate | 状态 | 覆盖范围与缺口（单测数） |
|---|---|---|---|
| `vendor/` (Cordis) | `harness-cordis` | **子集已落地** | 上下文树、服务注册表、Inject、fiber 生命周期、LIFO 可逆 effect、事件总线（无 `parallel`）、`Loader::plan`，且通过跨进程 DSH rc1 45 行契约 diff（41 单元 + 5 集成）；无动态 ESM import / HMR / 响应式异步依赖重载 |
| `core/` | `harness-core` | **子集已落地** | `ToolsService` + 门禁/预后置决策/单调守卫、`AgentLoop` 同步驱动 + `AgentInbox` + 显式 `close(self)`（18 单元）；无 JSON Schema 校验、异步流式并发工具批处理、prompt/sessions 完整投影 |
| `session/` | `harness-log` | **子集已落地** | 6 变体 append-only `SessionEvent`、`MemoryLog`/`JsonlLog<FsCap>`、`ActiveSession` Typestate (`finish`/`abort`)、`SimHost`+临时目录契约双跑（16 单元）；无 SQLite 后端、v4 Header、66 事件全集与 Fork |
| `llm/` | `harness-llm` + `harness-transport` | **子集已落地** | `harness-llm` 纯 `std` 消息/内容块/`CallConfig`/`LlmError` 脱敏/重试/SSE 解析与 `Assembler`/`MockProvider`（18 单元）；`harness-transport` 真实 TLS HTTP/SSE `MessagesProvider`（`ureq` 3 + `rustls` 0.23 `ring` + `webpki-roots`、非回环强制 HTTPS、重定向拒绝、429/401/502 分类、回环集成测试，13 单元 + 6 集成）；无 Files API/图片附件/thinking replay signature/prompt cache 扩展 |
| `interaction/` | `harness-caps` + `harness-cli` | **子集已落地** | `CapabilityGate`/`HostCaps`/`SimHost`/`LiveHost`、`ApprovalService` 同步应答链 + 1:1 审计、`permission-presets` 类型校验（21 单元）；无交互式 TUI / ask-user / commands |
| `preset/` + `bundle/` | `harness-cordis` + `harness-config` + `harness-cli` | **子集已落地** | `PresetDefinition`、`entry_list_problem`、`AgentPresetRegistry` + `Loader::plan` 衔接；`harness-config` 有界 YAML 1.2 解析、多层 `cordis.patch.yml` 合成、`cordis:include` 展开、显式 `!!js` 拒绝（7 集成）；`harness-cli` 已接线 `--config`/`--patch`/`--dump-config` 磁盘读取与 fail-closed 校验（3 单元 + 4 二进制集成）；无运行期动态插件实例化/HMR |
| `settings/` + `credentials/` | `harness-settings` | **子集已落地** | 分层设置（`default < user < workspace`）递归合并与乐观并发冲突检测、静态 `SettingSchema` 校验、结构化 `redact_secrets` 脱敏、`CredentialRef`/`SecretValue`/`normalize_api_key` 与注入 `EnvLookup`（11 单元，纯 `std`）；无磁盘加密凭据写入/文件监听/OAuth GrantRecord |
| `workspace/` + `storage/` | `harness-storage` | **子集已落地** | `WorkspaceRegistry` + `StorageHub` + `MemoryKvBackend`/`JsonlKvBackend<FsCap>`、`SafePath` 约束、拒绝保留会话域（`session`/`sessions`）隔离非会话存储（6 单元，纯 `std`）；本地上游稀疏检出不含 `packages/workspace`/`storage` 源码，按 plan §3 与 `util/workspace-path` + `bundle/base/cordis.patch.yml` 对齐 |
| `util/` + `typert/` | `harness-types` | **子集已落地** | 品牌 ID、`SafePath`、`ErrorCode` 注册表、五字段结构化 `HarnessError`（8 单元，纯 `std`）；无 `typert` 运行时类型图注册表 |
| `boot/` | `harness-cli` | **子集已落地** | `CmdlineArgs`/`AppExit`/`AppReady`、launcher 参数纯切分、`run_headless`/`run_demo`/`run_cli_with_env`/`run_cli_with_host`、`LiveHost` + 编码工具、`--config`/`--patch`/`--dump-config` 磁盘接线、`MessagesProvider` env 装配、`--smoke-live` 门控冒烟入口与脱敏报告、`--contract-diff` 入口与 `harnessx` 二进制（25 单元 + 6 `contract_e2e` + 3 `live_coding_e2e` + 4 `disk_config_e2e` + 3 `loopback_smoke`）；无磁盘 `.env` 分层加载 / 交互式 TUI |

## 3. 四条不变式核对（AGENTS.md §4）

| 不变式 | 状态 | 证据 |
|---|---|---|
| #1 Model-Visible Means Logged | **已满足（当前子集）** | `AgentLoop::commit_message` 先写 `AgentLogSink` 再进 `history`/`LlmProvider::complete`；`contract_e2e.rs`、`live_coding_e2e.rs` 与 `loopback_smoke.rs` 均实测断言（含 `loopback_smoke.rs` 每次 HTTP 请求抵达 mock 端点时线级直读磁盘 `sessions/smoke.jsonl` 确认已先落盘）；`harness-storage` 显式拒绝 `session`/`sessions` 域防绕过只追加日志 |
| #2 Deny-by-Default Capabilities | **已满足** | 插件/工具/YAML 解析条目默认 `caps = []`；`CapabilityGate::deny_all` 默认拒绝；`ApprovalService` 默认 fail-closed、`allowed-once` 不写永久 `Grant`；静态 `PreToolDecision::Deny`/`ToolGuard` 先于审批弹窗；`LiveHost` 默认拒全部能力，编码工具未授权不触盘/不启进程；`MessagesProvider` 仅经 `CredentialRef` 引用 env 名，缺失 fail-closed，TLS 证书校验不可关闭；默认 CLI 调用拒绝非回环公网端点，必须显式 `--smoke-live` 门控 |
| #3 Zero Ambient Side Effects in Core | **已满足** | `harness-types` / `harness-caps`（除显式宿主实现 `live.rs`） / `harness-log` / `harness-cordis` / `harness-core` / `harness-llm` / `harness-settings` / `harness-storage` 保持**零外部依赖纯 `std`**；外部依赖严格隔离在边缘 crate（`yaml-rust2` 仅在 `harness-config` 并仅由 `harness-cli` 装配层引入；`ureq`/`rustls`/`serde`/`serde_json` 仅在 `harness-transport` 并仅由 `harness-cli` 装配层引入）；`harness-core` 及 `crates/harness-cli/src/` 全部库模块零直接 `std::fs`/`SystemTime`/`Command`/`std::net`/`std::env`/`unsafe`，磁盘读取经 `LiveDiskConfigHost` -> `LiveHost` (`FsCap`) -> `FsCapConfigReader` 完成，进程参数与 `current_dir` 仅在 `crates/harness-cli/src/main.rs` 边沿注入 |
| #4 Explicit Resource Consumption | **已满足（当前子集）** | `ActiveSession` (`#[must_use]` + `finish(self)`/`abort(self)` + Drop 断言)、`AgentLoop` (`#[must_use]` + `close(self)`)、`FiberHandle`/`Disposable` (`#[must_use]` + `dispose(self)`，含 `boot.rs`/`config_wiring.rs` 显式释放预设注册 `Disposable`)；M2 持久 PTY / 文件锁待续 |

## 4. 0.1.0 发版门禁结论（待 Muse 审核、Gemini 最高模型复核与所有者拍板）

- **当前进展**：按所有者 2026-12-27 拍板，M1.5 全部四批 10 张任务卡（`M1.5-001`~`M1.5-010`）均已实现并自测通过：
  - P0 脊柱 10 组包组**已全部建 crate 落地子集**（workspace 共 11 crates，**211 测试全绿**）；
  - CLI `--config`/`--patch`/`--dump-config` 已真正接入 `harness-config` -> `Loader::plan`（fail-closed、零回退、脱敏输出、真实二进制测试全绿）；
  - 本地回环冒烟已实跑通过（`127.0.0.1` mock Messages SSE + 磁盘 `cordis.yml`/`cordis.patch.yml` + `LiveHost` `fs_write`/`fs_read`/`shell` 门禁 + 线级不变式 #1 磁盘日志核验 + 脱敏输出），公网 `--smoke-live` 门控入口与 `docs/smoke-runbook.md` / `tools/smoke/run-live-smoke.sh` 已就绪；
  - 跨进程 DSH `0.4.0rc1` Node vs HarnessX `harnessx --contract-diff` 实跑 **45/45 行一致（exit 0）**。
- **仍存在的客观未覆盖面（供拍板透明知情）**：
  1. 公网付费 DeepSeek 端点实 key 联网冒烟尚未执行（待所有者确认端点/模型/key/额度后经 `--smoke-live` 或 `./tools/smoke/run-live-smoke.sh` 一键实跑）；
  2. 跨进程 Node 自动 diff 目前覆盖 `vendor/cordis` 子集，未覆盖完整 `AgentLoop` + v4 66 事件全量会话回放与 `proptest`；
  3. YAML `!!js` 标签表达式显式拒绝（无内嵌 JS 求值器），运行期动态插件实例化/HMR 与 OS 沙盒/持久 PTY 排在后续里程碑。
- **发版状态**：**本批不打 tag、不改 `0.1.0-dev.1` 版本号**。待 Muse 审核 + Gemini 最高模型复核无阻塞项，且所有者完成公网实 key 冒烟/拍板确认后，再打 `v0.1.0` 正式 tag（锚定 DSH `0.4.0rc1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`）并进入 M2。
