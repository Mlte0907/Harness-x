# M1 / HarnessX 0.1.0 阶段门验收清单（如实核对）

> 核对日期：2026-12-27
> 当前构建：`0.1.0-dev.1`（**未打 tag、未改版本号**；正式 0.1.0 发版待所有者拍板）
> 对齐基线：DSH `0.4.0rc1`（tag `dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`）
> 核对依据：`docs/harnessx-plan-v3.md` §3 P0 对照表、§6 M1 验收标准、§7 验证闭环；`AGENTS.md` §4 四条不变式。

## 1. plan §6 M1 四项核心验收逐项核对

| # | plan §6 M1 验收项 | 状态 | 已落地证据路径 | 真实缺口（未粉饰） |
|---|---|---|---|---|
| 1 | 端到端真实编码任务跑通 | **部分** | `crates/harness-cli/src/boot.rs`（`run_headless` / `run_demo`）、`crates/harness-cli/src/main.rs`（`harnessx` 二进制）、`crates/harness-cli/tests/contract_e2e.rs`、`crates/harness-core/src/agent_loop/driver.rs` | ① 无真实网络 LLM 传输（`harness-llm` 仅纯 std 抽象/SSE 解析/重试/脱敏/`MockProvider`，未接审计级 TLS HTTP 客户端，尚未实调 DeepSeek/OpenAI API）；② 无真实编码工具（`shell`/`fs` 工具排在 M2，当前无真实文件读写与命令执行）；③ 无 `LiveHost` 真实宿主实现（当前仅内存 `SimHost`） |
| 2 | 未授权工具必被拦截 | **已满足** | `crates/harness-caps/src/gate.rs`（`CapabilityGate::deny_all`）、`crates/harness-caps/src/approval.rs`（`ApprovalService` 默认 fail-closed、`allowed-once` 不写永久 `Grant`、1:1 `asked`/`decided`）、`crates/harness-core/src/tools/registry.rs`（`ToolsService::dispatch_classified` 门禁拦截 + `PreToolDecision::Deny`/`ToolGuard` 先于审批弹窗）、`crates/harness-core/src/agent_loop/driver.rs`（拦截回填 `is_error=true`，审计 sink 故障直接中止 turn）、`crates/harness-cli/tests/contract_e2e.rs` | 无阻塞缺口（注：M2 引入真实子进程/文件系统工具后仍需补沙盒逃逸与环境清理验证） |
| 3 | `cordis.yml` 预设可加载 | **部分** | `crates/harness-cordis/src/preset.rs`（`PresetDefinition`、`entry_list_problem` 递归校验、`AgentPresetRegistry` 注册/排序/default 健康回退/broken 隔离、`to_entry_group`/`build_loader`/`plan`）、`crates/harness-cordis/src/loader.rs`（M1-001 拓扑计划与环检测）、`crates/harness-cli/src/launcher.rs`（`--profile`/`--patch`/`--from-default-profile`/`--dump-config*` 纯切分） | ① 未实现磁盘 `cordis.yml` / `cordis.patch.yml` YAML 文本解析、`cordis:include` 文件包含与 `!!js` 表达式求值（因 M1 纯 std 零外部依赖约束暂缓）；② 未实现 `bundle/base` 多层 patch 合并与真实插件实例化（当前仅 `PlanStubPlugin` 拓扑计划阶段） |
| 4 | 契约对照测试对 rc1 基线通过 | **部分** | `crates/harness-cli/tests/contract_e2e.rs`（对照 DSH `0.4.0rc1` 源码契约的端到端脚本测试：preset->loader plan->tools->approval->agent loop->session log 事件序列、不变式 #1 日志先于模型可见、确定性双跑字节一致回放）、`crates/harness-log/src/log.rs`（`SimHost` 与真实临时目录契约双跑） | ① 尚未搭建 plan §7 要求的「同一任务脚本同时驱动 DSH `0.4.0rc1` Node 基线进程与 HarnessX 进程并自动 diff 两者 session log 事件序列」的跨进程自动对照框架；② 尚未引入 `proptest` 属性缩减测试与 DSH v4 完整 66 事件 `SessionEventMap` 对齐 |

## 2. plan §3 P0 脊柱对照表覆盖核对（10 组）

| DSH P0 包组 | 目标 crate | 状态 | 覆盖范围与缺口 |
|---|---|---|---|
| `vendor/` (Cordis) | `harness-cordis` | **子集已落地** | 上下文树、服务注册表、Inject、fiber 生命周期、LIFO 可逆 effect、事件总线（无 `parallel`）、`Loader::plan`；无动态 ESM import / HMR / `cordis:include` 文件加载 |
| `core/` | `harness-core` | **子集已落地** | `ToolsService` + 门禁/预后置决策/单调守卫、`AgentLoop` 同步驱动 + `AgentInbox` + 显式 `close(self)`；无 JSON Schema 校验、异步流式并发工具批处理、prompt/sessions 完整投影 |
| `session/` | `harness-log` | **子集已落地** | 6 变体 append-only `SessionEvent`、`MemoryLog`/`JsonlLog<FsCap>`、`ActiveSession` Typestate (`finish`/`abort`)；无 SQLite 后端、v4 Header、66 事件全集与 Fork |
| `llm/` | `harness-llm` | **子集已落地** | 消息/内容块、`CallConfig`/`LlmError` + 密钥脱敏、纯重试策略、纯 std SSE 帧解析与 `Assembler`、`MockProvider`；无真实 TLS HTTP 传输与 prompt cache 拼装 |
| `interaction/` | `harness-caps` + `harness-cli` | **子集已落地** | `CapabilityGate`/`HostCaps`/`SimHost`、`ApprovalService` 同步应答链 + 1:1 审计、`permission-presets` 类型校验；无交互式 TUI/ask-user/commands |
| `preset/` + `bundle/` | `harness-cordis` | **子集已落地** | `PresetDefinition`、`entry_list_problem`、`AgentPresetRegistry` + `Loader::plan` 衔接；无 YAML 解析与 `cordis.patch.yml` 多层 patch 合成 |
| `settings/` + `credentials/` | `harness-settings` | **未开始** | P0 表列项尚未建 crate（尚无用户设置、凭据引用存储、`.env` 分层加载与人工授权流） |
| `workspace/` + `storage/` | `harness-storage` | **未开始** | P0 表列项尚未建 crate（尚无工作区实体与非会话存储 hub） |
| `util/` + `typert/` | `harness-types` | **子集已落地** | 品牌 ID、`SafePath`、`ErrorCode` 注册表、五字段结构化 `HarnessError`；无 `typert` 运行时类型图注册表 |
| `boot/` | `harness-cli` | **子集已落地** | `CmdlineArgs` 不可变快照、`AppExit`、`AppReady`、launcher 参数纯切分、`run_headless`/`run_demo` 离线组装与 `harnessx` 二进制；无 `loadLayeredEnv` / `installFailLoud` / `renderConfigDump` / 磁盘 profile 加载 |

## 3. 四条不变式核对（AGENTS.md §4）

| 不变式 | 状态 | 证据 |
|---|---|---|
| #1 Model-Visible Means Logged | **已满足（当前子集）** | `AgentLoop::commit_message` 先写 `AgentLogSink` 再进 `history`/`LlmProvider::complete`；`contract_e2e.rs::e2e_contract_invariant1_log_committed_before_model_sees_context` 实测断言（含日志失败 fail-closed 阻断模型调用） |
| #2 Deny-by-Default Capabilities | **已满足** | 所有插件/工具默认 `caps = []`；`CapabilityGate::deny_all` 默认拒绝；`ApprovalService` 默认 fail-closed；`allowed-once` 不写永久 `Grant`；静态 `PreToolDecision::Deny`/`ToolGuard` 先于审批弹窗 |
| #3 Zero Ambient Side Effects in Core | **已满足** | 全部库 crate（含 `harness-cli` lib 层）零 `std::fs`/`SystemTime`/`Command`/`std::net`/`unsafe`；仅 `crates/harness-cli/src/main.rs` 使用 `std::env::args`、`println!`/`eprintln!`、`std::process::exit`；零外部依赖纯 `std` |
| #4 Explicit Resource Consumption | **已满足（当前子集）** | `ActiveSession` (`#[must_use]` + `finish(self)`/`abort(self)` + Drop 断言)、`AgentLoop` (`#[must_use]` + `close(self)`)、`FiberHandle`/`Disposable` (`#[must_use]` + `dispose(self)`) |

## 4. 0.1.0 发版门禁结论（交所有者拍板）

- **当前结论**：M1 四批 11 张任务卡（`M1-001`~`M1-011`）已闭环纯 `std` P0 核心骨架与离线端到端契约验证，**尚未满足 plan §6 对正式 `0.1.0` 的全部严苛验收条件**（尚缺：① 真实 TLS LLM provider 传输；② `cordis.yml` / `cordis.patch.yml` YAML 解析加载；③ P0 表中 `harness-settings` 与 `harness-storage` 两 crate；④ 与 DSH `0.4.0rc1` Node 进程的跨进程自动契约 diff；⑤ 真实 `LiveHost` 与编码工具）。
- **建议分支（待所有者拍板，本批不打 tag、不改 `0.1.0-dev.1` 版本号）**：
  - **路径 A（严格守 plan §6 门禁）**：保持 `0.1.0-dev.N`，在进入 M2 前追加 M1.5 收口批次（引入受审外部依赖：TLS HTTP / YAML / serde，补齐 `harness-settings`、`harness-storage`、`LiveHost` 与真实 DeepSeek API + 跨进程 rc1 对照），全部绿灯后再打 `0.1.0` tag。
  - **路径 B（阶段切分）**：保持 `0.1.0` 定义不变但先按当前纯 std 骨架推进 M2 基础工具，把真实 TLS / YAML / 跨进程对照与 `0.1.0` 正式 tag 合入下一阶段门。
