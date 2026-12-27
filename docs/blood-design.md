# Blood 设计思路在 HarnessX 的落地

> 定位：Blood（[anomalyco/blood](https://github.com/anomalyco/blood)，agent-first 系统语言，本机实装 0.0.23）提供**纪律**，不提供主干。原因：pre-alpha、1.0 前无兼容承诺、所有权检查有已知漏洞、TLS/加密包未审计——Harness 直接持有用户 API Key、Shell PTY 与文件系统权限，API key 不进 Blood。Blood 本体只允许以零 TLS 独立进程（stdio MCP / JSON-RPC）做可选 sidecar（M6）。
>
> 本文件逐条记录每条 Blood 思路对应 HarnessX 哪个模块/机制与落地状态。状态口径：未开始 / 进行中 / 已落地。**当前状态（2026-12-27）：M1 全部 11 卡已实现（待审/待 0.1.0 阶段门拍板）**，M0 阶段门闭环，M1-001~008 已合并 + M1-009~011 已实现待审（workspace 7 crates：`harness-types` / `harness-caps` / `harness-log` / `harness-cordis` / `harness-core` / `harness-llm` / `harness-cli` + `harnessx` 二进制与端到端契约对照测试，139 测试全绿，开发构建 `0.1.0-dev.1`，零外部依赖），与 `AGENTS.md` 一致；下表反映当前各条纪律的实际落地状态。

## 逐条映射

### 1. caps / Grant 显式权限审批 → 权限网关

- Blood 原型：`blood pkg add` 拒绝静默写入，强制列出 `caps`/`Grant`，供应链权限显式审批；`package.blood` 的 caps 能力沙盒（.Fs/.Net/.Db 限权，越权 check 拒绝）。
- HarnessX 落地：`harness-caps` 权限网关。插件/MCP 安装时解析权限清单（`plugins.lock.toml` 式声明：`caps`、`allowed_paths`、`denied_caps`），未授权拒绝激活；运行期网关统一拦截，子进程默认清空敏感环境变量、限制工作目录，沙盒后端（bwrap/Landlock/Seatbelt）兜底。
- 对应不变式：#2 Deny-by-Default Capabilities。
- 状态：进行中（M0-003 `harness-caps` 已合并 `Cap` / `Grant` / `CapabilityGate` 默认全拒绝模型与 `ApprovalPolicy` / `ApprovalOutcome`；M0-005/006 `harness-cordis` 已合并插件默认 `caps = []` 挂载、`GatedHostCaps` 与 `plugin_with_grants` 能力单调衰减校验；M1-002/007/011 已实现 `ToolsService` 工具门禁（静态 `PreToolDecision::Deny`/`ToolGuard` 先于审批弹窗）、`ApprovalService` 审批 seam（单调请求 ID、成对 `asked`/`decided` 审计、同步应答链、`allowed-once` 不写永久 Grant）与 `permission-presets` 类型校验；清单解析与沙盒后端待续）。

### 2. needs / provide 静态能力收口 → HostCaps

- Blood 原型：函数声明 `needs { ... } fails { ... }`，能力在编译期解析、显式注入，无环境副作用。
- HarnessX 落地：极窄 `HostCaps` Trait 聚合 Fs/Clock/Net/Process/Db 等细粒度 Cap；`harness-core` 只依赖注入的 HostCaps，禁止直接 `std::fs`/`SystemTime`/`Command`/网络。生产注入 `LiveHost`，测试与回放注入 `SimHost`。
- 对应不变式：#3 Zero Ambient Side Effects in Core。
- 状态：进行中（M0-003 `harness-caps` 已合并 `FsCap` / `ClockCap` / `ProcessCap` / `HostCaps` trait 与 `SimHost`；M0-005/006 `harness-cordis` 已合并根上下文显式 `root_with_host` 注入与受控 `GatedHostCaps`，生产代码零直接 I/O；`LiveHost` 与 `harness-core` 接入待续）。

### 3. append-only 日志为唯一事实源 → Session Log

- Blood 关联思路：确定性、可回放的状态演进（与 DSH 的 append-only session log 同向）。
- HarnessX 落地：`harness-log` 只追加 Session Log（SQLite/JSONL）；任何模型可见内容先落盘；会话可从日志完整重建、Fork、确定性回放；契约对照测试比对事件序列。
- 对应不变式：#1 Model-Visible Means Logged。
- 状态：进行中（M0 首批 `harness-log` 已合并 `SessionEvent` / `AppendOnlyLog` / `MemoryLog` / `JsonlLog`；完整 v4 Header / 66 事件对齐与 SQLite / Fork 待续）。

### 4. 线性类型 → Typestate 消费型 API

- Blood 原型：linear 资源必须被显式消费，不能静默丢弃。
- HarnessX 落地：会话事务、PTY 子进程、文件锁等关键资源用 Typestate + 消耗 `self` 的终结方法（`finish(self)`/`abort(self)`/`close(self)`/`commit(self)`）+ `#[must_use]` + 测试期 Drop 断言，防静默泄漏。
- 对应不变式：#4 Explicit Resource Consumption。
- 状态：进行中（M0-004 `harness-log` 已合并 `ActiveSession` Typestate + `finish(self)` / `abort(self)` + `ClosedSession` 只读 `replay()` 视图 + `#[must_use]` + `Drop` 断言；M0-005/006 `harness-cordis` 已合并 `#[must_use]` `FiberHandle` 显式 `dispose()` 与 LIFO 可逆 `EffectScope` / `Disposable`；M2 PTY / 文件锁待续）。

### 5. 属性缩减 + verify 模型检测 → 确定性验证闭环

- Blood 原型：属性测试自动缩减反例、`verify` 有限状态模型检测。
- HarnessX 落地：`harness-verify`——proptest（分页/截断/token 预算/序列化/路径归一化，失败缩减固化回归）、契约对照测试（DSH 基线 vs HarnessX）、SimHost 确定性回放 CI 必过、契约套件双跑 SimHost 与真实临时目录。stateright 降为可选，仅权限审批状态机出现真实并发 bug 时引入。
- 状态：进行中（M0 首批已在 `harness-log` 落地 `SimHost` 与真实临时目录契约双跑单测；M1-010 已在 `crates/harness-cli/tests/contract_e2e.rs` 落地纯内存端到端契约对照与确定性双跑字节一致回放；`harness-verify`、proptest 与跨进程 DSH rc1 对照待续）。

### 6. 确定性并发 / 虚拟时钟 → SimHost

- Blood 原型：确定性调度与可复现测试。
- HarnessX 落地：内存 HostCaps + 虚拟时钟（`tokio::time::pause` 等）回放真实会话日志；并发工具调用取消不遗留孤儿进程纳入验收。
- 状态：进行中（M0 首批 `harness-caps` 已合并内存 FS + 虚拟时钟 + 进程模拟 `SimHost`；异步调度与并发取消验收待续）。

### 7. agent-first 工程面 → AGENTS.md + 对照表 + 结构化报错

- Blood 原型：仓库带 `skills/blood`（「别这样写」对照表防模型带 Rust 习惯、标准库精确签名防猜 API）、项目自带 `AGENTS.md`、报错短且结构化（expected/found + 位置，直指改法）、`blood map --sig` 一次拿全上下文、改完 `blood test` 内循环极短。
- HarnessX 落地：仓库根 `AGENTS.md`（分工、不变式、「别这样写」对照表、任务卡格式）；模块对照表（plan §3）即 skill 式防带偏清单；`harness-types` 结构化错误码；任务卡要求引用 DSH 源码路径防编 API；契约测试内循环。
- 状态：进行中——文档层（`AGENTS.md` 与对照表）已落地；M0 首批 `harness-types` 已合并 `ErrorCode` 注册表与五字段结构化 `HarnessError`；契约测试内循环待续。

### 8. 编译期所有权 / 无 GC / 小二进制 → Rust 主干

- Blood 与 Rust 同生态位（无 GC、编译期所有权、原生 + Wasm）。选 Rust 因 Harness 需要 `dyn Trait` 动态工具表、一等闭包、异步状态机与稳定生态——这正是 Blood 为消除生命周期标注主动移除的部分，也是纯 Blood 重写承接不了 Cordis 动态插件树的根本原因。
- 状态：进行中（M0-001~006 + M1-001~011 Rust Cargo workspace 7 crates：`harness-types` / `harness-caps` / `harness-log` / `harness-cordis` / `harness-core` / `harness-llm` / `harness-cli` + `harnessx` 二进制，139 测试全绿，零外部依赖）。

## 可选 Blood sidecar（M6）

纯本地代码/日志检索 MCP 工具，零 TLS、零 FFI，独立目录构建、不进主 CI，移除时主干零改动。做之前先跑 spike：`bsqlite` 存取 + caps 限权 + 并发写，验收 build<1s / 不丢数据 / 越权被拒；spike 不过就砍掉 sidecar，只保留纪律移植。SQLite 包名口径：spike 用 `bsqlite`（底层），需要统一接口再上 `sql.sqlite`。
