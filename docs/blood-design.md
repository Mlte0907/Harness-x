# Blood 设计思路在 HarnessX 的落地

> 定位：Blood（[anomalyco/blood](https://github.com/anomalyco/blood)，agent-first 系统语言，本机实装 0.0.23）提供**纪律**，不提供主干。原因：pre-alpha、1.0 前无兼容承诺、所有权检查有已知漏洞、TLS/加密包未审计——Harness 直接持有用户 API Key、Shell PTY 与文件系统权限，API key 不进 Blood。Blood 本体只允许以零 TLS 独立进程（stdio MCP / JSON-RPC）做可选 sidecar（M6）。
>
> 本文件逐条记录每条 Blood 思路对应 HarnessX 哪个模块/机制与落地状态。状态口径：未开始 / 进行中 / 已落地。**当前全部未开始（M0 未启动）**，下表是设计映射，不是完成声明。

## 逐条映射

### 1. caps / Grant 显式权限审批 → 权限网关

- Blood 原型：`blood pkg add` 拒绝静默写入，强制列出 `caps`/`Grant`，供应链权限显式审批；`package.blood` 的 caps 能力沙盒（.Fs/.Net/.Db 限权，越权 check 拒绝）。
- HarnessX 落地：`harness-caps` 权限网关。插件/MCP 安装时解析权限清单（`plugins.lock.toml` 式声明：`caps`、`allowed_paths`、`denied_caps`），未授权拒绝激活；运行期网关统一拦截，子进程默认清空敏感环境变量、限制工作目录，沙盒后端（bwrap/Landlock/Seatbelt）兜底。
- 对应不变式：#2 Deny-by-Default Capabilities。
- 状态：未开始（M0 建模型，M1 审批流）。

### 2. needs / provide 静态能力收口 → HostCaps

- Blood 原型：函数声明 `needs { ... } fails { ... }`，能力在编译期解析、显式注入，无环境副作用。
- HarnessX 落地：极窄 `HostCaps` Trait 聚合 Fs/Clock/Net/Process/Db 等细粒度 Cap；`harness-core` 只依赖注入的 HostCaps，禁止直接 `std::fs`/`SystemTime`/`Command`/网络。生产注入 `LiveHost`，测试与回放注入 `SimHost`。
- 对应不变式：#3 Zero Ambient Side Effects in Core。
- 状态：未开始（M0）。

### 3. append-only 日志为唯一事实源 → Session Log

- Blood 关联思路：确定性、可回放的状态演进（与 DSH 的 append-only session log 同向）。
- HarnessX 落地：`harness-log` 只追加 Session Log（SQLite/JSONL）；任何模型可见内容先落盘；会话可从日志完整重建、Fork、确定性回放；契约对照测试比对事件序列。
- 对应不变式：#1 Model-Visible Means Logged。
- 状态：未开始（M0）。

### 4. 线性类型 → Typestate 消费型 API

- Blood 原型：linear 资源必须被显式消费，不能静默丢弃。
- HarnessX 落地：会话事务、PTY 子进程、文件锁等关键资源用 Typestate + 消耗 `self` 的终结方法（`finish(self)`/`abort(self)`/`close(self)`/`commit(self)`）+ `#[must_use]` + 测试期 Drop 断言，防静默泄漏。
- 对应不变式：#4 Explicit Resource Consumption。
- 状态：未开始（M0 会话机，M2 PTY）。

### 5. 属性缩减 + verify 模型检测 → 确定性验证闭环

- Blood 原型：属性测试自动缩减反例、`verify` 有限状态模型检测。
- HarnessX 落地：`harness-verify`——proptest（分页/截断/token 预算/序列化/路径归一化，失败缩减固化回归）、契约对照测试（DSH 基线 vs HarnessX）、SimHost 确定性回放 CI 必过、契约套件双跑 SimHost 与真实临时目录。stateright 降为可选，仅权限审批状态机出现真实并发 bug 时引入。
- 状态：未开始（M0 起，贯穿各阶段）。

### 6. 确定性并发 / 虚拟时钟 → SimHost

- Blood 原型：确定性调度与可复现测试。
- HarnessX 落地：内存 HostCaps + 虚拟时钟（`tokio::time::pause` 等）回放真实会话日志；并发工具调用取消不遗留孤儿进程纳入验收。
- 状态：未开始（M0）。

### 7. agent-first 工程面 → AGENTS.md + 对照表 + 结构化报错

- Blood 原型：仓库带 `skills/blood`（「别这样写」对照表防模型带 Rust 习惯、标准库精确签名防猜 API）、项目自带 `AGENTS.md`、报错短且结构化（expected/found + 位置，直指改法）、`blood map --sig` 一次拿全上下文、改完 `blood test` 内循环极短。
- HarnessX 落地：仓库根 `AGENTS.md`（分工、不变式、「别这样写」对照表、任务卡格式）；模块对照表（plan §3）即 skill 式防带偏清单；`harness-types` 结构化错误码；任务卡要求引用 DSH 源码路径防编 API；契约测试内循环。
- 状态：**已落地（文档层）**——AGENTS.md 与对照表已随仓库初始化建立；错误码结构化未开始（M0 `harness-types`）。

### 8. 编译期所有权 / 无 GC / 小二进制 → Rust 主干

- Blood 与 Rust 同生态位（无 GC、编译期所有权、原生 + Wasm）。选 Rust 因 Harness 需要 `dyn Trait` 动态工具表、一等闭包、异步状态机与稳定生态——这正是 Blood 为消除生命周期标注主动移除的部分，也是纯 Blood 重写承接不了 Cordis 动态插件树的根本原因。
- 状态：路线已定，代码未开始。

## 可选 Blood sidecar（M6）

纯本地代码/日志检索 MCP 工具，零 TLS、零 FFI，独立目录构建、不进主 CI，移除时主干零改动。做之前先跑 spike：`bsqlite` 存取 + caps 限权 + 并发写，验收 build<1s / 不丢数据 / 越权被拒；spike 不过就砍掉 sidecar，只保留纪律移植。SQLite 包名口径：spike 用 `bsqlite`（底层），需要统一接口再上 `sql.sqlite`。
