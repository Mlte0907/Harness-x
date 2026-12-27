# HarnessX

> 读者：Agent。本仓库全部代码由 Agent 编写、全部文档写给 Agent 看；项目所有者不读代码、不碰代码，只拍板。开工入口是 [AGENTS.md](AGENTS.md)，不是本文件；本文件是定位与索引。

## 定义

- 项目：HarnessX = DeepSeek Harness (DSH) 的 Rust 全量移植重构版。
- 上游：https://github.com/deepseek-ai/deepseek-harness （TypeScript + Cordis，MIT，developer preview，破坏性变更会有）
- 规则：功能与上游对齐；上游更新什么，本项目同步什么（分级见 plan §4.3）。
- 主干：Rust。Blood 只提供设计纪律（见 docs/blood-design.md）与可选零 TLS sidecar（M6）；禁止用 Blood 写主干、禁止 Blood 碰 TLS/API key。
- 当前状态（2026-12-27）：`M1 全部 11 卡已实现（待审/待 0.1.0 阶段门拍板）`，M0 阶段门闭环，M1-001~008 已合并 + M1-009~011 已实现待审（workspace 7 crates：`harness-types` / `harness-caps` / `harness-log` / `harness-cordis` / `harness-core` / `harness-llm` / `harness-cli` + `harnessx` 二进制，含端到端契约对照集成测试、`docs/m1-acceptance.md` 与 A1/A2 Advisory 修复，139 测试全绿，开发构建 `0.1.0-dev.1`，零外部依赖）；与 [AGENTS.md](AGENTS.md) 口径一致。

## 版本映射（精确规则见 UPSTREAM.md）

```text
anchor:        DSH 0.4.0rc1 = HarnessX 0.1.0
increment:     patch only, 0.1.0 -> 0.1.1 -> 0.1.2 -> ... (no cap, no carry)
minor/major:   owner decision only
upstream release != HarnessX release; patch+1 only on HarnessX release
dev builds:    0.1.0-dev.N (does not consume patch)
0.1.0 gate:    P0 spine aligned to DSH 0.4.0rc1 + contract tests pass (end of M1)
```

## 四条不变式（违反 = 审核打回）

1. `Model-Visible Means Logged`：进模型上下文的消息/工具输出/审批/错误先落 append-only Session Log；会话可重建/Fork/确定性回放。
2. `Deny-by-Default`：外部工具/插件默认 `caps = []`；清单声明 + 用户批准后才放行。
3. `Zero Ambient Side Effects`：`harness-core` 禁止直接 `std::fs` / `SystemTime` / `Command` / 网络客户端；副作用经注入的 `HostCaps`。
4. `Explicit Resource Consumption`：会话/PTY/文件锁用 Typestate 消费型 API（`close(self)` / `commit(self)`）显式终结。

## 模块对照表索引

全量对照表（57 包组、P0–P3 分级、目标 crate、难度）在 [docs/harnessx-plan-v3.md](docs/harnessx-plan-v3.md) §3。派单只认该表；表外模块先登记再派单。

P0 脊柱 crate：`harness-cordis`（Cordis 语义子集）/ `harness-core` / `harness-log` / `harness-llm` / `harness-caps` / `harness-settings` / `harness-storage` / `harness-types` / `harness-cli`。

## Blood 纪律索引

逐条映射（Blood 思路 → 本项目机制 → 落点模块 → 状态）在 [docs/blood-design.md](docs/blood-design.md)。摘要：

```text
caps/Grant        -> harness-caps 权限网关（默认拒绝、清单声明、用户批准）
needs/provide     -> HostCaps trait（LiveHost 生产 / SimHost 测试回放）
append-only log   -> harness-log（唯一事实源）
linear types      -> Typestate + #[must_use] + Drop 断言
verify/property   -> harness-verify（proptest + 契约对照 + 确定性回放）
agent-first       -> AGENTS.md + 对照表 + 结构化错误码（harness-types）
```

## 文档索引（一次拿全上下文的顺序）

1. [AGENTS.md](AGENTS.md)：入口。分工、流水线、任务卡格式、审核门禁、禁编 API、跟版流程。
2. [docs/harnessx-plan-v3.md](docs/harnessx-plan-v3.md)：实施方案全文（对照表 §3、跟版 §4、流水线 §5、路线 M0–M6 §6、验证 §7、止损 §8）。
3. [docs/blood-design.md](docs/blood-design.md)：Blood 纪律逐条落地与状态。
4. [UPSTREAM.md](UPSTREAM.md)：基线与版本映射表（每次发版追加一行）。

## 分工（详见 AGENTS.md）

```text
agy    : write code (per task card) -> diff + self-test report
Muse   : review vs upstream source + contract tests -> merge/release
Gemini : re-review architecture/coverage (highest model) -> blocking/advisory
owner  : decisions only, 5h/day window; no code reading, no code touching
gate   : contract tests pass AND Muse approve AND Gemini no blockers
```

## License

MIT（上游 DSH 为 MIT；Web 前端复用上游构建产物基于此）。
