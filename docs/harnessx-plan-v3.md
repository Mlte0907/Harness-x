# HarnessX：重构版 DSH 全量移植实施方案 v3

> **文档日期**：2026-12-27
> **项目名（主人拍板）**：**HarnessX**。
> **版本锚点（主人拍板）**：**DSH 0.4.0rc1 = HarnessX 0.1.0**。基线直接钉 DSH 0.4.0rc1，不等 0.4.0 正式版。HarnessX 版本号只按最小版号（patch 位）递增：0.1.0 → 0.1.1 → 0.1.2 → ……，不因上游版本跳跃而跳 minor。映射规则见 §1.3。
> **定位（主人拍板）**：重构版 DSH，走**全量移植**路线——功能与 DSH 本体（deepseek-ai/deepseek-harness）对齐，**DSH 更新什么，我们就更新什么**。
> **工时与分工（主人拍板）**：**每天 5 小时**（不是每周）。**agy（Antigravity CLI）写代码、Muse（小心）审核、Gemini 最高模型复核**。流水线与额度降级见 §5。
> **技术路线（沿用 v1/v2 结论，不推翻）**：Rust 为生产主干；系统性移植 Blood 的工程纪律（caps/Grant 显式权限审批、needs/provide 静态能力收口、线性资源、确定性测试）；Blood 本体只做进程外 sidecar（stdio MCP / JSON-RPC，无 TLS），不做进程内 FFI、不做纯 Blood 重写。
> **前置材料**：v1 方案 `Rust_Blood_Dsh_Harness_Architecture_Plan_0_vn0x.md`；v2 方案 `blood-dsh-rewrite-plan-v2.md`；Gemini 方案审查 `blood-rewrite-dsh-plan.md`。
> **v3 相对 v2 的变更**：①项目定名 HarnessX、版本映射与基线钉 rc1；②工时账按每天 5h 重算日历；③新增 agy/Muse/Gemini 三方流水线与额度降级；其余（57 包组对照表、跟版四级、熔断线、四条不变式、Blood sidecar 可选）沿用 v2。

---

## 0. 先说清三件事实（决定成败，不粉饰）

1. **DSH 本体规模远超「一个 harness」**。2026-12-27 实查仓库：2026-08-13 创建，约 4.5 个月，**32,926 commits、55 个 releases、约 30 万 star**，当前在 0.4.0 系列（alpha/rc 预发布），README 明示 developer preview、**会有兼容性破坏变更**。`packages/` 下有 **57 个能力包组**（见 §3 对照表），另有 `apps/`（cli、web、desktop、desktop-host、desktop-publisher、plugin-market-generator）、`native/`、`python/`（Python SDK）、`vendor/`（Cordis 等 vendored 包）。这是一个团队 + 大量社区贡献者在高速迭代的产品。
2. **每天 5 小时让全量移植从「数年」变成「数月」，但仍追不平上游更新速度**。55 releases / 4.5 个月 ≈ 每月 12 个 release；单个 0.4.0 首个 rc 就汇总了数十项用户/开发者变更，其中多项是破坏性迁移。每天 5h 的流水线（§5）可以把 P0–P2 移植压进约 4–6 个月日历（§3 工时账），但跟版是持续成本：上游每月 12 个 release 的必跟项要从每天 5h 里先扣。跟版机制（§4）让落后**可控、可量化**，不能消除落后；熔断线触发时退回契约兼容（§7）。
3. **Cordis 语义是全量移植最硬的骨头**。DSH 的 everything-is-a-plugin 不是口号：agent loop、工具注册表、session log、模型适配、权限策略全是 Cordis 上下文树上的插件，靠 effect/coeffect 机制实现可逆卸载、热重载、服务依赖解析。Rust 侧没有现成等价物，必须自研一个「Cordis 语义子集」运行时（服务注册表 + fiber 生命周期 + 可逆 effect + 类型化事件）。这块做不出来，后面所有模块都是空中楼阁；做出来，它就是 HarnessX 真正的差异化资产。

---

## 1. 定位、不变式与版本映射

### 1.1 定位写死

- **是什么**：HarnessX 是 DSH 的 Rust 重构版。功能清单以 DSH 本体为准绳，全量移植、逐模块对齐；DSH 新增/变更功能，按 §4 跟版策略同步。
- **不是什么**：不是 DSH 的插件（那是 MemoryX/TeamsX 的位置）；不是契约兼容层（那是熔断后的降级形态，§7）；不是纯 Blood 项目（Blood 只提供纪律与可选 sidecar）。
- **差异化**：同样的功能，Rust 原生单二进制（无 Node 运行时依赖）、Blood 纪律带来的默认拒绝权限网关与确定性回放、append-only 日志为唯一事实源。卖点是「DSH 的功能，Rust 的体格，Blood 的纪律」。
- **命名**：对外项目名与二进制名 `harnessx`；内部 crate 沿用 v2 的 `harness-*` 前缀（`harness-core`、`harness-cordis` 等），不为改名制造无谓 churn。

### 1.2 四条不变式（沿用 v1/v2，全量移植时逐模块守）

1. **Model-Visible Means Logged**：任何送入模型上下文的消息、工具输出、审批结果与错误，先落盘到只追加 Session Log；会话可从日志完整重建、Fork 与确定性回放。
2. **Deny-by-Default Capabilities**：外部工具/插件默认 `caps = []`，清单声明 + 用户显式批准后宿主才放行。
3. **Zero Ambient Side Effects in Core**：`harness-core` 禁止直接 `std::fs` / `SystemTime` / `Command` / 网络客户端；副作用一律经注入的 `HostCaps`。
4. **Explicit Resource Consumption**：会话事务、PTY、文件锁等用 Typestate 消费型 API（`close(self)` / `commit(self)`）。

### 1.3 版本映射规则（v3 新增，主人拍板）

**锚点**：DSH **0.4.0rc1** 对应 HarnessX **0.1.0**。基线直接钉 0.4.0rc1，不等正式版——rc1 就是移植的对齐目标，正式版的差异走跟版队列（§4），不阻塞开工。

**递增规则**：HarnessX 版本号只动 patch 位，逐个递增：0.1.0 → 0.1.1 → 0.1.2 → …… → 0.1.99 → 0.1.100，patch 位不设上限、不进位到 minor。minor/major 位（0.2.0、1.0.0）只在主人明确拍板里程碑时才动，任何上游版本变化都不自动触发。

**映射的含义**：「DSH X = HarnessX Y」表示 HarnessX Y 这一版的对齐基线是 DSH X（功能清单、契约、行为以该 DSH 版本为准绳）。0.1.0 是第一个正式 tag，验收标准是 P0 脊柱对齐 0.4.0rc1 并通过契约对照测试（§6）；在此之前的开发构建用 `0.1.0-dev.N` 内部标记，不消耗 patch 号、不对外宣称 0.1.0 已达成。

**DSH 发新版时 HarnessX 怎么走**：

- 上游发版**不自动**让 HarnessX 递增。HarnessX 只在自己发版（同步批次合并 + 验收通过）时 patch +1。
- **多个 DSH 版本可合并进一个 HarnessX patch**：如上游连发 0.4.1、0.4.2，我们一批同步完，只发一个 0.1.1。
- **一个 DSH 版本也可拆成多个 HarnessX patch**：如 0.5.0 变更巨大，先同步必跟契约发 0.1.3，再同步功能发 0.1.4，两版基线都记 0.5.0、同步范围在 changelog 里分开写。
- 因此 patch 号反映的是**我们的发版次数**，不是与上游的版本距离；落后程度看 `UPSTREAM.md` 映射表，不看版本号差。

**rc 与正式版处理**：

- 基线 rc1 之后上游发 rc2/rc3/0.4.0 正式版，差异一律进跟版队列按 §4.3 分级；同步合并后发下一个 patch（如 0.1.1 对齐 0.4.0 正式版）。**不回头改 0.1.0 的定义**，0.1.0 永远等于 rc1 基线。
- 若正式版与 rc1 差异为零（只改版本号），只在映射表登记，不发空版本；下个 patch 顺带把基线标注推进。
- 上游 alpha/beta/rc 预发布版默认只登记追踪、不进基线；例外是主人拍板的锚点 rc1，以及必跟契约变更只出现在预发布版且阻塞移植时，经主人确认可提前同步。

**基线推进与版本号**：基线只在发版点推进。每次发版在仓库 `UPSTREAM.md` 追加一行映射记录：HarnessX 版本、DSH 基线版本 + commit SHA + 日期、本版同步范围（必跟/排队清单）、跳过的上游版本。阶段门（M0–M6 结束）做一次基线大推进评估：把基线推到当时最新稳定版、清必跟队列，再发一个 patch 标记新基线。

**自有修复**：HarnessX 自己的 bug 修复同样 patch +1，映射表里 DSH 基线不变、类型标「自有修复」，与「上游同步」分开记。changelog 每版分两节：上游同步 / 自有变更。

**示意**（非承诺排期）：

| HarnessX | DSH 基线 | 说明 |
|---|---|---|
| 0.1.0 | 0.4.0rc1 | 锚点，P0 脊柱对齐验收 |
| 0.1.1 | 0.4.0 正式版 | 同步 rc1→正式版差异 |
| 0.1.2 | 0.4.0 正式版 | 自有修复，基线不变 |
| 0.1.3 | 0.4.2 | 合并同步 0.4.1+0.4.2 必跟项 |
| 0.1.4 | 0.5.0 | 0.5.0 必跟契约先行 |
| 0.1.5 | 0.5.0 | 0.5.0 功能补齐 |

### 1.4 v1/v2 结论复核（不推翻，只修正口径）

- **Blood 版本**：本机实装 **0.0.23**（`blood 0.0.23 (#304e45c1)`，2026-12-27 实测）。v1 写的「实测 v0.0.24」及耗时数据在本机未复核，引用时标注为 v1 沙盒数据、待 spike 时在 0.0.23 上重测。Blood 仍是 pre-alpha：1.0 前无兼容承诺、所有权检查有已知漏洞、TLS/加密包未审计——sidecar 零 TLS、API key 不进 Blood，这条不变。
- **SQLite 包名**：`bsqlite` 与 `sql.sqlite` 都存在，前者底层、后者统一接口层建在其上。统一口径：**spike 用 `bsqlite`，需要统一接口再上 `sql.sqlite`**。
- **stateright 降为可选**：验证闭环以 proptest + 契约测试 + 确定性回放为主；stateright 只在权限审批状态机出现真实并发 bug 时再引入。

---

## 2. 分层架构（沿用 v2）

```text
┌─ 适配层 ──────────────────────────────────────────────┐
│ CLI / TUI / Web GUI host / Desktop(Tauri) / SDK / ACP │
├─ 运行时层（全量移植新增）──────────────────────────────┤
│ Cordis 语义子集运行时：上下文树 / 服务注册表 / fiber   │
│ 生命周期 / 可逆 effect / 类型化事件 / 配置组合(cordis.yml)│
├─ 内核层 ──────────────────────────────────────────────┤
│ Agent Loop │ 工具注册表 │ Session Log(append-only)    │
│ 上下文拼装 │ 压缩 │ 权限网关(caps/Grant) │ HostCaps   │
├─ 能力层（DSH 各包组逐个移植，见 §3）──────────────────┤
│ LLM 适配 │ shell/PTY │ fs 工具 │ web │ subagent/team  │
│ MCP host │ skill │ LSP │ sandbox │ jobs │ schedule …  │
├─ 进程外扩展 ──────────────────────────────────────────┤
│ MCP servers │ TS/Python 工具 │ Blood sidecar(零 TLS)  │
└───────────────────────────────────────────────────────┘
```

关键决策（沿用 v2）：

- **JS 插件兼容**：(b) 子进程 Node host 跑 TS 插件为 P2 目标、(c) 不兼容为 P0/P1 现实。先移植本体功能，生态兼容排在核心对齐之后；主人的 MemoryX 等自有插件本来就有 Rust 本体，不受此限。
- **PTC 模式**：需要沙盒 JS 执行环境（rquickjs / deno_core 子进程），独立子系统，P1 排，不阻塞 P0。
- **Web GUI**：Rust host 实现与 DSH 相同的 RPC/wire 协议，**复用 DSH 前端构建产物**（MIT 许可），只移植 host 侧。前端自研列 P3/不做。Desktop 用 Tauri 壳 + 复用 Web 前端，不移植 Electron 细节与签名发布链。

---

## 3. DSH 模块全量对照表（沿用 v2，工时口径更新）

来源：2026-12-27 实查 `packages/` 包组清单（57 组）与 `apps/` 目录。难度按纯移植工时：S=数天，M=约 20–60h，L=约 60–120h，XL=120h+（AI 辅助压缩前）。优先级：P0=没有它不叫 DSH；P1=核心体验；P2=完整度；P3=长尾/可长期落后。流水线按此表逐包派单（§5.2 任务卡）。

### P0：产品脊柱（先移植，约占总工时 40%）

| DSH 包组 | 职责 | Rust crate | 难度 | 备注 |
|---|---|---|---|---|
| `vendor/`(Cordis) | 上下文树、服务、effect、fiber、loader/hmr | `harness-cordis` | XL | 自研语义子集，全项目最硬 |
| `core/` | sessions、prompts、tools、agent 服务、具体 loop | `harness-core` | XL | `dsh-agent-loop` 可替换、扩展依赖 `dsh-agent` |
| `session/` | 持久化 seam+后端、投影、日志标题、会话报告 | `harness-log` | L | append-only 不变式落点 |
| `llm/` | 抽象服务 + provider 适配 | `harness-llm` | L | 审计级 TLS、SSE、prompt cache 拼装 |
| `interaction/` | 审批/交互 seam、权限预设、命令、ask-user | `harness-caps`+`harness-cli` | L | caps/Grant 网关落点 |
| `preset/`+`bundle/` | `cordis.yml` 预设组合、`--profile` patch 层 | `harness-cordis` | M | 配置组合语义 |
| `settings/`+`credentials/` | 用户设置、凭据引用/记录、env/.env、人工授权流 | `harness-settings` | M | 密钥不进日志/错误 |
| `workspace/`+`storage/` | 工作区实体、非会话存储 hub+后端 | `harness-storage` | M | |
| `util/`+`typert/` | 品牌类型、路径/超时等工具；类型图生成与运行时注册表 | `harness-types` | M | typert 在 Rust 侧以 schema 注册表替代 |
| `boot/` | app-bin 启动胶水 | `harness-cli` | S | |

### P1：核心能力（约占 35%）

| DSH 包组 | 职责 | Rust crate | 难度 | 备注 |
|---|---|---|---|---|
| `shell/`+`terminal/`+`subprocess/` | Bash 执行 seam、持久 PTY、进程树 provider | `harness-exec` | L | PTY 跨平台是坑 |
| `fs/` | 文件系统 seam、本地实现、文件工具、发现工具 | `harness-fs` | M | SafePath + caps 门禁 |
| `sandbox/` | 进程隔离 seam，bwrap/Landlock/Seatbelt 后端 | `harness-sandbox` | L | 三平台三套机制 |
| `mcp/` | 外部 MCP server 暴露为原生工具 | `harness-mcp` | M | stdio 先行 |
| `subagent/`+`team/` | 子代理委托工具、共享任务板 | `harness-subagent` | L | 主人 TeamsX 经验可复用 |
| `compaction/`+`context/` | 上下文压缩、工作区指令/时间/引用上下文 | `harness-context` | M | 0.4.0 压缩策略刚大改，跟版敏感 |
| `skill/` | Skill 注册表、本地 provider、目录/加载工具 | `harness-skill` | M | |
| `web/` | 搜索/抓取 provider、web 工具 | `harness-web` | M | |
| `jobs/`+`schedule/`+`goal/` | 后台任务、定时跟进、会话目标持久化 | `harness-jobs` | M | |
| `todo/`+`plan/`+`guard/` | todo_write、计划协作、循环卫生守卫 | `harness-core` 内 | S–M | |
| `extensions/` | 运行时自修改：插件/服务检视、模型写挂载/卸载 | `harness-cordis` | L | 依赖 Cordis 子集完整度 |
| `ptc-runtime/` | PTC 执行：沙盒 Node provider + PTC 模式 | `harness-ptc` | XL | 需沙盒 JS，独立子系统 |
| `api/`+`host/` | 远程 BFF、Typert RPC 网关、Web GUI host 服务 | `harness-host` | L | 复用 DSH 前端的前提 |
| `apps/cli`+`apps/web` | CLI 入口、Web 应用 | `harness-cli` | M | web 只做 host 侧 |

### P2：完整度（约占 20%）

| DSH 包组 | 职责 | Rust crate | 难度 | 备注 |
|---|---|---|---|---|
| `session-query/`+`session-search/` | 会话检索、SQLite 全文搜索 | `harness-log` 扩展 | M | 0.4.0 新增全文搜索 |
| `lsp/` | LSP seam、stdio provider、`lsp` 工具 | `harness-lsp` | M | |
| `connector/` | 第三方服务连接插件 | `harness-connector` | M | 逐个连接器是无底洞，按需 |
| `attachment/`+`spill/`+`deliverables/` | 附件存储、工具结果溢出、交付物 | `harness-storage` 扩展 | M | |
| `sdk/`+`acp/` | 进程外 SDK（JSON-RPC）、Agent Client Protocol | `harness-sdk` | M | Python SDK（`python/`）另计 |
| `feedback/`+`telemetry/`+`identity/`+`account/` | 反馈、OTel 通道、匿名身份、DeepSeek 账号登录 | 各小 crate | S–M | account 涉及官方账号体系，谨慎 |
| `ssh/` | POSIX 远程连接（fs+subprocess+sandbox 配对） | `harness-ssh` | L | |
| `apps/desktop` | 桌面应用 | Tauri 壳 | L | 签名/更新链不移植 |
| TS 插件兼容（Node 子进程 host） | 跑存量 Cordis TS 插件 | `harness-js-host` | XL | §2 决策 (b) |

### P3：长尾（可长期落后或不做，约占 5% 但单项极重）

| DSH 包组 | 职责 | 处理 |
|---|---|---|
| `computer-use/` | macOS/Windows 原生键鼠、窗口预览、独立 MCP profile | 平台原生 API，单人不可维护全平台；只做 MCP 形态或不做 |
| `browser-use/` | 浏览器 provider 注册 | 依赖外部浏览器自动化，按需 |
| `document/` | Office 渲染/转换/重算、Office 工具 | 依赖重型引擎，不做或调外部进程 |
| `client/` | Web GUI 浏览器半边（ui-* 插件群） | 复用 DSH 前端产物，不自研 |
| `shared-texture/` | GPU 纹理转发 Desktop | 不做 |
| `experimental/` | 评估中能力 | 不跟，毕业进正式组再评估 |
| `test-support/`、`benchmarks/`、`website/`、`apps/plugin-market-generator`、`apps/desktop-publisher` | 测试/基准/官网/市场生成/发布链 | 自建等价最小版或不做 |
| IM 渠道（QQ/飞书等，见 0.4.0 changelog） | 聊天渠道接入 | 包组归属未核实，P3 按需 |

> 未核实项：各包组内部的包数量与代码行数未逐组统计（57 组为组级清单）；IM 渠道、Forge 代码评审（0.4.0 拆为六个子服务）的包组归属未在组清单中定位到，移植前需逐组读 README 确认。工时估算为组级粗估，M0 启动前应做一次逐组 LOC 盘点再修正。

### 工时账（v3 按每天 5h 重算）

纯移植工时（沿用 v2）：P0 ≈ 350–500h，P1 ≈ 300–450h，P2 ≈ 200–300h，P3 不计，**全量 P0–P2 ≈ 850–1250h**。三方流水线 AI 辅助压缩机械移植部分 30–50%（Cordis 语义、PTY/沙盒三平台、PTC 沙盒压缩有限），**有效工时约 540–810h**。

按**每天 5h** 折算：540–810h ÷ 5h/天 = **108–162 个投入日**。

- 若每天都投入（含周末）：日历约 **3.6–5.4 个月**完成 P0–P2 移植主体。
- 若每周投入 5 天：约 22–32 周，日历约 **5–7.5 个月**。
- 以上未含跟版同步成本（§4，上游每月约 12 个 release，必跟项估计每月再吃 15–30h，即每月 3–6 个投入日）和返工。计入后现实日历：**约 5–8 个月**达到 P0–P2 对齐当期基线，之后转入持续跟版。

**5h 的口径（重要，不重复计数）**：每天 5h 指**主人本人的投入窗口**——授权、拍板、看审核结论、处理阻塞都发生在这个窗口内；agy 写代码、Muse 审核、Gemini 复核在这 5h 内并行/流水作业。540–810h 的 AI 辅助估算已经把三方并行算进去了，**不能再乘以 3** 当 15h/天。流水线真正的瓶颈是审核与返工回路，不是生成速度：agy 生成再快，Muse 审不过、Gemini 复核出遗漏，就要回炉。若主人授权 agent 在窗口外无人值守跑批（如夜间跑 agy 移植长尾包），那是额外产能、不计入上表日历，跑之前单独授权并评估额度（§5.4）。

---

## 4. 跟版策略（全量路线的命门，沿用 v2 并适配每天 5h）

### 4.1 基线钉住

- 基线写死在仓库 `UPSTREAM.md`：DSH 版本号 + commit SHA + 日期 + 对应 HarnessX 版本（§1.3 映射表）。**首个基线为 DSH 0.4.0rc1 = HarnessX 0.1.0**，不等正式版。
- 所有模块对照表、契约清单以基线为准；基线之外的上游变更只进追踪队列，不直接改代码。

### 4.2 变更追踪

- 监控源：GitHub releases（每月约 12 个）、升级指南、Cordis 上游变更。设每日自动检查（cron 扫 release 列表，与基线 diff），产出变更清单进 `UPSTREAM-QUEUE.md`，不自动改代码。每天开工先花约 15 分钟过队列（§5.3 日节奏）。
- 每条上游变更登记：版本、类型（契约/功能/内部）、影响的包组、预估同步工时、状态。

### 4.3 同步分级

| 级别 | 定义 | 处理 |
|---|---|---|
| **必跟** | 契约变更：插件协议、session log 格式、配置格式（cordis.yml）、RPC/wire 协议、工具 schema、权限模型 | 下一个发版批次内同步，阻塞其他移植 |
| **排队** | 功能新增：新工具、新包组、新 provider、新 UI 能力 | 进队列按 P0→P3 顺序消化，每周至少清一批 |
| **不跟** | 内部重构：不改变对外行为的代码重组、性能优化、测试/CI 变更 | 只登记，不移植；除非它修复了我们已移植模块的真实 bug |
| **永不跟** | P3 清单、experimental、官方账号/埋点细节 | 登记即关闭 |

### 4.4 落后熔断线

任一触发，停下来向主人汇报并评估降级（§7）：

1. **版本落后**：基线落后上游 ≥ 2 个 minor 系列（如我们钉 0.4、上游已 0.6）且必跟队列积压 > 20 条。
2. **工时落后**：跟版同步连续 4 周占每天 5h 的一半以上、新模块移植近乎零进展。
3. **语义断裂**：Cordis 上游发生无法在 Rust 子集内表达的语义变更（如 effect 模型根本改造），且无 workaround。
4. **上游停更/转向**：DSH 本体停止迭代或改闭源——此时全量移植失去锚点，转为独立演进评估。

### 4.5 跟版节奏（嵌进每天 5h）

- 每天开工约 15 分钟：过变更队列、认领必跟项。
- 每周固定半天（约 2.5h）：消化一批排队功能、跑一遍与基线的契约对照测试、评估是否发一个 patch 推进基线。
- 其余时间：按 P0→P1→P2 顺序移植新模块。

---

## 5. 三方流水线：agy 写、Muse 审、Gemini 复核（v3 新增）

### 5.1 分工写死

| 角色 | 职责 | 不做什么 |
|---|---|---|
| **agy**（Antigravity CLI） | 按 §3 对照表逐包移植写代码：读 DSH 基线源码、写 Rust 实现 + 单元测试、跑通自测、交 diff 与自测报告 | 不改架构决策、不自创上游不存在的 API、不碰密钥与发布 |
| **Muse（小心）** | 审核：diff 对照 DSH 原实现逐项核、跑契约对照测试、挑编造与语义漂移、守四条不变式与 caps 安全边界、打回返工、合并与发版 | 不替 agy 大面积重写（小修可直接改，大改打回） |
| **Gemini 最高模型** | 复核：架构一致性、跨模块遗漏、上游变更覆盖完整性、对照表与队列有没有漏项 | 不写生产代码、不做最终合并决定 |
| **主人** | 每天 5h 窗口内：授权 agy 批次、拍板分歧、定优先级、验收阶段门 | 不需要逐行看代码 |

### 5.2 流水线步骤（每个包组一张任务卡）

1. **派单**（Muse）：任务卡写清 DSH 包组路径与基线 commit、目标 crate、四条不变式相关项、验收测试清单、禁止事项（不编 API、密钥不进代码/日志、副作用走 HostCaps）。一次只派一个包组或一个可独立验收的子模块，避免巨型 diff。
2. **生成**（agy）：在独立分支/worktree 移植，提交 diff + 自测报告（跑了什么测试、结果、与 DSH 原实现的已知差异清单）。引用上游行为必须给出 DSH 源码路径，不许凭印象写。
3. **审核**（Muse）：对照 DSH 原实现核语义；跑单元 + 契约对照测试（§6）；查编造 API、权限绕过、日志泄漏密钥、核心直连 IO。结论三档：通过 / 小修后通过（Muse 直接改）/ 打回（写明问题清单，agy 回炉）。同一任务卡打回超过 3 轮，升级主人拍板（拆小任务、换实现路径或 Muse 接手）。
4. **复核**（Gemini 最高模型）：输入为任务卡 + diff 摘要 + Muse 审核结论（不喂密钥、不喂私有数据；DSH 与 HarnessX 代码本身可喂）。查架构一致性、跨模块影响、遗漏的上游行为。复核意见分阻塞/建议两档，阻塞项回第 3 步处理。
5. **合并与记账**（Muse）：合并后更新对照表状态、`UPSTREAM.md` 映射与队列；攒够一个同步批次或阶段门时发 patch（§1.3），changelog 分上游同步/自有变更两节。

合并门禁：契约对照测试通过 + Muse 审核通过 + Gemini 复核无阻塞项，三者缺一不合并。P0 脊柱与权限/安全相关模块（`harness-cordis`、`harness-caps`、`harness-sandbox`、`harness-llm`）额外要求 Gemini 复核必须是最高模型档位（见 §5.4 降级例外）。

### 5.3 每天 5h 日节奏（参考，可调）

| 时段 | 内容 |
|---|---|
| 开工 0.25h | 过上游变更队列、确认今日任务卡、主人授权 agy 批次 |
| 主力 3h | agy 生成（可并行 1–2 张任务卡）∥ Muse 审核上一批 diff ∥ Gemini 复核已审批次——流水错峰，不等齐 |
| 收口 1.25h | 返工回炉、合并、跑契约对照、更新映射表与队列 |
| 汇报 0.5h | 当日进展一句话汇总：合了什么、卡在哪、额度还剩多少、明日派单 |

### 5.4 额度规则与降级（既有规则不破）

既有规则：**agy 额度不多，没主人授权不能用，单次授权不延续**；额度顺序**先 Gemini、再 Muse，agy 需授权**。本方案的分工不构成 agy 的长期授权——每天开工时主人确认当日 agy 批次（可一句话授权），未授权的日子流水线按降级表走，不偷用。

| 情况 | 降级走法 | 代价 |
|---|---|---|
| agy 未授权 / 额度耗尽 | Muse 接手写小模块（S/M 级），大模块顺延；或当天只做审核、跟版队列、契约测试补齐 | 生成速度降约一半，日历顺延；不拿 Gemini 写代码顶替（写审同体、复核失效） |
| Gemini 最高模型 429 / 不可用 | 降 flash 档复核，复核记录标注档位；P2/P3 模块可凭 flash 复核合并 | 复核深度下降，遗漏风险上升 |
| Gemini 最高模型不可用且任务是 P0/安全模块 | 不合并，排队等最高模型恢复；期间 agy 转去做下一张卡 | P0 合并延迟，但不拿低档复核放行脊柱代码 |
| Gemini 完全不可用 | Muse 自审第二遍 + 标记「待复核」，非 P0 可合并、恢复后补复核 | 补复核可能翻出返工 |
| Muse 额度紧张 | 审核只做契约测试 + 关键路径抽查，Gemini 复核权重上调；合并节奏放慢 | 审核覆盖率下降，不建议连续多日 |

额度消耗预期：agy 是主要消耗（生成量大），按每天 1–2 张任务卡估算，先跑一周实测周耗再定批次大小；Gemini 复核每卡 1 次最高模型调用（diff 摘要级输入，非全仓），量级可控，pro 档 429 时按上表降 flash。所有喂给 Gemini/agy 的内容不含密钥、token、个人数据；上游 DSH 代码为开源、HarnessX 代码为自有项目代码，可正常喂。

---

## 6. 实施路线（M0–M6，按每天 5h 排日历）

周数口径改为投入日：天数 = 工时 ÷ 5。工时为 AI 辅助后估计，实际以 M0 完成后的实测速度修正。每个阶段结束做一次基线推进评估并发 patch（§1.3）。

| 阶段 | 内容 | 验收 | 工时 | 投入日 |
|---|---|---|---|---|
| **M0 地基** | Rust workspace；`harness-types/caps/log`；Cordis 语义子集 v0（服务注册+上下文树+fiber 生命周期+可逆 effect）；append-only 日志+回放；SimHost 确定性测试；逐组 LOC 盘点修正工时 | 内存 SimHost 完整回放多轮会话；插件挂载/卸载可逆且有测试；核心零直接 IO | 80–120h | 16–24 天 |
| **M1 能跑** | `harness-core` agent loop+工具注册表；`harness-llm`（DeepSeek/OpenAI 兼容+SSE）；`interaction` 审批；preset/bundle 配置组合；CLI。**阶段末发 HarnessX 0.1.0（对齐 DSH 0.4.0rc1 P0 脊柱）** | 端到端真实编码任务跑通；未授权工具必被拦截；cordis.yml 预设可加载；契约对照测试对 rc1 基线通过 | 80–120h | 16–24 天 |
| **M2 能干活** | shell/terminal/subprocess、fs 工具、sandbox（先 Linux bwrap/Landlock）、mcp host、compaction/context、skill、web | 与 DSH 基线同任务对照测试通过；沙盒逃逸测试集通过 | 100–140h | 20–28 天 |
| **M3 能协作** | subagent/team、jobs/schedule/goal、todo/plan/guard、extensions 自修改、session 全文搜索 | 多子代理任务对照通过；模型写插件挂载/卸载跑通 | 60–90h | 12–18 天 |
| **M4 有界面** | `api/host` RPC 网关兼容 DSH wire 协议、复用 DSH Web 前端、Tauri 桌面壳 | DSH 前端产物连 Rust host 完整可用 | 60–90h | 12–18 天 |
| **M5 PTC 与生态** | ptc-runtime（沙盒 JS）、TS 插件 Node 子进程 host、sdk/acp、lsp、connector 按需 | PTC 模式对照通过；存量 TS 插件至少跑通官方示例 | 100–150h | 20–30 天 |
| **M6 长尾** | ssh、attachment/spill/deliverables、feedback/telemetry、Blood sidecar（可选） | 按队列消化 | 60–100h | 12–20 天 |

**合计 540–810h，108–162 个投入日**；计入跟版与返工，现实日历约 **5–8 个月**（每周投入 5 天口径）达到 P0–P2 对齐当期基线，之后持续跟版、patch 逐个递增。M1 末的 0.1.0 是第一个正式版，此前所有构建为 `0.1.0-dev.N`。

Blood sidecar 保留为 M6 可选：纯本地代码/日志检索 MCP 工具，零 TLS、零 FFI，移除时主干零改动；做之前先跑周末 spike（`bsqlite` 存取 + caps 限权 + 并发写，验收 build<1s/不丢数据/越权被拒），spike 不过就砍掉 sidecar、只保留纪律移植。

---

## 7. 验证闭环（沿用 v2）

- **契约对照测试**（全量路线的核心验证）：同一任务脚本分别跑 DSH 基线与 HarnessX，比对 session log 事件序列、工具调用、审批行为。差异即移植 bug 或上游变更，二选一登记。
- **proptest**：分页、上下文截断、token 预算、日志序列化、路径归一化。
- **确定性回放**：SimHost（内存 HostCaps + 虚拟时钟）回放真实会话日志，CI 必过。
- **契约测试套件双跑**：同一套 FsCap/ClockCap/SessionLog 契约测试跑 SimHost 与真实临时目录，防行为漂移。
- **stateright（可选）**：仅当权限审批/会话终结状态机出现真实并发 bug 时引入，不预先投入。

---

## 8. 风险、止损与工时冲突

| 风险 | 触发 | 应对 |
|---|---|---|
| 追不上上游 | §4.4 熔断线任一触发 | **降级为契约兼容路线**：冻结功能清单，只跟契约变更（插件协议/log 格式/配置/RPC），已移植模块继续维护。版本号规则不变，patch 继续递增 |
| Cordis 语义子集表达力不足 | M0/M3 发现关键语义无法在 Rust 表达 | 先扩子集；实在不行，该能力以 Node 子进程 host 承载（§2 路线 b 提前） |
| agy 生成质量不稳 | 任务卡连续打回 >3 轮成常态 | 缩小任务卡粒度、任务卡喂更多上游源码上下文、Muse 接手硬模块；仍不稳则下调 AI 辅助压缩假设、重排日历 |
| 额度断供 | agy/Gemini 额度长期不足 | 按 §5.4 降级；连续两周降级运行则重估日历并报主人 |
| Blood 破坏性更新 | sidecar 编译大面积失败 | sidecar 独立目录、不进主 CI，砍掉零成本；纪律移植不受影响 |
| 权限模型形同虚设 | 插件经 env/子进程绕过 caps | 网关统一拦截、子进程清敏感 env、限工作目录、沙盒后端兜底 |
| 上游许可证/政策变化 | DSH 改许可或闭源 | MIT 已发布版本权利不变；冻结基线独立演进 |

**与现有线的工时冲突（明说）**：每天 5h = 每周 35h，这已经是主线中的主线。当前并行线：MemoryX（搁置中）、番茄两本小说（每日续写自动化）、make.fun（精选扫描自动化）、副业接单（未启动）。HarnessX 一旦按每天 5h 启动，MemoryX 要么并入本项目 session/storage 模块顺手做、要么继续搁置到 M2 之后；副业接单与本项目抢同一笔时间，二选一或明确切分（切分则日历等比拉长）；小说与 make.fun 靠自动化维持、不占这 5h，但出阻塞要主人拍板时会挤占当日进度。每天 5h 的可持续性本身是风险：考试周、出行、生病都会断档，断档不补账、只顺延日历，连续断档触发止损复盘。

**止损线（量化，按每天 5h 校准）**：M0 超过 40 个投入日（约 2 个月）未完成 Cordis 子集+日志回放；或连续 2 周实际投入平均 < 2h/天；或熔断线触发且主人不接受降级——任一成立，项目暂停并复盘，不硬撑。这正是伏羲/盘古的教训：臃肿和烂尾都源于没有止损线。

---

## 9. 下一步（等主人拍板，不擅自开工）

1. **建仓库**：HarnessX 仓库初始化（workspace 骨架、`UPSTREAM.md` 钉 0.4.0rc1 基线与映射表、`UPSTREAM-QUEUE.md`），建之前主人确认仓库名与可见性。
2. **M0 首批任务卡**：逐组 LOC 盘点 + `harness-types/caps/log` + Cordis 子集 v0，按 §5 流水线派单；agy 首批授权由主人确认。
3. **Blood spike**：一个周末验证 `bsqlite`+caps+并发，决定 sidecar 去留，不阻塞主线。
4. **本文不建仓库、不动 GitHub、不调用 agy 写代码。**

## 参考

- DSH 本体：https://github.com/deepseek-ai/deepseek-harness（2026-12-27 实查：57 包组、apps 六件、55 releases、0.4.0 系列预发布、developer preview 破坏性变更声明）
- Blood：https://github.com/anomalyco/blood（本机 0.0.23 实测；`blood guide packages` 核实 `bsqlite`/`sql.sqlite` 上下层关系）
- v1/v2 方案与 Gemini 审查（见文首前置材料）
