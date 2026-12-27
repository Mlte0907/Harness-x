# CHANGELOG

> 读者：Agent。版本规则见 `UPSTREAM.md`：DSH 0.4.0rc1 = HarnessX 0.1.0，只动 patch 位递增；每版分「上游同步 / 自有变更」两节。

## 0.1.0 — 2026-12-27

- 基线：DSH `0.4.0rc1`（tag `dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`）
- 范围：M0 + M1 + M1.5 五批（batch1、batch1-fix、batch2、batch3、batch4、batch5 冒烟）
- 验证：`cargo test --workspace` 211 passed / 0 failed；跨进程 DSH rc1 Cordis 契约 diff 45/45 行字节级一致；Gemini 免费层公网冒烟 HTTP 200（回环翻译代理拓扑，见 `docs/smoke-runbook.md`）
- 验收清单：`docs/m1-acceptance.md`

### 上游同步

- P0 脊柱 10 组包组子集落地（workspace 11 crates）：`harness-types` / `harness-caps` / `harness-log` / `harness-cordis` / `harness-core` / `harness-llm` / `harness-settings` / `harness-storage` / `harness-config` / `harness-transport` / `harness-cli`（`harnessx` 二进制）。
- Cordis 子集：上下文树、服务注册表、fiber 生命周期、LIFO 可逆 effect、事件总线、`Loader::plan` 拓扑加载、preset/bundle 衔接。
- AgentLoop + ToolsService 门禁、审批 seam（fail-closed、allowed-once 不写永久 Grant）、append-only Session Log。
- 真实 TLS Messages 传输（ureq 3 + rustls 0.23 ring + webpki-roots，key 只经 env 引用、非回环强制 https、重定向拒绝）。
- CLI：`--config` / `--patch` / `--dump-config` 磁盘 `cordis.yml` 接线、`--contract-diff`、`--smoke-live` 门控冒烟、LiveHost 编码工具（fs_read/write/edit/shell）。

### 自有变更

- Blood 设计纪律移植：能力单调衰减、deny-by-default、结构化错误、显式资源消费（见 `docs/blood-design.md`）。
- 安全加固（M1.5-batch1-fix）：凭据 Debug 脱敏与错误不回显、UTF-8 边界 fail-closed、YAML alias 深度校验、include 全局展开预算、edit_node Unset 不破坏原数据。

### Breaking changes（相对 DSH rc1 行为，agent 必读）

- **YAML `!!js` 标签禁用**：`cordis.yml` 中的 `!!js` 表达式被显式拒绝（结构化报错、fail-closed），不内嵌 JS 求值器。含 `!!js` 的上游配置需改写为静态值后才能加载。
- **patch 强校验**：`cordis.patch.yml` 中未命中的 patch `id` 由 DSH 的 warning 收紧为 fail-closed 结构化报错，不静默忽略、不回退默认预设。拼写错误或过期 patch 会直接启动失败。
- 配置文件缺失 / 畸形 YAML / include 环 / 依赖环一律 fail-closed 报错退出，不回退。

### 已知未覆盖面

- 直连公网 Messages 端点实 key 冒烟未执行（入口已备：`--smoke-live` / `docs/smoke-runbook.md`）。
- 跨进程 diff 覆盖 vendor/cordis 子集，未覆盖全量 AgentLoop + 66 事件会话回放与 proptest。
- 无运行期动态插件实例化 / HMR、OS 沙盒后端、持久 PTY、交互式 TUI（排 M2+）。
- Gemini 复核为 flash 档降级放行（最高档 429），P0 最高档补复核待所有者拍板。
