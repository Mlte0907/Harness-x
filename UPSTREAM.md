# Upstream 基线与版本映射

上游：[deepseek-ai/deepseek-harness](https://github.com/deepseek-ai/deepseek-harness)（DSH，TypeScript + Cordis，MIT，developer preview，会有兼容性破坏变更）。

## 规则

- **锚点**：DSH **0.4.0rc1** = HarnessX **0.1.0**。基线直接钉 0.4.0rc1，不等正式版；正式版差异走跟版队列。
- **递增**：HarnessX 只动 patch 位逐个递增（0.1.0 → 0.1.1 → 0.1.2 ……，不设上限、不进位）；minor/major 只在里程碑拍板时动。
- 上游发版不自动递增；HarnessX 只在自己发版（同步批次合并 + 验收通过）时 patch +1。多个 DSH 版可合并进一个 patch，一个 DSH 版也可拆多个 patch。
- patch 号反映我们的发版次数，不是与上游的版本距离；落后程度看本表。
- rc/正式版：基线之后的 rc2/rc3/正式版差异进跟版队列分级同步，不回头改 0.1.0 定义。
- 自有修复同样 patch +1，类型标「自有修复」、基线不变；changelog 每版分「上游同步 / 自有变更」两节。
- 0.1.0 验收：P0 脊柱对齐 0.4.0rc1 + 契约对照测试通过；此前构建用 `0.1.0-dev.N`。

## 映射表

| HarnessX | DSH 基线 | DSH commit | 日期 | 类型 | 同步范围 / 说明 |
|---|---|---|---|---|---|
| 0.1.0 | 0.4.0rc1 | a27af8b2726eccfcbdbffc1c79b5100248bb81bc (tag dsh-v0.4.0-rc.1) | 2026-12-27 钉入 | 锚点 | P0 脊柱对齐验收；开发构建为 0.1.0-dev.N |
| 0.1.0 | 0.4.0rc1 | a27af8b2726eccfcbdbffc1c79b5100248bb81bc (tag dsh-v0.4.0-rc.1) | 2026-12-27 发布 | 锚点发版 | M0+M1+M1.5 五批合并，211 测试全绿，跨进程 Cordis diff 45/45，Gemini 免费层公网冒烟通过；详见 CHANGELOG.md |

## 跟版队列

上游变更登记在 `UPSTREAM-QUEUE.md`（M0 启动时建立）：版本、类型（契约/功能/内部）、影响包组、预估工时、状态。分级：必跟（契约变更）/ 排队（功能新增）/ 不跟（内部重构）/ 永不跟（P3、experimental）。
