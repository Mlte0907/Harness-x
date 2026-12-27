# 逐组 LOC 盘点（2026-12-27，M0 待办补做）

> 口径：本地 `upstream/dsh` sparse checkout 已检出部分，`.ts/.tsx`（不含 `.d.ts`）物理行数，含测试。
> 未检出包组（preset/bundle/llm/settings/credentials/workspace/storage/boot 及 P1–P3 多数组）
> 本地无文件，**未统计**；扩 sparse 需在上游目录执行 git checkout，2026-12-27 该目录触发
> 执行风险检查，未经所有者确认不执行。故下表不是全仓口径，不据此下调工时，只作已检出组下限。

## packages/（已检出 5 组）

| 组 | 文件 | LOC |
|---|---:|---:|
| core | 177 | 60,839 |
| session | 317 | 72,231 |
| typert | 96 | 27,969 |
| util | 116 | 19,595 |
| interaction | 41 | 9,471 |
| 合计 | 747 | 190,105 |

## vendor/（已检出 13 组）

| 组 | 文件 | LOC |
|---|---:|---:|
| im | 146 | 48,669 |
| cordis | 9 | 3,043 |
| loader | 10 | 1,590 |
| include | 3 | 1,199 |
| schemastery | 2 | 979 |
| cosmokit | 7 | 591 |
| http | 1 | 511 |
| hmr | 2 | 464 |
| element | 1 | 434 |
| logger-console | 4 | 169 |
| fetch-file | 4 | 167 |
| timer | 1 | 153 |
| group | 1 | 3 |
| 合计 | 191 | 57,972 |

## 工时修正判断

- 已检出 P0 相关组（core 60.8k + session 72.2k + interaction 9.5k + cordis/loader 4.6k）
  合计约 147k LOC（含测试与 TS 类型样板，Rust 子集移植不逐行对译）。
- M0 实测：cordis 3,043 LOC 上游 → harness-cordis 约 4,736 行 Rust + 测试，两批完成。
  按此速度 P0 剩余（core/tools+agent-loop、llm、preset/bundle、interaction 审批、CLI）
  维持 plan §6 M1 80–120h / 16–24 投入日不下调；未检出组 LOC 补齐后再校准 M2+。
- vendor/im 48.7k LOC 属 P3 IM 渠道，永不跟/按需，不计入工时。
