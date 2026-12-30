# AGENTS.md — 入口（先读这个）

> 读者：Agent。本项目全部代码由 Agent 编写、全部文档写给 Agent 看；所有者不读代码、不碰代码，只拍板。不要写给人看的营销文案；结构化、精确路径/签名/命令优先（Blood agent-first）。

## 0. 一次拿全上下文（按序读，读完再动手）

1. 本文件（分工、流水线、门禁、禁令）。
2. `docs/harnessx-plan-v3.md` §3 对照表（派单依据）、§4 跟版、§5 流水线、§6 路线 M0–M6、§7 验证、§8 止损。
3. `docs/blood-design.md`（Blood 纪律逐条映射与状态）。
4. `UPSTREAM.md`（当前基线与版本映射；基线之外的上游变更只进队列，不直接改代码）。

当前状态（2026-12-30）：**HarnessX 0.1.0 已发版**（DSH 0.4.0rc1 锚点，M0+M1+M1.5 五批 + M2 batch1 subprocess/shell（harness-exec）+ M2 batch2 fs 文件层 + M2 batch3 fs-patch/apply_patch + M2 batch4 tool-fs-search glob/grep + M2 batch5 tool-str-replace-editor + M2 batch6 僵尸判活修复/read-image/watch + M2 batch7 fs-exec-host 路由 + M2 batch8 Advisory A1-A5 修复/terminal PTY + M2 batch9 batch8 Advisory 修复/mcp stdio client/compaction 纯逻辑 + M2 batch10 batch9 Advisory 修复/skill/web + M2 batch11 batch10 Advisory 修复/subagent/team + M2 batch12 batch11 Advisory 修复/jobs/schedule/goal + M2 batch13 batch12 Advisory A1-A5 修复/todo/plan/guard 纯逻辑 + M2 batch14 extensions 自修改纯逻辑 + M2 batch15 batch14 Advisory 处置（严格 prefix/exec ETXTBSY）/session-search 纯逻辑+内存索引（docs/tasks/M2-batch15.yaml）+ M2 batch16 batch15 Advisory 处置登记/file-reference 纯逻辑+内存索引（docs/tasks/M2-batch16.yaml，已复审放行）+ M2 batch17 batch16 Advisory 处置/agent-instructions 与 latest-reminder 纯逻辑（docs/tasks/M2-batch17.yaml，已复审放行）+ M2 batch18 batch17 Advisory 处置登记/progress-updates、time-context、tmux-context 与 working-directory-context 纯逻辑（docs/tasks/M2-batch18.yaml，已复审放行）+ M2 batch19 batch18 Advisory 处置登记/lsp 纯逻辑（docs/tasks/M2-batch19.yaml，已复审放行）+ M2 batch20 batch19 Advisory 处置登记/session-reference 与 harness-dev-context 纯逻辑（docs/tasks/M2-batch20.yaml，已复审放行）+ M2 batch21 batch20 Advisory 处置登记/attachment 与 spill 纯逻辑（docs/tasks/M2-batch21.yaml，已复审放行）+ M2 batch22 batch21 Advisory 处置登记/interaction（commands/action-cards/user-questions）纯逻辑（docs/tasks/M2-batch22.yaml，已复审放行）+ M2 batch23 batch22 Advisory 处置（有界 JSON 下沉 harness-types）/interaction 剩余（permission-presets/user-approval/tool-ask-user）纯逻辑（docs/tasks/M2-batch23.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory）+ M2 batch24 batch23 Advisory 处置登记（JSON 薄包装废弃时间表=host 活接线批迁移后删、permission-presets 复杂度基线 2197 行/5 测试、JSON 限额参数化已核实）/deliverables（tool-present/workspace-changes/deliverable-file-references）纯逻辑（docs/tasks/M2-batch24.yaml，已复审放行 APPROVE 0 Blocking/3 Advisory，Gemini flash 档）+ M2 batch25 batch24 Advisory 处置登记/session（session-stats/session-title/session-turn-outline）纯逻辑（docs/tasks/M2-batch25.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory，Gemini flash 档，agy 额度耗尽 Muse 补写）+ M2 batch26 batch25 Advisory 处置登记（DCS/APC/PM 终端序列与 outline 上限均 host 批跟踪）/token-meter 与 system-prompt 纯逻辑（docs/tasks/M2-batch26.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory，agy 额度耗尽 Muse 补写）+ M2 batch27 batch26 Advisory 处置登记（新 fold 设 MAX_ITEMS/MAX_TARGETS 上限与存量 fold 深度监控维持登记、note 限额按 UTF-8 字节明确标注）/feedback 与 anonymous-user-id 纯逻辑（docs/tasks/M2-batch27.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory）+ M2 batch28 batch27 Advisory 处置（is_valid_uuid 不收紧，新增 uuid_version/uuid_variant 纯查询，活接线延后 host 批）/host-environment 与 workspace 纯逻辑（docs/tasks/M2-batch28.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory）+ M2 batch29 batch28 Advisory 处置登记（workspace collect_deletion_set 深度/截断标记与 host-environment 实机契约样本均登记 host 批）/telemetry otel 纯逻辑（docs/tasks/M2-batch29.yaml）+ M2 batch30 batch29 Advisory 处置登记（probe 固定优先级维持、Severity 数值映射/队列可观测/probe 实机样本均登记 host 批）/document 与 storage 纯逻辑（docs/tasks/M2-batch30.yaml，已复审放行）+ M2 batch31 batch30 Advisory 处置登记（storage 收敛/跨后端契约与 office 端到端/单文件拆分均登记 host 批）/session-query 与 account 纯逻辑（docs/tasks/M2-batch31.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory）+ M2 batch32 batch31 Advisory 处置登记（FTS/fingerprint/body cap/chat-import 覆盖与单文件拆分均登记 host 批）/credentials 与 credentials-local 纯逻辑（docs/tasks/M2-batch32.yaml，identity 已于 batch27 落地，已复审放行 APPROVE 0 Blocking/2 Advisory）+ M2 batch33 batch32 Advisory 处置登记（host 集成回归与单向脱敏均登记 host 批）/preset 与 settings-form 纯逻辑（docs/tasks/M2-batch33.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory，Gemini flash 档）+ M2 batch34 batch33 Advisory 处置登记（!!js evaluator 登记 extensions evaluator 最高档批、settings-form 集成回归登记 settings host 批）/host 活接线首批 storage-json（single 布局原子写/回滚/typestate close）与 identity-local（anonymous-user-id 落盘/冲突收敛/显式 memo）（docs/tasks/M2-batch34.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory）+ M2 batch35 batch34 Advisory 处置（Windows flush 文档化登记 CI、symlink 读取硬化/memo 淘汰登记）/host 活接线二批 storage-json per-record（无状态树/legacy bootstrap/staged delete unknown-state/backup 注入 stamp）与 credentials-local-host 形状落盘（load/write/reset，零 secret 值、覆盖保护）（docs/tasks/M2-batch35.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory）+ M2 batch36 batch35 Advisory 处置（父目录 symlink 校验落地 settings/credentials host、O_NOFOLLOW 与 reset 锁/uniqueKeys 登记 host-lock/YAML 批）/settings-host 活接线（JSON 子集文档 load/update/replace/mutate/legacy import、revision 冲突、volatile strip 后原子写、重复键拒绝）（docs/tasks/M2-batch36.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory，Gemini flash 档）+ M2 batch37 batch36 Advisory 处置（A1 去重落地：harness-types 严格重复键单遍解析删 DupKeyScanner、抽共享 harness-host-fs 原子写/有界读两 host 迁移；A2 uniqueKeys 落地 credentials YAML 子集形状读取，锁/O_NOFOLLOW 仍登记 host-lock 批）（docs/tasks/M2-batch37.yaml，已复审放行 APPROVE 0 Blocking/4 Advisory，Gemini flash 档，最高档 429 降档）+ M2 batch38 batch37 Advisory 处置登记/host-lock（harness-host-fs withFileLock 跨进程锁/死 holder Linux `/proc` 接管/O_NOFOLLOW 读与目录 fsync/settings 与 credentials 写与 reset 锁接线）与 credentials shape watcher（纯 std 轮询/去抖/SHA-256 指纹自写抑制/错保 last-good/close 终态静默/panic 隔离）（docs/tasks/M2-batch38.yaml，已复审放行 APPROVE 0 Blocking/6 Advisory，Gemini flash 档，最高档 429 降档）+ M2 batch39 batch38 Advisory 处置登记（A1 轮询 CPU 延续零新依赖纯 std 轮询/poll 下限防忙等，A2-A5 平台项继续登记 CI/平台批）/skill-host 活接线（harness-skill-host SkillWatchManager 轮询投影：roots 去重合并 owners/project LRU 淘汰触发 invalidate/depth≤2 元数据指纹不读内容/stability 去抖合并恰一次/相关性过滤与 .system skip/host mutation 相关性/close 终态零迟到回调/callback panic 隔离）（docs/tasks/M2-batch39.yaml，Gemini flash 复审 APPROVE 0 Blocking/4 Advisory）+ M2 batch40 batch39 Advisory 处置登记/settings Cordis Forms 装配（harness-settings-forms SettingsForms 服务本体：Service name='settings'/SETTINGS_FORMS_INJECT/FnPlugin declared_caps=[Cap::Fs]/configure+PresentationGuard generation 校验/describe 过滤+脱敏+有界 schema JSON 投影+事务性 RevisionTracker/update+replace+mutate 落盘与冲突透传/writable+document_path+prepare_document+import_legacy/invalidate+on_config_reload/shutdown+close）（docs/tasks/M2-batch40.yaml，已复审放行 APPROVE 0 Blocking/3 Advisory，Gemini flash 档）+ M2 batch41 batch40 Advisory 处置登记（invalidate 锁竞争/JSON 投影维护/嵌套 secret redact 均登记后续）/credentials secret 值（harness-credentials-local-host SecretValue 零回显+refs resolve/describe/set/unset 锁内 read-modify-write+YAML 子集渲染 round-trip 校验）（docs/tasks/M2-batch41.yaml，已复审放行 APPROVE 0 Blocking/4 Advisory，Gemini flash 档，最高档 429 降档）+ M2 batch42 batch41 Advisory 处置登记（Drop 覆写/YAML 渲染边界/父目录 fsync/watcher 抑制粒度均登记后续）/credentials records secret payload（harness-credentials-local-host CredentialRecord api-key key+env SecretValue/grant JsonValue 零回显 Debug+read/describe/list/modify/delete 锁内 read-modify-write+mutate panic 隔离）（docs/tasks/M2-batch42.yaml，已复审放行 APPROVE 0 Blocking/4 Advisory，Gemini flash 档，最高档 429 降档）+ M2 batch43 batch42 Advisory 处置登记（Drop 覆写/锁 stale/YAML 注释丢失/panic payload 均登记不阻塞）/credentials 事件扇出与 Cordis 装配（harness-credentials-local-host CredentialsService：reference-updated/record-updated 类型化事件+提交后恰一次扇出与 no-op 零发+写前 reconcile 外部 diff 先发+watcher 外部编辑 sameJsonValue diff refs 先于 records+指纹快照 secret 零驻留+监听 panic/Err contained+FnPlugin provide credentials declared_caps=[Cap::Fs] 无 inject）（docs/tasks/M2-batch43.yaml，已复审放行 APPROVE 0 Blocking/5 Advisory，Gemini flash 档，最高档 429 降档，agy 主写后额度耗尽 Muse 审核补修）+ M2 batch44 batch43 Advisory 处置核实（5 条登记）/storage hub Cordis 服务与 storage-json 插件装配（harness-storage StorageService：Service name='storage'/check=!closed/FnPlugin 无 inject/declared_caps=[]/类型擦除 backend registry + form mount + stale 安全 guard + Bar v2 名称与容量上限 + shutdown/close；harness-storage-json JsonStorageService：Mutex<Option<JsonStorageBackend>> + FnPlugin inject=['storage']/注册 'json'/provide 'storage.backend.json'/declared_caps=[Cap::Fs]/dispose 先注销后关闭/重复注册不误关失败方）（docs/tasks/M2-batch44.yaml，已复审放行 APPROVE 0 Blocking/5 Advisory，Gemini flash 档，最高档 429 降档，已推送 main dbaae3e）+ M2 batch45 batch44 Advisory 处置登记（仓库 5 条肯定项延续不阻塞，邮件 3 条待附件核实）/storage-domain form 装配（harness-storage-domain facility：DomainFacilityConfig 路由与去重确定序 backend_service_keys/DomainUnit trait+DomainSnapshot+opener 注入/DomainFacility open+reserved+声明表过滤+global initial+可选 DomainValidator+backup-and-skip+get+open_names+close_all+shutdown/Domain+DomainTable+DomainGlobal 句柄 commit-before-memory+update panic 隔离+unknown-state 隔离+changed 监听上限与 panic/Err contained/Cordis FnPlugin inject=['storage']+backend_service_keys mount('domain') provide 'storageDomain' declared_caps=[] dispose 先 close_all 后 unmount 重复挂载不误关失败方；harness-storage-json SingleJsonUnit/PerRecordJsonUnit 实现 DomainUnit + 三插件端到端集成测试）（docs/tasks/M2-batch45.yaml，已复审放行 APPROVE 0 Blocking/4 Advisory，Gemini flash 档，已推送 main 26b49f0）+ M2 batch46 batch45 Advisory 处置登记（4 条肯定项/backup_stamp 注入登记 app-boot 批不阻塞）/skill Cordis fs/observed 装配（harness-skill-host assembly：SkillsService 包装 Arc<SkillRegistry>+FnPlugin name='skills' provide=['skills'] declared_caps=[] 无 inject/FsObservedEvent+FsObservedPayload 有界构造与文件名级 Debug+FsObservationKind::{Present,Absent}+FsObservedActor+mutation_tool_name 纯函数/SkillFilesystemAssembly 显式注入 fs+FileSystemSkillConfig+SkillWatchConfig+有界 watch_roots+SkillWatchManager 弱引用 invalidate 接线+list observe_roots 失败标 incomplete 并记脱敏警告+SkillProvider 委托+FnPlugin name='skill-filesystem' inject=['skills'] declared_caps=[Cap::Fs]+fs/observed 监听 panic/Err contained+dispose 先 unregister_provider 后 shutdown 零迟到回调+重复 provider 名不误关失败方+真实 SKILL.md 临时目录端到端集成测试）（docs/tasks/M2-batch46.yaml，已复审放行 APPROVE 0 Blocking/2 Advisory，Gemini flash 档，已推送 main 49f88ec）+ M2 batch47 batch46 Advisory 处置登记（2 条肯定项延续不阻塞）/storage-sqlite backend 活接线（新 crate harness-storage-sqlite，rusqlite 0.44 bundled 破例仅本 crate 且禁 load_extension/SQLITE_OPEN_URI：SqliteDatabaseTarget/SqliteStorageConfig 显式注入 path 与 JournalMode 无 env/cwd 默认/open_database 0o700 目录与 O_EXCL 0o600 文件+PRAGMA foreign_keys=ON+journal_mode+user_version 决策与 STRICT units/unit_globals 建表后最后 stamp=1/SqliteStorageBackend 共享 Mutex<Option<Connection>>+open_unit 校验+double-open 拒绝+units 版本戳与 compatible_versions+u_<unit>_<table> STRICT 建表+idempotent shutdown/close+rollback 失败 retained unknown-state/SqliteKvUnit impl DomainUnit+load_all 有界 JSON parse 坏 JSON malformed-medium+put/delete/delete_records 去重事务/set_global+旧兼容版本首次有效写同事务 stamp 而 missing-key delete 不 stamp+非有限数 fail-closed+Cordis FnPlugin name='storage-sqlite' inject=['storage'] declared_caps=[Cap::Fs] provide='storage.backend.sqlite' dispose 先 unregister 后 shutdown 重复注册不误关失败方+临时目录与三插件端到端集成测试）（docs/tasks/M2-batch47.yaml，已推送 main cad377f）+ M2 batch48 batch47 Advisory 处置登记（全部登记延续不阻塞）/session-query-sqlite FTS5 活接线（新 crate harness-session-query-sqlite，rusqlite 0.44 bundled 破例复用仅 sqlite crate 且禁 load_extension/SQLITE_OPEN_URI：SqliteDatabaseTarget/OpenAt/SqliteSessionQueryConfig 显式注入 path 与 JournalMode 无 env/cwd 默认/open_search_database 0o700 目录与 O_EXCL 0o600 文件+application_id 0x44534851 外来拒绝与未标记非空库/未知表拒绝+版本!=8 reset 派生表重建+journal 白名单+persistent search_state/persisted_sessions/persisted_docs FTS5 unicode61 STRICT 与 temp live_sessions/live_docs 建表后最后 stamp=8/SqliteSessionQueryEngine 注入 CorpusSnapshot 事务内增量 revision/SHA-256 fingerprint diff 与 delete 对齐 generation/persistence_epoch+复用 harness-session-query 纯逻辑 normalize/build_where/request_fingerprint/make_snippet/quote_fts_data/sanitize_fts_text/decide_search_database_open/quote_identifier+search_sessions/search_events FTS5 MATCH+highlight 标记与 limit 20-100/snippet 240/base64url cursor 指纹与 stale 校验/Cordis FnPlugin name='sessionQuery' provide=['sessionQuery'] declared_caps=[Cap::Fs] 延后 inject dispose 先注销后 shutdown 重复挂载不误关失败方+临时目录集成测试）（docs/tasks/M2-batch48.yaml，已推送 main e66c302）+ M2 batch49 batch48 Advisory 处置登记（全部登记延续不阻塞）/session-search-sqlite trigram+CJK 活接线（新 crate harness-session-search-sqlite，rusqlite 0.44 bundled 破例复用仅 sqlite crate 且禁 load_extension/SQLITE_OPEN_URI、无新增第三方依赖 compressDocBytes=0 纯文本：SqliteDatabaseTarget/SearchJournalMode/ExtractionConfig/SqliteSessionSearchConfig 显式注入 path/journal_mode/source_tag 无 env/cwd 默认/open_search_database 0o700 目录与 O_EXCL 0o600 文件+application_id 0x44534853 DSHS 外来拒绝与未标记非空库/未知表拒绝+版本!=2 reset 派生表重建+journal 白名单+schema.sql 全表 search_meta/sessions/paths/docs/titles/docs_fts trigram contentless/cjk_fts unicode61 contentless/stored_sessions/writers STRICT 建表后最后 stamp application_id+user_version=2/SqliteSessionSearch 注入 SessionSearchCorpusSnapshot/SessionSnapshot 事务内 trigram+CJK bigrams/titles 派生/fork 共享前缀与删除保留/stored_sessions revision+stored_count+SHA-256 prefix_hash+header_hash 增量与重写进度/复用 harness-session-search 纯逻辑 clean_text/truncate_utf8/TextFolder/cjk_grams/compile_query/match_text/match_score/build_excerpt/resolve_session_search_query/resolve_within_search_query/search/stream/search_session 候选 postings+verify/短词扫描/权重与 prefer_content_excerpt/UTF-16 高亮/Cordis FnPlugin name='sessionSearch' provide=['sessionSearch'] declared_caps=[Cap::Fs] 延后 inject 保留常量 UPSTREAM_SESSION_SEARCH_SQLITE_INJECT=['sessionPersistence'] dispose 先注销后 shutdown 重复挂载不误关失败方+临时目录集成测试）（docs/tasks/M2-batch49.yaml，已推送 main 5c70723）+ M2 batch50 batch49 Advisory 处置登记（4 条全部登记延续不阻塞）/launch-environment 快照与 credentials dotenv fallback 接线（新 crate harness-launch-environment，纯 std 零新依赖 declared_caps=[]：LaunchEnvironmentSource::{Process,ProjectEnv,UserEnv} 信任序 process>project-env>user-env + get/get_from 保 canonical 序与 process 无 path + 构造拷贝不可变与同 source Map.set 整体覆盖 + 注入 LaunchPlatform::{Posix,Win32} 大小写折叠 + parse_dotenv 对齐 Node util.parseEnv/loadEnvFile 并硬化水平空白不跨行与 NUL/Bar v2 上限 + bootstrap-only 49 名/4 前缀拒绝名单与 home-layer 4 代理/2 精确端点豁免且只报名称不报值 + launched_through_ssh 仅认 process 非空 SSH_CONNECTION/SSH_TTY + Cordis DSH_LAUNCH_ENVIRONMENT_KEY/launch_environment_of；harness-credentials-local-host 扩展 resolve_ref_with_launch_env/describe_ref_with_launch_env 与 CredentialsService::new_with_launch_environment/new_with_optional_launch_environment 及 Cordis launchEnvironment 槽位回退，四级优先级 file>env(process)>project-env>user-env 与空值回落，未注入既有 API 零回归）（docs/tasks/M2-batch50.yaml，已推送 main c795772）+ M2 batch51 batch50 Advisory 处置登记（3 条全部登记延续不阻塞）/credentials legacy flat-layout 自动迁移（harness-credentials-local-host 扩展 migration：render_flat_layout_migration 纯函数对照 index.ts:256-290 精确识别非空顶层 mapping/合法 POSIX ref 名非 version/拒绝未引号 YAML bool 键与 alias 及 %---... 指令文档标记与重复键与非字符串空值/校验 Bar v2 字节上限与 round-trip 语义等价/返回脱敏 MigratedDocument 逐字两空格缩进保留注释空行拼写并补末尾换行；CredentialsService::new/new_with_launch_environment/new_with_optional_launch_environment boot 路径 loadInitial 接线写锁内重读再识别+原子写 0o600/目录 0o700+并发已迁移让位不重复改写+迁移后按 version 1 正常解析与 resolve/describe；watcher/refresh 与只读 store 方法不触发迁移，不识别与 symlink/0o077/超限保持响亮拒绝与零 secret 回显）（docs/tasks/M2-batch51.yaml，agy 主写待审核），workspace 77 crates，1152 测试全绿（credentials 完整 YAML AST/注释保留渲染、configEditor/profileContext 真实 YAML 编辑与 loader 活快照/app-boot/config-reload 事件源/legacy 自动导入触发、execHosts 远程 skill 发现/agent pre-step hook、document/otel/host-environment/workspace/feedback/deliverables/interaction/attachment-local/spill-local/session-reference/harness-dev-context/lsp-stdio/progress-updates/time-context/tmux-context/working-directory-context/agent-instructions/latest-reminder/file-reference-local、extensions guard/sandbox/evaluator、fs-sandbox/containment、存量 poison expect 延后等 host/最高档/依赖决策），跨进程 Cordis diff 45/45，Gemini 免费层公网冒烟通过）；基线 DSH 0.4.0rc1 @ a27af8b2 = HarnessX 0.1.0。上游源码只读参考在本地 `upstream/`（gitignore，不提交）；派单前 agy 必须读 DSH 原文件 + Blood guide 并在 lib.rs 标注出处，无出处/现编 API 打回。

## 1. 分工（越界 = 打回）

| 角色 | 做 | 不做 |
|---|---|---|
| agy | 按任务卡逐包移植：读 DSH 基线源码、写 Rust + 单测、跑自测、交 diff + 自测报告 | 改架构决策、自创上游不存在的 API、碰密钥/发布 |
| Muse | 审核：diff 对照 DSH 原实现、跑契约对照测试、挑编造/语义漂移、守不变式、合并发版 | 替 agy 大面积重写（小修可直接改，大改打回） |
| Gemini 最高模型 | 复核：架构一致性、跨模块遗漏、上游覆盖完整性 | 写生产代码、做合并决定 |
| 所有者 | 每天 5h 窗口内授权 agy 批次、拍板分歧、定优先级、验收阶段门 | 读代码、碰代码 |

额度：agy 没授权不能用、单次授权不延续，每天开工确认当日批次；额度顺序先 Gemini 再 Muse。降级表见 plan §5.4。喂给任何模型的内容不含密钥/token/个人数据。

## 2. 流水线（每张任务卡走完五步）

```text
1 dispatch  Muse 派单：任务卡（格式见 §3），一次一个包组/可独立验收子模块
2 generate  agy 独立分支移植 -> diff + 自测报告（测试清单/结果/与上游已知差异）
3 review    Muse 对照上游源码核语义 + 跑单测/契约对照 -> 通过 | 小修后通过 | 打回(问题清单)
            同卡打回 >3 轮 -> 升级所有者（拆卡/换路径/Muse 接手）
4 re-review Gemini 最高模型：输入=任务卡+diff摘要+Muse结论 -> 阻塞项回 3，建议项登记
5 merge     Muse 合并；更新对照表状态、UPSTREAM.md、跟版队列；攒批或阶段门发 patch
```

合并门禁（缺一不合并）：契约对照测试通过 AND Muse 审核通过 AND Gemini 复核无阻塞项。P0/安全模块（`harness-cordis`、`harness-caps`、`harness-sandbox`、`harness-llm`）Gemini 必须是最高模型档，低档复核不放行。

## 3. 任务卡格式（必填字段）

```yaml
card_id: M0-001
upstream_group: packages/<group>          # DSH 包组路径
upstream_baseline: 0.4.0rc1 @ <commit>    # 基线版本+commit，见 UPSTREAM.md
target_crate: harness-<name>
priority: P0|P1|P2|P3                     # 按 plan §3 对照表
invariants: [1,2,3,4]                     # 本卡涉及的不变式编号
acceptance:                               # 可执行验收清单
  - <test name / command / expected behavior, with upstream source path>
forbidden: [invent-api, secret-in-code-or-log, direct-io-in-core, blood-mainline]
known_differences: []                     # agy 交卡时填与上游的已知差异
```

引用上游行为必须给出 DSH 源码路径，不许凭印象写。禁编 API：上游没有的接口不许自创，需要新接口先登记任务卡讨论。

## 4. 四条不变式（审核逐项查）

1. Model-Visible Means Logged：进模型上下文者先落 append-only Session Log。
2. Deny-by-Default：外部工具/插件默认 `caps = []`，声明 + 用户批准才放行。
3. Zero Ambient Side Effects：`harness-core` 禁直接 `std::fs`/`SystemTime`/`Command`/网络，走注入的 `HostCaps`。
4. Explicit Resource Consumption：会话/PTY/文件锁 Typestate 消费型 API 显式终结。

## 5. 「别这样写」对照表（防带偏）

| 别这样 | 要这样 | 为什么 |
|---|---|---|
| 凭印象写 DSH 行为 | 引 DSH 基线源码路径核对 | 编造 API 是头号返工源 |
| core 里直接 `std::fs::read` | 经 `HostCaps` 的 FsCap | 不变式 3；SimHost 确定性回放 |
| 插件默认给文件/网络权限 | `caps = []` 起步，声明+批准 | 不变式 2；Blood caps/Grant |
| 资源靠 Drop 静默释放 | `close(self)`/`commit(self)` + `#[must_use]` | 不变式 4；线性资源 |
| API key 进代码/日志/错误 | 凭据引用，日志脱敏 | 持有用户密钥，泄漏即事故 |
| Blood 写主干/碰 TLS | Rust 主干；Blood 零 TLS sidecar | Blood pre-alpha、TLS 未审计 |
| 巨型 diff 一次交 | 一卡一包组/子模块 | 审核复核可控 |
| 上游发版就改版本号 | HarnessX 发版才 patch+1 并登记 UPSTREAM.md | 版本映射规则 |
| 写给人看的介绍文案 | 结构化字段/路径/命令/状态机 | 读者是 Agent |

## 6. 报错写给机器看（Blood 式）

错误必须结构化：`code`（`harness-types` 注册表）+ `expected` + `found` + `location`（文件/模块/上游对照路径）+ `fix_hint`。禁止只有自然语言段落的错误。审核打回意见同样结构化：问题清单逐条带文件路径与上游依据。

## 7. 跟版流程（plan §4 摘要，冲突以 plan 为准）

```text
track:    每日扫上游 releases -> 变更登记 UPSTREAM-QUEUE.md（版本/类型/包组/工时/状态）
classify: 必跟=契约变更(插件协议/log格式/cordis.yml/RPC/工具schema/权限模型) -> 下一批次同步
          排队=功能新增 -> 按 P0->P3 消化，每周至少一批
          不跟=内部重构 -> 只登记（除非修我们已移植模块的真 bug）
          永不跟=P3/experimental/官方账号埋点 -> 登记即关闭
release:  同步合并+验收 -> patch+1 -> UPSTREAM.md 追加映射行 -> changelog 分上游同步/自有变更
fuse:     落后>=2 minor 且必跟积压>20 | 跟版连续4周占一半以上工时 | Cordis语义断裂 | 上游停更
          任一触发 -> 停，报所有者评估降级契约兼容（plan §7/§8）
```

## 8. 验证（plan §7）

- 契约对照：同一任务脚本跑 DSH 基线与 HarnessX，比对 session log 事件序列、工具调用、审批行为；差异登记为移植 bug 或上游变更。
- proptest：分页、上下文截断、token 预算、日志序列化、路径归一化。
- 确定性回放：SimHost（内存 HostCaps + 虚拟时钟）回放会话日志，CI 必过。
- 契约套件双跑：FsCap/ClockCap/SessionLog 同套测试跑 SimHost 与真实临时目录。
