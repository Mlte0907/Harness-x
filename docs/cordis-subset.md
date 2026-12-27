# Cordis Export Surface Subset Matrix (`harness-cordis` v0 / M0)

> 基线：`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`
> 上游入口：`upstream/dsh/vendor/cordis/src/index.ts`
> 目标 crate：`crates/harness-cordis`（纯 `std` + `harness-types` + `harness-caps`，零外部依赖）
> 状态分类：`已移植`（语义对齐）/ `子集简化`（同步/静态类型子集，含 `own-design` 说明）/ `暂不移植`（显式登记理由，不无声丢弃）

---

## 1. `context.ts`

| 上游导出项 (`vendor/cordis/src/context.ts`) | 状态 | Rust 侧映射 | 理由 / 说明 |
|---|---|---|---|
| `Namespace<C, N>` (`:13`) | 子集简化 | `context::Namespace` | `own-design`：以带前缀的静态类型视图替代 TS 模板字面量类型映射；保留排除含嵌套 `:` key 的语义（`context.ts:14`）。 |
| `Context` (`:24,52`) | 子集简化 | `context::Context` | 保留 root/child 上下文树、父链查找、服务/注册表/事件核心门面；以强类型方法替代 JS Proxy 动态属性访问。 |
| `Context.prototype.extend()` (`:109`) | 子集简化 | `Context::child()` / `Context::extend()` | 创建子作用域节点不修改父级；子级 `provide` 遮蔽父级、注销后回落父级。 |
| `Context.prototype.isolate(name, label?)` (`:138`) | 已移植 | `Context::isolate()` / `Context::isolate_with()` + `ScopeLabel` | 阻断父链查找；相同 `ScopeLabel` 合并隔离作用域；另增 `isolate_namespace()`（`own-design`）。 |
| `Context.prototype.intercept(name, config)` (`:157`) | 子集简化 | `Context::intercept()` / `Context::resolve_intercepts()` | 以 `String` 拦截元数据链按 root->leaf 顺序合并，不修改父级。 |
| `Context.is(value)` (`:71`) | 暂不移植 | — | JS 跨 realm symbol 品牌检测；Rust 静态类型系统已在编译期保证 `&Context`。 |
| `Context.{root,effect,filter,isolate,intercept}` static symbols (`:54-62`) | 暂不移植 | — | JS 避免属性名冲突的 Symbol 键；Rust 字段/方法无原型链命名冲突。 |
| `Context.baseUrl` (`:30`) | 暂不移植 | — | ESM 相对模块 URL 解析字段；Rust 静态插件无 ESM loader，留待 M5 `harness-js-host`。 |
| `Context.std` (`:40`) | 子集简化 | `ctx.namespace("std")` | 通过通用 `Namespace` 视图按需访问，无需在 `Context` 结构上硬编码动态代理属性。 |

---

## 2. `reflect.ts`

| 上游导出项 (`vendor/cordis/src/reflect.ts`) | 状态 | Rust 侧映射 | 理由 / 说明 |
|---|---|---|---|
| `locate(ctx, name)` (`:179`) | 子集简化 | `reflect::locate::<T>(ctx, name)` | 沿父链查找并止于隔离边界；强类型 downcast 替代动态对象返回，类型不匹配报结构化 `HarnessError`。 |
| `ReflectService` (`:207`) | 子集简化 | `reflect::ReflectService` | 提供 `provide` / `provide_arc` / `provide_checked` / `provide_service` / `locate` / `get` / `set` / `has` / `namespace`。 |
| `ReflectService.handler` (JS `ProxyHandler`, `:209`) | 暂不移植 | — | `own-design`：Rust 无 JS `Proxy` 属性拦截；由 `ReflectService` 强类型 API 替代。 |
| `Impl` (`:143`) | 子集简化 | `service::ServiceMeta` + 内部 `ServiceImpl` | 保留 `uid`、`name`、`owner_scope`、`owner_fiber`、`check`、`isolate_label`；省略异步 `dependents`/`release` 等待链。 |
| `Property` (`Service` \| `Accessor`, `:121`) | 暂不移植 | — | 计算属性 `accessor` 属于 JS Proxy 动态属性层，M0 同步服务子集不需要。 |
| `ReflectService.accessor()` (`:376`) | 暂不移植 | — | 依赖 JS Proxy 动态 getter/setter，Rust 侧通过显式服务方法表达。 |
| `ReflectService.mixin()` (`:405`) | 子集简化 | `Context` 显式转发方法 | 编译期将 `reflect`/`registry`/`events`/`fiber` 高频方法直接暴露到 `Context`，无运行期动态 mixin。 |
| `ReflectService.notify()` (`:350`) | 子集简化 | `ServiceEvent` (`internal/service`) | M0 同步模型在 `provide`/注销时发出 `ServiceEvent`；异步依赖热重载重算延后至 M1/M3。 |
| `ReflectService.trace()` / `bind()` (`:435-448`) | 暂不移植 | — | JS `this`/参数上下文代理追踪，Rust 显式传递 `&Context`。 |

---

## 3. `service.ts`

| 上游导出项 (`vendor/cordis/src/service.ts`) | 状态 | Rust 侧映射 | 理由 / 说明 |
|---|---|---|---|
| `Service<T>` (`:12`) | 子集简化 | `service::Service` trait | 保留 `name(&self)` 与 `check(&self) -> bool` 可用性谓词；`ctx.provide_service(svc)` 绑定当前 fiber 生命周期。 |
| `Service.{init,check,invoke,metadata,extend,tracker,mergeIntercept,resolveIntercept}` (`:13-29`) | 暂不移植 | — | JS Symbol 钩子与原型链扩展机制；`check` 与 `resolveIntercept` 分别转为 trait 方法与 `Context::resolve_intercepts`。 |
| `Service[Symbol.hasInstance]` (`:114`) | 暂不移植 | — | JS 代理构造函数 `instanceof` 兼容；Rust 用 `TypeId` / `Any::downcast` 实现精确类型判定。 |

---

## 4. `registry.ts`

| 上游导出项 (`vendor/cordis/src/registry.ts`) | 状态 | Rust 侧映射 | 理由 / 说明 |
|---|---|---|---|
| `Inject` 类型 (`:19`) | 已移植 | `registry::Inject` | 支持数组式 `Inject::required([...])` 与映射式 `with_intercept(name, cfg)`。 |
| `Inject.resolve()` (`:68`) | 已移植 | `Inject::resolve()` | 归一化 `.` -> `:` 产出规范依赖表。 |
| `@Inject()` 装饰器 & `InjectKey` (`:22,36`) | 暂不移植 | — | TypeScript TC39 class/method decorator 语法特性；Rust 通过 `Plugin::inject()` 声明。 |
| `Plugin` (`Base`/`Function`/`Object`, `:92-135`) | 子集简化 | `registry::Plugin` trait + `FnPlugin` | 统一 trait 入口 `apply(&self, ctx)` + 闭包构建器；另增 `declared_caps()` 衔接 Blood `caps = []` 纪律。 |
| `Plugin.Constructor` / `Plugin.Transform` (`:115,127`) | 暂不移植 | — | JS `new` 构造器与 StandardSchema 配置转换；Rust 无构造器多态，配置 schema 留待 M1 `preset/bundle`。 |
| `Plugin.Runtime` (`:138`) | 子集简化 | `registry::PluginRuntimeInfo` + 内部 `PluginRuntimeRecord` | 保留插件名、声明 `provide` 与活 fiber 集合；省略 `Config` schema 字段。 |
| `RegistryService` (`:195`) | 子集简化 | `registry::RegistryService` | 已移植 `size`/`has`/`get`/`delete`/`plugin`/`inject`，新增 `plugin_with_grants`（Invariant #2）；省略 JS Map 迭代器 `keys/values/entries/forEach` 与 `resolve` 动态类型嗅探。 |

---

## 5. `fiber.ts`

| 上游导出项 (`vendor/cordis/src/fiber.ts`) | 状态 | Rust 侧映射 | 理由 / 说明 |
|---|---|---|---|
| `FiberState` (`:182`) | 已移植 | `fiber::FiberState` | 完整保留全部 6 态（`Pending`/`Loading`/`Active`/`Failed`/`Unloading`/`Disposed`）及严格转移表 `can_transition_to`/`transition_to`。 |
| `CordisError` / `Code.INACTIVE_EFFECT` (`:192-209`) | 子集简化 | `harness_types::HarnessError` (`ErrorCode::InvalidState`) | 按 `AGENTS.md` §6 统一五字段结构化错误，`found` 保留 `INACTIVE_EFFECT` 标识。 |
| `Disposable` (`:104`) | 已移植 | `fiber::Disposable` | 单次幂等清理句柄（`AtomicBool` 防重入/重复执行，锁外执行回调防死锁）。 |
| `Effect` (`:113`) | 子集简化 | `fiber::EffectScope` + `Context::effect` / `effect_fn` | 支持单清理与多清理收集、逆序清理、setup 失败回滚；省略 async `Promise`/`AsyncIterable` 形态（纯同步 `std`）。 |
| `EffectMeta` (`:127`) | 已移植 | `fiber::EffectMeta` | 树状 `label` + `children` 诊断元数据，经 `FiberHandle::get_effects()` 查询。 |
| `runDisposable` (`:149`) | 已移植 | `fiber::run_disposable` + `run_disposables_reverse` | 逆序执行、单失败不阻断其余清理、多错误聚合为单个 `HarnessError { code: ErrorCode::EffectFailed, .. }`。 |
| `Fiber` (`:219`) | 子集简化 | `fiber::FiberHandle` (`#[must_use]`) + `FiberId` | 已移植 `uid`/`name`/`state`/`ctx`/`assert_active`/`transition`/`get_effects`/`dispose`/`restart`；异步 `inertia`/`signal`/`task`/`await` 与热配置 `rawConfig`/`effectiveConfig`/`resolveConfig`/`update` 暂不移植（无 async 运行时与配置 schema，留待 M1/M3）。 |
| `ValidationError` / `resolveConfig` (`:19,78`) | 暂不移植 | — | 依赖 `@standard-schema/spec`，M0 零外部依赖；配置校验留待 M1 `preset/bundle`。 |

---

## 6. `events.ts`

| 上游导出项 (`vendor/cordis/src/events.ts`) | 状态 | Rust 侧映射 | 理由 / 说明 |
|---|---|---|---|
| `DispatchMode` (`:37`) | 子集简化 | `events::DispatchMode` (`Emit`/`Serial`/`Bail`/`Waterfall`) | 4 种同步/顺序模式语义对齐；`parallel` 因与纯 `std` 同步模型冲突刻意不假装实现，已在 `known_differences` 登记。 |
| `isBailed` (`:12`) | 已移植 | `events::Bailable` + `is_bailed` | `Option::Some(_)` 与 `true` 触发 bail，`None` 与 `false` 继续。 |
| `EventOptions` (`:124`) | 子集简化 | `events::EventOptions` (`prepend`, `global`) | `prepend` 全通道完整对齐；`global` 对齐上游 `events.ts:190-192` + `reflect.ts:395,412`（仅在有 `Context.filter` 时绕过过滤；普通事件无 `thisArg[Context.filter]` 默认向全部监听器派发）。M0 内置 `ServiceEvent` (`internal/service`) 已按上游语义对 `owner_scope` 做隔离作用域过滤并由 `global: true` 绕过；用户自定义事件的 `thisArg[Context.filter]` 暂不移植。 |
| `Hook` (`:132`) | 子集简化 | 内部 `HookEntry` | 保留 `removed: AtomicBool` 快照跳过语义（派发期间动态注销立即生效）。 |
| `EventsService` (`:143`) | 子集简化 | `events::EventsService` | 已移植类型化 `on_*`/`once_*` 与 `emit`/`serial`/`bail`/`waterfall` + `listener_count`；`parallel` 与弱类型 `dispatch(type, args[])` 暂不移植。 |
| `Events` 内置事件 (`:373`) | 子集简化 | `Event` trait + `StatusEvent` / `PluginEvent` / `ServiceEvent` | 移植核心生命周期事件（`internal/status`/`internal/plugin`/`internal/service`）；proxy/config 拦截事件（`internal/get`/`set`/`update`/`commit`/`config`/`listener`/`dispatch`）留待后续按需扩充。 |
| `Parameters`/`ReturnType`/`ThisType` (`:23-27`) | 暂不移植 | — | TypeScript 条件类型工具，Rust 用 `Event::Payload` / `Event::Output` 关联类型表达。 |

---

## 7. `utils.ts`

| 上游导出项 (`vendor/cordis/src/utils.ts`) | 状态 | Rust 侧映射 | 理由 / 说明 |
|---|---|---|---|
| `DisposableList<T>` (`:6`) | 已移植 | `utils::DisposableList` (crate 内部) | 单调序列号 `BTreeMap` + 逆序 `drain_reverse()`。 |
| `normalizeServiceName` (`:309`) | 已移植 | `utils::normalize_service_name` | `.` -> `:` 归一化并拒绝空名/空段。 |
| `symbols` / `Tracker` / `isConstructor` / `joinPrototype` / `isObject` / `getPropertyDescriptor` / `getTraceable` / `withProps` / `createCallable` / `composeError` / `buildOuterStack` (`:44-300`) | 暂不移植 | — | JS 运行时原型链、Proxy 追踪与 V8 异步栈拼接工具，在 Rust 中无对应需求。 |

---

## 8. `logger.ts` 与外部再导出

| 上游导出项 (`vendor/cordis/src/index.ts`) | 状态 | Rust 侧映射 | 理由 / 说明 |
|---|---|---|---|
| `logger.ts` 全部导出 (`Logger`, `LoggerService`, `LoggerLevel`, `Exporter`, `Message`, `defaultFormatters`, `c16`, `c256`) | 暂不移植 | — | M0-005/006 聚焦上下文树/服务/插件/fiber/effect/事件子集；日志事实源已由 `harness-log` 承载，ANSI/Exporter 门面不在 M0 范围内（避免在核心引入 `SystemTime`/`Date.now()`，守不变式 3）。 |
| `Volatile`, `VolatileSnapshot` (`@deepseek-ai/cosmokit`) | 暂不移植 | — | 外部 TS 包热配置只读引用类型；M0 零外部依赖，留待 M1 `preset/bundle`。 |

---

## 9. M1 插件加载策略决策（Gemini 复核阻塞项处置，2026-12-27）

- 同步缺依赖拒绝（vs 上游 `PENDING` 异步等待）为 M0 有意语义：挂载期校验全部 `Inject`，缺依赖返回 `HarnessError(NotFound)` 不启动。
- M1 强制显式拓扑加载：插件管理器按 `Inject` 依赖做拓扑排序（DAG）后依次挂载；循环依赖在排序期报错，不靠运行时等待。
- 动态热插拔（M1/M3 若引入）须在插件管理器层实现重试/重扫描：依赖服务 `provide` 后重扫待挂载队列，对冲同步限制；在此之前不支持延迟注册自动激活。
- 复核非阻塞建议登记：Service 字符串标识双校验、子上下文重写 Service 的 caps 逃逸测试、waterfall 深度上限、`EffectFailed` 携带来源标识、`parallel` 缺失的 emit 基准——排入 M1 任务卡候选，不阻塞 M0。
