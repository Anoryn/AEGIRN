# 阶段 3 / M4-H-A：旧共享流水线遗留审计

日期：2026-12-11  
审计范围：`PipelineManager`、共享 `EventProducer` 入口、`Intake::Shared` 兼容构造和所有仓库内引用。  
方法：源码静态检索与调用链核对。本报告不删除或改接任何旧接口。

## 1. 结论

当前服务生产启动路径使用 `IsolatedPipeline`。`RuntimeMonitor::start` 基于 WAL 和配置创建并启动隔离流水线，`RuntimeMonitor::intake(lane)` 仅返回 `Intake::Lane`，`bootstrap.rs` 的 Process、File、Network、DNS 四类采集器均通过该接口取得各自 lane。生产入口没有构造 `PipelineManager`，也没有从该服务管理器取得共享 `EventProducer`。

旧实现仍是 `usp-event-pipeline` 的公开 API，并留在生产 crate 编译产物中。仓库中的实际构造调用均位于单元测试、集成测试、criterion 基准或显式的对照探针示例。另有四个 sink 的 `new(EventProducer, ...)` 共享队列兼容构造，以及 `Intake::Shared` 变体。故旧链路已离开当前 bootstrap 生产路径，但共享入口类型和构造 API 仍可被其他调用者使用，不能据此认定其已从所有外部集成中退役。

## 2. 文件与模块清单

| 文件/模块 | 用途 | 当前调用类型 |
| --- | --- | --- |
| `backend/crates/event-pipeline/src/manager.rs` | 共享有界 mpsc、消费者任务、关闭与健康状态 | 实现和自身单元测试 |
| `backend/crates/event-pipeline/src/config.rs` | 共享队列容量、消费者数量和背压配置，默认容量 100,000、4 个消费者 | `PipelineManager` 与旧路径测试/探针 |
| `backend/crates/event-pipeline/src/queue.rs` | `EventProducer`、共享入队语义与消费者接口 | 共享路径；部分逻辑也由 lane 共用 |
| `backend/crates/event-pipeline/src/intake.rs` | `Intake::Shared` 和 `Intake::Lane` 的统一接入抽象 | Shared 仅见于测试和兼容构造；服务生产取得 Lane |
| `backend/crates/event-pipeline/src/lib.rs` | 公开导出 `PipelineManager`、`PipelineConfig`、`EventProducer`、`Intake` | 公共 crate API |
| `backend/crates/collector-core/src/{pipeline_sink,file_pipeline_sink,network_sink,dns_sink}.rs` | `new(EventProducer, ...)` 创建 Shared intake；`with_intake` 支持 Lane | `new` 由测试调用；生产 `bootstrap.rs` 调用 `with_intake` |
| `backend/crates/event-pipeline/examples/m4_shared_queue_probe.rs` | 旧共享队列行为探针 | 手动运行的示例 |
| `backend/crates/event-pipeline/examples/m4_isolation_probe.rs` | 对比隔离与共享队列场景，内部包含旧实现的对照执行 | 手动运行的性能探针 |
| `backend/crates/app/benches/pipeline.rs` | 共享队列基准项 | Criterion bench |
| `backend/crates/app-api/tests/m9_pipeline_query.rs` | 为 API 指标查询集成测试建立旧健康对象 | 集成测试 |
| `backend/crates/collector-core/src/pipeline_sink.rs` 等测试模块 | 通过共享队列验证 collector sink 与旧 API 的兼容行为 | 单元测试 |
| `backend/crates/event-pipeline/src/{manager,queue,intake}.rs` 测试模块 | 共享队列入队、消费、关闭与 intake 行为 | 单元测试 |

## 3. 实际调用路径

### 服务生产路径

`app::bootstrap` 创建 `RuntimeMonitor`，`RuntimeMonitor::start` 打开 WAL 并创建 `IsolatedPipeline::with_backpressure(...)`，随后启动统一调度器。`monitor.intake(CollectorLane::Process/File/Network/Dns)` 为每个采集器返回 lane producer。各 collector sink 的 `with_intake` 把 `Intake::Lane` 传入采集器。持久化继续通过隔离调度器、storage WAL 与批写 sink 完成。

检索 `backend/crates/app/src` 中未发现任何 `PipelineManager::new` 调用。`app/src/monitoring.rs` 仅使用 `PipelineConfig::default()` 读取通用 backpressure 配置，并以 `config.isolation` 构造生产隔离流水线；该配置读取不实例化共享 manager。

### 旧共享路径

测试、bench 和示例以 `PipelineManager::new(config, sink)` 创建共享 manager，调用 `start()` 得到 `EventProducer`，再把 producer 交给 sink 或转为 `Intake::Shared`。当前仓库内该路径不被 bootstrap 的服务运行时调用。

## 4. 生产和测试的边界

| 类别 | 发现 | 说明 |
| --- | --- | --- |
| 正式服务 | `bootstrap.rs` 为四类采集器选择 `with_intake`；intake 由 `RuntimeMonitor` 从隔离流水线获取 | 新生产事件链路统一进入各自 lane |
| 测试 | `manager.rs`、`queue.rs`、`intake.rs` 和 collector sink 模块直接建立 `PipelineManager` | 保留旧行为与兼容 API 覆盖 |
| 集成测试 | `app-api/tests/m9_pipeline_query.rs` 使用旧 manager 提供健康样本 | API 监控模型仍能接受旧队列健康结构 |
| 基准 | `app/benches/pipeline.rs` 对共享队列作基准 | 删除会移除历史共享拓扑测量项 |
| 探针 | `m4_shared_queue_probe` 与 `m4_isolation_probe` 含共享实现对照 | 复现容量/隔离差异的本地证据依赖旧实现 |
| 公共 API | `lib.rs` 无条件导出 manager、config、producer 和 Shared intake | 外部 crate 或下游集成可能依赖，仓库内检索无法枚举外部消费者 |

## 5. 重复处理、数据绕行和生命周期

在当前服务接线中，Process、File、Network、DNS 的 intake 均按 lane 标识单独获取，没有看到同一 collector sink 同时接收 shared 和 lane producer 的生产调用，也没有同一采集器同时注册新旧两个 submit sink 的迹象。四类 collector 分别由同一 `RuntimeMonitor` 中的隔离流水线负责消费，因此静态调用链未显示新旧链路重复提交。

`Intake::send` 对 Shared 和 Lane 都调用各自 producer 的有界入队接口。旧 `PipelineManager` 的消费者调用 `EventSink::consume_received`，新生产路径的 scheduler 通过 `BatchEventSink` staged batch 落到 WAL/批量 sink。旧共享 API 不包含独立的数据旁路到 MySQL 的代码路径证据。此处是源码路径判断，不是端到端运行期重复事件证明。

`PipelineManager::shutdown` 关闭 producer 并等待消费者 drain，超时则 abort；它没有生产 owner，因为服务当前不创建 manager。`IsolatedPipeline` 则由 `RuntimeMonitor` 持有并在 shutdown 时停止 scheduler、保存最后指标并关闭 WAL。两种实现各自有生命周期所有者。静态审计未发现生产中 manager 孤儿任务或双重关闭链路。

## 6. 配置、指标与运行价值

`PipelineConfig` 的 `queue_capacity=100_000`、`consumer_count=4` 目前在 manager、测试和旧拓扑探针中有意义；服务传入 `config.isolation` 来决定实际生产 lane 容量与 scheduler 参数。`PipelineConfig.backpressure` 仍为生产隔离 intake 提供背压策略，故该配置类型不能整体视为失效。

旧 `PipelineHealth`、队列水位和消费者指标仍服务 manager 自身测试、旧 API 查询集成测试及兼容指标结构。共享队列示例和基准仍能用于历史容量对照。`EventProducer`/共享 enqueue 实现中还有 lane 共用的逻辑，直接删除 manager 文件不会自动意味着可以删除 queue 模块。

旧实现在生产运行时的直接价值已较低，但对兼容性、回归覆盖和基准对照仍有仓库内价值。其公共导出也形成外部兼容风险。

## 7. 退役风险和依赖关系

| 变更范围 | 影响 |
| --- | --- |
| 仅从 `lib.rs` 移除 `PipelineManager` | 属于公开 API 破坏；会使现有集成测试、collector 测试、bench 和示例无法编译 |
| 删除 `manager.rs` / `PipelineConfig` | 影响旧 API 测试与探针；`PipelineConfig.backpressure` 当前仍被生产 app 用作共享背压参数来源，需先拆分/迁移配置职责 |
| 删除 `EventProducer` / `Intake::Shared` | `EventProducer` 及 queue enqueue 是共享与 lane 的共用实现，直接删除会破坏隔离生产代码；Shared 变体和 `From<EventProducer>` 兼容接口也需迁移 |
| 删除 sink 的 `new(EventProducer, ...)` | 会改变 collector-core 公共构造 API；需检查仓库外调用者，并决定兼容版本策略 |
| 删除共享队列探针和基准 | 丢失 M3/M4 可复测对照证据，不能替代生产逻辑清理 |
| 删除旧健康类型 | 影响监控 API 结构与兼容 fixture，需单独评估序列化和 API 兼容性 |

本次没有进行删除或接口调整。源码检索无法覆盖仓库外依赖；尚未取得 cargo metadata 反向依赖之外的外部调用者清单，也未进行发布 API 兼容性审查。

## 8. 删除建议

建议将旧 manager 标记为 legacy，并在明确 API 迁移和外部调用者盘点后另行分阶段退役。当前证据支持“bootstrap 服务生产链路已切至 IsolatedPipeline”，不支持“共享链路已经完全不可用或无任何调用价值”。因此 M4-H 本模块只建议评估并迁移，不建议在本阶段直接删除 `PipelineManager`、`PipelineConfig`、`EventProducer` 或 Shared intake。

## 9. 本审计限制

- 结论基于当前 checkout 的静态代码和文档，未执行服务启动或实时 ETW 验证。
- 未对外部 crate、部署脚本动态加载代码或仓库外插件进行调用者枚举。
- 未验证运行时每事件唯一性、WAL 重放效果或数据库提交结果；这些需要专门的集成和压力验证。
- 本报告不构成删除授权。
