# 阶段 3 / M4-H-G：共享 PipelineManager 退役建议

日期：2026-12-11  
依据：`legacy-pipeline-audit.md` 的源码调用关系审计。

## 决策摘要

目前可确认正式服务 bootstrap 路径使用 `IsolatedPipeline` 和 Process、File、Network、DNS 四条 Lane。仓库内所有直接 `PipelineManager::new` 调用来自测试、bench 或共享队列探针。旧类型仍公开导出，sink 仍提供 `EventProducer` 构造器，且 `EventProducer` 和底层 enqueue 逻辑被 Lane 共用。基于当前证据，建议把共享 manager 标记为 legacy 并为后续移除做依赖迁移，不建议当前直接删除。

## 逐项判断

| 问题 | 判断 | 依据 |
| --- | --- | --- |
| 旧 `PipelineManager` 是否还在当前生产路径 | 未发现。当前 bootstrap 由 `RuntimeMonitor` 创建 `IsolatedPipeline` 并把 Lane intake 交给采集器 | `app/src/bootstrap.rs`、`app/src/monitoring.rs` |
| 是否已从生产 crate 消失 | 否。`event-pipeline` 仍编译并公开 manager 和共享配置 | `event-pipeline/src/lib.rs`、`manager.rs`、`config.rs` |
| 是否仍被正式测试依赖 | 是。单元测试、API 集成测试、sink 测试以及 bench/探针依赖旧 manager 或共享 producer | 见审计报告文件清单与调用路径 |
| 是否存在可安全直接删除的遗留代码 | 没有足够依据支持整体删除。manager 实现可成为独立候选，但其公共 API、测试基准和 `PipelineConfig.backpressure` 生产用途仍需先处理 | `app/src/monitoring.rs` 使用 `PipelineConfig` 的 backpressure |
| 删除会影响哪些模块 | event-pipeline 公共 API、collector-core 四个 sink 的兼容构造器及测试、app Criterion bench、app-api 集成测试、两个探针示例、旧健康结构相关测试 | 仓库引用检索 |
| 是否需要公共接口调整 | 是。移除公开导出或 `Intake::Shared` 会破坏现有调用者，外部消费者未知 | `lib.rs`、`intake.rs`、collector sink API |
| 是否需要数据库迁移或配置兼容 | 未发现数据库迁移需求。若删除 `PipelineConfig`，需先保留/迁移生产仍使用的 backpressure 配置，并考虑旧配置反序列化兼容 | `PipelineConfig` 默认与生产构造点；`AppConfig` 独立持有 `isolation` |

## 后续迁移顺序建议

1. 标记 manager、共享配置与 sink producer 构造器的 legacy 状态，并说明其仅适用于兼容场景、测试和对照基准。
2. 枚举外部 crate、部署构建目标和插件调用者。仓库内 `rg` 不能证明外部无依赖。
3. 将生产所需的背压配置从 manager 生命周期配置中分离，避免移除共享队列容量/消费者参数时误删仍在用的策略配置。
4. 将测试分为“仍需验证兼容共享实现”和“可迁至隔离流水线”。保留能够解释历史性能对照的探针，除非替代证据已存档。
5. 在单独的兼容性变更中决定删除版本、弃用周期和公共 API 变更范围。删除前为 Lane 仍共用的 enqueue、EventProducer 类型依赖设计等价内部接口。
6. 迁移完成后再单独移除无调用者的 manager、Shared intake 及专属测试，运行全 workspace 检查并提交独立变更。

以上是建议步骤，不是当前执行授权。本阶段未删除旧代码、未修改公共接口，也未改变任何部署或数据库配置。

## M4-H-E/G 复核记录（本轮）

复核日期：2026-12-12。本轮仅做静态源码引用复核，未改动代码、未执行压测。

复核范围：本文、`docs/phase3/m4h/legacy-pipeline-audit.md`，以及源码 `backend/crates/event-pipeline/src/lib.rs`、`manager.rs`、`queue.rs`、`intake.rs`、`backend/crates/app/src/bootstrap.rs`、`backend/crates/app/src/monitoring.rs`、`backend/crates/collector-core/src/{pipeline_sink,file_pipeline_sink,network_sink,dns_sink}.rs`。

复核结论（复核未发现需要修正的内容）：
1. `lib.rs` 仍公开导出 `PipelineManager`、`PipelineConfig`、`EventProducer`、`Intake`、`IsolatedPipeline`，与本文“旧类型仍公开导出”“已从生产 crate 消失=否”一致。
2. `bootstrap.rs` 四类采集器均通过 `monitor.intake(CollectorLane::…)` 取得 Lane，`app/src` 无 `PipelineManager::new`；`monitoring.rs` 使用 `PipelineConfig::default().backpressure` 构造 `IsolatedPipeline::with_backpressure`。本文“生产路径未使用共享 manager、但 backpressure 配置仍在用”的判断与源码一致。
3. 全仓 `PipelineManager::new` 调用点仅见于 bench、集成测试、collector 单元测试、event-pipeline 自身测试及 `m4_isolation_probe`/`m4_shared_queue_probe` 示例，与本文“直接构造来自测试/bench/探针”一致。
4. 四个 sink 同时提供 `new(EventProducer,...)` 与 `with_intake(Intake,...)`；`Intake` 含 `Shared`/`Lane` 两变体；`queue.rs::enqueue_event` 被共享 producer 与 `isolation.rs` 的 Lane 生产者共同复用。本文关于兼容构造器与共用入队逻辑的表述与源码一致。
5. 本文第 31 行“未删除旧代码、未修改公共接口、未改变部署或数据库配置”的立场成立，与 `legacy-pipeline-audit.md` §7/§8 一致。

本轮未修改本文实质结论，仅追加本复核记录；未删除任何 `PipelineManager` 代码，未执行 git add/commit/push。
