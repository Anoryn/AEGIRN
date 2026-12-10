# 阶段 2 · M8 交付与验证

## 1. 模块完成情况

| 模块 | 状态 | 验收结果 |
| --- | --- | --- |
| M8-1 现有指标与健康接口审计 | 完成 | 基线为 `3cceddb`。审计记录及 M7 确认协议修复见设计文档。 |
| M8-2 统一指标模型 | 完成 | `PipelineMetrics` 汇总运行计数、实时读数及采样历史。 |
| M8-3 事件处理统计 | 完成 | 生产者计数复用 M1，过滤和去重计数直接来自对应引擎。 |
| M8-4 队列和背压统计 | 完成 | 使用配置容量及 M6 滞回，统计累计丢弃分布、水位持续时间和状态转换。 |
| M8-5 WAL 指标 | 完成 | 取 WAL 文件元数据与管理器状态，统计写入、刷盘、确认、配额与恢复。 |
| M8-6 MySQL 和批量持久化指标 | 完成 | Storage 提供限时连接池探测，事务提交后计入新增行和幂等重复。 |
| M8-7 延迟统计 | 完成 | 单调时间和有界直方图。分别采集入队、过滤、标准化、去重、WAL append、刷盘、批写及端到端耗时。 |
| M8-8 统一健康快照 | 完成 | 判定 Healthy、Degraded、Failed、Recovering、Stopping。 |
| M8-9 健康 API 集成 | 完成 | 两个接口均使用 `ReadHealth`。临时服务提供真实响应样本。 |
| M8-10 Criterion 性能基准 | 完成 | 执行 WAL 和 Pipeline 两个 harness。定速队列与真实 MySQL 重放分别测量。 |
| M8-11 自动化测试和工作区回归 | 完成 | 编译与测试结果详见第 6 节。 |

## 2. 架构与统计口径

生产者在 `send` 开始时记录收到的事件和单调时间。预留队列槽成功后计入 `enqueued` 和入队耗时，再发布给消费者。消费者出队时更新积压与滞回水位。处理链依次运行过滤、标准化、去重、WAL 和 MySQL。WAL append 成功、append 返回已刷盘和 MySQL 新增行采用各自的计数。实时事件每次调用批写器提交一条，启动重放最多每批 500 条。

WAL 在同一写锁中分配序号和写入记录。每个事务以自己的事件序号确认。只有连续已提交前缀才会写入 Ack，刷盘后才推进内存位点。恢复和确认使用 WAL 序号，时间戳相同的事件仍具有确定顺序。启动重放直接进入 Storage，已确认的批次在重试时跳过。服务创建和轮转段时刷盘文件头，持有 WAL 目录独占锁。服务默认每次追加刷盘。

计数器使用原子更新。每个耗时分布使用固定 65 桶。统计窗口为本次进程生命周期，单位为微秒。P50、P95、P99 取最近秩对应桶的上界并限制在观测最大值内。样本为零时整个分布为 `null`。并发读取期间各字段的更新可能跨采样边界，静止时最终计数一致。接收速率以上一采样点至当前采样点的事件数差除以单调时间差，首点为 `null`。

后台默认每秒探测一次 WAL 与 MySQL，探测上限 500 ms。WAL 同时最多保留一个阻塞探测任务。历史环默认 300 点，配置上限 3600 点，0 点关闭历史存储。API 读取已发布快照，三倍采样间隔后标记样本过期。运行指标和历史在进程重启时重建，WAL 存量从磁盘恢复。历史指标保存在内存。

关闭状态优先展示 Stopping，关键故障随后优先于恢复和降级。WAL 无法打开、写入或刷盘失败、磁盘低于保护阈值、保护失败或流水线不可用进入 Failed。队列水位升高、WAL 配额预警、探测不可用、近期批写失败或失败后仍有未确认 WAL 会降级。恢复期间报告 Recovering。WAL 和高危保护失败在本次进程内保留故障记录。响应只发布固定原因码和总量。

## 3. 实现文件

| 文件 | 职责 |
| --- | --- |
| `docs/phase2-m8-design.md` | 开发前审计、设计与可靠性约束 |
| `app-common/src/lib.rs`、`app-common/src/metrics.rs` | 对外导出通用定长直方图和环形采样窗口 |
| `event-model/src/sink.rs` | 在 sink 链中传递事件接收的单调时刻 |
| `event-pipeline/src/lib.rs`、`event-pipeline/src/processing.rs` | 处理链装配和阶段计量 |
| `event-pipeline/src/backpressure.rs` | 原有高低水位判定、持续时间、转换数及丢弃分布 |
| `event-pipeline/src/health.rs` | 队列与接收统计 |
| `event-pipeline/src/queue.rs`、`event-pipeline/src/manager.rs` | 并发入队和出队、时间传递及关闭排空 |
| `storage/src/wal/manager.rs` | 有序确认、磁盘读数、写入与刷盘计量和目录锁 |
| `storage/src/wal/recovery.rs` | 扫描恢复与按 WAL 序号重放 |
| `storage/src/wal/segment.rs` | 刷盘新段头和显式 OS 缓存耐久级别 |
| `storage/src/wal/wal_sink.rs`、`storage/src/wal/mod.rs` | 原序号提交确认、重放和端到端计量及导出 |
| `storage/src/database.rs`、`storage/src/lib.rs` | 有界池探测与 Storage 指标接口 |
| `storage/src/batch_writer.rs`、`storage/tests/batch_writer_integration.rs` | 批事务计量、字段检查和真实 MySQL 回归 |
| `app-api/src/monitoring.rs` | 整体健康判定、统一指标和历史模型 |
| `app-api/src/lib.rs`、`app-api/src/state.rs`、`app-api/src/routes.rs` | 后台快照句柄、认证路由及 API 测试 |
| `app/src/monitoring.rs` | 组装真实状态源、采样、启动重放与关闭顺序 |
| `app/src/bootstrap.rs`、`app/src/main.rs` | 服务接线与进程生命周期 |
| `config/src/model.rs`、`backend/config/default.json` | 采样频率、历史容量和探测超时 |
| `app/benches/pipeline.rs`、`app/benches/wal.rs` | Criterion 流水线与 WAL harness |
| `app-api/Cargo.toml`、`app/Cargo.toml`、`backend/Cargo.lock` | 工作区依赖和基准锁定版本 |

除显式带路径前缀的条目外，Rust crate 文件位于 `backend/crates/`。

## 4. 指标清单

表中字段路径基于 `/api/v1/metrics` 的 `metrics` 对象。所有指标均保存在内存。WAL 的容量读数、未确认数和高水位在重启后由磁盘重建。

| JSON 字段 | 类型／单位 | 更新源与统计方式 |
| --- | --- | --- |
| `sampled_at` | UTC 时间戳 | 后台发布采样点 |
| `event_received_per_second` | 窗口速率／事件·秒⁻¹ | 相邻采样点的接收计数差与实际经过时间 |
| `queue.received` | 累计／事件 | 每次调用生产者 `send` |
| `queue.enqueued` | 累计／事件 | 取得入队许可后发布事件 |
| `queue.queue_full` | 累计／次 | 尝试预留队列槽时返回满载 |
| `queue.consumed` | 累计／事件 | 消费链返回成功，包括正常过滤和去重 |
| `queue.consumer_errors` | 累计／次 | sink 消费返回失败 |
| `queue.consumer_restarts` | 累计／次 | 消费者达到连续失败阈值后进入退避 |
| `queue.dropped` | 累计／事件 | 背压按规则丢弃低优先级事件 |
| `queue.protection_failures` | 累计／事件 | 受保护事件遭遇满载而明确拒绝 |
| `queue.queue_len` | 实时／事件 | 已取得队列槽且尚未计入出队的事件 |
| `queue.queue_capacity` | 实时／事件 | 队列配置容量 |
| `queue.utilization_pct` | 实时／百分比 | 队列长度除以配置容量 |
| `queue.watermark` | 实时／枚举 | Normal、Warning、High、Critical 滞回状态 |
| `queue.backpressure.warning_duration_ms`、`high_duration_ms`、`critical_duration_ms` | 累计／毫秒 | 每个水位独立累计，包含当前未结束时段 |
| `queue.backpressure.triggers`、`recoveries` | 累计／次 | 进入背压及恢复到 Normal |
| `queue.last_error_at` | UTC 时间戳 | 保护失败或 sink 消费错误 |
| `drops.by_reason` | 累计／事件 | `backpressure_warning`、`backpressure_high`、`queue_full_unprotected` |
| `drops.by_severity` | 累计／事件 | Info、Low、Medium、High、Critical 固定级别 |
| `processing.event_filtered` | 累计／事件 | FilterStats 的 denied |
| `processing.event_deduplicated` | 累计／事件 | DedupStats 的 duplicate |
| `wal.status`、`wal.recovery_status` | 枚举 | WAL 运行状态和最近启动扫描的结果 |
| `wal.recovered_tails` | 启动计数／段 | 启动恢复时成功截断的不完整尾部 |
| `wal.space.wal_bytes`、`current_segment_bytes` | 实时／字节 | WAL 目录普通文件长度之和、当前段文件长度 |
| `wal.space.quota_bytes`、`available_quota_bytes` | 实时／字节 | 配额配置、配额减去目录使用量 |
| `wal.space.disk_free_bytes` | 实时／字节 | 文件系统可用空间 |
| `wal.space.segments` | 实时／段 | 目录中的 `.seg` 文件数 |
| `wal.space.quota_warning`、`disk_space_low` | 实时／布尔值 | 对照配额预警百分比和最小磁盘空间 |
| `wal.unacked_events` | 实时／事件 | 管理器跟踪的未确认事件 |
| `wal.acked_events` | 累计／事件 | 本进程刷盘确认覆盖的事件 |
| `wal.acked_sequence` | 实时／序号 | 已刷盘的确认高水位 |
| `wal.write_attempts`、`write_failures` | 累计／次 | 非空 append 调用和 Ack 记录写入，不含被空洞挡住的逻辑确认 |
| `wal.sync_attempts`、`sync_failures` | 累计／次 | 管理器刷盘、旧段轮转刷盘和关闭时最终刷盘 |
| `wal.appended_events`、`synced_on_append_events` | 累计／事件 | append 成功，以及该 append 本次返回 Synced 的事件数 |
| `wal.last_error_at` | UTC 时间戳 | 最近的 WAL 写入拒绝、IO 或刷盘失败 |
| `database.connected` | 实时／布尔值或 null | Storage 的限时 `SELECT 1` 探测 |
| `database.pool_connections`、`idle_connections`、`active_connections` | 实时／连接 | SQLx 池 `size`、`num_idle`。池未提供活跃连接数，返回 null。 |
| `batch_writer.event_persisted` | 累计／事件 | MySQL 事务提交后的新增业务行 |
| `batch_writer.event_persist_failed` | 累计／事件 | 终态失败批次包含的事件。一次逻辑批写的内部重试只增加 retry。 |
| `batch_writer.event_retry` | 累计／次 | 实际开始的批事务重试 |
| `batch_writer.duplicate_rows` | 累计／事件 | 提交批次中幂等跳过的行 |
| `batch_writer.batches_submitted`、`batches_succeeded`、`batches_failed` | 累计／批 | 已启动、成功提交及终态失败的逻辑批次 |
| `batch_writer.events_submitted`、`average_batch_size` | 累计／事件，均值／事件每批 | 批次启动时累计请求大小及其算术平均值 |
| `batch_writer.last_success_at`、`last_error_at` | UTC 时间戳 | 最近事务提交和最近终态失败 |
| `persistence.event_replay`、`event_replay_failed` | 累计／事件 | 提交并确认成功的启动重放事件、失败尝试涉及的事件 |
| `persistence.event_quarantined` | 累计／事件 | 因不可重试字段错误被写入死信并确认序号的事件（M9 审计 F4 修复新增） |
| `queue.ingress_latency` | 累计直方图／微秒 | 从生产者收到事件到取得入队许可 |
| `processing.filter_latency`、`normalize_latency`、`dedup_latency` | 累计直方图／微秒 | 对应阶段调用耗时 |
| `wal.append_latency`、`sync_latency` | 累计直方图／微秒 | append 包含阻塞任务调度、编码与策略刷盘，sync 只统计管理器刷盘调用 |
| `batch_writer.write_latency` | 累计直方图／微秒 | 逻辑批次完成耗时，包含 SQL、提交、重试和退避 |
| `persistence.event_processing_latency` | 累计直方图／微秒 | 普通事件接收到 MySQL 提交，包含排队及处理耗时 |

直方图字段为 `count`、`min_us`、`max_us`、`average_us`、`p50_us`、`p95_us`、`p99_us`。历史项保留 `sampled_at`、`event_received_per_second`、`queue_length`、`wal_bytes_used` 和 `event_persisted`。

## 5. 实际 API 响应

临时服务以默认配置运行，使用独立 WAL 目录及当前 MySQL 测试实例。两个路径携带有效令牌均返回 HTTP 200，未携带令牌均返回 HTTP 401。下列记录来自首次发布的空闲流水线样本。空值字段对应无样本或无可用读数。

### GET /api/v1/health

```json
{
  "status": "healthy",
  "generated_at": "2026-12-10T08:41:01.052793200Z",
  "modules": [
    {
      "name": "app-api",
      "status": "healthy",
      "message": null
    },
    {
      "name": "app-core",
      "status": "healthy",
      "message": null
    },
    {
      "name": "storage",
      "status": "healthy",
      "message": null
    }
  ],
  "database_ok": true,
  "pipeline": {
    "status": "healthy",
    "sampled_at": "2026-12-10T08:41:00.509522700Z",
    "queue": "healthy",
    "backpressure": "healthy",
    "wal": "healthy",
    "mysql": "healthy",
    "batch_writer": "healthy",
    "last_persisted_at": null,
    "last_error_at": null,
    "degradation_reasons": [],
    "critical_faults": []
  },
  "version": {
    "product": "Unified Security Platform",
    "version": "0.1.0",
    "build": "phase2-m8",
    "schema_version": 1
  }
}
```

### GET /api/v1/metrics

```json
{
  "health": {
    "status": "healthy",
    "sampled_at": "2026-12-10T08:41:00.509522700Z",
    "queue": "healthy",
    "backpressure": "healthy",
    "wal": "healthy",
    "mysql": "healthy",
    "batch_writer": "healthy",
    "last_persisted_at": null,
    "last_error_at": null,
    "degradation_reasons": [],
    "critical_faults": []
  },
  "metrics": {
    "sampled_at": "2026-12-10T08:41:00.509522700Z",
    "event_received_per_second": null,
    "queue": {
      "received": 0,
      "enqueued": 0,
      "queue_full": 0,
      "consumed": 0,
      "consumer_errors": 0,
      "consumer_restarts": 0,
      "dropped": 0,
      "protection_failures": 0,
      "queue_len": 0,
      "queue_capacity": 100000,
      "utilization_pct": 0.0,
      "watermark": "normal",
      "backpressure": {
        "warning_duration_ms": 0,
        "high_duration_ms": 0,
        "critical_duration_ms": 0,
        "triggers": 0,
        "recoveries": 0
      },
      "ingress_latency": null,
      "last_error_at": null
    },
    "drops": {
      "by_reason": {
        "backpressure_high": 0,
        "queue_full_unprotected": 0,
        "backpressure_warning": 0
      },
      "by_severity": {
        "low": 0,
        "medium": 0,
        "info": 0,
        "high": 0,
        "critical": 0
      }
    },
    "processing": {
      "event_filtered": 0,
      "event_deduplicated": 0,
      "filter_latency": null,
      "normalize_latency": null,
      "dedup_latency": null
    },
    "wal": {
      "status": "healthy",
      "recovery_status": "healthy",
      "recovered_tails": 0,
      "space": {
        "wal_bytes": 36,
        "quota_bytes": 1073741824,
        "disk_free_bytes": 276003540992,
        "segments": 1,
        "current_segment_bytes": 36,
        "available_quota_bytes": 1073741788,
        "quota_warning": false,
        "disk_space_low": false
      },
      "unacked_events": 0,
      "acked_events": 0,
      "acked_sequence": 0,
      "write_attempts": 0,
      "write_failures": 0,
      "sync_attempts": 0,
      "sync_failures": 0,
      "appended_events": 0,
      "synced_on_append_events": 0,
      "last_error_at": null,
      "append_latency": null,
      "sync_latency": null
    },
    "database": {
      "connected": true,
      "pool_connections": 1,
      "idle_connections": 0,
      "active_connections": null
    },
    "batch_writer": {
      "event_persisted": 0,
      "event_persist_failed": 0,
      "event_retry": 0,
      "duplicate_rows": 0,
      "batches_submitted": 0,
      "batches_succeeded": 0,
      "batches_failed": 0,
      "events_submitted": 0,
      "average_batch_size": null,
      "last_success_at": null,
      "last_error_at": null,
      "write_latency": null
    },
    "persistence": {
      "event_replay": 0,
      "event_replay_failed": 0,
      "event_processing_latency": null
    }
  },
  "history": [
    {
      "sampled_at": "2026-12-10T08:41:00.509522700Z",
      "event_received_per_second": null,
      "queue_length": 0,
      "wal_bytes_used": 36,
      "event_persisted": 0
    }
  ]
}
```

## 6. 编译与测试

在 `backend` 执行。

| 命令 | 结果 |
| --- | --- |
| `cargo build --workspace --locked --offline --target-dir target/m8-verification` | 通过，构建后端 Rust 工作区。默认目标目录有正在运行的服务占用，验证改用隔离目标目录。 |
| `cargo test --workspace --locked --offline` | 运行 152 项，152 通过，0 失败，0 忽略。含使用真实 MySQL 的存储、重放和服务级测试。 |
| `cargo bench -p usp-app --bench wal --bench pipeline --no-run --locked --offline` | 两套优化构建通过。 |
| `git diff --check` | 通过。 |

全工作区指 `backend/Cargo.toml` 定义的 Rust 工作区。独立 Tauri 工程和前端构建未执行。

## 7. Criterion 实测

环境为 Windows NT 10.0.26300 x64、Intel Core i7-14700HX、进程可见 20 个逻辑处理器、15.72 GiB 内存、Rust 1.99.0 x86_64-pc-windows-msvc。Criterion 为 0.5.1，许可 Apache-2.0 或 MIT，仅为开发依赖。基准使用的 `async-trait` 已在工作区，添加为 app 的开发依赖，许可 Apache-2.0 或 MIT。两者的基准用途均不改变最终安装包的运行时依赖。

优化 bench 配置为 10 个样本、300 ms 预热、700 ms 目标测量时间。MySQL 为本机 8.4.11 Community，使用现有 InnoDB 表，`innodb_flush_log_at_trx_commit=1`、buffer pool 128 MiB、服务端连接上限 151。测试端池上限为 4，采集过程中未验证设备写缓存和 MySQL 当前运行态的 `sync_binlog`。WAL 文件位于本机临时目录，底层设备型号未核验。

可重复运行命令。

```powershell
cargo bench -p usp-app --bench pipeline --locked --offline -- --noplot
cargo bench -p usp-app --bench wal --locked --offline -- --noplot
```

本次先通过 `--no-run` 编译，再分别以 `--bench --noplot` 运行两个二进制并测量它们的 CPU 时间和峰值工作集。Criterion 原始结果位于 `backend/target/criterion`。平均值取 Criterion 的 mean，吞吐按每轮元素数除以该均值计算。P50、P95、P99 按 `sample.json` 的样本耗时除以该样本迭代次数后的最近秩统计。每组 10 个采样点，P95 和 P99 同落入最大样本。单位按行标示，定速组为每个 100 ms 窗口，WAL 组为单次操作或表中所列批量。

| 基准 | 单位 | Mean | P50 | P95 | P99 | 元素／秒 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `pipeline/paced_100ms/100` | ms | 101.443 | 101.046 | 102.768 | 102.768 | 98.58 |
| `pipeline/paced_100ms/500` | ms | 101.693 | 101.378 | 102.854 | 102.854 | 491.68 |
| `pipeline/paced_100ms/1000` | ms | 101.372 | 101.216 | 102.780 | 102.780 | 986.47 |
| `pipeline/paced_100ms/5000` | ms | 101.373 | 101.275 | 102.264 | 102.264 | 4,932.3 |
| `pipeline/queue/round_trip` | µs | 2.028 | 2.016 | 2.085 | 2.085 | 493,120.47 |
| `pipeline/queue/snapshot` | ns | 94.303 | 93.891 | 98.379 | 98.379 | 10,604,083.64 |
| `pipeline/stages/backpressure` | ns | 79.693 | 79.476 | 81.628 | 81.628 | 12,548,129.66 |
| `pipeline/stages/dedup` | ns | 403.955 | 400.168 | 418.102 | 418.102 | 2,475,521.59 |
| `pipeline/stages/filter` | ns | 121.728 | 121.006 | 125.945 | 125.945 | 8,215,013.36 |
| `pipeline/stages/metric_snapshot` | ns | 46.617 | 46.458 | 47.869 | 47.869 | 21,451,488.29 |
| `pipeline/stages/metric_update` | ns | 17.740 | 17.692 | 17.921 | 17.921 | 56,371,335.12 |
| `pipeline/stages/normalize` | ns | 299.057 | 298.146 | 310.474 | 310.474 | 3,343,844.51 |
| `wal/append/buffered/1` | µs | 620.220 | 620.150 | 663.200 | 663.200 | 1,612.33 |
| `wal/append/buffered/100` | ms | 1.166 | 1.167 | 1.268 | 1.268 | 85,779.86 |
| `wal/append/os_cached/1` | µs | 14.102 | 14.331 | 14.727 | 14.727 | 70,911.62 |
| `wal/append/synced/1` | ms | 1.216 | 1.135 | 1.964 | 1.964 | 822.68 |
| `wal/append/synced/100` | ms | 1.543 | 1.535 | 1.716 | 1.716 | 64,809.44 |
| `wal/confirm/1` | µs | 494.817 | 492.540 | 524.540 | 524.540 | 2,020.95 |
| `wal/confirm/100` | µs | 553.967 | 556.507 | 644.246 | 644.246 | 180,516.11 |
| `wal/mysql/replay_idempotent` | ms | 4.451 | 4.035 | 8.341 | 8.341 | 112,327.57 |
| `wal/read/recover` | µs | 628.590 | 626.812 | 646.345 | 646.345 | 795,431.14 |
| `wal/read/segment` | µs | 92.199 | 92.173 | 93.348 | 93.348 | 5,423,048.45 |

| Harness | 墙钟秒 | CPU 秒 | CPU 使用率（单逻辑 CPU = 100%） | 峰值工作集 MiB |
| --- | ---: | ---: | ---: | ---: |
| pipeline | 14.55 | 12.17 | 83.63 | 27.11 |
| wal | 11.92 | 10.33 | 86.67 | 29.33 |

定速队列由四个消费者处理，每隔 10 ms 投递一组。各目标速率下，采样峰值队列长度依次为 1、5、10、50，各场景结束时队列长度为 0。该组使用计数 sink，测量队列收发路径。真实 MySQL 重放组以 500 条记录为固定批次，整个运行中实际新增 500 行，后续幂等重复 86,000 行。该组吞吐表示事务提交处理的事件数，未单独测量只含新增行的持续吞吐。

WAL 文件从空目录增长到 217,727 字节，共 1 段及 500 条测试记录，含 36 字节段头。OsCached 测量 SegmentWriter 的已编码记录和 OS 缓存 flush。Buffered、Synced 经过 WalManager，包含管理器调度、检查和编码。队列、WAL 和 MySQL 的这些结果来自同一台机器的一次最终运行。跨机器回归阈值尚未建立，硬盘状态和缓存策略会影响结果。

## 8. 已知问题和验证边界

- Windows collector crate 当前为骨架。服务已创建真实流水线和指标源，端到端测试通过生产者注入事件，实际 Windows 采集源的持续负载尚未实测。
- 实时链路以单事件事务写入，启动 WAL 重放走批事务。数据库运行期故障达到重试上限后，事件保留在 WAL，待下次启动重放。较晚提交保持可重放，确认位点停在最早未提交事件之前。
- 已配置的 MySQL 在服务启动时报连接或迁移错误时，仍沿用启动失败行为。运行期间的断池已通过真实测试，健康状态会从 Healthy 降为 Degraded。缺少数据库配置时提供 WAL-only 模式。
- 高危事件在无队列槽位时明确返回保护失败，已入内存但尚未写入 WAL 的事件受到进程退出和排空超时风险。硬件断电、设备写缓存和磁盘突然掉盘未验证。
- WAL 配额基于追加前实际文件长度判定，单次追加可能跨越阈值。长时间保留大量未确认记录会增加启动扫描时间与恢复内存需求。
- M7 旧确认位点可能曾越过尚未提交的事件。新协议保持未来确认前缀安全。对于已被旧位点掩盖或已回收的记录，现有 WAL 元数据无法重建提交事实。M5 旧批写曾使用二进制参数绑定文本 UUID 列，已有行需要另行审计。
- MySQL 活跃连接数返回 null。后端构建、真实 API 响应和两套基准已验证。独立前端、Tauri 和安装包未构建。

## 9. Git 提交记录

| Hash | Conventional Commit | 模块 | 编译与测试 |
| --- | --- | --- | --- |
| `f9b775c` | `fix(wal): confirm only the committed event prefix` | 审计与 M7 前置可靠性 | Storage 编译通过，52 项通过 |
| `d1e02b4` | `feat(metrics): add bounded latency and sampling primitives` | 指标基础 | Common 编译通过，7 项通过 |
| `44ec31f` | `feat(metrics): instrument event processing stages` | 过滤、标准化与去重 | Pipeline 编译通过，45 项通过 |
| `4934d31` | `feat(metrics): track queue and backpressure statistics` | 队列及背压 | Pipeline、Common 编译通过，53 项通过 |
| `0e6645d` | `feat(metrics): expose WAL operations and disk gauges` | WAL 指标 | Storage 编译通过，53 项通过 |
| `7d41de6` | `feat(metrics): track database pool and batch writes` | MySQL 和批写 | Storage 编译通过，53 项通过 |
| `8778625` | `feat(metrics): measure replay and end-to-end persistence` | 重放和端到端 | Storage 编译通过，54 项通过 |
| `f2b111b` | `feat(health): model pipeline metrics and health snapshots` | 健康快照 | App API 编译通过，8 项通过 |
| `42f4fca` | `feat(health): publish authenticated runtime snapshots` | 服务、采样与 API | App、App API、Config 编译通过，20 项通过 |
| `030e1c2` | `test(bench): add WAL and pipeline Criterion benchmarks` | 基准 | 两套 harness 实测通过，Storage 54 项通过 |
| `017b001` | `fix(wal): protect directory ownership and new segment headers` | WAL 启动边界 | App、Storage 编译通过，58 项通过 |
| `06ab420` | `fix(storage): validate batch values before counting commits` | 批写字段完整性 | Storage 编译通过，56 项通过 |
| `1cf3e1a` | `test(metrics): verify runtime fault and persistence signals` | 故障与端到端回归 | App、App API、Pipeline、Storage 共 117 项通过，最终全工作区 152 项通过 |

## 10. M9 前置条件

M9 查询应复用 Storage 边界和既有只读权限映射。需先核对已存 UUID 文本与读取解码约定，验证历史数据和真实数据库上的索引及稳定排序，再确定查询分页契约。M8 交付范围为指标与健康。
