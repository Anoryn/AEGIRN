# 阶段 3 / M4-D：隔离指标与健康状态

日期：2026-12-11
代码：`backend/crates/app-api/src/monitoring.rs`（指标与健康结构）、
`backend/crates/storage/src/wal/manager.rs`（新增 Ack 延迟直方图）
复用接口：`GET /api/v1/metrics`、`GET /api/v1/health`（未新增数据库、未新增端点）

---

## 1. 指标清单（名称 / 字段 / 单位 / 口径）

所有指标都在既有的 `PipelineMetrics` 里，随 `/api/v1/metrics` 返回。

| 指标名 | JSON 路径 | 单位 | 口径 |
| --- | --- | --- | --- |
| `process_queue_depth` | `isolation.lanes[lane=process].depth` | 事件数 | 当前该 lane 队列长度（原子计数，读不加锁） |
| `file_queue_depth` | `isolation.lanes[lane=file].depth` | 事件数 | 同上 |
| `network_queue_depth` | `isolation.lanes[lane=network].depth` | 事件数 | 同上 |
| `dns_queue_depth` | `isolation.lanes[lane=dns].depth` | 事件数 | 同上 |
| `process_queue_dropped` | `isolation.lanes[lane=process].dropped` | 事件数（累计） | 该 lane 因背压/满载被拒绝的事件数 |
| `file_queue_dropped` | `isolation.lanes[lane=file].dropped` | 事件数（累计） | 同上 |
| `network_queue_dropped` | `isolation.lanes[lane=network].dropped` | 事件数（累计） | 同上 |
| `dns_queue_dropped` | `isolation.lanes[lane=dns].dropped` | 事件数（累计） | 同上 |
| `per_collector_backpressure` | `isolation.lanes[].watermark` + `.backpressure.{warning,high,critical}_duration_ms` | 级别 / 毫秒（累计） | 当前水位与各水位累计时长 |
| `per_collector_persist_latency` | `scheduler.lanes[].persist_latency.{p50_us,p95_us,p99_us}` | 微秒 | 入队 → MySQL 提交成功（含排队与组批等待） |
| `per_collector_persist_failures` | `scheduler.lanes[].persist_failures` | 次数（累计） | 该 lane 涉及的提交/stage 失败次数 |
| `scheduler_batch_size` | `scheduler.last_batch_size` / `scheduler.average_batch_size` | 事件数 | 最近一批 / 平均每批 |
| `scheduler_wait_time` | `scheduler.last_wait_ms` / `scheduler.batch_wait` | 毫秒 / 微秒分位 | 组批等待（首个事件入批 → 提交开始） |
| `wal_append_latency` | `wal.append_latency.{p50_us,p99_us}` | 微秒 | `append_batch` 全程（含 fsync） |
| `wal_ack_latency` | `wal.ack_latency.{p50_us,p99_us}` | 微秒 | `ack`/`ack_prefix` 全程（写 Ack 记录 + 前缀推进） |

补充字段：`scheduler.batches`、`events_picked`、`events_staged`、`events_persisted`、
`events_filtered`、`events_quarantined`、`pending_batches`、`batch.persisted/duplicates/quarantined/failures`。

**单位约定**：深度/丢弃/批次为"事件数"；延迟直方图为微秒（字段名以 `_us` 结尾），
为便于阅读另给出 `last_wait_ms`；水位是无量纲等级字符串。

---

## 2. 为何不产生高额开销

| 做法 | 效果 |
| --- | --- |
| 计数器全部是 `AtomicU64`，采样只做 `load(Relaxed)` | 无锁、无分配；采样不干扰写入路径 |
| 延迟用固定桶直方图（`LatencyHistogram`），不保存样本 | 内存恒定（64 桶），无每事件分配 |
| `IsolationHealth` 由 `PipelineState` 直接读取，不克隆事件 | O(lane 数) = 4 |
| 采样周期沿用既有 `metrics.sample_interval_ms`（默认 1 s） | 与阶段 2 一致，未新增定时任务 |

`per_collector_persist_latency` 只记录"每批每事件一次"的 `Instant::elapsed()`，
即每事件一次减法 + 一次桶自增，属于常数开销。

---

## 3. 不可用时的标记

| 场景 | 表现 |
| --- | --- |
| 流水线未启用（WAL 打不开） | `isolation = null`、`scheduler = null`、`queue = null`，健康快照 `pipeline_unavailable` |
| 调度器未启动 | `scheduler.running = false`，健康 `persistence_scheduler_stopped`（Degraded） |
| WAL 指标采样失败 | `wal = null`，健康 `wal_sample_unavailable`（与阶段 2 一致） |
| 某 lane 尚无事件 | 该 lane 的 `persist_latency = null`（不是 0，避免"零延迟"误读） |

刻意不用 0 冒充"无数据"：0 延迟与"没有样本"在排障时含义完全不同。

---

## 4. 采集器健康与持久化健康分开

`PipelineHealthSnapshot` 新增两个字段：

```json
{
  "status": "degraded",
  "collectors": [
    {"lane": "file", "status": "degraded", "depth": 32000, "capacity": 32768,
     "utilization_pct": 97.6, "watermark": "critical", "dropped": 120,
     "protection_failures": 0, "persist_failures": 0, "persist_p99_ms": 220}
  ],
  "scheduler": "healthy",
  "...": "既有字段不变"
}
```

判定规则：

| 条件 | 该采集器状态 | 全局影响 |
| --- | --- | --- |
| `protection_failures > 0` | `failed` | `critical_faults += collector_protection_failed`，整体 Failed |
| `dropped > 0` 或 `persist_failures > 0` | `degraded` | `degradation_reasons += collector_event_loss` |
| 水位非 `normal` | `degraded` | `degradation_reasons += collector_backpressure` |
| 其他 | `healthy` | — |

调度器独立成 `scheduler` 字段：有失败或 `pending_batches > 0` → `degraded`；未运行 → `degraded`。

**关键约束**：不允许只看 `queue`（四条 lane 的聚合）。审计已证明聚合会掩盖单点——
一条 lane 打满、其余空闲时，聚合利用率可能仍然"正常"。因此逐 lane 状态是独立的数组，
`collectors` 为空才表示"没有隔离数据"，而不是"全部健康"。

---

## 5. 测试

`cargo test -p usp-app-api`（29 通过 / 0 失败），其中：

| 用例 | 断言 |
| --- | --- |
| `each_collector_has_its_own_health_entry` | 文件 lane 打满时，process 仍 `healthy`，file 非 `healthy` 且 `dropped > 0`，出现 `collector_event_loss` |
| `collector_protection_failure_is_a_critical_fault` | 仅 file lane 有保护失败 → 整体 Failed，`collectors[0].status == failed` |
| `scheduler_failures_degrade_but_do_not_mask_collectors` | 调度器失败 → `scheduler = degraded`，`collectors` 仍完整 |
| `missing_isolation_data_keeps_the_legacy_shape` | 无隔离数据时 `collectors` 为空、`scheduler` 为 null，旧客户端行为不变 |

`cargo test -p usp-storage`：`ack_latency` 随 `WalMetrics` 一并输出（既有 WAL 用例未回归）。
