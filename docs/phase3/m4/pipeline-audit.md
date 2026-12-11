# 阶段 3 / M4-A：事件流水线现状审计

日期：2026-12-11
基线：`main` @ `d9c68d1`（M3 收尾）
范围：只审计现有代码与实测行为，不改动生产链路
取证方式：源码逐条定位 + 三个可复现的本地探针（`examples/` 与 `--ignored` 测量用例），
不依赖架构图推断。

---

## 1. 入口与队列拓扑（现状）

```
进程 ETW 会话 ─┐
文件 ETW 会话 ─┤  各自 Bridge<T>（有界，采集器级）
网络 ETW 会话 ─┤      │ 分发任务（每采集器一个，按序）
DNS  ETW 会话 ─┘      ▼
                 *PipelineEventSink / FilePipelineEventSink / Network- / Dns-
                        │ 标准化为 UnifiedEvent 后 producer.send()
                        ▼
        ┌──────── 单一共享 tokio mpsc（queue_capacity=100 000）────────┐
        │  4 个 consumer 任务（consumer_count=4）并发 recv             │
        └───────────────────────────┬──────────────────────────────────┘
                                    ▼
                   ProcessingSink（filter → normalize → dedup）
                                    ▼
                   WalSink（每事件一次 wal.append）
                                    ▼
                   BatchSink（每事件一次 write_batch(&[event]) → wal.ack(seq)）
                                    ▼
                              MySQL 8.4
```

关键代码位置：

| 环节 | 位置 |
| --- | --- |
| 共享队列创建 | `app/src/monitoring.rs`（`PipelineManager::new(PipelineConfig::default(), processing)`） |
| 队列容量/消费者数 | `event-pipeline/src/config.rs`：`queue_capacity=100_000`、`consumer_count=4` |
| 生产者入口 | `event-pipeline/src/queue.rs`：`EventProducer::send` |
| 消费者循环 | `event-pipeline/src/manager.rs`：`consumer_loop`（4 个任务共享 `Arc<Mutex<Receiver>>`） |
| 标准化的两个位置 | 采集器侧 `collector-core/src/*_normalize.rs`（构建 `UnifiedEvent`）；流水线侧 `event-pipeline/src/normalize.rs`（`Normalizer`，字段级规范化） |
| 过滤/去重 | `event-pipeline/src/processing.rs`：先 `FilterEngine`，再 `DedupEngine` |
| WAL 写入 | `storage/src/wal/wal_sink.rs`：`WalSink::consume_received` → `wal.append` |
| MySQL 提交 + Ack | 同文件 `BatchSink::commit_received` |
| 采集器丢弃计数 | `collector-windows/src/{collector,file_collector,network_collector,dns_collector}.rs`：`SubmitOutcome::Dropped → pipeline_dropped` |

---

## 2. 各采集器当前的队列配置

| 采集器 | 桥接队列容量（默认） | 配置键 | 丢弃计数 | 下游队列 |
| --- | --- | --- | --- | --- |
| 进程 | 8 192 | `collector.bridge_capacity` | `metrics.bridge_dropped` | **同一条共享队列** |
| 文件 | 16 384 | `file_collector.bridge_capacity` | `file_metrics.bridge_dropped` | **同一条共享队列** |
| 网络 | 8 192 | `network_collector.bridge_capacity` | `network_metrics.bridge_dropped` | **同一条共享队列** |
| DNS | 4 096 | `dns_collector.bridge_capacity` | `dns_metrics.bridge_dropped` | **同一条共享队列** |

结论：采集器级 Bridge 已隔离（M3-D 已验收），但**四个采集器共用同一个 100 000 容量的流水线入口**。
隔离只做到"回调解码"这一层，越往下全部合并。

---

## 3. 共享瓶颈的实测证据（三个探针）

### 3.1 探针一：跨采集器挤占（`cargo run -p usp-event-pipeline --example m4_shared_queue_probe`）

条件：`queue_capacity=1024`、`consumer_count=4`、接收器每事件 200 µs（模拟 WAL/MySQL 占用）。

```
phase 1: file flood      sent=20000 accepted=721 rejected=19279  elapsed_ms=19
phase 2: process probe   sent=200  accepted=0   rejected=200     elapsed_ms=0
shared queue state       queue_len=677 capacity=1024 utilization=66.1% watermark=warning
                         dropped=19479 protection_failures=0
drops_by_reason          警告级=19479，满载级=0
```

事实：文件洪峰期间，进程事件的**被接受率为 0/200（100% 被拒）**，且拒绝发生在
`warning` 水位（66% 利用率）而非满载——因为 `drop_at_warning_below=Low`，`Info` 级事件在
70% 水位即被丢弃。这解释了 M3 报告中 13 万 `pipeline_dropped` 为何在"未真正打满"时出现。

### 3.2 探针二：WAL 每事件一次 fsync（`cargo run -p usp-storage --example m4_wal_batch_probe`）

条件：`FlushPolicy::EveryRecord`（与生产一致），4 000 事件。

```
per-event append   elapsed=5313 ms  throughput=753 ev/s    syncs=4000
batched append(500) elapsed=81 ms   throughput=49086 ev/s  syncs=8
speedup = 65.2x
```

事实：**每次 append 一次 fsync**，单消费者吞吐上限约 753 事件/秒。

### 3.3 探针三：MySQL 每事件一个事务

`cargo test -p usp-storage --lib -- --ignored m4_a_probe --nocapture`（真实库 `usp`，
探针行以 `source='m4.probe'` 标记并在结束前删除、复核归零）：

```
per_event 1391 ms (719 ev/s)   batch 239 ms (4184 ev/s)   speedup 5.8x
```

### 3.4 三者合成

`BatchSink` 每事件一个事务 + `WalSink` 每事件一次 fsync，意味着**每个事件的持久化成本约
1.3 ms**。4 个消费者理论极限约 3 000 事件/秒，而 M3 实测整机文件事件可达 9 000 事件/秒
（`include_read_write=true` 时更高）。**入口队列必然堆积，堆积必然触发丢弃**——这与
"采集器队列是否隔离"无关，是下游吞吐与上游速率的结构性缺口。

---

## 4. 过滤、去重与批量持久化的真实位置

- 过滤：`FilterEngine::evaluate`（异步），被拒事件返回 `ConsumeOutcome::Success`，
  即"有意过滤"在队列下游发生，**已经占用了队列容量**。
- 去重：`DedupEngine::check`，`file`/`network`/`dns` 三类在 `monitoring.rs::processing_dedup_config`
  中被显式关闭（M2/M3 的决定，避免合并独立事实）；`process` 仍启用 30 秒窗口。
- 批量持久化：**没有在线的批量提交**。`BatchSink::commit_received` 调用
  `write_batch(std::slice::from_ref(&event))`，批次恒为 1。批量能力只存在于
  `BatchWriter::write_batch(&[..])` 这个 API 和崩溃重放路径 `BatchSink::replay`。
  `collection.batch_size=500`、`BatchWriterConfig::batch_size=500` 在生产热路径上**未被使用**。

---

## 5. WAL 写入与 Ack 顺序

- 全局 sequence 由 `WalManager` 内部 `next_sequence` 单调分配，`append` 在写锁内完成分配 + 写入，
  因此 sequence 顺序 == 物理写入顺序。
- 在线路径：`WalSink` 拿到本条 `seq` 后立即交给 `BatchSink`，MySQL 提交成功后调用
  `wal.ack(seq)`（单条确认，不是前缀确认）。
- `WalManager::confirm` 只在 `pending` 中**连续已确认前缀**推进 `acked_sequence`，
  因此 4 个消费者乱序提交时，Ack 不会越过未提交事件（M7 语义正确）。
- **但**：4 个消费者并发写 WAL 时，sequence 分配顺序与"事件真实到达顺序"无固定关系；
  同一采集器的事件可能被不同消费者交错提交。当前这是可接受的（幂等 + 前缀语义），
  但意味着"单提交顺序"并不存在，只是"前缀正确"。

---

## 6. `BatchSink` 的并发行为

`BatchSink` 被 4 个消费者共享，每个消费者独立执行 `write_batch(&[event])`：

- 连接池 `max_connections=10`，可支撑 4 并发事务；
- 每条事件一个事务 → 事务数 == 事件数 → MySQL redo/fsync 次数与事件数线性相关；
- `wal.ack(seq)` 在事务提交后调用，失败仅记录错误（`error!`），事件仍留在 WAL 待重放；
- 顺序无关但前缀正确——这是 M4-C 必须保留的性质。

---

## 7. 各类事件的背压策略（现状一致，无差异化）

四级水位 + 按严重级别丢弃 + 高危保护（`backpressure.rs`）：

| 水位 | 动作 |
| --- | --- |
| normal (<70%) | 全收 |
| warning (≥70%) | 丢弃 `< Low`（即 `Info`） |
| high (≥85%) | 丢弃 `< Medium` |
| critical (≥95%) | 丢弃 `< High`；`≥ High` 尝试入队，失败记 `ProtectionFailed` |

问题不在策略本身，而在**作用域**：水位是全局的，一个采集器的洪峰会抬高全局水位，
从而对**其他采集器**的低级别事件执行丢弃。这是 M4 要解决的核心耦合。

---

## 8. `pipeline_dropped` 的统计来源（逐跳）

1. `EventProducer::send` 依据水位/严重级别返回 `SendOutcome::Dropped`（`queue.rs`）；
2. `map_outcome` 映射为 `SubmitOutcome::Dropped`（`collector-core/src/pipeline_sink.rs`）；
3. 各采集器分发任务命中 `Dropped` 分支，`*_metrics.pipeline_dropped += 1`
   （`collector-windows/src/*_collector.rs`）。

因此 `pipeline_dropped` **不是**采集器自己丢的，而是"共享队列在丢弃时，正好轮到这条事件"。
计数归属采集器，成因归属全局队列——这正是"指标掩盖真实故障点"的典型形态。

---

## 9. 水位与丢弃审计

- `PipelineState::watermark`（带滞回的 CAS 状态机）+ `DropAudit`（环形，容量 1000，
  按原因/严重级别聚合）都挂在那一个共享 `PipelineState` 上；
- 审计条目记录了 `event_type`，可以在事后辨认"谁被丢了"，但**无法在决策时区分**；
- `metrics` 快照（`monitoring.rs::sample`）只发布一个 `queue`，没有 per-collector 水位。

---

## 10. M3 文件/网络洪峰导致 M2 文件事件丢失的具体路径

M3 `test-report.md` §4 的实测记录：

```
file collector: decoded=216935 submitted=70687
                bridge_dropped=62149 pipeline_dropped=130092
```

完整路径（代码级）：

1. 文件 `include_read_write=true`（或网络 SEND/RECV 开启）使上游速率达到 9 000+ 事件/秒；
2. 每个事件都要经 `producer.send` 进入**同一个** 100 000 容量队列；
3. 消费者端每事件 1 次 fsync（753 ev/s）+ 1 次 MySQL 事务（719 ev/s），合计吞吐远低于上游；
4. 队列利用率越过 70% → 全局水位 `warning`；
5. 该采集器（以及所有采集器）的 `Info` 级事件在 `send` 处被丢弃，计 `pipeline_dropped`；
6. 队列继续堆积至 95% → `critical`，低价值事件成片丢弃，`pipeline_dropped` 累计 13 万。

**结论：瓶颈是"单一共享入口 + 每事件一次持久化"，不是任一采集器的桥接队列。**

---

## 11. 审计结论与 M4 的设计约束

必须成立的性质（M4 不得破坏）：

| 性质 | 依据 |
| --- | --- |
| 只有 storage crate 持有 SQLx 连接池 | 阶段 2 架构约束 |
| WAL sequence 单调、Ack 不越过未提交事件 | M7 已验证 |
| MySQL 幂等（`INSERT IGNORE` + 确定性 `event_id`） | M5/M7 已验证 |
| 崩溃恢复按 WAL 顺序重放、已确认事件不重复 | `BatchSink::replay` |
| 所有队列有界，无无界 channel | 阶段 2 硬约束 |
| 不新增数据库/中间件/迁移 | M4 禁止项 |

由此确定 M4 方案：

1. **M4-B**：把"一个共享入口"改为"每采集器一条有界入口队列（lane）"，容量/权重/统计独立；
   单个 lane 打满只影响自己。
2. **M4-C**：把"4 个消费者各自逐条持久化"改为"单一调度器公平取事件 → 一次 `append_batch`
   → 一次事务 → 前缀 Ack"。这既解决公平性，也把每事件 1.3 ms 的固定成本摊薄到批次上
   （探针二、三的 65.2x / 5.8x 即为此项的直接收益）。
3. 保留**单一提交顺序**（单调度器串行提交），因此 M7 的前缀 Ack 语义不需要任何放宽。

已知并接受的取舍：

- 单调度器降低了写并发（从 4 路并行事务变为串行批事务）。探针显示批量化带来的收益
  （65.2x）远大于并发度损失（4x），且串行是前缀 Ack 语义最安全的实现；
- 调度器成为新的单点：其故障必须通过现有健康/指标暴露（M4-D），并有重试与退避（M4-C）。

---

## 12. 本次审计新增的取证程序（保留，可重复运行）

| 文件 | 作用 | 产物 |
| --- | --- | --- |
| `backend/crates/event-pipeline/examples/m4_shared_queue_probe.rs` | 共享队列跨采集器挤占 | 仅 stdout，无文件 |
| `backend/crates/storage/examples/m4_wal_batch_probe.rs` | WAL 逐条 vs 批量 fsync | `tempfile` 临时目录，退出即删 |
| `storage/src/batch_writer.rs::m4_a_probe_single_row_vs_batch_transaction_throughput` | MySQL 单事务 vs 批事务 | 探针行 `source='m4.probe'`，结束前删除并复核归零 |

三者均不接触 `var/wal`、不写业务表（探针行会清理）、不启动 ETW 会话。
