# 阶段 3 / M4-C：统一持久化调度

日期：2026-12-11
代码：`backend/crates/event-pipeline/src/persistence.rs`、`src/processing.rs`（新增 `prepare`）、
`backend/crates/storage/src/wal/wal_sink.rs`（`WalBatchSink` / `WalOnlyBatchSink`）
依据：`docs/phase3/m4/pipeline-audit.md` §3.2–3.4、§5、§11

---

## 1. 要解决的问题

审计给出的两个事实：

| 事实 | 实测 |
| --- | --- |
| 在线链路每事件一次 WAL fsync | 753 ev/s（批量 500 时为 49 086 ev/s，65.2x） |
| 在线链路每事件一次 MySQL 事务 | 719 ev/s（批量 500 时为 4 184 ev/s，5.8x） |

M4-B 已把入口隔离成四条 lane，但如果下游仍然"一事件一次 fsync + 一次事务"，
四条 lane 只会**同时**堵住，丢弃总量不降。因此本模块必须同时解决吞吐与公平。

---

## 2. 拓扑

```
LaneProducer(process) ─┐
LaneProducer(file)    ─┤  四条有界队列（M4-B）
LaneProducer(network) ─┤        │
LaneProducer(dns)     ─┘        ▼
                     PersistenceScheduler（单任务）
                        │ 1. 按轮配额取事件（公平）
                        │ 2. ProcessingSink::prepare（过滤/规范化/去重）
                        │ 3. BatchEventSink::stage  → WAL 一次 append_batch
                        │ 4. BatchEventSink::commit → MySQL 一个事务 + 前缀 Ack
                        ▼
                   WAL → MySQL 8.4
```

关键点：**只有一条持久化链路、一个提交者**。lane 只决定"进哪条队列"，
不决定"谁先落盘"。

---

## 3. 为什么是两阶段接口（stage / commit）

```rust
async fn stage(&self, events: &[UnifiedEvent]) -> USPResult<StagedBatch>;
async fn commit(&self, staged: &StagedBatch, events: &[UnifiedEvent]) -> USPResult<BatchPersistOutcome>;
```

如果做成一次 `persist(&[events])`，MySQL 提交失败后重试会**再次 append**：
同一事件在 WAL 中出现两条不同 sequence，崩溃重放时产生重复写。虽然 `INSERT IGNORE`
会吸收重复行，但 WAL 体积、序号语义与"重放 = 事实"的可审计性都被破坏。

两阶段后：

- `stage` 只执行一次，返回连续序号区间 `[first, last]`；
- `commit` 可重试，重试只重复事务与 Ack，**不再 append**；
- `stage` 失败 = 事件尚未持久化，调度器退避重试（关闭时如实告警，不静默丢弃）。

---

## 4. WAL 约束逐条审计（任务书第八节）

| 约束 | 本设计的处理 | 证据 |
| --- | --- | --- |
| 全局 sequence | 仍由 `WalManager::append_batch` 在写锁内分配，调度器不自行编号 | `sequences_are_assigned_in_commit_order`：150 条事件序号严格连续 |
| 多队列并发写入 | 四条 lane 由**单任务**串行取出与提交，并发写入被消除 | 同上；`commit_retry_never_stages_twice` |
| WAL append 顺序 | 批次内顺序 = 调度取事件顺序；批次之间按提交顺序串行 | `scheduler_batches_events_from_every_lane` |
| BatchSink 事务提交顺序 | 单调度器 → 事务严格串行，不存在并发事务交叉 | 设计使然（无第二个提交者） |
| Ack 连续前缀语义 | 使用 `wal.ack_prefix(staged.last_sequence)`，不用单条 `ack` | 见下一节 |
| 崩溃恢复顺序 | 未变：`BatchSink::replay` 按 sequence 分批重放（M7 既有实现未改） | `cargo test -p usp-storage` 既有用例 |
| MySQL 幂等重放 | 未变：`INSERT IGNORE` + 确定性 `event_id` | 既有 M5/M7 用例 |
| Ack 不得越过未提交事件 | 提交成功后才 `ack_prefix`；失败路径不 Ack | `wal_batch_sink_commits_then_acks_prefix`（storage 侧） |

### 4.1 为什么 `ack_prefix` 在这里是安全的

`ack_prefix(last)` 会把所有 `≤ last` 的 pending 标记为已确认。它安全的前提是
**`≤ last` 的全部事件都已提交**。本设计下该前提恒成立：

1. 只有调度器一个提交者；
2. 批次串行：第 N+1 批的 `stage` 发生在第 N 批 `commit` 成功之后（失败则一直重试，不前进）；
3. 因此 `staged.last_sequence` 之前不存在"未提交但已分配序号"的事件（重放期间的旧事件除外，
   它们由 `BatchSink::replay` 自己的前缀推进覆盖）。

### 4.2 未采用"提高并发度"的方案

任务书允许在无法安全实现时保留单一提交顺序。本设计主动选择单一提交者，理由：

- 批量化的收益（65.2x WAL、5.8x MySQL）远大于失去的 4 路事务并发；
- 多提交者 + 前缀 Ack 需要额外的"缺口管理"，任何缺口都会让 WAL 无法回收；
- 单提交者让"提交顺序 == 序号顺序"成为**结构性**保证，而不是靠断言维持。

---

## 5. 公平调度

### 5.1 算法

每一批按"轮"填充：

```
quota(lane) = quantum × weight              // 默认 quantum=64
每轮：从 start_lane 开始，依次给每条 lane 取至多 quota 条
      取满 batch_size 或本轮无进展则停止
每批结束后 start_lane = (start_lane + 1) % lane 数
```

两个性质：

1. **单批内不被独占**：任何 lane 在一批中的占比上限约为
   `quota / (Σquota)`，文件洪峰无法吃满整批；
2. **跨批不被饿死**：起始 lane 轮转，任一 lane 最坏等 `lane 数 − 1` 批即排到第一位。

权重语义：`quota = quantum × weight`。默认 process/network 权重 3、file/dns 权重 2，
满载时每轮配额 192/128/192/128 条。

### 5.2 饥饿与满载

| 场景 | 处理 |
| --- | --- |
| 单一队列持续满载 | 只消耗自己的配额；其余 lane 按配额照常前进；该 lane 达到容量后自行丢弃并计数 |
| 多队列同时满载 | 按权重分配配额；批次大小上限保证单批不会被某条 lane 撑爆 |
| 低权重 lane 长期有数据 | 起始 lane 轮转 → 最坏延迟 `(lane 数 − 1) × 批间隔`，有上界 |
| 某 lane 长期空闲 | 其配额不被借用（隔离的代价），但不会阻塞其他 lane（轮次跳过空队列） |

### 5.3 批次上限与最大等待

- `batch_size`（默认 500）限制单批事件数与事务大小；
- `max_wait_ms`（默认 100）限制组批等待：不足一批也按时提交，避免低流量时延迟无限增长；
- 关闭时不受 `max_wait_ms` 约束，立即排空。

---

## 6. 延迟与失败记账

| 指标 | 口径 |
| --- | --- |
| `per_collector_persist_latency` | 事件入队时刻 → 提交成功时刻（含排队 + 组批 + WAL + MySQL） |
| `per_collector_persist_failures` | 该 lane 涉及的提交/stage 失败次数（批次失败按涉及的 lane 各记一次） |
| `scheduler_batch_size` | 最近一批事件数 + `average_batch_size` |
| `scheduler_wait_time` | 最近一批组批等待 + 分位直方图 |
| `wal_append_latency` / `wal_ack_latency` | 见 M4-D（WAL 侧直方图） |

失败处理的不变量：

- `commit` 失败 → 事件**仍在 WAL**（已 stage），重试不丢；
- `stage` 失败 → 事件尚未落盘，退避重试；若关闭信号到达则放弃并计入
  `pending_batches` + `error!`（明确"未落盘"，不谎报成功）；
- 不可重试的字段错误 → storage 侧逐条降级 + 死信隔离（M7 既有语义）。

---

## 7. 关闭顺序

`IsolatedPipeline::shutdown()`：

1. 置关闭标记并 `notify_waiters`（否则调度器要等到下一次 `max_wait` 超时才看到信号）；
2. 调度器把当前批次落盘，然后循环取空四条 lane，逐批落盘；
3. 超过 `scheduler.shutdown_timeout_ms`（默认 10 s）则返回错误，由上层记录；
4. `pending_batches > 0` 时 `error!` 告警（事件从未进入 WAL）。

上游顺序由 `Runtime::shutdown` 保证：先停采集器（ETW 会话关闭、桥接队列排空），
再关流水线，最后关数据库。因此调度器关闭阶段看到的是"不再有新事件的静态队列"。

---

## 8. 测试证据（`cargo test -p usp-event-pipeline`，61 通过 / 0 失败）

| 用例 | 断言 |
| --- | --- |
| `scheduler_batches_events_from_every_lane` | 4 lane × 200 事件全部落盘，每 lane 各 200，`average_batch_size ≤ 100` |
| `sequences_are_assigned_in_commit_order` | 150 条事件序号严格连续、无空洞 |
| `commit_retry_never_stages_twice` | 2 次 commit 失败 → `commit_calls == stage_calls + 2`，落盘不重复 |
| `stage_failure_is_retried_without_losing_events` | stage 失败 1 次后重试成功，`pending_batches == 0` |
| `filtered_events_do_not_consume_wal_sequences` | 过滤 5/10 → `events_staged == 5` |
| `a_single_batch_cannot_be_monopolised_by_one_lane` | 单批 100 条中每条 lane 至少 20 条 |
| `weights_decide_the_share_when_every_lane_is_full` | 权重 4 : 1 的占比 ≥ 2 : 1，低权重 lane 不为 0 |
| `shutdown_drains_every_queued_event` | 关闭时 400 条排队事件全部落盘，`pending_batches == 0` |
| `idle_scheduler_does_not_spin_or_persist_empty_batches` | 空闲 150 ms 不产生空批次、不调用 stage |

---

## 9. 已知取舍

| 取舍 | 影响 |
| --- | --- |
| 单提交者（放弃 4 路并发事务） | 峰值写并发下降；由批量化补偿（实测 65.2x WAL / 5.8x MySQL） |
| 组批引入最多 `max_wait_ms` 延迟 | 低流量下单事件延迟增加约 ≤100 ms；可用配置调小 |
| `stage` 失败时阻塞重试 | WAL 不可用属于致命故障，阻塞并暴露比"跳过事件"更安全 |
| 批次失败期间 lane 继续入队 | 由 M4-B 的有界队列 + 背压吸收，丢弃可计数，不会 OOM |
