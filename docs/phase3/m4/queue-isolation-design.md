# 阶段 3 / M4-B：采集器独立队列与调度边界

日期：2026-12-11
代码：`backend/crates/event-pipeline/src/isolation.rs`（新增）、`src/queue.rs`（提取共享入队实现）
依据：`docs/phase3/m4/pipeline-audit.md` §3（共享队列实测 100% 挤占）

---

## 1. 结构

```
进程采集器 ─► LaneProducer(process) ─► mpsc 有界队列（capacity 16 384, weight 3）─┐
文件采集器 ─► LaneProducer(file)    ─► mpsc 有界队列（capacity 32 768, weight 2）─┼─► 持久化调度器（M4-C）
网络采集器 ─► LaneProducer(network) ─► mpsc 有界队列（capacity 16 384, weight 3）─┤
DNS  采集器 ─► LaneProducer(dns)    ─► mpsc 有界队列（capacity  8 192, weight 2）─┘
```

四条 lane 各持有：

| 成员 | 作用 |
| --- | --- |
| `Sender<QueuedEvent>` | 有界入口，容量来自配置 |
| `Arc<PipelineState>` | **独立**的 `received/enqueued/queue_len/dropped/protection_failures/watermark` |
| `Arc<DropAudit>` | **独立**的丢弃审计环形缓冲（按原因/严重级别聚合） |
| `weight` | 调度权重，供 M4-C 的公平调度使用 |
| `Arc<Notify>`（共享） | 入队成功后唤醒调度器，避免忙轮询 |

## 2. 为什么这样切

审计结论是"耦合点在共享入口"，因此隔离必须落在**入口**，而不是回调侧。M3 的 `Bridge<T>` 已经在
回调侧做了隔离（容量、丢弃独立），继续只加强回调侧无法阻止下游入口的跨采集器挤占。

选择 `CollectorLane` 四值枚举而非字符串，保证：

- 指标标签稳定（`process`/`file`/`network`/`dns`），不会因事件类型拼写漂移；
- 数组下标即 lane 索引，`depths()` 返回定长 `[usize; 4]`，无哈希开销（指标采样每秒一次以上，
  不允许在采样路径上分配）。

## 3. 背压语义：一套实现，不做第二套

`queue.rs` 中把原 `EventProducer::send` 的主体提取为 `pub(crate) async fn enqueue_event(...)`：

- 共享队列（阶段 2 的 `PipelineManager`）与采集器 lane **调用同一函数**；
- 丢弃决策、水位滞回、高危保护失败（`ProtectionFailed`）行为完全一致；
- 差异只有作用域：`PipelineState` 与 `DropAudit` 实例不同，因此水位与丢弃互不影响。

这是刻意的：如果为 lane 复制一份背压实现，两条路径迟早会漂移，出现"共享队列丢、lane 不丢"的
不一致，反而制造新的不可解释现象。

## 4. 关键性质与对应测试

| 性质 | 测试 |
| --- | --- |
| lane 有界：深度永不超容量，洪峰下必有拒绝 | `file_lane_flood_does_not_exhaust_the_process_lane` |
| 单 lane 洪峰不影响其他 lane 水位与计数 | 同上（文件 lane 达 `warning` 时进程 lane 仍 `normal`、`dropped=0`） |
| 每 lane 独立计数与审计 | `each_lane_reports_its_own_counters_and_audit` |
| 接收端可被调度器取走并收到入队事件 | `receivers_are_closed_when_lane_set_is_dropped` |
| 容量/权重/总容量/调度参数越界即配置错误 | `config_validation_rejects_out_of_range_values` |
| 默认值有界且低于原 100 000 共享容量 | `defaults_are_bounded_and_weighted` |
| 指标标签稳定 | `lane_names_are_stable_metric_labels` |

## 5. 默认容量与权重（可配置，M4-E 扩展校验）

| lane | 容量 | 权重 | 依据 |
| --- | --- | --- | --- |
| process | 16 384 | 3 | 事件量小、单条价值最高 |
| file | 32 768 | 2 | 实测整机读写在 9 000 事件/秒量级，需最大缓冲 |
| network | 16 384 | 3 | SEND/RECV 开启时数千条/秒 |
| dns | 8 192 | 2 | 量最小，但查询事实不可丢 |
| 合计 | 73 728 | — | 低于原共享队列 100 000，内存不增反降 |

权重语义：满载时每轮调度给 lane 的配额 = `quantum × weight`。默认 `quantum=64`，
因此单轮 process/network 各 192 条、file/dns 各 128 条。任何 lane 都不会被永久饿死，
因为配额按轮发放，而不是"谁先到谁先取"。

## 6. 边界与不做的事

- **不是**独立数据库连接池：`storage` 仍是唯一持有 SQLx 池的 crate（任务书明确要求）。
- **不是**四条独立流水线：四条 lane 汇入同一个调度器与同一条 WAL 提交顺序（M4-C）。
- 不改变 `UnifiedEvent` 与采集器字段；采集器的 sink 只把 `EventProducer` 换成 `LaneProducer`。
- 不做无界缓存：容量上限 8 388 608/ lane，且四 lane 合计上限 1 000 万（配置校验强制）。

## 7. 已知取舍

| 取舍 | 说明 |
| --- | --- |
| 四 lane 合计容量小于旧共享容量 | 单 lane 可容纳的峰值更低；换来的是"一条 lane 打满不影响其他三条" |
| 引入 `Notify` 唤醒 | 比忙轮询省 CPU；代价是调度器必须处理"通知合并"（一次唤醒取多条） |
| lane 之间不再共享缓冲 | 若某类事件长期低量，其容量无法被其他类型借用（隔离的必然代价） |
