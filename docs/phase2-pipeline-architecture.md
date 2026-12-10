# 阶段 2 · Pipeline 架构与 WAL 恢复说明

本文描述阶段 2（M1–M9）已实现的运行时结构，供阶段 3 接入 Windows 采集前复核。内容以代码为准，未经验证的部分单独标注。

## 1. 组件与数据流

```
采集器（阶段 3，当前为骨架）
   │ UnifiedEvent
   ▼
EventProducer.send()                     ── 预留队列槽（背压在此判定）
   ▼
有界队列（tokio mpsc，容量 queue_capacity，默认 100000）
   ▼
N 个消费者（consumer_count，默认 4，共享同一 Receiver）
   ▼
ProcessingSink：过滤 → 标准化 → 去重
   ▼
WalSink：append 事件到 WAL（默认 EveryRecord 刷盘）
   ▼
BatchSink：BatchWriter.write_batch（INSERT IGNORE，事务提交）
   ▼
WalManager.ack(该事件 sequence)          ── 仅连续已提交前缀推进 acked_sequence
   ▼
MySQL security_event
```

读取侧与写入侧无共享锁：

```
GET /api/v1/events[/{id}]  → EventRepository（SQLx 只读，查询许可 1，截止 2 s）
GET /api/v1/pipeline/*     → MonitoringSnapshot（watch 通道，1 s 采样）
```

## 2. 任务与并发模型

| 组件 | 并发形态 | 说明 |
| --- | --- | --- |
| 生产者 | 多任务 | `send` 在队列满时按优先级策略等待或丢弃，返回 `SendOutcome` |
| 消费者 | N 个任务 | 共享 `Arc<Mutex<Receiver>>`，同一时刻只有一个在 `recv`，处理本身并发 |
| `PipelineState` | 原子计数 | received/enqueued/consumed/dropped/watermark/consumers 等 |
| `WalManager` | 单 `Mutex` 保护区 | 序号分配、写入、确认、回收都在同一锁内，避免竞态 |
| `BatchWriter` | 无锁计数 + 独立事务 | 每个批次一个事务；失败按指数退避重试 |
| `RuntimeMonitor` | 1 个采样任务 + 1 个重放任务 + 1 个回收任务 | 采样 1 s；重放失败每 5 s 重试；段回收 30 s |
| API | 每请求一任务 | 事件查询另有信号量 1 限制并发 |

消费者数量大于 1 意味着**处理顺序不等于事件时间顺序**；顺序保证由 WAL 序号承担，而非处理链路。

## 3. 确认协议（M7）

- 事件进入 WAL 时由 `WalManager` 分配单调递增 `sequence`，`pending: BTreeMap<sequence, committed>` 记录未确认区间。
- 每个事务在 MySQL 提交成功后调用 `ack(自己的 sequence)`，只把自己的位标记为已提交。
- `confirm()` 随后从 `pending` 头部 `take_while(committed)` 取**最长连续前缀**，仅把该前缀末位写入 Ack 记录并刷盘，然后推进 `acked_sequence`，删除已确认区间。
- 因此：乱序提交不会让高水位越过空洞；Ack 记录本身先刷盘再更新内存位点；`ack` 失败只记日志，事件保留可重放。

`f9b775c` 之前的实现存在“确认位点可越过未提交事件”的缺陷，该提交将语义改为前缀确认。对已被旧位点掩盖的历史记录，WAL 元数据无法重建提交事实（M8 文档已披露）。

## 4. 持久化边界与恢复

| 阶段 | 持久化语义 |
| --- | --- |
| 生产者接受 | 仅内存；进程崩溃即丢失（背压策略会按严重程度保护高危事件） |
| WAL append（默认 `EveryRecord`） | 落盘并刷 OS；记录含 CRC32 与序号 |
| MySQL 事务提交 | 真正持久（`innodb_flush_log_at_trx_commit` 由实例配置决定，未核验） |
| Ack 记录 | 落盘后才推进内存位点 |

启动恢复（`wal/recovery.rs`）：

1. 扫描目录中全部 `.seg`，按段号排序；
2. 校验段头、逐条校验 CRC；尾部不完整则截断（状态 `Recovering`），非尾部损坏则 `Failed` 并保留现场；
3. 汇总 Ack 记录得到 `acked_sequence`（取最大值）；
4. 收集 `sequence > acked_sequence` 的事件，按 `sequence` 升序排列——同毫秒事件顺序因此确定，与时间戳无关；
5. `BatchSink::replay` 以 500 条为批重放：先 `INSERT IGNORE` 提交，再 `ack_prefix(批末序号)`；已确认区间用 `partition_point` 跳过；
6. 重放完成调用 `complete_recovery` 把状态切回 `Healthy`。

幂等性来自 `security_event` 主键 `(event_id, event_time)` 与 `INSERT IGNORE`；“MySQL 已提交但 Ack 丢失”会在重启后重放并被忽略，只计入 `duplicate_rows`。

段回收：仅当段内最大序号 ≤ `acked_sequence` 且非当前段时才删除。

**未验证**：硬件断电、设备写缓存、`sync_binlog`、磁盘突然离线；恢复路径的正确性由进程内测试覆盖，无掉电注入实验。

## 5. 背压与丢弃

- 水位由队列利用率与滞回阈值（normal/warning/high/critical）决定，各水位时长与转换次数累计。
- 队列满时：低优先级事件按策略丢弃并计入 `drops.by_reason` / `drops.by_severity`；受保护（高危）事件返回明确失败并计入 `protection_failures`，不伪装成功。
- 消费者连续失败达阈值后进入退避（`consumer_restarts`），期间 `consumers.backing_off` 计数上升，`/pipeline/status` 的消费者状态显示 `backing_off`。

## 6. 指标与健康

指标模型、字段口径、健康优先级与历史采样见 `docs/phase2-m8-verification.md` 第 2、4 节，本文不重复。要点：

- 所有计数为进程生命周期累计，重启归零；WAL 存量与未确认数从磁盘重建。
- 直方图为固定 65 桶，样本为 0 时返回 `null`，不做零值填充。
- 健康快照经 `watch` 发布，API 读取已发布快照；超过三倍采样间隔标记过期，`/pipeline/*` 返回 503。

## 7. 查询路径（M9）

- `GET /api/v1/events`：时间窗口（默认 1 小时，上限 7 天）+ 可选过滤 + `(event_time, event_id)` 键集游标；只投影元数据与按类型挑选的 160 字符摘要；不传 `payload`。
- `GET /api/v1/events/{event_id}?event_time=`：按复合主键定位；载荷按事件类型白名单**重建**（仅标量字段与枚举取值），不返回原始 JSON。
- 索引：`idx_event_time_id`、`idx_device_event_time` 新增；`idx_type_time`、`idx_severity_time`、`idx_correlation`、`idx_process`、`idx_dedup` 沿用。执行计划断言要求窗口/类型/严重度查询均命中索引且非 `ALL`。
- 隔离保护：查询许可 1、`MAX_EXECUTION_TIME(750)`、截止 2 s；查询失败返回 `E_DATABASE`，不影响写入与 WAL。

## 8. 已知结构性问题

- 永久非法事件（字段越界等不可重试错误）不再阻塞确认前缀：事件写入 `<wal_dir>/dead_letter/events.jsonl` 后即确认序号，`persistence.event_quarantined` 计数上升并在监控页展示。死信文件含明文载荷，需按保留策略定期清理（审计 F4 修复，见 `docs/phase2-m9-remediation.md`）。
- 数据库类可重试错误仍按原设计重试/重放；持续不可用的数据库不会触发隔离。
- 事件在内存队列中尚未落 WAL 时崩溃会丢失，仅有背压优先级保护，无持久化缓冲。
- 单机单实例假设：WAL 目录独占锁保证不会双写，但也意味着无法多进程并行消费同一 WAL。
