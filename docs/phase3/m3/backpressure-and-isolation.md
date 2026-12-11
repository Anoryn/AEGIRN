# M3-D：背压与隔离

日期：2026-12-11
代码：`collector-core/src/bridge.rs`（M1 既有泛型有界队列）、
`collector-core/src/{network_metrics.rs, dns_metrics.rs}`、`event-pipeline/src/backpressure.rs`
决策依据：`docs/phase3/m3/architecture-audit.md` §4（方案 A，已获批准）

---

## 1. 隔离结构

```
ETW 回调线程（网络会话）
  → 解码 → try_offer ──► Bridge<RawNetworkEvent>（容量 8192，独立）
                              → 分发任务（单线程按序）→ NetworkPipelineEventSink
                                                              ↓
ETW 回调线程（DNS 会话）                                 全局 Pipeline 有界队列
  → 解码 → try_offer ──► Bridge<RawDnsEvent>（容量 4096，独立）  （10 万，四级水位 + 优先级丢弃）
                              → 分发任务（单线程按序）→ DnsPipelineEventSink
                                                              ↓
                                              WAL → BatchWriter → MySQL
```

| 队列 | 归属 | 容量来源 | 丢弃计数 |
| --- | --- | --- | --- |
| 进程桥接 | M1 | `collector.bridge_capacity` | `collector.metrics.bridge_dropped` |
| 文件桥接 | M2 | `file_collector.bridge_capacity` | `file_metrics.bridge_dropped` |
| **网络桥接** | M3-A | `network_collector.bridge_capacity`（默认 8192） | `network_metrics.bridge_dropped` |
| **DNS 桥接** | M3-B | `dns_collector.bridge_capacity`（默认 4096） | `dns_metrics.bridge_dropped` |
| Pipeline | 全局 | `pipeline.queue_capacity`（默认 100 000） | `pipeline_dropped`（各采集器分别计数） |

**网络与 DNS 各自独立**：容量独立、丢弃独立、健康独立。任一队列满不会侵占另一条，
也不会进入 M1/M2 的桥接队列（不同泛型实例、不同内存）。

---

## 2. 为什么不是「流水线级独立」

任务书要求"不得占用 M1/M2 专用队列"。采集器级队列已满足这一点；下游 Pipeline 是全局
单队列（既有架构，M1 起就是），M2 也未改动。

审计提出两种方案，经用户批准采用**方案 A**：保持全局单 Pipeline，用「采集器队列隔离 +
优先级背压 + 压力测试实测」三层证据证明不挤占，而不是引入四套独立 Pipeline（那会改变
M2 刚验收的持久化并发模型，收益与回归风险不成比例）。

方案 B（每类型独立 Pipeline + 独立消费者）留作阶段 4 独立提案，需连带重压 WAL 写并发。

---

## 3. 丢弃必然发生，且必须可审计

实测事件量（本机，仅回环 + 后台）：

| 采集 | 窗口 | 事件数 | 说明 |
| --- | --- | --- | --- |
| Kernel-Network 全掩码 | 3.5 s | 1079 | SEND/RECV 占 ~88% |
| DNS-Client | 3.5 s | 82 | 含后台查询 |

整机常态下网络事件可达数千条/秒。**有界队列 + 丢弃** 是设计要求，不是缺陷：

- 丢弃在 `try_offer` 处发生（不阻塞回调线程 —— 阻塞会导致 ETW 丢事件，损失更大）；
- 每次丢弃都推进对应计数（`bridge_dropped`）；
- `events_lost` 单独记录 ETW 缓冲丢失（由 `EVENT_TRACE_BUFFER_CALLBACK` 上报），与队列丢弃区分。

**审计恒等式**（测试与运维统一口径，替代"丢弃为零"的错误断言）：

```
network: decoded = submitted + bridge_dropped + malformed + 队列中未处理
dns:     decoded = submitted + bridge_dropped + malformed + 挂起未超时
```

M2 的经验：并行运行下断言 `bridge_dropped == 0` 会产生假阴性（实测整机洪峰下 10 779 条丢弃），
因此 M3 从设计上就**不以零丢弃为目标**，而以"每一条丢弃都能被计数解释"为目标。

---

## 4. `has_loss()` 口径

`has_loss()` 为真 = `bridge_dropped`/`pipeline_dropped`/`sink_errors`/`events_lost` 任一非零。

**不计入丢失**的有意过滤：

| 计数 | 含义 | 为什么不是丢失 |
| --- | --- | --- |
| `send_recv_skipped` | 关闭 SEND/RECV 时跳过的高频事件 | 由配置显式决定，非队列压力所致 |
| `pair_timeout_miss` | DNS 配对超时 | 已转化为一条 `timeout` 事件进入流水线 |

---

## 5. 水位与健康

- `NetworkMetricsSnapshot` / `DnsMetricsSnapshot` 每 10 秒由 `bootstrap` 的健康刷新任务
  写入 `HealthAggregator`（`collector-network` / `collector-dns` 模块）；
- `PipelineState::utilization(capacity)` 已有四级水位（normal/degraded/pressure/critical），
  对全部采集器一致生效；
- 采集器状态 `CollectorState`：`Stopped/Starting/Running/Degraded/Failed`，
  队列持续满时保持 `Running` 但 `has_loss()` 为真（不谎报健康）。

---

## 6. 压力验证口径（构成与判据）

| 观测对象 | 判据 |
| --- | --- |
| 网络/DNS `decoded` | 洪峰期间持续增长（事件确实被采到） |
| 网络/DNS `bridge_dropped` | 允许非零，但必须与 `decoded` 满足恒等式 |
| M1 进程 `submitted` | 洪峰期间**仍增长**（未被网络挤占） |
| M2 文件 `submitted` | 洪峰期间**仍增长** |
| WAL `appended_events` | 洪峰期间仍增长（下游未被压死） |
| ETW 会话 | 停止后 `session_exists_named()` 为 false（洪峰中停止也能干净收场） |

真实测得的数字见 `docs/phase3/m3/test-report.md`，本文不做预测。
