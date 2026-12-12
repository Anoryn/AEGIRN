# M4-H-B 队列容量与内存审计报告

日期：2026-12-12  
范围：`backend/crates/event-pipeline` 中阶段 3 / M4 的四类独立有界事件队列（Process / File / Network / DNS）。  
方法：源码审查 + 公开 API 回归测试；未修改 crate 内部实现，未修改用户已有未提交文件。

## 结论摘要

1. 四类 Lane 的默认容量为 Process 16 384、File 32 768、Network 16 384、DNS 8 192，`total_capacity()` 与 `IsolationHealth.total_capacity` 均为 **73 728**，与任务给定值一致。
2. 队列深度计数采用入队 `fetch_add` / 出队 `fetch_sub` 的原子计数器；M4 出队递减点唯一位于持久化调度器 `fill()`，且 `take_receivers()` 把 `Arc<PipelineState>` 交给 LaneReader。**此前“出队未递减”缺陷的常规路径修复完整**，未发现其他出队路径绕过递减。
3. 入队、背压丢弃、保护失败、关闭后重新建实例的深度计数在本次回归测试中均正确；满载时深度不超过容量，丢弃/保护失败不增加深度；长时间小批量循环未发现计数漂移。
4. 未发现无界临时缓存：丢弃审计是环形有界缓冲，调度批次受 `batch_size <= 10 000` 约束，统计 HashMap 的键集合固定。
5. 发现 1 个需要关注的源码风险：`PersistenceHandle::shutdown()` 在超时分支把 `JoinHandle` 移入 `tokio::time::timeout` 后未 `abort`，超时返回错误时任务可能继续运行，而 `running` 标志已被置为 false。该风险仅在 sink/调度超时路径出现，未在本测试中复现；本次不修改源码。
6. 另有一项统计口径限制：`enqueue_event()` 在检查 `tx.is_closed()` 之前已增加 `received`，但 health 未提供 `closed` 计数，因此关闭后的投递尝试会使 `received > enqueued + dropped + protection_failures`。这不是队列深度缺陷。

## 容量配置表

| Lane | 容量（事件数） | 调度权重 | 代码依据 | 容量依据（源码注释） |
|---|---:|---:|---|---|
| Process | 16 384 | 3 | `backend/crates/event-pipeline/src/isolation.rs:172-176` | 事件量小但价值最高：容量适中、权重最高 |
| File | 32 768 | 2 | `backend/crates/event-pipeline/src/isolation.rs:177-181` | 事件量最大（实测整机读写 9 000 事件/秒量级）：容量最大、权重最低 |
| Network | 16 384 | 3 | `backend/crates/event-pipeline/src/isolation.rs:182-186` | 事件量次高（SEND/RECV 开启时可达数千条/秒） |
| DNS | 8 192 | 2 | `backend/crates/event-pipeline/src/isolation.rs:187-191` | 事件量最小，但查询事实不可丢 |
| **合计** | **73 728** | — | `backend/crates/event-pipeline/src/isolation.rs:212-214`；单测断言见 `backend/crates/event-pipeline/src/isolation.rs:770-779` | — |

`LaneSet::new()` 在创建队列前校验 `IsolationConfig` 与 `BackpressureConfig`，再按每条 lane 的配置创建 `tokio::sync::mpsc::channel(capacity)`（`backend/crates/event-pipeline/src/isolation.rs:364-386`），因此队列本身是有界的。

## 逐条审计发现

### 1. 容量配置值与容量计算依据

- `LaneConfig` 保存 `capacity` 与 `weight`（`backend/crates/event-pipeline/src/isolation.rs:77-85`）；默认 `IsolationConfig` 给出四类容量与权重（`backend/crates/event-pipeline/src/isolation.rs:169-195`）。
- `total_capacity()` 对四条 lane 求和（`backend/crates/event-pipeline/src/isolation.rs:211-214`）：16 384 + 32 768 + 16 384 + 8 192 = **73 728**。
- 配置校验限制单 lane 容量 64..=8 388 608、权重 1..=100、总容量不超过 10 000 000（`backend/crates/event-pipeline/src/isolation.rs:216-235`），默认配置远低于上限。
- 结论：**一致，无容量配置缺陷**。

### 2. 队列深度计数与实际 mpsc 状态是否一致

- `depth_of()` 直接读取 `PipelineState.queue_len`（`AtomicU64`, `Relaxed`）并转为 `usize`（`backend/crates/event-pipeline/src/queue.rs:204-206`）；它不是读取 tokio channel 的剩余许可数。
- `LaneSet::depths()` 与 `LaneSet::health()` 均通过 `depth_of()` 取值（`backend/crates/event-pipeline/src/isolation.rs:447-490`）；`PipelineView` 侧的快照也复用同一函数（`backend/crates/event-pipeline/src/persistence.rs:118-140`）。
- 与实际 mpsc 的一致性依赖“每次成功入队 +1、每次真实出队 -1”成对发生：入队在 `commit_permit()`（`backend/crates/event-pipeline/src/queue.rs:208-224`），M4 出队在调度器 `fill()`（`backend/crates/event-pipeline/src/persistence.rs:454-488`）。公开 API 无法直接读取 tokio `Receiver::len()`，因此本次用公开 `health()` 与调度器 `events_picked` 交叉验证。
- 结论：**常规路径一致**；未发现计数与出队解耦的第二实现。

### 3. 入队、出队、丢弃、关闭、重启计数

- 入队：`received` 在尝试发送前 +1（`backend/crates/event-pipeline/src/queue.rs:127-128`）；提交成功后 `enqueued` 与 `queue_len` 同时 +1（`backend/crates/event-pipeline/src/queue.rs:216-223`）。
- 丢弃：背压决策命中后 `dropped` +1 并写审计（`backend/crates/event-pipeline/src/queue.rs:146-159`）；队列满且低级别事件由兜底分支记为 `Dropped { QueueFullUnprotected }`（`backend/crates/event-pipeline/src/queue.rs:179-196`）。两者都不增加深度。
- 保护失败：队列满且 `severity >= protect_min_severity` 时 `protection_failures` +1、记录审计、返回 `ProtectionFailed`（`backend/crates/event-pipeline/src/queue.rs:161-178`），不增加深度。
- 出队：调度器 `try_recv()` 成功后立即 `queue_len.fetch_sub(1, Relaxed)`（`backend/crates/event-pipeline/src/persistence.rs:470-473`）。旧共享队列消费者也在收到事件后立即递减（`backend/crates/event-pipeline/src/manager.rs:172-178`）。
- 关闭与重启：M4 关闭信号触发布空循环（`backend/crates/event-pipeline/src/persistence.rs:411-438`），`shutdown()` 等待调度任务退出并保存最终指标（`backend/crates/event-pipeline/src/persistence.rs:690-707`、`807-824`）。新 `IsolatedPipeline` 使用新的 `LaneSet`/`PipelineState`（`backend/crates/event-pipeline/src/isolation.rs:383`、`backend/crates/event-pipeline/src/persistence.rs:723-739`），不继承上一实例深度。
- 统计口径限制：`received` 在关闭检查之前递增（`backend/crates/event-pipeline/src/queue.rs:127-132`），而 `PipelineHealth` 无 `closed` 字段（`backend/crates/event-pipeline/src/health.rs:87-111`）。因此关闭后的发送尝试不会被计入 `dropped`/`protection_failures`，但会计入 `received`。本次测试只断言显式结果，不依赖该恒等式。
- 结论：**深度计数正确；`received` 恒等式存在口径限制，非容量缺陷**。

### 4. 计数溢出、负数、永久增长或统计不一致

- `queue_len` 为 `AtomicU64`（`backend/crates/event-pipeline/src/health.rs:23-24`），无负数类型；入队/出队分别是 `fetch_add`/`fetch_sub`。容量上限使深度远小于 `u64::MAX` 及 64 位 `usize::MAX`（`backend/crates/event-pipeline/src/isolation.rs:217-233`）。
- 所有出队均以 `try_recv()`/`recv()` 成功为前提（`backend/crates/event-pipeline/src/persistence.rs:470-473`、`backend/crates/event-pipeline/src/manager.rs:172-178`），正常路径不会出现无对应入队的 `fetch_sub`。
- 水位时长统计使用 `saturating_sub`（`backend/crates/event-pipeline/src/backpressure.rs:185-191`、`230-231`）；水位编码 `(now_ms << 2)`（`backend/crates/event-pipeline/src/backpressure.rs:221-226`）实际溢出时间尺度远大于服务寿命。
- 累计型 `u64` 计数器不是饱和计数，但在 10 000 000 事件容量上限与常规服务寿命下不构成实际风险。
- 结论：**未发现溢出、负数或永久增长**；300 轮小批量循环测试中深度始终回落至 0。

### 5. 无界临时缓存

- `DropAudit` 使用 `VecDeque` 环形缓冲，`record()` 在超过 `capacity` 时先 `pop_front()` 再 `push_back()`（`backend/crates/event-pipeline/src/backpressure.rs:325-369`）；默认容量 1 000，校验范围 1..=100 000（`backend/crates/event-pipeline/src/backpressure.rs:76-90`、`112-116`）。
- 审计分布统计使用固定长度数组 `[AtomicU64; 5]` / `[AtomicU64; 3]`（`backend/crates/event-pipeline/src/backpressure.rs:330-333`）；快照只返回最近 50 条（`backend/crates/event-pipeline/src/backpressure.rs:419`）。
- `PipelineView::drop_totals()` 构造的 HashMap 键来自固定原因/级别集合（`backend/crates/event-pipeline/src/persistence.rs:196-217`）。
- 调度批次 `Vec` 以 `batch_size` 预分配；`batch_size` 校验为 1..=10 000（`backend/crates/event-pipeline/src/isolation.rs:126-132`），`metadata`/`events` 容量均受 `batch.len()` 限制（`backend/crates/event-pipeline/src/persistence.rs:382`、`431`、`500-502`）。
- 结论：**未发现无界 Vec/审计缓冲**；测试中用 `audit_capacity = 8` 灌入 100 次丢弃，`snapshot.recent.len()` 恒为 8。

### 6. 满载时事件保护与降级

- `QueueFullPolicy` 提供 `Reject` 与 `Block`（`backend/crates/event-pipeline/src/queue.rs:22-29`）；M4 的 `LaneProducer::send()` 固定使用 `Reject`（`backend/crates/event-pipeline/src/isolation.rs:545-562`）。
- 默认水位为 70/85/95%，Warning 丢弃低于 Low、High 丢弃低于 Medium、保护级别为 High（`backend/crates/event-pipeline/src/backpressure.rs:80-91`）。`should_drop()` 在 Critical 水位丢弃 severity < High 的事件，High/Critical 受保护（`backend/crates/event-pipeline/src/backpressure.rs:426-444`）。
- `try_reserve()` 失败时先记 `queue_full`，再按保护级别分流为 `ProtectionFailed` 或 `Dropped { QueueFullUnprotected }`（`backend/crates/event-pipeline/src/queue.rs:161-196`）；保护失败还会 `record_error()`（`backend/crates/event-pipeline/src/queue.rs:177`）。
- `LaneHealth::has_loss()` 同时覆盖丢弃与保护失败（`backend/crates/event-pipeline/src/isolation.rs:259-263`）。
- 结论：**保护与降级语义明确，且不把失败虚报为成功**。

### 7. 内存占用与队列容量匹配（估算）

- `UnifiedEvent` 含 UUID、设备/实例标识、时间、来源字符串、payload 与去重键等字段（`backend/crates/event-model/src/model.rs:64-80`）；`QueuedEvent` 再附带 `Instant`（`backend/crates/event-pipeline/src/queue.rs:17-20`）。
- **量级估算，非实测 RSS**：若每事件（含小 payload/去重键堆内存）约 250–350 B，73 728 个槽位约为 18–26 MB；若单事件膨胀到约 1 KB，则约 74 MB。四条审计队列默认各 1 000 条（`backend/crates/event-pipeline/src/backpressure.rs:90`），批次最多 10 000 事件（`backend/crates/event-pipeline/src/isolation.rs:127-132`），整体峰值量级约 **20–100 MB**，不包括 WAL、MySQL 客户端缓冲、ETW 缓冲与进程其他内存。
- 结论：**容量上限与内存边界设计匹配**；真实 payload 大小决定上端，需用服务级 RSS/堆分析进一步固化。

### 8. 服务停止时资源释放

- `take_receivers()` 只能由 crate 内部调用，且 take 后 `rx` 变为 `None`（`backend/crates/event-pipeline/src/isolation.rs:425-445`）；`IsolatedPipeline::start()` 将接收端交给唯一调度器（`backend/crates/event-pipeline/src/persistence.rs:741-760`），避免多个消费者重复出队。
- 正常关闭路径：通知调度器、排空 lane、等待 JoinHandle 完成并保存指标（`backend/crates/event-pipeline/src/persistence.rs:807-824`、`690-707`）；调度任务退出后其 `LaneReader.rx` 随之释放，`LaneSet` 的发送端在实例销毁时释放。
- 旧共享队列 `PipelineManager::shutdown()` 会 `take()` 发送端并等待/中止消费者任务（`backend/crates/event-pipeline/src/manager.rs:100-129`）。
- 风险 D1：`PersistenceHandle::shutdown()` 超时分支没有 abort JoinHandle（`backend/crates/event-pipeline/src/persistence.rs:696-704`）；`timeout` 超时会丢弃句柄，任务可能继续持有接收端与在途批次，同时 `running` 被置为 false（`backend/crates/event-pipeline/src/persistence.rs:705`）。正常快速 sink 路径未触发。
- 结论：**常规停止路径资源释放正确；超时路径需源码侧确认/修复**。

### 9. 此前“出队未递减”缺陷修复完整性

- 修复点：`take_receivers()` 的注释明确要求出队方递减 `queue_len`，并把 `Arc<PipelineState>` 随接收端交出（`backend/crates/event-pipeline/src/isolation.rs:425-445`）。
- LaneReader 持有该 state（`backend/crates/event-pipeline/src/persistence.rs:267-274`），在构造时从 receivers 元组接收（`backend/crates/event-pipeline/src/persistence.rs:304-332`），唯一 M4 出队处执行递减（`backend/crates/event-pipeline/src/persistence.rs:470-473`）。
- 对整个 crate 搜索 `queue_len` 的 `fetch_sub` 只有：M4 调度器 `backend/crates/event-pipeline/src/persistence.rs:473`、旧共享消费者 `backend/crates/event-pipeline/src/manager.rs:176-178`、队列模块自身测试 `backend/crates/event-pipeline/src/queue.rs:349-355`。未发现其他消费者路径。
- `take_receivers()` 为 `pub(crate)`（`backend/crates/event-pipeline/src/isolation.rs:430`），外部 crate 不能绕过调度器另建消费者。
- 本次测试先入队观察四 lane 深度，再启动调度器观察深度归零，并交叉断言 `events_picked`/`events_persisted` 等于入队总数，确认修复有效。
- 结论：**修复完整，未发现同类遗漏**；D1 是超时释放问题，不是出队计数绕过。

## 缺陷清单

| 编号 | 描述 | 证据 | 严重度 | 状态 / 是否复现 | 处理建议 |
|---|---|---|---|---|---|
| D1 | `shutdown()` 超时后未 abort 调度任务，返回错误时 `running=false` 但任务可能继续持有接收端与在途批次 | `backend/crates/event-pipeline/src/persistence.rs:696-705` | 低-中（仅超时路径） | 代码审查发现；**未在本测试复现**；未修改源码 | 超时分支显式 `abort()` 并处理在途事件语义，或明确文档化“后台继续排空”且保持 `running` 语义一致 |
| O1（口径限制） | `received` 在关闭检查前递增，health 无 `closed` 计数，关闭后投递尝试破坏简单恒等式 | `backend/crates/event-pipeline/src/queue.rs:127-132`；`backend/crates/event-pipeline/src/health.rs:87-111` | 低 / 非容量缺陷 | 代码审查发现；未作为缺陷测试 | 若监控需要严格恒等式，增加 `closed` 计数；否则保留“received=投递尝试”的文档口径 |

除上述两项外，未发现队列容量、深度计数、无界缓存方面的新缺陷。

## 测试方法与真实运行结果

新增正式回归测试：`backend/crates/event-pipeline/tests/m4h_queue_capacity.rs`，全部使用公开 API 与 `#[tokio::test]`（无 `ignore`）。

覆盖内容：

1. `default_capacity_is_73728_and_health_totals_are_consistent`：默认配置总量与四 lane 容量/权重、`health.total_depth == Σ lane.depth`、`total_capacity == Σ lane.capacity`。
2. `lane_depths_follow_enqueue_and_scheduler_dequeue`：四 lane 入队后深度精确匹配；启动调度器后深度必须为 0，且 `events_picked`/`events_persisted` 等于入队总数。
3. `full_lane_drops_and_protection_failures_stay_bounded`：容量 64 填满后，100 条 Info 必须 `Dropped { QueueFullUnprotected }`，1 条 Critical 必须 `ProtectionFailed`；深度保持 64，`dropped=100`、`protection_failures=1`，审计环形缓冲保持 8 条。
4. `shutdown_and_restart_reset_queue_depth_without_growth`：关闭后排空且 pending 为 0；新建实例计数器归零，启停后深度仍为 0。
5. `repeated_small_batches_do_not_drift`：300 轮、每轮四 lane 各 1 条，小批量入队/出队后深度与累计计数不漂移。

执行命令（在 `D:/Unified Security Platform/backend` 下）：

```text
cargo test -p usp-event-pipeline --test m4h_queue_capacity
```

最终真实结果：

```text
running 5 tests
test default_capacity_is_73728_and_health_totals_are_consistent ... ok
test full_lane_drops_and_protection_failures_stay_bounded ... ok
test shutdown_and_restart_reset_queue_depth_without_growth ... ok
test lane_depths_follow_enqueue_and_scheduler_dequeue ... ok
test repeated_small_batches_do_not_drift ... ok

test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.48s
```

迭代记录（均为自身测试代码问题，未降低断言强度）：

- 首次编译失败：`sum()` 类型推断错误（E0283），已改为 `sum::<usize>()`。
- 首轮运行 3 通过 / 2 失败：一件用例用 Info 事件快速发送触发 Warning 背压丢弃（测试输入设计问题），改用受保护 Critical 事件；另一件用例在 `health.total_depth==0` 后立即读 `events_picked`，遇到“已出队但尚未计入 picked”的短暂竞态，已把等待条件加强为同时要求 `events_picked` 与 `events_persisted` 达到期望值。
- 未修改任何源码以使测试通过。

## 限制与未覆盖项

1. 使用内存 sink，不覆盖真实 ETW 采集、WAL/MySQL 写入失败、实际 RSS/堆增长趋势；内存部分仅为量级估算。
2. 公开 API 不暴露 tokio `Receiver::len()`，因此“深度与真实 mpsc 队列一致”通过公开的入队结果、深度归零和调度器 `events_picked` 交叉验证，而非直接读取内部队列长度。
3. D1 需要注入永久阻塞的 sink 才能复现，会让后台任务在测试进程内继续存在；为避免污染测试环境，本次只做代码审查记录，未编写复现用例。
4. 未对 32 位目标实测；由于容量上限 10 000 000，`AtomicU64 -> usize` 截断在 32 位平台上也不影响默认/受校验配置。
5. 旧共享队列（`PipelineManager`）不是本次 M4 审计主体，仅核对了出队递减与关闭路径；未对其做压力回归。
6. `received`/`closed` 统计口径限制未纳入通过断言，避免把设计口径差异误判为容量缺陷。

## 建议

1. 优先确认并修复 D1：超时分支应 abort 调度任务，或保持任务存活时同步修正 `running` 与文档语义，并补充“阻塞 sink + 短超时”的生命周期测试。
2. 若监控需要严格事件守恒，为 `PipelineState`/`PipelineHealth` 增加 `closed` 计数，明确 `received = enqueued + dropped + protection_failures + closed` 的适用范围。
3. 在 debug/自检接口中加入 `depth <= capacity` 与静止态 `enqueued == picked + depth` 的不变量断言，作为未来改动的早期预警。
4. 将 `m4h_queue_capacity.rs` 纳入默认 CI；若后续调整容量或调度器，重新运行本报告中的命令并记录结果。
5. 真实内存上限需用服务级压测（实际 payload 与 RSS）校准第 7 节的估算。

## 本次允许进入 Git 提交的文件清单

- `docs/phase3/m4h/queue-capacity-audit.md`
- `backend/crates/event-pipeline/tests/m4h_queue_capacity.rs`

未修改任何其他文件；未执行 `git add`、`git commit` 或 `git push`。
