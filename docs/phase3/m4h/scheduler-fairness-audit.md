# 阶段 3 / M4-H-C 调度公平性与 WAL Ack 顺序审计报告

审计日期：2026-12-12
审计对象：`backend/crates/event-pipeline/src/persistence.rs`、`queue.rs`、`isolation.rs`，`backend/crates/storage/src/wal/{wal_sink,recovery,manager}.rs`
审计方式：逐行代码审查 + 新增正式回归测试 `backend/crates/event-pipeline/tests/m4h_scheduler_fairness.rs`（6 个 `#[tokio::test]`，全部实跑通过）

---

## 1. 结论摘要

| 审计项 | 结论 |
| --- | --- |
| 轮转配额 `quota = quantum × weight` | **成立（有 clamp 边界）**：`persistence.rs:277-281`；配置默认quantum=64 时 3/2/3/2 → 192/128/192/128，均小于 batch_size=500，公式原值生效 |
| File 洪峰下其他 lane 是否获调度机会 | **成立，已由测试证明**：`file_flood_does_not_starve_other_lanes` 三次运行均在洪峰仍进行时把 Process/Network/Dns 各 40 条全部落盘 |
| 长期饥饿 / 单 lane 独占 WAL 或 MySQL | **未发现**：`fill` 每轮每 lane 至少取 1 条（`clamp(1, …)`），起始 lane 轮转；测试 B 四 lane 均 stage+persist |
| 关闭/恢复是否丢失已接收事件 | **正常关闭无丢失**（测试 F）；**WAL stage 在关闭期失败时会丢失内存批次**，但显式计入 `pending_batches` 并告警（`persistence.rs:621-628, 817-821`） |
| 全局 sequence 分配 | **记录级严格递增无空洞**；**事件 sequence 在 Ack 记录插入处存在设计性空洞**（`manager.rs:488-500`），重放按 sequence 排序不受影响 |
| WAL Ack 只确认连续前缀 | **安全**：单条 Ack 由 `take_while(done)` 限制，高 sequence 不能越过低缺口（`manager.rs:484-487`，测试 `manager.rs:1088-1111`）；批量 `ack_prefix` 依赖调用方契约，调度器串行 commit 提供该契约 |
| MySQL 已提交但 Ack 丢失的恢复 | **幂等安全**：重放 `INSERT IGNORE` 去重，再按批次 `ack_prefix`（`wal_sink.rs:206-257, 638-646`） |
| commit 重试是否重复 stage | **不重复**：stage 与 commit 分离，重试循环只调 `sink.commit`（`persistence.rs:551-575`）；测试 E 断言 stage 调用 1 次、commit 4 次 |
| 单 lane 异常是否停摆调度器 | **不会**：预处理错误被捕获并过滤（`persistence.rs:510-518`）；测试 G 证明 File lane 持续报错时其余三 lane 照常落盘 |

**总体判断：未发现需要立即修改源码的功能性缺陷。** WAL Ack 顺序在当前调度契约下是安全的。存在 3 项边界/改进点（见第 5 节），均非阻塞。

---

## 2. 逐条审计发现（含文件:行号）

### 2.1 轮转调度与配额

- 设计声明：`backend/crates/event-pipeline/src/persistence.rs:28-32` 明确"每轮每 lane `quantum × weight` 条，每批起始 lane 轮转一位，最坏等 lane 数−1 批"。
- 配额实现：`persistence.rs:276-282`：`(quantum as usize).saturating_mul(weight as usize).clamp(1, batch_size)`。
  - 结论：`quota = quantum × weight` 在 `1 ≤ 值 ≤ batch_size` 时精确成立；超出时被夹到 `[1, batch_size]`。因 `SchedulerConfig::validate` 限制 `quantum ≤ 4096`、`weight ≤ 100`（`isolation.rs:138-141, 223-227`），大权重配置可能触发上限裁剪；默认配置不触发。
  - 下限 `clamp(1, …)` 保证任何 lane 每轮至少取 1 条，是"无饥饿"的结构性保证。
- 轮转实现：`persistence.rs:454-488`，`start = self.start_lane`，`index = (start + offset) % readers.len()`；每次 `fill()` 结束 `start_lane = (start + 1) % readers.len()`（`persistence.rs:486`）。
  - 注意：轮转发生在**每次 `fill()` 调用**而非严格每批一次；`run` 的组批循环在未满批时会多次调用 `fill`（`persistence.rs:388, 414`）。实际效果是每批至少轮转一次，不存在固定起点偏置。
- 权重与容量默认值：`isolation.rs:169-195`，process 16384/3、file 32768/2、network 16384/3、dns 8192/2，与任务书一致。
- 单元证据：`persistence.rs:1142-1177`（单批四 lane 均 ≥20 条）、`persistence.rs:1179-1222`（权重 4:1 时高权重 ≥2 倍且低权重仍 >0）。

### 2.2 File 洪峰公平性（测试证明）

- 测试 `file_flood_does_not_starve_other_lanes`：File lane 持续洪峰（有界队列必然背压丢弃），在洪峰运行期间向 Process/Network/Dns 各投递 40 条。
- 真实结果（三次串行运行，完全一致）：`file_accepted=717`，三条 side lane 各 **40/40 全部持久化**，总落盘 837，`pending_batches=0`。
- 结构性依据：四条 lane 是独立 `mpsc` 与独立水位（`isolation.rs:364-393, 545-562`），File 满载只影响自身 `dropped`（`queue.rs:139-199`）；调度器 `fill` 每轮仍访问 File 之外的 lane（`persistence.rs:459-485`）。

### 2.3 长期饥饿与资源独占

- 无饥饿：`clamp(1, …)` + 起始 lane 轮转（`persistence.rs:277-281, 486`）；测试 B 中四 lane 各 240 条全部进入 stage 与 commit，份额各 25%。
- 无单 lane 独占 WAL/MySQL：stage 与 commit 每次针对一个混合批次（`persistence.rs:494-603`），批次按轮从各 lane 取事件，不存在"某 lane 独占整批"的路径；单批上限 `batch_size` 由 `fill` 的 `batch.len() >= batch_size` 三重检查保证（`persistence.rs:457, 460, 467`）。
- 限制：份额 25% 是等供给下的自然结果；权重差异在供给无限时才体现（源码单测 `persistence.rs:1179-1222` 覆盖）。

### 2.4 关闭与恢复的事件丢失边界

- 正常关闭：`run` 收到 close 后补一次 `fill`，处理当前批，再持续 `fill`/`persist_batch` 直到四 lane 全空（`persistence.rs:404-416, 428-439`）；`shutdown` 通知等待者并等待任务结束（`persistence.rs:807-824`）。测试 F：立即关闭后 100 条已接收事件全部落盘，`pending_batches=0`。
- 异常路径：`stage_with_retry` 在关闭状态遇到 WAL 失败时放弃该批，`pending_batches += 1` 并 error 日志（`persistence.rs:605-641`）；`IsolatedPipeline::shutdown` 再次告警（`persistence.rs:817-821`）。即"已接收但未写入 WAL"的事件会丢失，**但不是静默丢失**。
- 生命周期注意：`PersistenceHandle::shutdown` 的 `tokio::time::timeout` 超时后 `JoinHandle` 被 drop，任务脱离而非终止，同时 `running` 被置 false（`persistence.rs:690-707`）。可能导致"报告已关闭但后台仍在落盘"，不造成事件丢失。

### 2.5 Sequence 分配

- `queue.rs` 全文无 sequence 分配：sequence 由持久化 sink 在 `stage` 中分配（接口定义 `event-model/src/batch.rs:21-30`）。流水线侧仅保证序列区间写入日志（`persistence.rs:599-600`）。
- 真实 WAL：`WalManager::append_events` 在 `inner.lock()` 内取 `first = next_sequence`，按 `first+offset` 编码整批，`next_sequence = last + 1`，并将 `first..=last` 加入 pending（`manager.rs:333-361`）。单锁 + 批内循环 ⇒ **批内连续、跨批严格递增、无重复**。
- 关键口径：Ack 记录从**同一个** `next_sequence` 计数器取号（`manager.rs:488-500`），因此事件 sequence 在 Ack 记录处出现空洞；WAL 记录级 sequence 仍连续。源码测试注释明确承认（`wal_sink.rs:622-627`）。重放按 `record.sequence > acked_sequence` 过滤并排序（`recovery.rs:140-152`），空洞不影响正确性。
- 测试 C：内存 sink 模拟事件级 sequence，`stage` 与 `commit` 区间均首尾相接，`events_staged == events_persisted == 240`，240 个 event_id 无重复。

### 2.6 WAL Ack 前缀安全性与 `check_staged` 边界

- 单条 Ack：`confirm(seq, prefix=false)` 只标记该 seq，确认高水位由 `pending.iter().take_while(|(_, done)| **done).last()` 决定（`manager.rs:481-487`）。高 sequence 先确认时高水位停在 0（`manager.rs:1088-1091` 测试），补齐低 sequence 后一次跃迁到最高连续点（`manager.rs:1108-1111`）。**高 sequence 无法越过未确认低 sequence 被错误确认。**
- 批量 Ack：`ack_prefix(last)` 会把 `pending` 中 `≤ last` 全部标记 committed（`manager.rs:477-480`），随后同样经 `take_while` 计算高水位。安全性依赖"调用方保证本批及之前全部已提交"。
- 契约提供者：调度器 `persist_batch` 先 stage 得到 `StagedBatch`，再在**同一 `events` 切片**上循环 `commit` 直到成功才进入下一批（`persistence.rs:543-575`）。因此 `WalBatchSink::ack_prefix(staged.last_sequence)`（`wal_sink.rs:403-418, 481`）执行时，pending 中更低 sequence 必定属于已成功提交的批次。
- `check_staged` 作用与边界：`wal_sink.rs:340-349` 仅校验 `staged.events == events.len()` 且非空，防止重试传入长度不符的切片导致 ack 越过未写入事件。它**不校验事件身份/顺序**；若传入等长但不同内容的切片，仍可能误提交并推进前缀。当前调度器始终持有原始 `events`，该边界不可达（测试 C/E 的 sink 内也做了同口径断言）。
- MySQL 已提交但 Ack 丢失：`commit` 中 Ack 失败返回 Err（`wal_sink.rs:405-418, 481`），调度器重试同一 `staged`；`write_batch` 靠 event_id 幂等，重复重试只产生 duplicates，不新增 sequence。崩溃场景由恢复重放覆盖（下条）。

### 2.7 恢复幂等性

- `recover` 扫描全部 segment，取所有 Ack 记录 payload 的最大值作为 `acked_sequence`（`recovery.rs:82-99`）；仅重放 `sequence > acked_sequence` 的 Event 记录并按 sequence 排序（`recovery.rs:140-152`）。
- `BatchSink::replay` 先按已确认高水位 `partition_point` 跳过已确认项，逐批 `write_batch` 成功后 `ack_prefix(last_sequence)`（`wal_sink.rs:206-257`）。
- 幂等证据：`wal_sink.rs:638-646` 的测试模拟"MySQL 已提交但 Ack 丢失"，同一批 event_id 再写入 `inserted=0, duplicates=3`；`wal_sink.rs:773-778` 证明二次重放不再隔离/提交。

### 2.8 commit 重试不重复 stage

- `persistence.rs:542-549` 只调用一次 `stage_with_retry`；`persistence.rs:551-575` 的循环只调用 `sink.commit(&staged, &events)`，错误路径仅计数、退避、继续，**不回到 stage**。`stage_with_retry` 自身重试发生在 commit 之前，此时尚未产生 sequence（`manager.rs:356-359` 在 I/O 失败时不推进 `next_sequence`/pending）。
- 测试 E：3 次 commit 失败 + 1 次成功 ⇒ `stage_calls=1, commit_calls=4, persist_failures=3`，50 个 event_id 无重复，`pending_batches=0`。
- 源码同口径单测：`persistence.rs:1065-1094`。

### 2.9 单 lane 异常隔离

- `EventPreprocessor::prepare` 返回 Err 被 `persistence.rs:510-518` 捕获为 filtered 并 warn，不会 propagate 到调度循环；入队侧背压/丢弃只作用本 lane（`queue.rs:139-199`，`isolation.rs:545-562`）。
- 测试 G：File lane 事件全部使预处理器返回 Err，结果 `events_filtered=30`、File 持久化 0，其余三 lane 各 30 条全部持久化，调度器未停摆。

---

## 3. 公平性与 Ack 顺序的关键证据链

**公平性链**
`LaneConfig.weight`（`isolation.rs:80-85`）→ `SchedulerConfig.quantum`（`isolation.rs:99-111`）→ `LaneReader::quota` 夹取到 `[1, batch_size]`（`persistence.rs:277-281`）→ `fill` 按 `(start_lane+offset)%4` 轮转、每轮每 lane 取 quota 条直到批满（`persistence.rs:454-486`）→ `run` 组批 → 串行 `persist_batch`（`persistence.rs:381-426`）。
测试 A（洪峰下 side lane 全量落盘）+ 测试 B（四 lane 均 stage+persist）验证该链条端到端成立。

**Ack 顺序链**
`stage` 单锁分配连续 sequence（`manager.rs:341-361`）→ 调度器按 stage 顺序串行 commit（`persistence.rs:543-575`）→ `check_staged` 挡长度不一致（`wal_sink.rs:340-349`）→ MySQL 事务成功后才 `ack_prefix(last_sequence)`（`wal_sink.rs:434-481`）→ `ack_prefix` 标记前缀后由 `take_while` 得出连续高水位并写 Ack 记录（`manager.rs:477-500`）→ 崩溃后按 `acked_sequence` 过滤、按 sequence 重放（`recovery.rs:140-152`）→ `INSERT IGNORE` 幂等（`wal_sink.rs:638-646`）。
测试 C 验证 stage/commit 区间首尾相接、`acked_prefix` 与已提交总数一致、无重复 event_id；测试 E 验证重试不打断该链条。

---

## 4. 测试方法与真实运行结果

新增文件：`backend/crates/event-pipeline/tests/m4h_scheduler_fairness.rs`（6 个正式 `#[tokio::test]`，无 `#[ignore]`）。

| 测试名 | 覆盖审计点 | 关键断言 |
| --- | --- | --- |
| `file_flood_does_not_starve_other_lanes` | 2、3 | 洪峰期间 Process/Network/Dns 各 40/40 持久化；`pending_batches=0` |
| `every_lane_gets_wal_and_persist_opportunity` | 1、3 | 四 lane 各 240 条进入 stage 且持久化，份额各 25% |
| `sequences_contiguous_and_commits_never_skip_prefix` | 5、6 | stage/commit 区间连续；`acked_prefix == events_persisted`；240 个 id 唯一 |
| `commit_retry_never_restages_or_duplicates_sequences` | 8 | `stage_calls=1`、`commit_calls=4`、`persist_failures=3`、无重复 |
| `poisoned_lane_does_not_stall_other_lanes` | 9 | File 被过滤 30 条，其余三 lane 各 30 条落盘 |
| `shutdown_drains_every_accepted_event` | 4 | 立即 shutdown 后 100/100 落盘，`pending_batches=0` |

执行命令：

```text
cd D:/Unified Security Platform/backend
cargo test -p usp-event-pipeline --test m4h_scheduler_fairness
```

真实结果（首次）：

```text
running 6 tests
test poisoned_lane_does_not_stall_other_lanes ... ok
test sequences_contiguous_and_commits_never_skip_prefix ... ok
test shutdown_drains_every_accepted_event ... ok
test commit_retry_never_restages_or_duplicates_sequences ... ok
test every_lane_gets_wal_and_persist_opportunity ... ok
test file_flood_does_not_starve_other_lanes ... ok

test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.64s
```

稳定性复跑（三次，`--test-threads=1 --nocapture`）：三次均 `6 passed; 0 failed`；洪峰用例每次 `file_accepted=717`、side lane 各 40、总落盘 837；公平性用例四 lane 份额均 25%。

未修改任何源码，未降低或跳过断言。

---

## 5. 缺陷清单与边界

未发现阻塞性功能缺陷。以下为需知晓的边界/改进点：

1. **WAL stage 在关闭期失败会丢失内存批次**（`persistence.rs:621-628`）：有 `pending_batches` 计数与 error 日志，非静默；若业务要求"已接收绝不丢"，需增加落盘待写队列或延迟退出。**是否修源码：否（设计内有告警）**。
2. **shutdown 超时后调度任务脱离**（`persistence.rs:690-707`）：`JoinHandle` drop 不取消任务，`running` 被置 false，可能出现"已报告关闭但后台仍在写"。建议超时路径显式 abort 或保留句柄。**是否修源码：建议增强，非阻塞**。
3. **`check_staged` 只校验数量不校验事件身份**（`wal_sink.rs:340-349`）：当前调度契约下不可达；若未来引入多提交者或重试切片重建，需在 sink 侧增加 event_id 指纹校验。**是否修源码：否（当前不可达）**。

口径说明（非缺陷）：Ack 记录与事件共用 `next_sequence`（`manager.rs:488-500`），事件 sequence 跨批存在设计性空洞；WAL 记录级 sequence 连续，按 sequence 重放语义不受影响。

---

## 6. 限制

- 集成测试使用内存 sink，无法直接实例化 `WalManager` / MySQL：`event-pipeline` crate 未依赖 `usp-storage`，且本次不允许修改 `Cargo.toml`。因此"单条 Ack 不越过高 sequence"直接证据来自 `usp-storage` 源码单测（`manager.rs:1088-1111`），本测试仅验证调度器提供的**前置契约**（commit 按 stage 顺序、不跳前缀）。
- `commit` 后 Ack 失败的幂等重放同样依赖 `usp-storage` 的 DB 集成测试（`wal_sink.rs:638-646`，需 `USP_DATABASE_URL`），本次环境未设置，未实跑 DB 路径；已审查代码与既有测试实现。
- 公平性测试为短时压力（单次约 0.6s），未做数小时 soak；长期无饥饿主要依赖 `clamp(1, …)` + 轮转的结构性保证与既有 `m4_stress` 忽略用例。
- `quota = quantum × weight` 在超大 quantum/weight 配置下会被 `clamp(1, batch_size)` 裁剪；默认配置不触发。

---

## 7. 建议

1. 将本次 6 个测试纳入 CI 常规套件（无需 `--ignored`）。
2. 若后续开放多提交者，先扩展 `check_staged` 为 event_id 指纹校验，再放宽串行约束。
3. 为 `shutdown` 超时路径补充显式任务取消或告警，避免"已关闭"状态与后台写入并存。
4. 在 M7 文档中明确"事件 sequence 含 Ack 记录造成的空洞，记录 sequence 连续"，消除口径歧义。

---

## 8. 本次允许进入 Git 提交的文件清单

1. `docs/phase3/m4h/scheduler-fairness-audit.md`（本报告）
2. `backend/crates/event-pipeline/tests/m4h_scheduler_fairness.rs`（正式回归测试）

未触碰源码、`docs/testing/test-artifact-cleanup.md`、`target` 缓存；未执行 `git add / commit / push`。
