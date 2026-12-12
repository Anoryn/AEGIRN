# 阶段 3 / M4-H-F：缺陷修复与回归记录

日期：2026-12-12
范围：M4-H-B / M4-H-C 审计独立发现的调度器关闭风险 D1。

---

## 1. 缺陷 D1：`shutdown` 超时未取消调度任务

### 1.1 定位

`backend/crates/event-pipeline/src/persistence.rs` 的 `PersistenceHandle::shutdown(timeout)`
原实现把 `JoinHandle` 以**所有权**传给 `tokio::time::timeout(timeout, handle)`。Tokio 在
超时丢弃该 future 时对 `JoinHandle` 的语义是 **detach**（不是 cancel）：调度任务在超时后
仍继续运行，持有 lane 接收端与在途批次；而同一函数随后执行 `self.running.store(false)`，
使 `PipelineView::is_running()` / `PipelineHandle::is_running()` 返回 false。

后果：服务监控（`app/src/monitoring.rs` 以 `intake.is_running()` 判定采集健康）
可能显示“已关闭”，但后台调度任务仍在写 WAL/批量 sink，形成状态不一致；
若任务正卡在阻塞的 sink，关闭超时后无法强制其退出。

严重度：低-中。仅 sink 阻塞/超时路径触发；正常快速路径（`m4_stress`、
`m4h_scheduler_fairness` 的 `shutdown_drains_every_accepted_event`）不受影响。

### 1.2 最小修复

仅修改该函数的三处：

1. `let Some(handle)` → `let Some(mut handle)`；
2. `timeout(timeout, handle)` → `timeout(timeout, &mut handle)`（改用可变借用，
   超时后仍保有句柄）；
3. 超时分支 `Err(_) => { handle.abort(); Err(...) }`，显式取消调度任务。

保持 `running.store(false)` 不变。修复后 `running=false` 与“任务已被取消”一致。

**语义边界**：事件在 stage 阶段已写入 WAL；`abort()` 只可能中断 commit 路径，
未完成的 commit 对应的事件仍留在 WAL，崩溃恢复按 sequence 幂等重放。
因此该修复不改变事件 ID、全局 sequence、WAL Ack 前缀或幂等提交语义，
不绕过 WAL，也不丢弃已接收事件（仅取消超时后被卡住的在途写）。

### 1.3 稳定复现测试（先失败后通过）

新增 `backend/crates/event-pipeline/tests/m4h_shutdown_timeout.rs`：

- `BlockingSink` 在 `commit` 中等待 `Notify` gate，进入时通知测试；
- 投递 1 条事件使调度任务进入被阻塞的 commit；
- 以 150 ms 的 `shutdown_timeout_ms` 调用 `shutdown()`，断言返回 Err 且
  `is_running()==false`；
- 放行 gate 后断言被阻塞的 commit **未完成**（`completed_commits == 0`），
  证明不存在“关闭后仍在写”的残留任务。

复现验证（关键证据）：

| 版本 | 命令 | 结果 |
| --- | --- | --- |
| 临时回退到有缺陷实现 | `cargo test -p usp-event-pipeline --test m4h_shutdown_timeout` | **FAILED**：`left: 1, right: 0`，即关闭后仍完成了一次 commit，缺陷被稳定捕获 |
| 恢复修复实现 | 同上 | **ok，1 passed / 0 failed** |

测试文件在验证后已确认使用修复版本；临时备份文件已删除。

### 1.4 未修复项（记录为限制，不伪装为缺陷已修）

- O1（口径限制，非 D1）：`enqueue_event()` 在 `tx.is_closed()` 检查前递增 `received`，
  而 health 无 `closed` 计数，故关闭后投递尝试会使简单守恒恒等式不成立。
  这是统计口径差异，不影响深度计数与事件可靠性，本阶段不改公共结构，
  在 `queue-capacity-audit.md` 已记录。
- `check_staged` 只校验数量不校验事件身份：当前单提交者契约下不可达，
  在 `scheduler-fairness-audit.md` 已记录，本阶段不改。

---

## 2. 回归与真实链路验证

| 验证项 | 命令 | 结果 |
| --- | --- | --- |
| D1 回归 | `cargo test -p usp-event-pipeline --test m4h_shutdown_timeout` | 1 passed / 0 failed |
| 队列容量回归 | `cargo test -p usp-event-pipeline --test m4h_queue_capacity` | 5 passed / 0 failed |
| 调度公平性回归 | `cargo test -p usp-event-pipeline --test m4h_scheduler_fairness` | 6 passed / 0 failed |
| event-pipeline 库测试（含 WAL 顺序/commit 重试/shutdown 排空） | `cargo test -p usp-event-pipeline --lib` | 63 passed / 0 failed |
| 真实 MySQL 幂等/批量 | `cargo test -p usp-storage --test batch_writer_integration` | 2 passed / 0 failed（`USP_DATABASE_URL` 已设置，真实执行） |
| WAL 崩溃恢复 | `cargo test -p usp-storage --test m4_batch_crash_recovery` | 4 passed / 0 failed |
| WAL 顺序与 Ack 单测 | `cargo test -p usp-storage --lib wal::` | 48 passed / 0 failed（含越序确认拒绝、幂等重放） |
| 全工作区回归 | `cargo test --workspace --no-fail-fast` | 见最终验收报告 §测试结果 |

说明：子代理报告中“本次环境未设置 USP_DATABASE_URL”是其子进程环境继承问题；
主会话已确认 `USP_DATABASE_URL` 存在且 MySQL 3306 监听，上述真实 MySQL/WAL 用例均由主会话实际执行并通过。

---

## 3. 本次允许进入 Git 提交的文件清单

1. `backend/crates/event-pipeline/src/persistence.rs`（D1 最小修复）
2. `backend/crates/event-pipeline/tests/m4h_shutdown_timeout.rs`（D1 回归测试）
3. `docs/phase3/m4h/defect-fix-regression.md`（本报告）
