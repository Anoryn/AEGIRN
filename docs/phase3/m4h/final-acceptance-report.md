# 阶段 3 / M4-H：遗留链路审计与性能稳定性补强——最终验收报告

日期：2026-12-12
范围：M4-H-A 遗留链路审计 → M4-H-B 队列容量 → M4-H-C 调度公平性 → M4-H-D 浸泡 → M4-H-E 性能对比 → M4-H-F 缺陷修复 → M4-H-G 退役建议 → 清理与提交。
原则：先审计、后验证、再修复；未删除旧链路、未改架构、未伪造结果、未在失败时宣称完成。

---

## 1. 完成状态总览

| 模块 | 状态 | 交付物 |
| --- | --- | --- |
| M4-H-A 遗留链路审计 | 完成 | `legacy-pipeline-audit.md`（本轮未改，已核验有效） |
| M4-H-B 队列容量与内存 | 完成 | `queue-capacity-audit.md` + 5 个测试 |
| M4-H-C 调度公平性与 WAL Ack | 完成 | `scheduler-fairness-audit.md` + 6 个测试 |
| M4-H-D 两小时浸泡 | **部分完成**（9 分钟合成浸泡，两小时未完成） | `soak-test-report.md` + 探针 |
| M4-H-E 性能对比 | 完成（历史证据，归因已修正） | `performance-comparison.md` |
| M4-H-F 缺陷修复与回归 | 完成 | `defect-fix-regression.md` + D1 修复与回归测试 |
| M4-H-G 退役建议 | 完成（仅建议，未删除） | `legacy-retirement-plan.md` |
| 测试临时产物清理 | 完成 | `docs/testing/test-artifact-cleanup.md` |

**M4-H 整体状态：部分完成。** 未完成项仅为“两小时连续浸泡”及其关联的真实 ETW/服务级重启；原因见 §4，非通过措辞伪装通过。

---

## 2. 测试结果

| 验证项 | 结果 |
| --- | --- |
| 编译（全工作区） | 通过（cargo test --workspace 先完成全量编译） |
| 全工作区回归 | **401 passed / 0 failed / 5 ignored**，退出码 0 |
| M4-H 新增测试 | B 5 + C 6 + F 1 = **12 passed / 0 failed** |
| 真实 MySQL 测试 | **通过**：`batch_writer_integration` 2 passed（幂等/批量），`USP_DATABASE_URL` 已设置、3306 监听、真实执行 |
| WAL 崩溃恢复测试 | **通过**：`m4_batch_crash_recovery` 4 passed（含越序确认拒绝、连续 sequence、反复崩溃不复用序号） |
| WAL 顺序与 Ack 单测 | **通过**：`usp-storage --lib wal::` 48 passed（含 full_chain 幂等重放） |
| 两小时浸泡测试 | **未完成**：最长 540 s 合成浸泡（详见 `soak-test-report.md`），非两小时、非真实 ETW |
| 真实 ETW 压力测试 | **未执行**：无隔离主机，存在用户管理的 `usp-service.exe`，未触碰 |

D1 回归的可信度验证：临时回退修复后测试 **FAILED**（`left:1,right:0`，证明缺陷真实存在），恢复修复后 **passed**；证明该测试稳定复现问题，非假阳性。

---

## 3. 关键结论

1. **旧链路**：生产 bootstrap 已全部切至 `IsolatedPipeline` 四 lane；`PipelineManager` 仍作为公开 API/测试/bench/探针存在，本阶段**未删除**，仅给出分阶段退役建议。
2. **容量与计数**：四类 Lane 合计 73728；深度入队 `fetch_add`/出队 `fetch_sub` 一致，此前“出队未递减”缺陷常规路径修复完整，无同类遗漏；审计缓冲有界，300 轮循环无计数漂移。
3. **调度与 Ack**：配额 `quantum×weight`（clamp 到 `[1,batch_size]`）、轮转起始 lane 变化，File 洪峰下其余三类仍获落盘机会；全局 sequence 记录级连续（事件级在 Ack 记录处有设计性空洞，重放不受影响）；`take_while` 阻止高 sequence 越过缺口确认；commit 重试不重复 stage。
4. **性能归因**：容量扩充主要减少短时总丢弃，队列隔离主要限制跨采集器连带丢弃并改善公平性；短时零丢弃首先来自总缓冲 1 万→7.37 万，**不归功于隔离机制本身**（`performance-comparison.md` 已修正口径）。
5. **浸泡稳定性**：9 分钟合成窗口内提交量线性、深度与工作集无持续增长、`persist_failures=0`、`pending_batches=0`；但仅为内存 sink 合成口径，不能外推两小时真实稳定性。
6. **真实缺陷 D1**：修复 shutdown 超时未取消调度任务的状态不一致，最小改动 + 可复现回归；不改变 WAL/sequence/Ack/幂等语义。

---

## 4. 未完成项与残余风险

| # | 未完成项 | 原因 | 影响 |
| --- | --- | --- | --- |
| 1 | 连续两小时浸泡 | 单次工具调用上限 10 分钟、会话时长限制、无独立隔离主机 | 无长时内存/句柄增长与服务级稳定性证据 |
| 2 | 真实 ETW 采集压力 | 无隔离 ETW 会话条件；存在用户管理的 `usp-service.exe`（PID 5536），未触碰 | 合成事件不能替代真实采集丢事件、时序与负载 |
| 3 | 真实 MySQL 长时压力 / 服务级重启 | 无专用测试实例；重启服务需用户授权 | 仅完成短时真实 MySQL 幂等/批量与 WAL 恢复，非长时 |
| 4 | M3 真实 13 万丢弃的同负载复现 | 无法在 M4 代码上重建 M3 完整真实 ETW 运行 | 性能对比依赖历史归档证据，已标注推算/实测边界 |
| 5 | `PipelineManager` 仍留在代码库 | 本阶段默认只给退役建议，未经授权不删除 | 两条链路并存的技术债延续，见 `legacy-retirement-plan.md` |

数据丢失/WAL Ack 顺序异常/安全机制失效：本轮审计与回归**未发现**（D1 为状态一致性风险，已修复；非数据丢失）。

---

## 5. 架构约束合规

| 约束 | 状态 |
| --- | --- |
| Rust 唯一后端、Workspace/crate 分层不变 | 遵守 |
| MySQL 8.4 / SQLx / Tokio / Axum / WAL 架构不变 | 遵守 |
| storage 不依赖 pipeline；仅 storage 持有连接池 | 遵守（未改依赖） |
| 无新中间件、无无界队列/缓存、无绕过 WAL 路径 | 遵守（`grep unbounded_channel` 无命中） |
| 不改服务账户/权限/部署、不改数据库结构 | 遵守（未触碰 migrations） |
| 不改事件 ID/全局 sequence/WAL Ack/幂等语义 | 遵守（D1 修复仅取消超时任务） |
| 未关闭安全检查、未降低持久化保证、未丢弃关键事件保护 | 遵守 |
| 未删除旧 `PipelineManager`、未破坏性重构 | 遵守 |

---

## 6. Git 提交与保护规则

每个独立模块一个 Conventional Commit，逐文件 `git add`，未使用 `git add -A`；未 Push。
用户已有未提交修改 `backend/crates/collector-windows/src/network_collector.rs` 与本轮开始时的
SHA-256 `8868c9b9…4512c65` 一致，**未被修改、未被提交、未被覆盖**。
`.workbuddy/memory/2026-12-10.md` 的 SHA-256 与本轮开始时一致，**未被修改、未被提交**。

各模块 Commit Hash 与 Message 见 §7。

---

## 7. 交付物与 Commit 清单

7 个独立 Commit，均在本地，**未 Push**。逐文件 `git add`，未使用 `git add -A`。

| 模块 | 文件 | Commit Hash | Message |
| --- | --- | --- | --- |
| A 遗留审计 | `docs/phase3/m4h/legacy-pipeline-audit.md` | `902a218` | `docs(phase3): audit legacy shared pipeline usage in M4-H-A` |
| B 队列容量 | `queue-capacity-audit.md`、`tests/m4h_queue_capacity.rs` | `8cb4212` | `test(pipeline): add queue capacity consistency tests` |
| C 调度公平性 | `scheduler-fairness-audit.md`、`tests/m4h_scheduler_fairness.rs` | `910b2d3` | `test(pipeline): verify scheduler fairness and wal ack ordering` |
| D 浸泡 | `soak-test-report.md`、`examples/m4h_soak_probe.rs` | `54d9229` | `test(pipeline): add long-running soak probe and staged metrics report` |
| E/G 性能与退役 | `performance-comparison.md`、`legacy-retirement-plan.md` | `9c2786a` | `docs(phase3): correct M4-H performance attribution and review retirement plan` |
| F 缺陷修复 | `persistence.rs`、`tests/m4h_shutdown_timeout.rs`、`defect-fix-regression.md` | `a8e509f` | `fix(pipeline): abort scheduler task on shutdown timeout` |
| 验收/清理 | `final-acceptance-report.md`、`docs/testing/test-artifact-cleanup.md` | `42233c4` | `docs(phase3): record M4-H final acceptance and test artifact cleanup` |

注：用户未提交修改 `backend/crates/collector-windows/src/network_collector.rs` 未纳入任何提交，SHA-256 与本轮开始时一致。本报告自身在 `42233c4` 之后回填了上表 Hash，属验收文档的收尾修订。
