# 阶段 4 / M5-H：检测平台功能补强与技术债收敛——最终验收报告

日期：2026-12-12
范围：M5-H-A 查询下推 → M5-H-B 前端关联 → M5-H-C RBAC 安全 → M5-H-D 测试性能 → M5-H-E 架构回归。
原则：多子代理并行，主代理审查与集成；所有测试命令 ≤15 秒；不删正式测试、不伪造结果、不改架构。

---

## 1. 完成状态总览

| 模块 | 状态 | 交付物 |
| --- | --- | --- |
| M5-H-A API 条件下推 | **完成** | `storage::RiskEventRepository`、`app-api/src/risk_events.rs`、`api-storage-optimization.md` |
| M5-H-B 前端关联交互 | **完成** | `RiskEventDetail/ContextLinks/LinkedEventView`、`frontend-association.md` |
| M5-H-C RBAC 安全 | **完成** | `Role::Auditor`、`rbac_security.rs`、`rbac_boundaries.rs`、`rbac-security-validation.md` |
| M5-H-D 测试性能 | **完成** | `vite.config`/`vitest.unit.config`、app lib+bin 拆分、7 个 tests 二进制、`test-performance-optimization.md` |
| M5-H-E 架构回归 | **完成** | `architecture-regression-audit.md` |

**M5-H 整体：完成。** 所有测试命令均 ≤15 秒（个别接近上界，已标注余量风险）。

---

## 2. 多子代理使用情况

| 代理 | 任务 | 结果 |
| --- | --- | --- |
| A | API 条件下推 | 完成（12m10s）；主代理复核后提交 |
| B | 前端关联交互 | 完成（26m14s）；主代理复核后提交 |
| C | RBAC 安全验证 | 完成（6m46s）；主代理修正注释矛盾后提交 |
| D | 测试性能优化 | **前端完成**；app crate 拆分仅完成 tests 文件（半成品），**主代理接管**：补 `lib.rs`、改 `main.rs`、删 src 内嵌测试、修文件末尾截断、补 `unit_lifecycle.rs`、写文档、验证并提交 |
| 主代理 | 审查、契约、M5-H-D 收尾、M5-H-E、清理、提交 | 完成 |

D 因长时间无 app 进展被停止（28m55s），其遗留半成品由主代理完整修复并通过验证（见 §3）。**未留下未审查半成品。**

---

## 3. 主代理对子代理代码的审查与修正

| 来源 | 问题 | 处理 |
| --- | --- | --- |
| C | `ModifyNetworkAccess` 注释称"不授予任何角色"与 Administrator 实际包含矛盾 | 修正注释为与代码一致（不改权限语义） |
| C | `cargo test -p usp-app-api` 全量因 A 中间文件失败 | A 完成后统一验证通过 |
| A | `risk_events_filter` 测试首次因 `db.pool()` 私有失败 | A 已改用独立 sqlx 连接 |
| D | tests/ 6 文件末尾为截断的孤立 doc comment（无法编译） | 主代理去除孤立注释 |
| D | app 无 lib target，tests 无法 `use usp_app` | 主代理新建 `src/lib.rs`、改 `main.rs` |
| D | src 内嵌 11 测试未删除（与 tests 重复） | 主代理删除（迁 tests），bootstrap 2 测试补 `unit_lifecycle.rs` |
| D | 未写 `test-performance-optimization.md` | 主代理补写 |
| D | 留下 `tmp_split_tests.py` 临时脚本 | 主代理删除 |

---

## 4. 测试结果（每条命令 ≤15 秒，真实执行）

### 4.1 后端（编译单独完成，执行计时）

| 命令 | 结果 | 耗时 |
| --- | --- | --- |
| detection | 19 passed | 0.03s |
| auth | 17 passed | 0.00s |
| event-model | 11 passed | 0.00s |
| storage lib | 70 passed / 1 ignored | 0.29s |
| event-pipeline lib | 63 passed | 2.53s |
| collector-core | 101 passed | 0.11s |
| collector-windows | 53 passed | 0.21s |
| app-api lib | 36 passed | 0.08s |
| rbac_security | 11 passed | 0.07s |
| risk_events_api（真实 MySQL） | 5 passed | 0.05s |
| risk_events_filter（真实 MySQL） | 2 passed | 9.5–10.2s（接近上界） |

### 4.2 usp-app 拆分后（真实 ETW/MySQL 实际执行，非 SKIP）

| 命令 | 结果 | 耗时 |
| --- | --- | --- |
| `--test unit_lifecycle` | 2 passed | 0.9s |
| `--test real_process_events` | 1 passed | 7.2s |
| `--test real_file_paths` | 1 passed | 9.5s |
| `--test real_pipeline_wal` | 2 passed | 1.3s |
| `--test real_dns_events` | 1 passed | 7.7s |
| `--test real_file_events` | 1 passed | 10.3s |
| `--test real_network_events` | 3 passed | 8.5s |

原 32.67s 单命令已拆为 7 条均 <15s 命令，11 测试全部保留真实执行。

### 4.3 前端（分批，每条 <15s）

| 命令 | 结果 | 耗时 |
| --- | --- | --- |
| `test:unit` | 14 passed | 2.45s |
| `test:component:risk-page` | 5 passed | 8.7s |
| `test:component:risk-drawer` | 1 passed | 8.6s |
| `test:component:risk-detail` | 6 passed | 4.6s |
| `test:component:events` | 16 passed | 11.6s |
| `test:component:pipeline` | 通过 | 5.4s |
| `RiskEventLink.test.tsx` | 通过 | 13.0s |
| 全量汇总核对 | 60 passed / 2 skipped | — |

### 4.4 真实环境

- **真实 MySQL**：`USP_M9_DATABASE_URL`/`USP_DATABASE_URL` 已设置，`risk_events_api`、`risk_events_filter`、`m5_risk_event_idempotency`、`batch_writer_integration` 均真实执行（非 SKIP），fixture 自清理归零。
- **WAL**：`m4_batch_crash_recovery` 4 项通过（越序确认拒绝、连续 sequence、反复崩溃不复用序号）。
- **前后端集成**：前端对接真实 API 契约；全量 60 passed。

---

## 5. 15 秒合规结论

| 类别 | 符合 | 说明 |
| --- | --- | --- |
| 后端全部 crate | 是 | 最大 event-pipeline lib 2.53s |
| usp-app 拆分后 7 命令 | 是 | 最大 real_file_events 10.3s |
| 前端分批命令 | 是 | 最大 events 11.6s、Link 13.0s |
| 全量冒烟（非正式命令） | 否（65s） | 仅用于汇总通过数，不作验收命令；正式验收用分批命令 |

**接近上界需关注**：`risk_events_filter` 9.5–10.2s、`real_file_events` 10.3s、`test:component:events` 11.6s、`RiskEventLink` 13.0s。慢机上存在超标风险，已在各自文档标注。

**未通过 15 秒的正式测试：无。** 未使用延长 timeout 规避；未删断言；未 skip 失败测试。

---

## 6. 架构约束合规

| 约束 | 状态 |
| --- | --- |
| detection 不依赖 storage/pipeline | 通过 |
| storage 不依赖 pipeline/detection | 通过 |
| 仅 storage 持连接池 | 通过 |
| WAL sequence/Ack 连续前缀未改 | 通过 |
| 风险事件幂等 | 通过 |
| 规则异常隔离、有界队列 | 通过 |
| 权限/认证/RBAC | 通过（含 403 端到端） |
| 日志脱敏 | 通过 |
| 未新增索引/迁移/改 schema | 通过 |
| 未改技术栈、未删旧 PipelineManager | 通过 |

---

## 7. Git 提交（本地，未 Push）

| 模块 | Commit | Message |
| --- | --- | --- |
| M5-H-A | `b11492e` | perf(api): push risk filters into storage queries |
| M5-H-C | `17ccb5d` | test(auth): cover detection api rbac boundaries |
| Cargo.lock | `38bfc5a` | chore(build): record app-api rbac test dependency in lockfile |
| M5-H-D | `bcd9af7` | test(frontend,app): optimize test execution under fifteen seconds |
| M5-H-B | `7878fdf` | feat(ui): add risk event context navigation |
| M5-H-E 验收 | `2e67b50` | docs(phase4): document M5-H acceptance and cleanup |

逐文件 `git add`，未用 `git add -A`。用户未提交修改 `network_collector.rs` 与 `.workbuddy/memory/2026-12-10.md` 的 SHA-256 全程未变，未纳入任何提交。

---

## 8. 未解决项与残余风险

| # | 问题 | 影响 | 建议 |
| --- | --- | --- | --- |
| 1 | 部分真实/组件测试接近 15s 上界（10–13s） | 慢机可能超标 | 进一步拆分或用例名分批 |
| 2 | ip/domain 为 SQL 粗筛 + 精确复核，非单条 SQL 精确下推 | 粗筛剔除时单页可能不足 limit（不漏行、不死循环） | 如需严格填满页，可在复核后继续续页 |
| 3 | app 拆分后各 tests 文件独立持 `HOT_PATH_TEST_GATE` | 并行跑多真实文件会开多 ETW 会话 | 按文档逐条执行 |
| 4 | 进程/网络/DNS 关联跳转未实现（后端无对应端点/页面） | 前端已显式禁用并标注 | M6 关联分析时补端点 |
| 5 | token 无过期/撤销语义 | 无法测过期 | 后续引入 token 生命周期 |

数据丢失、WAL 顺序异常、权限绕过、数据库迁移、编译失败、Git 提交失败、用户文件意外修改：**未发生**。
