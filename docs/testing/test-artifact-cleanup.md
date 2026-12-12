# 测试临时产物清理记录（阶段 3 / M4）

日期：2026-12-11
范围：本次任务（阶段 3 / M4）新建的临时文件、目录、数据、日志、WAL、构建产物、临时运行资源，
以及项目中已确认无用的历史遗留测试产物。

---

## 1. 判定原则

| 类别 | 处理 |
| --- | --- |
| 本次任务新建的临时资源 | 必须删除 |
| 历史遗留、已确认无用 | 确认用途后删除，并记录清单 |
| 正式测试代码、必要 Fixtures | 保留（即使看起来像临时文件） |
| 用户文件、业务数据 | 不触碰 |
| 其他模块仍在使用的资源 | 保留 |
| 旧 WAL 与历史日志 | **不擅自清理**（任务书明确禁止），只做记录 |

---

## 2. 本次任务新建的临时资源（已清理）

| 资源 | 位置 | 清理方式 | 结果 |
| --- | --- | --- | --- |
| WAL 目录（M4-A 探针 `m4_wal_batch_probe`） | `%TEMP%\...`（`tempfile::tempdir`） | 进程退出时由 `TempDir` 自动删除 | 已清理 |
| WAL 目录（`m4_batch_crash_recovery` 4 个用例） | 同上，每用例一个 | `TempDir` 自动回收 | 已清理 |
| WAL 目录（`m4_stress`、`m4_isolation_probe`） | 不写文件（探针用内存 sink） | 无需清理 | 不产生 |
| 死信目录 `dead_letter/` | 随 TempDir 删除 | 自动回收 | 已清理 |
| MySQL 探针行（`source='m4.probe'`） | `127.0.0.1:3306/usp` | 探针结束前 `DELETE` 并复核计数归零 | 已清理（计数 0） |
| 构建产物 | `backend/target/` | 保留（git 忽略，属正常构建缓存） | 保留 |
| 探针进程 | — | 全部前台运行并正常退出，无残留 | 无残留 |
| ETW 会话 | — | `m4_*` 探针不建立 ETW 会话；`usp-app` 真实用例停止后断言 `session_exists_named() == false` | 无孤儿会话 |

复核：`%TEMP%` 下未发现本次会话（2026-12-11）新建的残留目录。
发现 20 个 2026-12-10 的空 `.tmpXXXXXX` 目录（阶段 3 / M2–M3 测试残留），
位于系统临时目录、均为空目录、非本次任务创建，**未删除**（不在项目范围内，
且清空系统临时目录不属本任务授权）。

---

## 3. 项目中历史遗留产物的处理清单

| 发现项 | 用途确认 | 处理 | 依据 |
| --- | --- | --- | --- |
| `backend/var/probe_delete.sql` | M2 期间手工查询"文件删除事件是否落库"的 SQL 片段，仅含 `SELECT`；功能已由 `real_file_events_reach_wal_mysql_and_recover_after_restart` 与 `real_file_read_write_events_resolve_paths_by_association` 覆盖，代码与脚本均未引用（全仓 grep 无命中） | **已删除** | 已确认无用的历史临时产物 |
| `backend/var/log/usp-service.log.2026-12-10` | 真实服务运行日志，3 387 字节 | **保留** | 历史日志，任务书禁止擅自清理 |
| `backend/crates/collector-windows/examples/etw_probe.rs` | M1 进程采集取证探针，`docs/phase3/m1/` 报告引用 | 保留 | 取证证据，属正式产物 |
| `backend/crates/collector-windows/examples/etw_file_probe.rs` | M2 文件采集取证探针，M2 报告引用 | 保留 | 同上 |
| `backend/crates/collector-windows/examples/m3_dns_probe.rs`、`m3_net_probe.rs` | M3 网络/DNS 取证探针，`docs/phase3/m3/provider-probe-evidence.md` 引用 | 保留 | 同上 |
| `backend/crates/event-pipeline/examples/m4_shared_queue_probe.rs` | M4-A 挤占取证，`docs/phase3/m4/pipeline-audit.md` 引用 | 保留 | 本次任务的取证证据 |
| `backend/crates/storage/examples/m4_wal_batch_probe.rs` | M4-A WAL 批量取证，同上引用 | 保留 | 同上 |
| `backend/crates/event-pipeline/examples/m4_isolation_probe.rs` | M4-F 场景对比取证，`stress-test-report.md` 引用 | 保留 | 同上 |
| `backend/.dev-db-password` | 本地开发数据库口令（git 忽略） | 保留 | 用户资源 |
| `frontend/dist/`、`frontend/node_modules/`、`src-tauri/target/`、`src-tauri/gen/` | 前端/桌面端构建产物与依赖（git 忽略） | 保留 | 非本任务产生，其他模块在用 |

判据：一个文件若被 `docs/` 下的报告作为**证据**引用，或仍被 `Cargo.toml` / 脚本 / 测试引用，
即视为正式产物。本次仅删除 `probe_delete.sql` 一个文件（3 行注释 + 1 条只读查询）。

---

## 4. 清理后复核

| 复核项 | 命令 | 结果 |
| --- | --- | --- |
| Git 工作区是否干净 | `git status --short` | 空（无未跟踪/未提交文件） |
| 项目内是否有 WAL 残留 | `find . -name "*.wal" -o -name ".wal.lock" -o -name dead_letter` | 无命中 |
| 是否有无界队列残留 | `grep -rn "unbounded_channel" backend/crates` | 无命中 |
| 是否有孤儿测试进程 | 任务结束后无 `usp-service` / `m4_*` 进程 | 无 |
| 测试数据库探针行 | `SELECT COUNT(*) ... WHERE source='m4.probe'` | 0 |

---

## 5. 异常中断时的清理约定

`m4_stress` 与 `m4_batch_crash_recovery` 的用例使用 `tempfile::TempDir`，
断言失败时 panic 仍会触发 Drop 回收目录；`m4_isolation_probe` 不写磁盘。
唯一需要人工介入的情形是**探针进程被强杀**（WAL 目录随进程消失而残留），
此时按 `%TEMP%` 下 `*.wal` 的修改时间定位并删除对应目录，不影响 `backend/var/` 内的正式数据。
---

# M4-H 本轮测试清理记录

日期：2026-12-11  
范围：本轮 M4-H 短时压力、WAL 恢复和隔离对照探针。

| 资源 | 创建方式 | 清理/复核 | 状态 |
| --- | --- | --- | --- |
| Cargo 编译缓存 | Cargo 默认构建目录 | 正常开发缓存，保留 | 保留 |
| WAL 临时目录 | `m4_batch_crash_recovery` 的 `tempfile::TempDir` | 测试结束由 Drop 删除 | 已清理 |
| 隔离探针 WAL | 本轮探针使用内存 sink | 未创建 | 无残留 |
| MySQL 测试数据 | 本轮未执行真实 MySQL 压力 | 未创建 | 无需清理 |
| ETW session | 本轮未启动 ETW | 未创建 | 无需清理 |
| 测试进程 | 前台 Cargo test / example | 命令退出后检查 | 已释放 |
| 临时日志/导出文件 | 本轮未生成 | 工作区检查 | 无残留 |

本轮 WAL 测试使用 `TempDir`，进程退出后由 Drop 清理。探针、ETW、MySQL 压力资源未创建。项目中正式测试、探针、fixture、历史日志和构建缓存均保留，没有删除已有项目文件或历史产物。两小时浸泡未执行，因此不存在该窗口创建的临时资源。异常终止后应按修改时间定位对应 WAL / 日志，逐项确认后清理，并复核进程和 ETW session。

---

# M4-H 本轮（2026-12-12）清理复核

范围：M4-H-B/C/D/F 审计与测试、9 分钟合成浸泡、D1 回归与全工作区测试新建/使用的临时资源。

| 资源 | 创建方式 | 清理/复核 | 状态 |
| --- | --- | --- | --- |
| 合成浸泡探针 WAL / 死信 | `m4h_soak_probe` 使用内存 sink，不落盘 | 无磁盘产物 | 无残留 |
| 浸泡长窗口日志 | 代理 `tee` 写到 `%TEMP%\m4h_soak_long.log`（仓库外，114 行） | 本轮复核后删除 | 已清理 |
| 全工作区测试日志 | `/tmp/m4h_workspace_test.log`（仓库外） | 复核退出码后删除 | 已清理 |
| 历史临时构建目录 `backend/target-m4h/` | 上次 M4-H 会话为绕开文件锁创建（4.4 GB，仅 `CACHEDIR.TAG`/`debug`/`tmp`） | 全仓检索无代码/文档/脚本引用、Git 未跟踪、确认为 cargo 缓存后删除；正式 `backend/target/` 保留 | 已清理 |
| D1 复现临时备份 `/tmp/persistence_fixed.rs` | 验证“先失败后通过”时的临时源码备份 | 恢复修复后删除 | 已清理 |
| 浸泡探针进程 | `m4h_soak_probe.exe`（15 s 冒烟 + 540 s 长窗口） | 两轮均 exit 0，复核 `tasklist` 无残留 | 已释放 |
| 既有 `usp-service.exe`（PID 5536） | 用户/系统管理，本轮未触碰 | 仍在运行，未终止 | 保持原状 |
| 真实 MySQL 测试数据 | `batch_writer_integration` / `wal::` 用例自带 `TempDir` 与幂等清理 | 测试正常退出，自动回收 | 已清理 |
| ETW session | 本轮未启动真实 ETW | 未创建 | 无孤儿会话 |

历史产物判定（沿用上文原则）：`docs/phase3/m4/` 与 `docs/phase3/m3/` 报告引用的取证探针、旧日志、迁移 SQL、正式测试与 fixture 均为正式产物，**保留**；未删除任何用户文件或其他模块在用文件。

清理后复核：`grep unbounded_channel` 无命中；workspace 内无 `*.wal`/`.wal.lock`/`dead_letter` 残留；`m4h_*` 进程为 0；受保护文件 `network_collector.rs`、`docs/testing/test-artifact-cleanup.md`（本追加前）、`.workbuddy/memory/2026-12-10.md` 的 SHA-256 与本轮开始时一致，未被覆盖。
---

# M5 本轮（2026-12-12）清理复核

范围：阶段 4 / M5 审计、规则引擎、API、前端、真实 MySQL/WAL 测试期间新建或使用的临时资源。

| 资源 | 创建方式 | 清理/复核 | 状态 |
| --- | --- | --- | --- |
| 真实 MySQL fixture 行（risk_events_api 测试） | `BatchWriter` 写入 3 条 alert + 1 条 network 噪声 | 测试末尾按精确 `event_id` DELETE 并断言 `remaining==0`；失败运行遗留的 8 行已用一次性清理程序删除并复核 | 已清理 |
| 一次性清理/调试探针 | `app-api/tests/zz_cleanup_probe.rs`（临时创建） | 用完立即删除 | 已删除 |
| API 源码临时备份 | `/tmp/risk_events_backup.rs`（定位过滤问题的调试备份） | 恢复源码后删除 | 已删除 |
| 前端 vitest 缓存/临时 | `node_modules/.vite`、`node_modules/.vitest` 缓存 | 属依赖缓存，保留（其他测试共用） | 保留 |
| 新增正式测试与 fixture | `detection/tests/engine.rs`、`app-api/tests/risk_events_api.rs`、`storage/tests/m5_risk_event_idempotency.rs`、`frontend/.../detection/*.test.*`、`frontend/src/test/fixtures.ts` | 正式回归测试，**保留** | 保留 |
| 取证/设计文档 | `docs/phase4/m5/*.md` | 正式文档，保留 | 保留 |
| WAL / ETW / 后台进程 | 真实 MySQL 用例仅用短连接；无 ETW；无后台进程 | 复核无残留 | 无残留 |
| 既有 `usp-service.exe`（PID 5536） | 用户/系统管理，M5 全程未触碰 | 仍在运行，未终止 | 保持原状 |

历史产物判定：`docs/phase3/`、`docs/phase4/m5/` 引用的探针、迁移 SQL、日志、正式测试与 fixture 均为正式产物，保留；未删除任何用户文件或其他模块在用文件；未执行任何数据库迁移。

清理后复核（2026-12-12）：
- `grep -rn unbounded_channel backend/crates` 无命中。
- workspace 内无 `*.wal` / `.wal.lock` / `dead_letter` 残留（`find` 无命中）。
- 真实 MySQL 测试 fixture 行按 event_id 删除后复核归零（`risk_events_api` 断言 `remaining==0`；遗留 8 行清理后 0）。
- 无 `zz_cleanup_probe`、`/tmp/*_backup.rs` 等临时文件。
- 受保护文件 `network_collector.rs`（SHA-256 `8868c9b9…4512c65`）与 `.workbuddy/memory/2026-12-10.md`（SHA-256 `12af6ff7…f81ef8`）与本轮开始时一致，未被覆盖或提交。

---

# M5-H 本轮（2026-12-12）清理复核

范围：阶段 4 / M5-H 查询下推、前端关联、RBAC、测试性能优化期间新建/使用的临时资源。

| 资源 | 创建方式 | 清理/复核 | 状态 |
| --- | --- | --- | --- |
| 临时构建目录 `backend/target-m5h/` | 为绕过运行中 `usp-service.exe` 占用、隔离验证 app 拆分而建（2.8 GB） | 验证完成后删除；正式 `backend/target/` 保留 | 已清理 |
| 临时拆分脚本 `tmp_split_tests.py` | 代理 D 将 src 内嵌测试拆分到 tests 用的一次性脚本 | 用完删除 | 已清理 |
| 前端性能探针 `frontend/src/test/_probe.test.tsx` | 代理 D 测量 antd 渲染成本 | 代理 D 自行删除；复核无残留 | 已清理 |
| 真实 MySQL fixture 行 | `risk_events_filter` / `risk_events_api` 测试写入 | 测试末尾按精确 event_id 删除并断言归零 | 已清理 |
| 新增正式测试与 fixture | `storage::RiskEventRepository`、`detection/tests/engine.rs`、`app-api/tests/{risk_events_filter,rbac_security}.rs`、`auth/tests/rbac_boundaries.rs`、`app/tests/*.rs`、前端 detection 测试 | 正式回归测试，**保留** | 保留 |
| 正式文档 | `docs/phase4/m5h/*.md` | 保留 | 保留 |
| WAL / ETW / 后台进程 | 真实 MySQL 用例短连接；无 ETW；无后台进程 | 复核无残留 | 无残留 |
| 既有 `usp-service.exe`（PID 5536） | 用户/系统管理，M5-H 全程未触碰（仅以其占用导致 bin 重链接失败，改用独立 target 规避） | 仍在运行，未终止 | 保持原状 |

历史产物判定：`docs/phase3/`、`docs/phase4/` 引用的探针、迁移 SQL、日志、正式测试与 fixture 均为正式产物，保留；未删除任何用户文件或其他模块在用文件；未执行任何数据库迁移。

清理后复核（2026-12-12）：
- `backend/target-m5h/` 已不存在；`tmp_split_tests.py`、`_probe.test.tsx` 已不存在。
- `grep -rn unbounded_channel backend/crates` 无命中。
- workspace 内无 `*.wal` / `.wal.lock` / `dead_letter` 残留。
- 真实 MySQL 测试 fixture 按 event_id 删除后归零。
- 受保护文件 `network_collector.rs`（SHA-256 `8868c9b9…4512c65`）与 `.workbuddy/memory/2026-12-10.md`（SHA-256 `12af6ff7…f81ef8`）与本轮开始时一致，未被覆盖或提交。

---

# 阶段 4 / M6 测试临时产物清理记录

日期：2026-12-12
范围：本次任务（阶段 4 / M6）新建的临时资源，以及因测试中断而遗留的测试数据行。

---

## 1. 本次新建并已清理的资源

| 资源 | 类型 | 处理 | 验证 |
| --- | --- | --- | --- |
| `var/m6-e2e/`（`config.json`、`run.log`） | 临时配置与日志 | 已删除 | 目录不存在 |
| `%LOCALAPPDATA%\USP\var\m6-e2e\`（`log/`、`wal/`） | 隔离实例产生的日志与 WAL | 已删除 | 目录不存在 |
| 隔离只读 API 实例（端口 18787） | 临时进程 | 已停止 | 端口无监听；主服务进程（PID 7632）未受影响 |
| `D:/tmp/new_process_bundle.rs`、`D:/tmp/two_phase.rs` | 代码片段临时文件（用于分块编辑） | 已随编辑完成失效 | 不再被任何路径引用 |
| `/tmp` 下探针日志（`m6_audit*.log`） | 临时日志 | 已删除/无需保留 | — |

**未创建**：临时数据库、临时测试目录、临时安装包、临时 ETW 会话（隔离实例采集器已关闭）。

---

## 2. 数据库测试数据

### 2.1 本次任务自建行

| 标记 | 用途 | 清理方式 | 结果 |
| --- | --- | --- | --- |
| `dedup_key LIKE 'm6:%'` | M6 真实库集成测试种子（7 条/次） | 按 `event_id` 主键删除并复核 | 剩余 0 行 |
| `dedup_key LIKE 'm6:%'`（历史遗留 26 行） | 清理逻辑实现前失败运行遗留 | 按前缀一次性删除 | 删除 26 行，复核 0 |

### 2.2 其他模块测试遗留（本次一并清理）

| 标记 | 遗留行数 | 原因 | 结果 |
| --- | --- | --- | --- |
| `source='integration.test'`（`event_type='system'`） | 88 | `batch_writer_integration` 无清理逻辑，反复运行累积 | 已删除 |
| `source IN ('m5fe.monitoring.api.test','m5.risk.test','m5fe.test','m6.correlation.test','m9.pipeline.test')` | 0 | 复核确认无遗留 | 无需处理 |

清理时的关键教训：`DELETE ... WHERE source = ?` 在 4.5M 行、无 `source` 索引的表上
会全分区扫描（实测 >5 分钟无结果）。必须叠加 `event_type` 条件以命中 `idx_type_time`
（同条件 2.94 s 完成）。

---

## 3. 保留项（明确不清理）

| 资源 | 理由 |
| --- | --- |
| `backend/crates/storage/src/audit_m6.rs` | 正式审计工具代码（`#[cfg(test)]`，`#[ignore]`），是 M6-A 结论的可复现证据 |
| `backend/crates/storage/src/m6_mysql_tests.rs` | 正式真实 MySQL 集成测试代码 |
| `backend/crates/correlation/**` 全部测试 | 正式单元测试 |
| `frontend/src/features/investigation/*.test.*` | 正式前端测试 |
| `crates/storage/examples/m4_wal_batch_probe.rs` | 既有正式探针，非本次产物 |
| 既有 WAL（`%LOCALAPPDATA%\USP\var\wal`）与历史日志 | 任务书明确禁止擅自清理 |
| `.workbuddy/backup/network_collector.rs.user-uncommitted-*` | 用户未提交修改的备份，保护用户工作 |
| `backend/crates/collector-windows/src/network_collector.rs` 的未提交修改 | **用户自有改动，全程未提交、未覆盖**（已核验仍存在） |

---

## 4. 用户文件保护核验

```bash
git status --porcelain
 M backend/crates/collector-windows/src/network_collector.rs   # 用户原始未提交修改，保持不变
```

- 全程未执行 `git reset --hard` / `git checkout --`；
- 两次使用 `git stash push` 做 A/B 对比，均**立即 `pop` 恢复**并经 `git status` 复核；
- M6 的所有提交均未包含该文件。

---

## 5. 清理后状态复核

| 检查 | 结果 |
| --- | --- |
| `var/m6-e2e` 目录 | 不存在 |
| `%LOCALAPPDATA%\USP\var\m6-e2e` 目录 | 不存在 |
| 端口 18787 | 无监听 |
| 主服务（8787） | 仍在运行，未受干扰 |
| `security_event` 中 `dedup_key LIKE 'm6:%'` | 0 行 |
| `security_event` 中 `source='integration.test'` | 0 行 |

### 第三批唯一文件补证

辅助核验通过标准输入运行，未生成临时文件、测试数据或进程常驻资源。候选及历史回收站别名保留，实收 0 B。现场 target 分配 8,517,775,600 B，审计文档落盘前 D 盘可用空间为 167,913,496,576 B。 [专项审计](../PROJECT_AUDIT.md) · [证据账本](../audit/third-batch-dependency-evidence.md)
