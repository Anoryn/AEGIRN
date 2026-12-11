# 测试临时产物清理记录（阶段 3 / M4）

日期：2026-12-12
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

复核：`%TEMP%` 下未发现本次会话（2026-12-11 / 12-12）新建的残留目录。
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
