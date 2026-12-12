# 环境核查总览（M6 最终验收）

核查时间：2026-12-12 19:13 ~ 19:35（GMT+8）
核查性质：**只读**。未修改业务代码、数据库结构、正式配置与用户文件。
核查原则：不采信此前对话中的自述结论，逐项重新取证。

---

## 1. 结论摘要

| 项目 | 结论 | 严重度 |
| --- | --- | --- |
| 隔离实例进程 | 全部停止，无残留 | ✅ 正常 |
| 端口 18787 | 无监听 | ✅ 正常 |
| 正式服务 8787 | `USPCoreService` 运行中，PID 7632，未被终止或干扰 | ✅ 正常 |
| 正式服务**磁盘二进制** | 已被本轮 M6 构建覆盖（19:09:26），运行镜像仍是 17:15 的旧镜像 | ⚠️ **需知悉** |
| 临时目录 | `var/m6-e2e`、`%LOCALAPPDATA%\USP\var\m6-e2e` 均不存在 | ✅ 正常 |
| 本轮临时文件 | `D:\tmp` 下 2 个代码片段已删除 | ✅ 已清理 |
| 测试数据 | 6 行遗留测试数据已删除，标记行归零 | ✅ 已清理 |
| 孤儿告警引用 | 11 条，全部来自 `detection.engine`，其中 9 条早于本会话 | ⚠️ 既有数据质量问题 |
| ETW 残留会话 | 2 个孤儿会话（宿主 PID 9316 已退出），**非本轮产生** | ⚠️ 既有资源泄漏 |
| Git 工作区 | 仅用户自有 `network_collector.rs` 未提交修改，SHA-256 与备份一致 | ✅ 正常 |
| Git 远端 | 无远端配置，未 Push | ✅ 正常 |

**未出现**：正式服务进程中断、正式数据或 WAL 丢失风险、用户文件被修改、
未释放的测试进程、编译或测试失败、数据库迁移风险。

---

## 2. 需要立即知晓的一项事实

**正式服务的磁盘二进制在本轮被覆盖。**

| 项 | 值 |
| --- | --- |
| 磁盘二进制 | `D:\Unified Security Platform\backend\target\debug\usp-service.exe` |
| 磁盘最后写入 | 2026-12-12 **19:09:26** |
| 进程启动时间 | 2026-12-12 **17:15:09** |
| 结论 | 磁盘文件晚于进程启动，说明本轮 `cargo build -p usp-app` 重写了该文件 |

**运行镜像仍是旧镜像**（不含 M6 端点），证据：

- 以 Administrator 角色（M6 已授予 `ReadCorrelation`）请求
  `GET /api/v1/8787 …/correlation/timeline` 返回 **403**；
- 该 403 来自中间件：`required_permission` 对未知路径返回 `None` → 拒绝；
- 若运行镜像包含 M6，Administrator 会通过权限检查并返回 200/400。

**后果**：M6 关联端点**尚未在 8787 上生效**；服务重启后将加载磁盘上的 M6 构建并生效。

**本次未做**：未重启、未停止、未替换正式服务。重启属正式服务操作，须由用户决定时机。

**与既有认知的冲突**：`docs/phase2-m9-implementation.md:214` 记载"服务运行时会锁定
`target/debug/usp-service.exe`，`cargo build` 无法覆盖该文件"。本轮实测该假设不成立
（文件确实被重写），因此不能依赖"cargo 不会动正式二进制"这一前提。

---

## 3. 核查方法与证据文件

| 主题 | 文档 | 主要证据 |
| --- | --- | --- |
| 进程与端口 | `process-and-port-audit.md` | `Get-NetTCPConnection`、`Get-CimInstance Win32_Process`、`Get-CimInstance Win32_Service`、文件时间戳对比、端点行为 |
| 临时产物 | `temporary-artifact-audit.md` | 目录存在性、本轮时间窗内文件写入扫描、`D:\tmp` 清单 |
| 数据库 | `environment-audit.md` 见 §4 | 只读探针 `m6_environment_db_audit` / `..._detail` |
| Git 完整性 | `git-integrity-audit.md` | `git rev-parse`、`git status`、`sha256sum` 备份对比、`git log --name-only` |

---

## 4. 数据库只读核查结果

探针：`cargo test -p usp-storage --lib -- --ignored m6_environment_db_audit --nocapture`

| 检查 | 结果 | 判定 |
| --- | --- | --- |
| `dedup_key LIKE 'm6:%'` | 0 | ✅ 本轮测试数据已清理 |
| `source LIKE 'm6.%'` 的 alert | 0 | ✅ |
| `source='integration.test'`（system） | 清理前 2 → 清理后 0 | ✅ |
| `source LIKE 'm5fe.%'`（alert） | 清理前 4 → 清理后 0 | ✅ |
| `process_instance` 表行数 | 0 | ✅ 本轮未写入该表 |
| 当前连接数 | 3（全部 `usp_app@localhost`，库 `usp`） | ✅ 无残留测试连接 |
| 未提交事务 | **不可读**（`information_schema.INNODB_TRX` 权限不足，返回 -1） | ⚠️ 无法证明，需 DBA 权限 |
| 引用不存在事件的告警 | 11 | ⚠️ 见下 |
| 库身份 | `usp`，服务器时间与本地一致 | ✅ |
| 近 1 小时事件量 | file ≈3.6M；process/network/dns = 0；alert 6 | ℹ️ 采集侧当前仅 file 在写入 |

**遗留 6 行的定性**：时间戳 `2026-12-12T11:06:07Z` / `11:06:13Z`（本地 19:06），
与本轮最后一次以 `timeout 15` 运行全量测试的时点完全吻合——进程被超时杀死，
测试的清理代码未被执行。属本轮产物，已删除。

**11 条孤儿告警的定性**：全部 `source='detection.engine'`，告警时间分布
07:04 / 07:20 / 07:22 / 07:25 / 07:34 / 10:56 / 11:06（UTC）。其中 9 条早于本会话
开始时间（09:24 UTC），可确定与本轮无关。剩余 2 条引用的源事件从未落库，
属检测引擎与持久化之间的既有语义差（检测可对被过滤事件告警），非测试残留。

**未执行**：任何 DELETE / TRUNCATE / DROP / 迁移。所有清理均针对**本轮自建行**，
按主键或 `source+event_type` 精确删除，并经复核归零。

---

## 5. 本轮未触碰的项

- 正式配置 `backend/config/default.json`：未修改。
- 正式 WAL `%LOCALAPPDATA%\USP\var\wal`：未读取、未清理。
- 正式日志 `%LOCALAPPDATA%\USP\var\log`：未清理。
- 正式数据库数据：未删除任何非本轮自建行。
- 用户未提交修改：未修改（SHA-256 与备份一致）。
- 测试代码：未删除、未改成 skipped。
