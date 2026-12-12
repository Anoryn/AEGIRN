# 测试产物清理记录（本轮）

日期：2026-12-12　｜　范围：安全核查与修复轮次

---

## 1. 测试前资源清单登记

本轮启动器首次把"资源清单"固化为可审计文件：
`var/test-instances/<instance_id>.record.json` 记录 PID、可执行路径、配置路径、端口、
工作目录、启动时间、停止方式、原始退出码、测试结果。上一轮无此机制，只能事后凭日志推断。

---

## 2. 本轮创建并已清理的资源

| 资源 | 类型 | 所属实例/来源 | 清理方式 | 复核结果 |
| --- | --- | --- | --- | --- |
| `var/m6-e2e/config.json`、`run.log` | 临时配置与日志 | 上轮残留（本轮核对时已删） | `Remove-Item` | 路径不存在 ✅ |
| `%LOCALAPPDATA%\USP\var\m6-e2e\`（log/wal） | 隔离实例运行时数据 | 上轮残留 | `Remove-Item` | 路径不存在 ✅ |
| `var/test-instances/i20261212-192158-8299/` | 启动器工作目录 | 启动器失败实例 | `stop/clean` 动作 | 已删除 ✅ |
| `var/test-instances/i20261212-192222-5472/` | 启动器工作目录 | 首次完整闭环 | `stop`（含端口等待+删目录） | 已删除 ✅ |
| `var/test-instances/i20261212-192322-5686/` | 启动器工作目录 | 端点复验 | `stop` | 已删除 ✅ |
| `var/test-instances/i20261212-192421-5645/` | 启动器工作目录 | 结果记录闭环 | `stop` | 已删除 ✅ |
| `var/test-instances/i20261212-192457-8463/` | 启动器工作目录 | 机器解析钩子验证 | `stop` | 已删除 ✅ |
| `var/test-instances/i20261212-192537-8501/` | 启动器工作目录 | 最终闭环 | `stop` | 已删除 ✅ |
| `var/test-instances/*.record.json` ×6 | 生命周期记录 | 各实例 | `clean`（verify 通过后才删） | 目录归零 ✅ |
| `var/test-instances/last-instance.txt` | 自动化钩子 | 本轮 | `Remove-Item` | 已删除 ✅ |
| 隔离实例进程 ×6 | 临时进程 | 本轮 | `stop`（优雅关闭→超时强杀） | 仅剩 PID 7632 ✅ |
| `D:\tmp\new_process_bundle.rs`、`D:\tmp\two_phase.rs` | 代码片段临时文件 | 上轮分块编辑 | `rm -f` | 不存在 ✅ |
| `m6_audit*.log`（/tmp） | 探针日志 | 上轮 | 系统清理/无需保留 | — |

**未创建**：临时数据库、临时测试目录、临时安装包、临时 ETW 会话、临时 WAL/Segment。

---

## 3. 数据库测试数据

| 标记 | 本轮变化 | 处理 | 复核 |
| --- | --- | --- | --- |
| `source='integration.test'` | 集成测试 2 次运行写入 4 行后由**新自清理逻辑**删除 | 测试内按 `event_id` 精确删除 | 剩余 0 ✅ |
| 遗留 6 行（上轮被超时中断的运行） | 本轮审计发现 | `m6_cleanup_leaked_test_rows` 按 `event_type+source` 限定删除 | 剩余 0 ✅ |
| `dedup_key LIKE 'm6:%'` | 0 | 无需处理 | 0 ✅ |

**清理时的关键教训（已固化到代码注释）**：`DELETE ... WHERE source = ?` 在 4.5M 行、
无 `source` 索引的表上会全分区扫描（实测 >5 分钟不返回）；必须叠加 `event_type`
以命中 `idx_type_time`（同条件 2.94 s 完成）。

---

## 4. 正式资源保护（明确不清理）

| 资源 | 理由 |
| --- | --- |
| 正式服务进程 PID 7632 / 端口 8787 | 用户正在运行的服务，全程未触碰 |
| 正式服务的 ETW 会话（`USP-DnsInt-*` 等） | 运行中服务的会话，非本轮产物 |
| `%LOCALAPPDATA%\USP\var\wal` 既有 WAL | 任务书禁止擅自清理 |
| `backend/crates/storage/src/audit_m6.rs` 等正式测试/审计代码 | 正式交付物 |
| `scripts/` 本轮新增脚本 | 正式交付物（固化为可复用工具） |
| `.workbuddy/backup/`、`.workbuddy/memory/` | 用户工作产物，明确保留 |
| `network_collector.rs` 用户未提交修改 | 用户文件，SHA-256 证明未动 |

---

## 5. 清理后最终状态（实时复核）

| 检查 | 结果 |
| --- | --- |
| 端口 18787 | 无监听 ✅ |
| 端口 8787 | LISTENING，PID 7632 ✅ |
| `usp-service.exe` 进程数 | 1（仅正式服务） ✅ |
| `var/m6-e2e`、`var/test-instances` | 不存在 ✅ |
| `%LOCALAPPDATA%\USP\var\m6-e2e` | 不存在 ✅ |
| `D:\tmp` 代码片段 | 不存在 ✅ |
| 项目 `var/` 目录 | 空 ✅ |
| DB 测试标记行 | 全 0 ✅ |
