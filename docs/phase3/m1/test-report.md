# 阶段 3 / M1-F：测试报告与验收证据

日期：2026-12-10
环境：Windows 本机，`rustc 1.99.0`，MySQL 8.4（`127.0.0.1:3306/usp`），服务账户 `LocalSystem`，
测试会话已提升为管理员。
原则：**未实际执行的测试标记为"未执行"，不推测通过。**

## 1. 编译

| 命令 | 结果 |
| --- | --- |
| `cargo check --workspace --all-targets` | 通过（0 warning 0 error） |
| `cargo build -p usp-app` | 通过，产出 `backend\target\debug\usp-service.exe`（SHA256 `821BA5CB…B8163`） |
| `npm run build`（frontend） | 通过（`tsc --noEmit` + vite，6.71s） |

## 2. 自动化测试（真实 MySQL）

```
USP_M9_DATABASE_URL="$USP_DATABASE_URL" cargo test --workspace
```

| 测试目标 | 通过 | 失败 |
| --- | --- | --- |
| `usp-app`（含真实 ETW 端到端用例） | 5 | 0 |
| `usp-app-api`（lib + `m9_pipeline_query` 集成） | 24 | 0 |
| `usp-app-common` | 7 | 0 |
| `usp-app-core` | 2 | 0 |
| `usp-auth` | 10 | 0 |
| `usp-collector-core` | 32 | 0 |
| `usp-collector-windows` | 16 | 0 |
| `usp-config` | 21 | 0 |
| `usp-diagnostics` | 3 | 0 |
| `usp-event-model` | 7 | 0 |
| `usp-event-pipeline` | 46 | 0 |
| `usp-storage`（lib + `batch_writer_integration`） | 60 | 0 |
| **合计** | **233** | **0** |

阶段 2.5 基线为 175 通过；本模块新增 58 项。前端 `npm test`：**29 通过 / 2 跳过**（5 个文件中 1 个为联调跳过），
与阶段 2.5 一致，无回归。

## 3. 单元测试覆盖（对 §九 清单）

| 要求 | 覆盖用例（crate::模块） |
| --- | --- |
| 进程事件标准化 | `collector-core::normalize::tests::start_event_maps_to_process_payload`、`mismatched_kind_is_rejected` |
| InstanceId 生成 | `collector-core::instance::tests::instance_id_is_deterministic_and_pid_independent` |
| PID 复用 | `instance::tests::pid_reuse_produces_two_instances_and_keeps_exit_correlated`、`exit_with_stale_create_time_is_not_attached_to_new_instance` |
| 创建与退出关联 | `instance::tests::exit_matches_the_start_instance`、`exit_without_start_is_reported_as_unmatched`、`collector-windows::collector::tests::dispatcher_maps_start_then_exit_to_one_instance` |
| 时间戳转换 | `collector-windows::time::tests::{converts_known_filetime, rejects_pre_epoch_and_absurd_values, plausibility_window_is_asymmetric}`、`collector-core::event::tests::truncation_aligns_to_microseconds` |
| 缺失字段处理 | `event::tests::missing_markers_are_deduplicated`、`normalize::tests::{missing_markers_are_cleared_when_tracker_cache_fills_the_field, unknown_path_is_empty_string_with_explicit_marker}` |
| 重复事件 | `normalize::tests::event_id_is_stable_for_repeated_delivery`、`instance::tests::duplicated_start_is_counted_and_keeps_one_instance` |
| 乱序/异常事件 | `instance::tests::tracker_is_bounded_and_evicts_oldest`（容量）、`missed_exit_is_counted_when_pid_restarts`、`event::tests::rejects_unusable_pid` |
| 无效事件处理 | `event::tests::rejects_unusable_pid`、`normalize::tests::mismatched_kind_is_rejected`、`session::tests::probe_runs_without_creating_a_session` |
| 有界队列/背压 | `collector-windows::collector::tests::{bridge_capacity_bounds_memory_under_flood, dispatcher_counts_backpressure_outcomes}`、`collector-core::bridge::tests::*`、`pipeline_sink::tests::{events_reach_the_existing_pipeline, closed_pipeline_is_reported_as_closed}` |
| 标识与关联 | `instance::tests::{correlation_is_shared_across_the_process_chain, independent_processes_get_distinct_correlations, parent_instance_is_resolved_only_when_parent_is_tracked}` |
| 路径/身份解析 | `collector-windows::paths::tests::*`、`identity::tests::{builtin_system_sid_maps_to_account, process_user_resolution_is_read_only_and_bounded}` |
| TDH 解码布局 | `session::tests::trace_properties_layout_is_consistent` |

## 4. Windows 集成测试（12 项，逐项结论）

自动化用例：`usp-app` → `monitoring::tests::real_process_events_reach_wal_mysql_and_recover_after_restart`
（真实 ETW 会话名 `USP-Integration-<pid>`，避免与运行中服务的会话冲突；子进程为 `ping.exe`）。
服务级手工验证使用 SCM 启停 + `/api/v1/events` 查询。

| # | 验收项 | 结果 | 证据 |
| --- | --- | --- | --- |
| 1 | 启动一个测试进程 | 通过 | `ping -n 2 127.0.0.1`（自动化）、`ping -n 3`（服务级 PID 26980） |
| 2 | 验证捕获创建事件 | 通过 | MySQL 查到 `action=start`，`event_time` 等于进程创建时间 |
| 3 | 结束测试进程 | 通过 | 子进程 `wait()` 返回成功，退出码 0 |
| 4 | 验证捕获退出事件 | 通过 | 查到 `action=exit`，`exit_status=0` |
| 5 | 创建与退出关联同一 InstanceId | 通过 | 两条事件 `process_instance_id` 相同：`656e671b-b55b-5d17-9e39-581181ac3e74` |
| 6 | 真实进程路径与 PID | 通过 | `summary=C:\Windows\System32\PING.EXE`，`pid=26980`，`image_path` 为绝对路径 |
| 7 | 事件进入 Pipeline | 通过 | `submitted=82/82`（突发后），`queue received=375 enqueued=375 consumed=375 dropped=0` |
| 8 | WAL 持久化 | 通过 | `var\wal\wal-…05.seg`（56,555 字节）；监控 `wal.appended_events` 随采集增长 |
| 9 | MySQL 查询结果 | 通过 | API 查询返回真实事件（列表 + 详情），`processing_status=persisted` |
| 10 | 重启服务后恢复采集 | 通过 | SCM 重启后新进程 PID 32612 仍被捕获 2 条事件；自动化用例内重启后同样通过 |
| 11 | 停止后无遗留 ETW Session | 通过 | `logman query -ets` 停止后无 `USP-ProcessCollector`；自动化断言 `session_exists_named()=false` |
| 12 | 高事件量下有界队列与背压 | 通过 | 单元洪峰：2,000 事件、容量 64，丢弃计数明确、无无限缓存；实机 30 进程突发 82 事件、`etw_lost=0 bridge_dropped=0 pipeline_dropped=0 missed_exits=0` |

### 未执行项（如实标注）

| 项 | 状态 | 说明 |
| --- | --- | --- |
| 非管理员令牌下的权限拒绝路径 | **未执行** | 当前只有一个提升会话；`ERROR_ACCESS_DENIED → E_PERMISSION` 的映射只经代码审查与错误分支覆盖，未实测 |
| 真实 ETW 缓冲区溢出（`EventsLost > 0`） | **未执行** | 需要系统级事件量压测；丢失计数机制由 `BufferCallback` 与 `fetch_max` 单测覆盖 |
| 跨日 WAL 段轮转 | **未执行** | 阶段 2.5 遗留项，不属本模块范围 |
| 非 ASCII（中文）进程路径的 ANSI 解码 | **未执行** | 实测子进程均为 ASCII 路径；`MultiByteToWideChar(CP_ACP)` 分支未在中文路径上验证 |
| 桌面端 GUI 点击联调 | **未执行** | 本次聚焦采集链路；前端单测与构建通过 |

## 5. 性能观察（实测，非估算）

| 指标 | 实测值 | 说明 |
| --- | --- | --- |
| 采集 → 标准化延迟 | 1.28–1.35 s（`ingest_time - event_time`） | 主因是 ETW 实时会话 `FlushTimer=1s`，属该机制固有下限 |
| 流水线入队延迟 | p50 0 µs / p99 3 µs，max 6 µs（375 事件） | 有界队列无阻塞 |
| 30 进程突发 | 82 事件全部入队、0 丢弃、0 ETW 丢失 | 突发后 `queue_len=0`，消费者 4/4 |
| API 查询（100 行，7 天窗口内） | 72.2 ms | 含 JSON 摘要投影 |
| API 查询（`pid` 过滤，2 行） | 3.6 ms | 时间窗口内 JSON 提取，未新增索引 |
| 服务资源 | 工作集 23.8 MB，CPU 0.9 s（约 3 分钟运行），33 线程 | 采集器额外开销可忽略 |
| WAL 段 | 56,555 字节（单段，375 事件） | 未触发轮转（与阶段 2.5 结论一致） |

## 6. 回归确认

| 项 | 结果 |
| --- | --- |
| 既有 17 个 crate 编译 | 通过 |
| 阶段 2 API（`/health`、`/metrics`、`/pipeline/status`、`/system/status`、`/events`、`/events/{id}`） | 均 200；无令牌 401 |
| 阶段 2 健康/监控语义 | `health=healthy`，`pipeline.status=healthy`，`database_ok=true` |
| 阶段 2.5 WAL/日志/目录 | 未修改目录解析与 ACL；WAL 继续写入原目录 |
| 前端 | 单测 29 通过 / 2 跳过；构建通过 |
| 数据库 schema | 未新增迁移；沿用 0001/0002 |

## 7. 复现命令

```powershell
# 全量测试（真实 MySQL）
$env:USP_M9_DATABASE_URL = $env:USP_DATABASE_URL
cargo test --workspace

# 真实采集探针（管理员）
cargo run -p usp-collector-windows --example etw_probe

# 服务级验证
Start-Service USPCoreService
logman query -ets | Select-String USP
Invoke-RestMethod -Uri "http://127.0.0.1:8787/api/v1/health" -Headers @{Authorization="Bearer $env:USP_API_TOKEN"}
```
