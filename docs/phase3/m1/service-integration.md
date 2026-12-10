# 阶段 3 / M1-D：Windows 服务生命周期集成

日期：2026-12-10
范围：`crates/app/src/bootstrap.rs`、`crates/app/src/monitoring.rs`、`crates/config/*`、`crates/app/src/service.rs`（未改动）
目标：采集器由 Windows 常驻服务统一管理：启动初始化、权限与 ETW 会话检查、优雅停止、
状态可见、故障隔离、重启可恢复。

## 1. 启动顺序（`bootstrap`）

```
配置解析 → 数据目录预检 → 日志 → 令牌 → 数据库连接/迁移
        → RuntimeMonitor::start（WAL 重放 → 流水线 → 监控采样）
        → 设备标识（<data_root>/var/device.id，首启创建、之后复用）
        → 进程采集器：probe → ETW 会话 → 分发任务 → 健康状态 Running
        → HTTP API 启动
```

关键点：

1. 采集器**只**通过 `RuntimeMonitor::producer()` 取得 `EventProducer`，
   不存在第二条落库路径；
2. 流水线不可用（WAL 打开失败等）时采集器**不启动**，避免事件无处投递后静默丢弃；
3. 采集器在 HTTP 服务之前启动，保证服务对外可用时事件已经在采集；
4. `device_id` 由 `usp_config::load_or_create_device_id` 解析，进程内唯一来源，
   传给采集器与标准化器。

## 2. 权限与会话检查（`probe`）

| 检查项 | 实现 | 失败表现 |
| --- | --- | --- |
| 令牌是否提升 | `OpenProcessToken` + `GetTokenInformation(TokenElevation)` | 记录 `elevated=false`；实际失败由 `StartTraceW`/`EnableTraceEx2` 返回 `ERROR_ACCESS_DENIED` 决定 |
| 同名残留会话 | `ControlTraceW(QUERY)` | 发现即先 `ControlTraceW(STOP)` 再启动，避免孤儿会话 |
| 提供程序可用性 | `EnableTraceEx2` 成功即视为可用（TDH 解码在首次事件时验证） | 返回 `E_PERMISSION` / `E_WINDOWS` |
| 会话创建 | `StartTraceW` | `183` → 清理后重试一次；`5` → `E_PERMISSION` |

日志（INFO）：`ETW capture capability probed session=... elevated=true stale_session=false`。

## 3. 停止顺序（`Runtime::shutdown`）

```
停止健康刷新任务
→ 采集器 stop：CloseTrace → ControlTraceW(STOP) → join 消费线程 → 关闭桥接队列 → 等待分发排空
→ RuntimeMonitor::shutdown：流水线排空（内含 WAL ack / MySQL 提交）
→ 中止 HTTP → 关闭连接池
```

采集器先于流水线停止，保证退出事件仍有机会进入队列并被排空落 WAL；
停止后额外断言 ETW 会话已不存在（`ControlTraceW(QUERY)` 返回 `ERROR_WMI_INSTANCE_NOT_FOUND`）。

## 4. 失败策略

| 场景 | 行为 | 健康状态 |
| --- | --- | --- |
| `collector.enabled=false` | 不创建采集器 | `collector-windows: stopped` |
| 启动失败且 `required=false`（默认） | 记录 `WARN` + 错误码，服务继续运行（API/WAL/持久化不受影响） | `collector-windows: unhealthy` + 最后错误 |
| 启动失败且 `required=true` | 停止流水线并返回错误，服务启动失败 | —— |
| 流水线不可用 | 采集器不启动，记 `WARN` | `collector-windows: degraded`（`required=true` 时启动失败） |
| 运行期丢事件（桥接/背压/ETW 缓冲/解码失败） | 计数，不中断采集 | `collector-windows: degraded`（健康消息含计数） |
| 停止时排空超时 | `E_TIMEOUT`，记录错误 | `collector-windows: unhealthy` |

设计要求 8（不得因采集器故障无条件崩溃其它模块）与要求 4（启动失败返回明确错误）
通过"显式错误 + 降级健康 + 可选强失败"同时满足，默认不牺牲可用性。

## 5. 健康状态

- 模块名：`collector-windows`，注册到既有 `HealthAggregator`；
- 刷新周期：10 秒（`COLLECTOR_HEALTH_INTERVAL`），只读状态，不改变采集行为；
- 状态映射：`running`→`healthy`（无丢事件）/`degraded`（有丢事件）；`failed`→`unhealthy`；
  `starting`→`starting`；`stopped|stopping`→`stopped`；
- 消息内容（不含敏感数据）：
  `state=running session=USP-ProcessCollector elevated=true decoded=N submitted=N etw_lost=N bridge_dropped=N pipeline_dropped=N invalid=N decode_failed=N matched_exits=N unmatched_exits=N missed_exits=N evicted=N [last_error=...]`。

## 6. 重启与恢复

- 服务重启后重新创建 ETW 会话；若上次异常退出留下同名会话，启动前先清理；
- 设备标识从 `var/device.id` 复用，重启后事件仍归属同一 `device_id`；
- 采集器不依赖 WAL 恢复结果：WAL 重放在 `RuntimeMonitor::start` 内完成，采集器只负责新事件；
- 采集器故障不会影响阶段 1/2/2.5 的既有功能（API、查询、监控、WAL、持久化）。

## 7. 设备标识持久化（新增能力，最小增量）

| 项目 | 值 |
| --- | --- |
| 文件 | `<data_root>/var/device.id`（服务模式即 `C:\ProgramData\Unified Security Platform\var\device.id`） |
| 内容 | 单个 UUID v4 + 换行 |
| 创建 | 首次启动 `create_new` 创建并 `sync`；并发启动时只有一个成功，另一个读取既有值 |
| 复用 | 之后每次启动读取，保证 `device_id` 稳定 |
| 非法内容 | 返回 `E_CONFIG` 并提示删除文件以重新生成（**不静默更换**，避免历史事件与新事件分属两台设备） |
| 边界 | 未迁移任何既有数据、未改变 Token 存储方案、未触碰阶段 2.5 遗留项 |

## 8. 配置项（`AppConfig.collector`）

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `enabled` | `true` | 关闭后服务其余功能照常 |
| `required` | `false` | 启动失败是否阻断服务 |
| `session_name` | `USP-ProcessCollector` | ETW 实时会话名 |
| `bridge_capacity` | `8192` | 回调→分发有界队列 |
| `max_tracked_instances` | `100000` | 实例追踪表上限 |
| `resolve_image_path` | `true` | 是否解析绝对路径 |
| `resolve_identity` | `true` | 是否用进程令牌补全用户主体 |
| `shutdown_timeout_ms` | `5000` | 分发排空等待上限 |

校验：`session_name` 非空且 ≤200 字节；`bridge_capacity ∈ [64, 8388608]`；
`max_tracked_instances ∈ [1000, 10000000]`；`shutdown_timeout_ms ∈ [100, 120000]`。
`backend/config/default.json` 已登记该段（缺省不写也能启动，serde 默认值生效）。

## 9. 未修改的部分

- `crates/app/src/service.rs`（SCM 控制处理）未改动：`Stop/Shutdown` 仍通过 `app.shutdown()`；
- 未修改服务账户、启动类型、ACL、系统审核策略；
- 未新增任何系统级权限配置。

## 10. 修改文件

| 文件 | 变更 |
| --- | --- |
| `crates/app/src/bootstrap.rs` | 设备标识、采集器启动/停止、健康注册与刷新任务、`Runtime` 字段 |
| `crates/app/src/monitoring.rs` | 新增 `RuntimeMonitor::producer()` |
| `crates/app/Cargo.toml` | 依赖 `usp-collector-core`、`usp-collector-windows`、`usp-event-model` |
| `crates/config/Cargo.toml`、`src/model.rs`、`src/lib.rs` | 接入 `ProcessCollectorConfig`、导出设备标识接口 |
| `crates/config/src/device.rs` | 新增设备标识持久化（4 项单测） |
| `backend/config/default.json` | 登记 `collector` 段 |

## 11. 测试

```
cargo test -p usp-config -p usp-app
```

- `usp-config`：21 通过 / 0 失败（含设备标识 4 项、采集器配置校验 2 项）；
- `usp-app`：包含既有的 bootstrap 与监控用例，见 M1-F 汇总。

服务级实测（真实 SCM 启动、ETW 会话建立、服务停止后会话消失、重启恢复采集）
在 M1-F 执行并记录于 `test-report.md`。
