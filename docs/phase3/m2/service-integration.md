# 阶段 3 / M2：Windows 文件系统事件采集的服务集成

日期：2026-12-11
范围：`crates/app/src/bootstrap.rs`、`crates/app/src/monitoring.rs`、`crates/collector-windows/src/{file_collector,etw,session,constants,file_decode,lib}.rs`、
`crates/collector-core/src/{config,file_metrics,file_pipeline_sink}.rs`、`crates/config/src/model.rs`、`backend/config/default.json`、
`crates/app-api/src/{events,event_detail}.rs`
目标：文件采集器由 Windows 常驻服务与进程采集器统一管理——同一流水线、同一实例追踪表、
独立 ETW 会话与队列，具备启动前置校验、单事件异常隔离、健康可见、优雅停止与重启可恢复能力。

## 1. 模块边界与依赖

| 层 | 组件 | 职责 | 边界 |
| --- | --- | --- | --- |
| 编排 | `Runtime` / `bootstrap` | 持有 `file_collector: Option<Arc<Mutex<WindowsFileCollector>>>` 与 `file_collector_health: Option<JoinHandle<()>>`（`bootstrap.rs:41-42`），负责启停与健康注册 | 采集器生命周期与服务一致 |
| 采集器 | `WindowsFileCollector`（`file_collector.rs:33`） | Module 实现，`name="collector-file"`（`file_collector.rs:299-301`）；会话、桥接队列、路径关联分发、进程归因、下游投递 | 平台相关，Windows 专有（`lib.rs:24-26,44-46`） |
| 会话 | `EtwSession` / `ProviderSpec`（`etw.rs:72-84,47-64`） | 通用实时 ETW 会话，进程/文件采集器共用；文件侧启用 `Microsoft-Windows-Kernel-File` | 句柄只在采集器任务内独占，`Send + Sync` 满足 `Module` 约束（`etw.rs:86-91`） |
| 接入 | `FilePipelineEventSink` + `FileEventNormalizer`（`file_pipeline_sink.rs:16-39`） | 将已解析事件标准化后经 `EventProducer` 投递 | 不直接写 MySQL / WAL / 仓储 |
| 配置 | `FileCollectorConfig`（`config.rs:82`）→ `AppConfig.file_collector`（`model.rs:19`） | 参数与校验，缺省即生效 (`default.json:43-53`) | `deny_unknown_fields`，未知字段报错 |

两个采集器的事件结构一致、队列相互独立：文件侧默认订阅结构化操作关键字
`FILE_KEYWORDS_DEFAULT`（`constants.rs:34-39`），高频读写 `FILE_KEYWORDS_IO`（事件 15/16）
默认关闭（`constants.rs:41-42`）。文件采集器只通过 `RuntimeMonitor::producer()` 取得出站通道，
不存在第二条落库路径（`monitoring.rs:203-213`）。

## 2. 启动顺序与实例追踪表共享

```
配置 → 数据目录预检 → 日志 → 令牌 → 数据库/迁移 → RuntimeMonitor::start
     → device_id（<data_root>/var/device.id）→ 进程采集器 → 文件采集器 → HTTP API
```

文件采集器在进程采集器之后、HTTP API 之前启动（`bootstrap.rs:141-283`）。关键增量在实例追踪表共享：

1. 仅当进程采集器已启动（`collector = Some`），才取其 `guard.tracker()`（`bootstrap.rs:213-219`）；
2. 追踪表为 `None` 时记录 `WARN`，文件事件仍采集但"无进程归因"（`bootstrap.rs:220-224`）；
3. 共享句柄传入 `WindowsFileCollector::new(config, sink, tracker)`（`bootstrap.rs:225-226`），
   文件事件据此解析到与进程事件**相同**的 `InstanceId`（`file_collector.rs:429-455`）；
4. 若 `resolve_process_instance=false`，分发循环收到 `None`（`file_collector.rs:168-172`），
   归因显式记为 `unmatched`；
5. `device_id` 同时传给采集器与标准化器（`bootstrap.rs:209-212,228`），保证设备归属一致。

启动幂等：`start_with_device` 在 `Running|Degraded` 时直接返回 `Ok(())`；每次启动都重建
`FilePathCache`，其旧关联可能来自上一次会话，不跨会话复用（`file_collector.rs:108-119`）。
成功后写入 `health.update(instance.health())`、派生独立健康刷新任务，并记
`file collector started by the service lifecycle`（`bootstrap.rs:228-238`）。

## 3. 停止顺序与会话清理

```
Runtime::shutdown
→ abort 两个健康刷新任务（进程先、文件后）
→ 文件采集器 stop：ETW 会话 → 桥接 → 分发排空
→ 进程采集器 stop（同上）
→ RuntimeMonitor::shutdown（流水线排空，内含 WAL ack / MySQL 提交）
→ abort HTTP → 关闭连接池
```

文件采集器**先于**进程采集器停止，因为它的进程归因依赖后者的实例表（`bootstrap.rs:318-338`）。
单采集器停止顺序（`file_collector.rs:194-255`）：

1. `EtwSession::stop`：`CloseTrace` 唤醒 `ProcessTrace` → `ControlTraceW(STOP)` → join 消费线程 →
   释放回调上下文（`etw.rs:221-266`）；置于 `spawn_blocking` 以免占用异步执行器；
2. `drop(self.bridge.take())` 关闭桥接生产端；
3. 以 `shutdown_timeout_ms` 限时等待分发任务排空，超时返回 `E_TIMEOUT`；
4. 任一失败使状态置 `Failed` 并记录 `last_error`，但不影响其它模块。

会话清理双保险：`EtwSession::start` 检测同名残留即先 `ControlTraceW(STOP)`，并在
`StartTraceW` 返回 `ERROR_ALREADY_EXISTS` 时清理后重试一次（`etw.rs:107-123`）；
`Drop` 兜底调用 `stop()`，任何路径都不遗留会话（`etw.rs:269-275`）。
停止后 `session_exists_named` 应返回 `false`；`ControlTraceW(STOP)` 的
`ERROR_WMI_INSTANCE_NOT_FOUND`(4201) 视为成功（`etw.rs:254-264`）。

## 4. 初始化前置校验（Provider / 权限 / 会话名）

| 检查项 | 实现 | 失败表现 |
| --- | --- | --- |
| 配置会话名 | `FileCollectorConfig::validate`：非空、≤200 字节，且**不得等于进程采集器默认会话名** `DEFAULT_SESSION_NAME`（`USP-ProcessCollector`），避免同名抢占（`config.rs:129-145`） | `E_CONFIG`，由 `AppConfig::validate` 统一返回（`model.rs:39-49`） |
| Provider 列表非空 | `EtwSession::start` 在触碰 ETW 前拒绝空 providers（`etw.rs:100-104`） | `E_INTERNAL`，不创建会话 |
| 令牌是否提升 | `probe()` 读 `identity::is_elevated()`，不创建会话、无副作用（`session.rs:91-106`） | `elevated=false` 仅告警；真正拒绝由下列 Win32 调用决定（`file_collector.rs:130-135`） |
| 同名残留会话 | `session_exists_named` 以 `ControlTraceW(QUERY)` 查询（`etw.rs:331-348`）；探测本身不创建会话（`etw.rs:463-467`） | 发现残留即先停再启（`etw.rs:107-114`） |
| 会话创建 | `StartTraceW`；`ERROR_ACCESS_DENIED` → `E_PERMISSION`（要求管理员 / `LocalSystem`），其它 → `E_WINDOWS`（`etw.rs:363-371`） | 采集器 `Failed`，按 `required` 决定降级或阻断 |
| Provider 使能 | `EnableTraceEx2(KERNEL_FILE_PROVIDER, "Microsoft-Windows-Kernel-File", keywords)`；拒绝即映射 `E_PERMISSION` 并回滚会话（`etw.rs:128-152,373-383`） | 回滚后返回错误 |
| 消费者启动 | `OpenTraceW` + `ProcessTrace` 线程 `usp-etw-<name>`；失败则 `CloseTrace` + 停会话（`etw.rs:154-187`） | 不遗留会话 |

文件侧 keywords 在启动时按配置组合：默认掩码若 `include_read_write=true` 再按位或
`FILE_KEYWORDS_IO`（`file_collector.rs:144-152`）。INFO 日志记录 `elevated`、
`stale_session`、`include_read_write`、`process_tracking`（`file_collector.rs:121-129`）。

## 5. 单事件异常隔离

异常被限制在"单条事件"粒度，不越界、不退出采集器：

- **回调边界**：`on_event` 以 `catch_unwind(AssertUnwindSafe(…))` 包裹 `decode_record`，
  panic 只丢弃该事件并计入 `decode_failures`，绝不越过 FFI 边界（`file_decode.rs:101-111`、
  `etw.rs:387-401`）；会话层另有兜底，避免文件解析异常拖垮共享会话机制；
- **解码失败**：时间戳转换、TDH schema 解析、字段抽取失败只 `inc(decode_failures)` 后返回
  （`file_decode.rs:143-151`）；ETW 报告的缓冲丢弃由 `on_events_lost` 累计（`file_decode.rs:113-115`）；
- **有意过滤**：默认关闭读写时在解码入口跳过 Read/Write，计入 `read_write_skipped`
  （**不计为丢失**）；因这两类事件与 `Cleanup`/`Close` 同受 `FILEIO`(0x20) 门控，
  无法仅靠关键字掩码排除（`config.rs:89-99`、`file_decode.rs:94-99,135-141`）；
- **分发校验**：`raw.validate()` 失败只记 debug 与 `invalid` 计数并跳过（`file_collector.rs:340-344`）；
  路径或归因不可解时分别计 `path_unresolved` / `process_unmatched`，事件照常投递；
- **下游背压**：`SubmitOutcome` 的 `Dropped`、`ProtectionFailed`、`Closed`、`Err`
  分别计入 `pipeline_dropped`、`pipeline_protection_failed`、`pipeline_closed`、`sink_errors`
  （`file_collector.rs:354-373`）；
- **锁中毒**：`lock()` 以 `unwrap_or_else(|p| p.into_inner())` 容忍 poisoning，
  采集器不会因一次 panic 永久失去关联能力（`file_collector.rs:457-460`）。

## 6. 健康状态与诊断消息

- 模块名 `collector-file`，注册到既有 `HealthAggregator`；`spawn_file_collector_health`
  以 `COLLECTOR_HEALTH_INTERVAL = 10s` 只读刷新（`bootstrap.rs:24-25,351-372`），
  `MissedTickBehavior::Skip`，任务异常即退出并告警，不改变采集行为；
- `status()` 暴露：`state`、`session_name`、`session_started_at`、`session_active`、
  `provider_enabled`、`include_read_write`、`process_tracking`、`last_error`、`metrics`
  （`file_collector.rs:90-105`；结构定义 `lib.rs:113-127`）；
- 状态映射（`file_collector.rs:257-271`）：`running`→`healthy`（无丢失）/`degraded`
  （`has_loss()` 为真）；`failed`→`unhealthy`；`starting`→`starting`；
  `stopping|stopped`→`stopped`；`degraded`→`degraded`；
- `has_loss()` 覆盖 `etw_events_lost / bridge_dropped / pipeline_dropped /
  pipeline_protection_failed / decode_failures / invalid / sink_errors`（`file_metrics.rs:93-101`）；
  `path_unresolved`、`process_unmatched`、`read_write_skipped` 是可观测属性，不计为丢失；
- 健康消息（`health_message()`，`file_collector.rs:273-294`）：
  `state=… session=… elevated=… read_write=… process_tracking=… decoded=N submitted=N
  etw_lost=N bridge_dropped=N pipeline_dropped=N invalid=N decode_failed=N
  path_unresolved=N process_unmatched=N read_write_skipped=N path_cache_hits=N misses=N
  evictions=N objects=N [last_error=…]`（`summary()` 见 `file_metrics.rs:104-117`），
  不含路径等敏感数据，`last_error` 截断至 300 字符（`file_collector.rs:462-465`）。

## 7. 配置项与默认值（`AppConfig.file_collector`）

| 字段 | 默认 | 校验范围 | 说明 |
| --- | --- | --- | --- |
| `enabled` | `true` | —— | 关闭时服务其余功能照常 |
| `required` | `false` | —— | 启动失败是否阻断服务 |
| `session_name` | `USP-FileCollector` | 非空、≤200 字节，且不得等于 `USP-ProcessCollector` | ETW 实时会话名（`config.rs:77,141-145`） |
| `include_read_write` | `false` | —— | 高频 Read/Write 默认关闭，避免压垮持久化 |
| `bridge_capacity` | `16384` | `64..=8388608` | 回调→分发有界队列 |
| `path_cache_capacity` | `16384` | `64..=1048576` | 文件对象→路径关联缓存上限 |
| `path_cache_ttl_sec` | `120` | `1..=3600` | 关联缓存存活时间，超时淘汰 |
| `resolve_process_instance` | `true` | —— | 是否复用 M1 实例追踪表做归因 |
| `shutdown_timeout_ms` | `5000` | `100..=120000` | 分发排空等待上限 |

默认值见 `config.rs:112-126`，`backend/config/default.json:43-53` 已登记该段；
`serde(default)` 使既有部署不写该段也能以默认配置启动（`model.rs:18-19`）。
`AppConfig::validate` 将本段纳入统一校验，失败返回 `E_CONFIG`（`model.rs:46-48`）。

失败策略与 M1 对齐（`bootstrap.rs:239-274`）：

| 场景 | 行为 | 健康状态 |
| --- | --- | --- |
| `file_collector.enabled=false` | 不创建采集器 | `collector-file: stopped`（"disabled by configuration"） |
| 启动失败且 `required=false`（默认） | `WARN` + 错误码，服务继续运行 | `collector-file: unhealthy` + `start failed: <code>: <err>` |
| 启动失败且 `required=true` | `monitor.shutdown()` 后返回错误，服务启动失败 | —— |
| 流水线不可用（WAL 失败） | 采集器不启动，记 `WARN` | `collector-file: degraded`（`required=true` 时启动失败） |

## 8. API 查询集成

列表端点 `GET /api/v1/events`（`events.rs:263-294`）新增三个文件过滤参数，均落在既有
`FileEventFilter` 上（`events.rs:117-135`）：

| 参数 | 语义 | 约束 |
| --- | --- | --- |
| `operation` | 匹配 `payload.operation` | 必须是 `create/open/read/write/close/rename/delete/move/access/modify/attribute_change` 之一（`events.rs:129-135`） |
| `path` | 精确匹配标准化路径，不区分大小写 | 非空、不含 NUL（`events.rs:35-36,638-642`） |
| `path_prefix` | 前缀匹配；LIKE 通配符转义，不误匹配（`events.rs:616-624`） | 同上 |

三者任一给出时**必须显式** `event_type=file`，不做隐式改写；否则 `E_INVALID_INPUT`
（`events.rs:122-127`）。分页、时间窗（≤7 天、微秒对齐）、游标与并发闸、2 秒查询超时沿用既有实现
（`events.rs:84-178,234-261`）。

详情端点 `GET /api/v1/events/:id?event_time=…`（`event_detail.rs:32-64`）对文件载荷做白名单
脱敏：文本字段 `path / raw_path / old_path / object_id`（路径上限 1024 字符、
`object_id` 上限 24），枚举 `operation`、`path_source ∈ {event,file_object,file_key}`、
`process_attribution ∈ {live_instance,recent_exit,unmatched,mismatch}`，数值 `size /
signature_status`，以及经 token 校验（小写字母+下划线、≤16 项）的 `completeness`
（`event_detail.rs:66-210`）。`processing_status=persisted`，`payload_status` 为
`unavailable / withheld / redacted`。

流水线侧为文件事件关闭窗口去重（`monitoring.rs:22-37`）：同一文件一秒内的多次写会产生
**完全相同**的载荷，窗口去重会合并独立事实；幂等由确定性 `event_id` 与数据库
`INSERT IGNORE` 保证。WAL 与批量持久化链路（WAL → `WalSink` → `BatchSink` → 流水线）
不因文件采集器改变（`monitoring.rs:98-129`）。

## 9. 重启恢复

- 服务重启后重建 ETW 会话；上次异常退出留下的同名会话由启动前探查清理（`etw.rs:107-114`）；
- `device_id` 从 `var/device.id` 复用，事件仍归属同一设备；
- 每次启动重建 `FilePathCache`，不跨会话复用关联（`file_collector.rs:115-119`）；
- 采集器不依赖 WAL 恢复结果：重放在 `RuntimeMonitor::start` 内完成，采集器只负责新事件
  （`monitoring.rs:130-170`）；文件事件已在流水线侧关闭去重，重复投递仍按 `event_id` 幂等；
- 端到端用例 `real_file_events_reach_wal_mysql_and_recover_after_restart` 覆盖：
  停止后会话消失、同会话名/设备标识重启后重新采集、读写关联与归因自洽
  （`monitoring.rs:625-1268`）。

## 10. 与 M1 的边界

| 维度 | M1（进程） | M2（文件） |
| --- | --- | --- |
| 模块名 | `collector-windows` | `collector-file` |
| Provider / 会话 | `Kernel-Process` / `USP-ProcessCollector` | `Kernel-File` / `USP-FileCollector`（独立会话） |
| 队列 | 独立 `bridge_capacity=8192` | 独立 `bridge_capacity=16384`；洪峰不挤占进程队列 |
| 实例追踪表 | 生产 `InstanceTracker`（`max_tracked_instances=100000`） | 共享同一句柄，只消费，不另建表 |
| 出站 | `EventProducer`（`RuntimeMonitor::producer()`） | 同一 `EventProducer`，同一流水线 / WAL / MySQL |
| 窗口去重 | 默认策略 | 关闭 `file` 策略，保留每次写入 |
| API 过滤 | `pid` / `action` | `operation` / `path` / `path_prefix`（需显式 `event_type=file`） |
| 停止顺序 | 后停 | 先停（依赖进程实例表） |

文件采集器失败不影响 M1 进程采集及阶段 1/2/2.5 的既有功能（API、查询、监控、WAL、持久化）。
两类采集器共用 `EtwSession`、`EventProducer` 与健康注册机制，但不共用会话、队列与状态模块，
故障域相互隔离。
