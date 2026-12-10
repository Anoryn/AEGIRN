# 阶段 3 / M1-A：架构与现有能力审计

日期：2026-12-10
审计对象：`D:\Unified Security Platform`（`main`，阶段 2.5 完成后基线）
审计方式：直接阅读源码 + `cargo check --workspace --all-targets` + 服务与权限实测
范围：本模块（Windows 进程创建/退出采集）落地所依赖的全部既有能力

## 1. 结论摘要

现有架构**足以支撑**本模块，无需重构。Phase 2 已提供完整的事件流水线、WAL、批量持久化与查询
API，Phase 3/M1 只需新增采集器并把事件交给既有的 `EventProducer`。

审计发现 4 项必须补齐的缺口，均以**最小增量**方式处理，不改变既有分层与依赖方向：

| 编号 | 缺口 | 影响 | 最小处理方式 |
| --- | --- | --- | --- |
| G1 | 流水线生产者未对外开放 | 采集器无法接入既有 Pipeline | 在 `RuntimeMonitor` 增加只读生产者访问器 |
| G2 | `ProcessPayload` 缺少进程名/会话/退出码/完整性字段 | 无法表达 M1 要求的字段与缺失标记 | 以可选字段扩展同一 payload，保持 JSON 向后兼容 |
| G3 | `DeviceId` 无持久化实现 | 重启后同一主机被识别为新设备 | 在数据根目录新增 `var/device.id`，首启创建、之后复用 |
| G4 | 事件查询不支持按 PID / 动作过滤，详情不含完整性 | 无法完成 M1-E 的可验证查询 | 扩展现有 `/api/v1/events` 过滤参数与详情白名单 |

未发现阻断性问题；未发现需要新增数据库、中间件或驱动的情况。

## 2. 基线状态

| 项目 | 值 |
| --- | --- |
| Git | `main`，工作区仅有 `.workbuddy/memory/2026-12-10.md` 未提交修改（按规则保护，不暂存、不提交） |
| Workspace | 17 个 crate，`resolver = "2"`，`rust-version = 1.82` |
| 工具链 | `rustc 1.99.0` / `cargo 1.99.0` |
| 基线编译 | `cargo check --workspace --all-targets` → 通过（0.58s，增量） |
| 数据库 | MySQL 8.4，`mysql://usp_app@127.0.0.1:3306/usp`（口令由环境变量提供，未落盘） |
| 服务 | `USPCoreService`，`Running`，`LocalSystem`，`Automatic`，`backend\target\debug\usp-service.exe` |
| 监听 | 仅 `127.0.0.1:8787` |

## 3. 十项审计结果

### 3.1 服务启动与停止流程

`crates/app/src/main.rs` → `bootstrap`（`crates/app/src/bootstrap.rs`）：

配置解析 → 数据目录预检 → tracing 初始化 → 令牌校验 → `Database::connect` + 迁移 →
`RuntimeMonitor::start`（WAL + 流水线 + 采样）→ `serve`（Axum）→ 健康注册。
`Runtime::shutdown` 顺序为：`monitor.shutdown()`（流水线排空 → WAL 关闭）→ 中止 HTTP → 关闭连接池。

服务模式由 `crates/app/src/service.rs` 驱动：SCM 注册 `USPCoreService`，
`Stop/Shutdown` 控制码置位 `AtomicBool`，主循环 250ms 轮询后调用 `app.shutdown()`。

审计结论：**采集器应插在 `RuntimeMonitor` 之后、`serve` 之前**，停止时**先于**流水线排空，
以保证退出事件仍有机会入队并落 WAL。

### 3.2 Module 生命周期接口

`crates/app-core/src/module.rs` 定义 `Module { name, start, stop, health }`，
上下文为 `ModuleContext { device_id, data_dir }`。审计发现：**该 trait 在生产路径中尚无实现者**，
`bootstrap` 直接持有 `RuntimeMonitor`。

结论：本模块实现该 trait（`usp-collector-windows`），由 `bootstrap` 显式注册与停止，
不引入新的生命周期框架，避免与既有编排重复。

### 3.3 UnifiedEvent 数据结构

`crates/event-model/src/model.rs`：

`event_id: Uuid`、`device_id`、`event_type`、`event_time`、`ingest_time`、`source`、
`process_instance_id`、`parent_instance_id`、`severity`、`correlation_id`、`schema_version`、
`payload: serde_json::Value`、`dedup_key: Option<String>`；`SCHEMA_VERSION = 1`。

约束（来自 `storage/src/batch_writer.rs::validate_event_columns`）：`source ≤ 64` 字符、
`dedup_key` 必须 ASCII 且 `≤ 128`、时间必须在 1000–9999 年且纳秒合法。

结论：字段完整，无需修改 `UnifiedEvent`；采集器必须自行满足上述列约束。

### 3.4 现有进程事件 Payload

`crates/event-model/src/payloads.rs::ProcessPayload`：

`action`(start/exit)、`pid`、`parent_pid`、`image_path: String`、`command_line`、`user_name`、
`signature_status: u8`、`signer`、`sha256`。

缺口（G2）：缺少 `process_name`、`session_id`、`exit_status`、`user_sid`、`completeness`。
`image_path` 为非可选 `String`，退出事件在无法取得路径时只能写空串并显式标记缺失。

结论：以**可选字段**扩展同一结构（`#[serde(default)]`），不新建 payload 类型，
不改变既有 JSON 语义，旧查询与旧测试保持兼容。

### 3.5 Pipeline 接入接口

`crates/app/src/monitoring.rs::RuntimeMonitor::start` 内部构造：
`Widget`→`ProcessingSink(Filter → Normalize → Dedup)` → `WalSink` → `BatchSink` → `BatchWriter`。
`PipelineManager::start()` 返回 `EventProducer`（`usp-event-pipeline::EventProducer`）。

`EventProducer::send(event) -> SendOutcome{Accepted, Dropped{reason}, ProtectionFailed, Closed}`，
队列有界（`queue_capacity`），带四级水位与高危保护。

缺口（G1）：`RuntimeMonitor.sources` 为私有字段，外部无法取得 `EventProducer`。

结论：新增 `RuntimeMonitor::producer()` 只读访问器，采集器**只经此入口**投递，
禁止绕开流水线直接写 MySQL、WAL 或仓储。

### 3.6 Storage Repository 接口

`crates/storage/src/repositories/`：

- `EventRepository::{page, detail}` —— 供 `/api/v1/events` 与详情使用；
- `ProcessRepository::{upsert, get, children}` —— 以 `instance_id` 为主键（ADR D3）；
- `IngestStatRepository` —— 摄取统计。

审计发现：`ProcessRepository::upsert` **当前无任何调用方**，`process_instance` 表无写入路径。
本模块不新增该表写入链路（属于详情/关联模块职责），只在文档与验收中明确说明。

### 3.7 WAL 持久化流程

`crates/storage/src/wal/`：`WalManager::open`（启动重放）→ `WalSink.consume` 先追加记录 →
`BatchSink` 事务提交 `INSERT IGNORE` → 提交成功后 `wal.ack(seq)`；失败不确认，重启后重放；
字段级不可重试错误转死信。`INSERT IGNORE` 以 `(event_id, event_time)` 保证数据库级幂等。

结论：采集器只要生成**确定性 `event_id`**，重复投递与 WAL 重放即被幂等吸收，无需新增机制。

### 3.8 DeviceId / InstanceId / CorrelationId 使用方式

- `DeviceId`：`usp-app-common::ids`，随机 UUID v4；**全项目无持久化**，`device_registry` 表无写入方；
  `Normalizer` 仅在 `device_id` 为全零 UUID 时用配置值填充（`normalize.rs:97-103`）。
- `InstanceId`：类型已定义，注释明确"PID 仅辅助属性，禁止跨事件关联"，**无生成逻辑**。
- `CorrelationId`：仅 `UnifiedEvent::alert` 接受外部传入，**无生成策略**。

缺口（G3）：`DeviceId` 缺失持久化，重启后无法归并同一主机的历史事件。

结论：新增 `usp_config` 侧的 `device_id` 文件（`<data_root>/var/device.id`），首启创建、之后复用；
`InstanceId` 在采集器内按"设备 + PID + 进程创建时间"确定性派生；
`CorrelationId` 本模块**不发明跨事件关联语义**（无需求依据），保持 `None`，
进程实例关联以 `process_instance_id` / `parent_instance_id` 表达，避免过度设计。

### 3.9 Windows API 依赖与 crate 结构

`backend/Cargo.toml` 的 `windows-sys 0.101` 当前仅启用
`Win32_Security_Cryptography`、`Win32_Foundation`、`Win32_System_Memory`；`windows-service 0.8`
用于服务集成。**无 ETW 与 TDH 能力**。

结论：为 `usp-collector-windows` 增加 `windows-sys` 特性：
`Win32_System_Diagnostics_Etw`（ETW 会话、`EnableTraceEx2`、`ProcessTrace`）、
`Win32_System_Threading`（`OpenProcess`/`QueryFullProcessImageNameW`/`GetProcessTimes`）、
`Win32_Security` + `Win32_Security_Authorization`（令牌提升检查、SID 转换）、
`Win32_Storage_FileSystem`（`QueryDosDeviceW` 设备路径映射）。
TDH 解码函数（`TdhGetEventInformation`/`TdhGetProperty`）随 `Win32_System_Diagnostics_Etw` 一并导出，
已在本地 `windows-sys` 源码中确认（`Diagnostics/Etw/mod.rs` 第 92–101 行链接 `tdh.dll`）。

### 3.10 当前服务账户与权限

- 服务账户：`LocalSystem`（`NT AUTHORITY\SYSTEM`，SID `S-1-5-18`）；
- 数据根目录：`C:\ProgramData\Unified Security Platform`，ACL：SYSTEM/Administrators `F`，Users `RX`；
- 开发会话：当前 shell 已提升（`net session` 成功），可进行 ETW 实测。

结论：本模块**不修改**服务账户、启动类型或系统级权限。ETW 内核提供程序需要管理员/`LocalSystem`
权限，服务账户已满足；开发会话实测亦满足。

## 4. 可复用资产清单（禁止重复实现）

| 能力 | 复用对象 |
| --- | --- |
| 事件结构 | `usp_event_model::UnifiedEvent`、`ProcessPayload`、`ProcessAction` |
| 标识类型 | `usp_app_common::{DeviceId, InstanceId}` |
| 队列与背压 | `usp_event_pipeline::{PipelineManager, EventProducer, SendOutcome}` |
| 过滤/标准化/去重 | `usp_event_pipeline::{FilterEngine, Normalizer, DedupEngine}` |
| WAL | `usp_storage::wal::{WalManager, WalSink}` |
| 持久化 | `usp_storage::{BatchWriter, Database}` |
| 查询 | `usp_storage::EventRepository` + `/api/v1/events` |
| 健康聚合 | `usp_diagnostics::HealthAggregator`、`usp_app_core::ModuleHealth` |
| 错误码 | `usp_app_common::USPError`（`E_WINDOWS`/`E_PERMISSION`/`E_INPUT`…） |

## 5. 既有行为约束（本模块不得回归）

1. 队列满载语义：低级别先丢、高危 `ProtectionFailed` 显式返回，**不得虚报成功**；
2. 去重语义：`process` 事件走 `default_policy`（60s 窗口、整 payload 指纹），
   若创建与退出 payload 完全相同则会被误去重——采集器必须在 payload 中携带 `action`
   与不同时间戳，保证两类事件指纹不同；
3. 查询接口：`page_size ≤ 100`、窗口 `≤ 7 天`、微秒对齐、keyset 游标；
4. 详情脱敏：`event_detail::redact` 为白名单，新增字段必须显式加入白名单，禁止整包返回；
5. 健康聚合：任一模块 `Unhealthy` 会把整体降级，采集器故障必须**自证状态**而非静默。

## 6. 本模块明确不做

文件/网络/DNS 监控、WFP Callout、抓包、TLS 解密、进程注入、远程设备管理、F11 死信恢复、
`process_instance` 表写入链路、数据根目录迁移、旧 WAL 清理、Token 存储方案变更。

## 7. 审计结论

- 架构：**通过**，无需重构；
- 复用面：Pipeline、WAL、BatchWriter、EventRepository、HealthAggregator、错误码体系全部复用；
- 新增面：`collector-core`（平台无关模型/实例追踪/标准化）、`collector-windows`（ETW 采集）、
  `RuntimeMonitor::producer()`、`var/device.id`、`ProcessPayload` 可选字段、
  `/api/v1/events` 的 `pid`/`action` 过滤与详情白名单；
- 风险：ETW 权限与会话命名（M1-B 专项处理）、PID 复用（InstanceTracker 专项处理）、
  退出事件路径缺失（显式完整性标记）。
