# 阶段 3 / M2-A：架构与现有能力审计（Windows 文件系统事件采集）

日期：2026-12-11
审计对象：`D:\Unified Security Platform`（`main`，M1 完成后基线 `b8eb54b`）
审计方式：阅读源码 + `cargo check --workspace --all-targets` + **ETW 提供程序实测探针**
范围：Windows 本机文件系统行为采集（ETW `Microsoft-Windows-Kernel-File`）落地所需的全部既有能力

本审计的价值在于：**M2 的技术选型全部来自本机实测证据**，不依赖文档记忆或推测。实测探针
`crates/collector-windows/examples/etw_file_probe.rs` 可重复执行，输出即为证据。

## 1. 结论摘要

现有架构**足以支撑** M2，无需重构、无需新增数据库/中间件/驱动/系统权限：

- 复用 M1 的 ETW 会话管理、TDH 按属性名解码、有界桥接队列、实例追踪、确定性事件 ID、
  既有 Pipeline/WAL/BatchWriter/EventRepository；
- 需要新增的是**文件事件语义**：原始文件事件模型、文件对象→路径关联缓存、文件事件标准化、
  文件采集器编排，以及 API 的文件筛选维度；
- 实测发现 3 项必须增量修补的缺口（G1–G3），均为最小改动，不改变既有分层与依赖方向。

| 编号 | 缺口 | 影响 | 最小处理方式 |
| --- | --- | --- | --- |
| G1 | ETW 会话组件与进程事件解码写死在一起 | 文件采集器要么复制 300 行会话代码，要么无法独立会话 | 抽取 `etw.rs`：会话生命周期 + `RecordSink` 回调接口；进程/文件各实现一个解码器 |
| G2 | `FilePayload` 缺少原始路径、文件对象标识、完整性标记、采集器元数据 | 无法表达 M2-D/M2-F 要求的字段与缺失标记 | 以可选字段扩展同一 payload，保持 JSON 向后兼容 |
| G3 | `/api/v1/events` 无文件维度过滤，详情白名单不含文件字段 | 无法按文件操作类型/路径查询与核验 | 扩展现有过滤参数与详情白名单，不新增端点 |

另有一项**必须修正的既有行为**（非缺口，属配置修正）：

- 流水线默认为 `file` 类型启用 120 秒窗口去重（`DedupConfig::default`）。文件事件在同一秒内
  对同一路径可能产生完全相同的载荷，去重会把这些独立事实合并成一条，构成**事件丢失**。
  M2 将 `file` 类型的流水线去重关闭（幂等性由确定性 `event_id` + `INSERT IGNORE` 保证）。

## 2. 基线状态

| 项目 | 值 |
| --- | --- |
| Git | `main` @ `b8eb54b`；工作区仅有 `.workbuddy/memory/2026-12-10.md` 未提交修改（按规则保护，不暂存、不提交） |
| Workspace | 19 个 crate，`resolver = "2"`，`rust-version = 1.82` |
| 工具链 | `rustc 1.99.0` / `cargo 1.99.0` |
| 基线编译 | `cargo check --workspace --all-targets` 通过 |
| 数据库 | MySQL 8.4，`127.0.0.1:3306/usp`（口令仅经环境变量传入，未落盘） |
| 服务 | `USPCoreService` 运行中（`LocalSystem`），监听 `127.0.0.1:8787` |
| 开发会话 | 已提升（`net session` 成功），可建立 ETW 内核会话 |
| 进程采集器 | 运行中，会话名 `USP-ProcessCollector` |

## 3. 十项审计结果

### 3.1 M1 采集器模块边界与接口

```
ETW 回调（ProcessTrace 线程） → TDH 解码（按属性名） → 有界桥接队列（try_send）
  → 分发任务（单线程按序） → InstanceTracker（PID + 创建时间 → 确定性 InstanceId）
  → ResolvedEventSink（PipelineEventSink） → 既有 Pipeline
```

边界清晰，可复用部分与需新增部分如下：

| 能力 | 处置 |
| --- | --- |
| `collector-core::bridge`（有界队列） | 改为泛型 `Bridge<T>`，进程与文件各一条队列（互不挤占） |
| `collector-core::instance`（实例追踪） | 复用并扩展：新增 `resolve_pid` 与"近期退出"归因（文件事件没有创建事件） |
| `collector-core::metrics`（计数） | 复用模式，新增文件采集器独立计数（丢失/解码失败/路径未解析分开记账） |
| `collector-core::pipeline_sink` | 复用投递语义，新增 `FilePipelineEventSink` |
| `collector-windows::session`（ETW 会话） | 抽取通用 `etw.rs`；进程与文件共用会话生命周期实现 |
| `collector-windows::tdh` | 直接复用：按属性名解码，不依赖二进制布局 |
| `collector-windows::paths`（NT → Win32） | 直接复用 `normalize_nt_path`（盘符/设备路径/`\\?\`/`\??\`） |

**结论**：不重复建设；唯一必要的重构是把会话生命周期从"进程解码"中解耦。

### 3.2 ETW 会话生命周期管理

`session.rs` 的实现经验证可靠：启动前清理同名残留会话、`StartTraceW` 返回
`ERROR_ALREADY_EXISTS` 时重试、`OpenTraceW` + 独立线程 `ProcessTrace`、
停止顺序 `CloseTrace → ControlTraceW(STOP) → join`、`Drop` 兜底关闭。

M2 复用该实现并把提供程序使能抽象为参数（GUID + level + keyword 掩码）。文件采集器使用
**独立会话**（`USP-FileCollector`），原因有两条实测依据：

1. 文件事件量级比进程事件高 2–4 个数量级（见 §3.3），独立会话才能独立设置缓冲区与丢弃策略；
2. 独立队列保证文件洪峰不会挤占进程事件的桥接容量。

代价是两个消费线程与两份会话缓冲区（实测内存增量见 `test-report.md`）。

### 3.3 ETW `Microsoft-Windows-Kernel-File` 实测（关键证据）

探针命令：`cargo run -p usp-collector-windows --example etw_file_probe`（管理员会话）。

提供程序：`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`
关键字（`wevtutil gp Microsoft-Windows-Kernel-File` 权威清单）：

```
KERNEL_FILE_KEYWORD_FILENAME            0x10
KERNEL_FILE_KEYWORD_FILEIO              0x20
KERNEL_FILE_KEYWORD_OP_END              0x40
KERNEL_FILE_KEYWORD_CREATE              0x80
KERNEL_FILE_KEYWORD_READ                0x100
KERNEL_FILE_KEYWORD_WRITE               0x200
KERNEL_FILE_KEYWORD_DELETE_PATH         0x400
KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH 0x800
KERNEL_FILE_KEYWORD_CREATE_NEW_FILE     0x1000
```

事件与字段（本机实测，逐字段打印 TDH 属性名）：

| 事件 ID | 任务 | 携带路径 | FileObject | FileKey | 其它 |
| --- | --- | --- | --- | --- | --- |
| 10 | NameCreate | `FileName` | 否 | 是 | 仅名称 |
| 11 | NameDelete | `FileName` | 否 | 是 | 仅名称 |
| 12 | Create | `FileName` | 是 | 否 | `CreateOptions`/`CreateAttributes`/`ShareAccess` |
| 30 | CreateNewFile | `FileName` | 是 | 否 | 同上 |
| 13 | Cleanup | 否 | 是 | 是 | — |
| 14 | Close | 否 | 是 | 是 | — |
| 15 | Read | 否 | 是 | 是 | `ByteOffset`/`IOSize`/`IOFlags` |
| 16 | Write | 否 | 是 | 是 | `ByteOffset`/`IOSize`/`IOFlags` |
| 17 | SetInformation | 否 | 是 | 是 | `InfoClass` |
| 18 | SetDelete | 否 | 是 | 是 | `InfoClass=64` |
| 19 | Rename | 否 | 是 | 是 | `InfoClass=10` |
| 20 | DirEnum | `FileName` | 是 | 是 | — |
| 22 | QueryInformation | 否 | 是 | 是 | — |
| 24 | OperationEnd | 否 | 否 | 否 | `Status`；**量最大** |
| 26 | DeletePath | `FilePath` | 是 | 是 | 真实删除信号 |
| 27 | RenamePath | `FilePath`（**仅新路径**） | 是 | 是 | 旧路径需关联 |

实测一次完整操作序列（进程内 `create → read → rename → delete`，只保留自身 PID）：

```
#12 open  \Device\HarddiskVolume3\...\usp-file-probe-<pid>          （打开目录）
#30 create \Device\HarddiskVolume3\...\usp-file-probe-<pid>          （创建目录）
#10 name  \Device\HarddiskVolume3\...\usp-file-probe-<pid>
#12 open  ...\probe.txt
#30 create ...\probe.txt
#10 name  ...\probe.txt
#15 read  obj=0xffffab8475377540 key=0xffff8201d4b588d0 IOSize=32
#27 rename obj=... FilePath=...\probe-renamed.txt                    （只有新路径）
#11 name  ...\probe.txt                                              （旧名释放，非独立业务事件）
#10 name  ...\probe-renamed.txt
#26 delete obj=... FilePath=...\probe-renamed.txt                    （真实删除）
#11 name  ...\probe-renamed.txt
```

三条决定性的实现结论：

1. **`Read`/`Write`/`Close` 没有路径**，必须用 `FileObject`/`FileKey` 关联到先前的 `Create`。
   关联失败只能保留对象标识并标记 `path` 缺失 —— 这正是 M2-B 的要求。
2. **`RenamePath` 只给新路径**，旧路径只能来自关联缓存；无法关联时必须标记 `old_path` 缺失。
3. `NameCreate`/`NameDelete`（10/11）是名称表变化，若当作业务事件会与 `RenamePath`/`DeletePath`
   重复记账，因此**只用于关联，不生成事件**。

事件量实测（同一探针，3.5 秒采样）：

| 事件组 | 整机计数 | 说明 |
| --- | --- | --- |
| Read + Write（15/16） | ≈ 31,000（约 9,000/秒） | 高频，默认不订阅 |
| OperationEnd（24） | ≈ 43,000 | 每次 I/O 一条，**不订阅** |
| Create（12）+ CreateNewFile（30） | ≈ 400 | 主要路径来源 |
| Close（13/14）+ QueryInformation（22） | ≈ 1,300 | — |
| DeletePath（26）+ RenamePath（27） | 个位数 | 低频、高价值 |

因此默认关键字为 `FILENAME|FILEIO|CREATE|CREATE_NEW_FILE|DELETE_PATH|RENAME_SETLINK_PATH`
（约数百事件/秒），`Read`/`Write` 由 `file_collector.include_read_write` 显式开启。
**不订阅 `OP_END`**：它没有路径与文件对象，价值低而量极大。

> **实现补充（M2 联调阶段实测修正）**：关键字掩码无法单独排除 `Read`/`Write`。
> 这两类事件（15/16）同时受 `FILEIO`（0x20）门控，而 `FILEIO` 还覆盖 `Cleanup`（13）/
> `Close`（14）等必需事件；仅订阅 `FILEIO` 仍会收到整机读写（实测默认掩码下约
> 9,000 事件/秒）。因此 `include_read_write` 的开关落在**解码层**：为 `false` 时在
> `decode_record` 入口跳过 15/16 并计入 `read_write_skipped`（有意过滤，不计为丢失），
> 既不进入桥接队列也不进入流水线。关键字侧仍按需附加 `READ|WRITE`（0x100/0x200）位，
> 但该位不是本开关的生效机制。

### 3.4 TDH 解码实现

`tdh.rs` 按 `TdhGetEventInformation` 取得属性名与输入类型，再 `TdhGetProperty` 按名取值，
不依赖固定偏移，因此 Windows 版本差异由 TDH 承担。M2 直接复用，新增读取 `u32`/`u64`/
字符串（`FileName`/`FilePath`）的调用方式已有覆盖，无需修改解码器本身。

实测补充：`FileName`/`FilePath` 为 `UnicodeString`（IN 类型 1），`FileObject`/`FileKey`/
`Irp` 为 `Pointer`（IN 类型 16），`IOSize`/`ByteOffset` 为 `UInt64`，`InfoClass` 为 `UInt32`。

### 3.5 事件标准化与完整性标记

既有机制：`completeness: Vec<String>` 列出缺失字段的稳定标识；`event_detail::redact` 为详情
白名单，禁止整包返回。

M2 沿用同一机制：`path`（路径无法确定）、`raw_path`、`old_path`、`object_id`、
`process_instance`（关联失败）、`size` / `file_attributes`（本数据源结构性不可得）。

`size` 与 `file_attributes` 之所以恒标记：ETW 的 `IOSize` 是**本次 I/O 传输长度**，
`CreateAttributes` 是**创建时请求的属性位**，两者都不是"文件大小/文件属性"；
把它们当作文档字段就是伪造数据，而补全它们只能靠读取文件（本模块明确禁止）。

### 3.6 Pipeline 背压与丢弃审计

`EventProducer::send` 返回 `Accepted | Dropped{reason} | ProtectionFailed | Closed`，
队列有界、四级水位、高危保护。M1 的记账方式（逐条映射、失败不记为成功）在 M2 完整沿用，
并新增三个文件专属计数：`path_unresolved`、`process_unmatched`、`etw_events_lost`。

### 3.7 WAL 持久化与恢复

`WalSink.consume` 先追加记录 → `BatchSink` 事务 `INSERT IGNORE` → `wal.ack(seq)`；
失败不确认、重启重放。幂等的**唯一**要求是事件 ID 确定：M2 的
`event_id = v5(device, kind, pid, event_time, object_id, path)` 满足该要求，无需新增机制。

### 3.8 Storage 现有事件模型

`security_event`（主表）+ `file_event`（专用表）。当前写入路径只使用 `security_event`
（`BatchWriter`），`file_event` 表**无写入方**。M2 不新增第二条写入链路：文件事件以
`event_type='file'` 进入 `security_event`，payload 为 `FilePayload`；`file_event` 表保持
未使用状态，并在 `final-acceptance-report.md` 中如实登记为遗留项。

### 3.9 API 事件查询与详情

`GET /api/v1/events`：时间窗口 ≤ 7 天、`page_size ≤ 100`、keyset 游标、`pid`/`action`
通过 `JSON_EXTRACT` 过滤（M1 引入）。`GET /api/v1/events/{id}?event_time=`：白名单脱敏。

M2 需增量：`operation`（文件操作类型）、`path`（精确）、`path_prefix`（前缀），以及详情
白名单中的 `raw_path`/`old_path`/`path`/`operation`/`completeness`/`process_attribution`。

### 3.10 当前服务账户权限

服务以 `LocalSystem` 运行，ETW 内核会话与 `Kernel-File` 使能均满足权限要求；开发会话
已提升，实测 `StartTraceW` + `EnableTraceEx2` 返回 0。M2 **不修改**服务账户、启动类型、
ACL 或审核策略，也不安装驱动。

### 3.11 M1 已知问题对 M2 的影响

| M1 遗留项 | 对 M2 的影响 | 处置 |
| --- | --- | --- |
| `command_line` 恒不可得 | 无（文件事件不依赖命令行） | 不处理 |
| 用户主体存在竞态 | 无 | 不处理 |
| `process_instance` 表无写入方 | 文件事件关联的是**内存中的实例标识**，不依赖该表 | 登记遗留 |
| 启动 rundown 使事件量短时上升 | 文件事件无 rundown，但进程 rundown 会在启动瞬间补齐历史实例，**有利于**文件事件归因 | 记录 |
| PID/动作过滤走 JSON 提取无专用索引 | 文件维度过滤同样走 JSON 提取，窗口内实测可接受 | 记录性能数据 |
| 4 项验证未执行 | 其中"非管理员权限拒绝路径"与 M2 相同，仍无法实测 | 如实标注未执行 |

## 4. 可复用资产清单（禁止重复实现）

| 能力 | 复用对象 |
| --- | --- |
| 事件结构 | `usp_event_model::UnifiedEvent`、`FilePayload`、`FileOperation` |
| 标识类型 | `usp_app_common::{DeviceId, InstanceId, CorrelationId}` |
| ETW 会话 | `collector-windows::etw::EtwSession`（本次抽取，进程/文件共用） |
| TDH 解码 | `collector-windows::tdh::EventSchema` |
| 路径规范化 | `collector-windows::paths::normalize_nt_path` |
| 实例追踪 | `collector_core::InstanceTracker`（含新增 `resolve_pid`） |
| 队列与背压 | `usp_event_pipeline::{PipelineManager, EventProducer, SendOutcome}` |
| WAL / 持久化 | `usp_storage::wal::{WalManager, WalSink}`、`BatchWriter` |
| 查询 | `usp_storage::EventRepository` + `/api/v1/events` |
| 健康聚合 | `usp_diagnostics::HealthAggregator`、`usp_app_core::{Module, ModuleHealth}` |

## 5. 既有行为约束（M2 不得回归）

1. 背压语义不得虚报成功；低级别先丢、高危 `ProtectionFailed` 显式返回；
2. 事件时间必须微秒对齐（`DATETIME(6)` 与 API 校验）；
3. `source` ≤ 64 字节、`dedup_key` ASCII ≤ 128 字节；
4. 详情脱敏白名单优先：新增字段必须显式加入，禁止整包返回；
5. 采集器故障不得无条件拖垮服务（`required=false` 默认降级）；
6. 停止顺序：先停采集器（关闭会话、排空桥接），再排空流水线，最后关 API 与数据库；
7. 不直接写 MySQL / WAL / 仓储，只经 `EventProducer`。

## 6. 本模块明确不做

文件内容读取/上传、哈希全盘扫描、勒索软件处置、文件隔离、删除与修改阻断、
自有文件系统驱动、网络/DNS 监控、未经授权的文件访问、`file_event` 表写入链路、
服务账户与 ACL 变更。

## 7. 审计结论

- 架构：**通过**，无需重构；仅抽取 ETW 会话层以复用；
- 复用面：会话、TDH、路径规范化、实例追踪、Pipeline、WAL、BatchWriter、EventRepository、健康聚合全部复用；
- 新增面：`etw.rs`（通用会话）、`file_event`/`file_resolver`/`file_normalize`/`file_metrics`/
  `file_pipeline_sink`（collector-core）、`file_decode`/`file_collector`（collector-windows）、
  `FilePayload` 可选字段、`file_collector` 配置、API 文件筛选与详情白名单；
- 关键风险：Read/Write 事件量（默认关闭 + 有界队列 + 丢弃计数）、文件对象指针复用
  （Close 释放 + TTL + 容量上限 + `path_source` 标注）、进程归因失败（保留事件 + 显式标记）。
