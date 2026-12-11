# 阶段 3 / M2：Windows 文件系统事件采集（`file-event-collector`）

> 本文描述的是**已实现代码**的真实行为，所有结论均可追溯到源码位置或本机实测证据。
> 实测数据来源：`docs/phase3/m2/architecture-audit.md` §3.3（探针 `etw_file_probe.rs`，Windows 11 26100）。
> 阅读顺序建议：先读「提供程序与关键字」与「事件分类与解码」，再读生命周期与状态部分。

---

## 1. 概述

文件采集器通过独立的 ETW 实时会话订阅 `Microsoft-Windows-Kernel-File`，把内核文件事件解码为平台无关的 `RawFileEvent`/`FileSignal`，经有界桥接队列交给单线程分发任务完成**路径关联**与**进程实例归因**，最终投递到既有流水线。

设计基线（见 `backend/crates/collector-windows/src/file_collector.rs:1-9`）：

- **独立会话**：会话名 `USP-FileCollector`，与进程采集器 `USP-ProcessCollector` 分离；文件洪峰不挤占进程事件队列。
- **路径不是事件固有属性**：`Read`/`Write`/`Close` 不携带路径，必须经 `FileObject`/`FileKey` 关联到先前的 `Create`/`NameCreate`；关联失败即保留缺失标记，不推测、不读取文件内容。
- **进程归因复用 M1 的 `InstanceTracker`**：共享同一份实例追踪表，显式区分「存活实例命中 / 近期退出命中 / 未关联 / PID 复用拒绝」四种结果。
- **回调绝不阻塞**：`ProcessTrace` 线程只做解码 + `try_send`，队列满即丢弃并计数；背压由下游流水线承担。

关键模块对应关系：

| 关注点 | 源码位置 |
| --- | --- |
| 通用会话生命周期 | `backend/crates/collector-windows/src/etw.rs` |
| 事件分类、TDH 解码、读写开关 | `backend/crates/collector-windows/src/file_decode.rs` |
| 采集器编排、分发、归因、状态 | `backend/crates/collector-windows/src/file_collector.rs` |
| 常量（关键字/事件 ID/会话参数） | `backend/crates/collector-windows/src/constants.rs` |
| 配置与校验 | `backend/crates/collector-core/src/config.rs` |
| 指标 | `backend/crates/collector-core/src/file_metrics.rs` |
| 有界桥接 | `backend/crates/collector-core/src/bridge.rs` |
| 启动/停止与健康任务 | `backend/crates/app/src/bootstrap.rs` |

---

## 2. 提供程序与关键字（含实测证据）

### 2.1 提供程序

`backend/crates/collector-windows/src/constants.rs:6-7`：

```rust
/// `Microsoft-Windows-Kernel-File` 提供程序 GUID。
pub const KERNEL_FILE_PROVIDER: u128 = 0xEDD0_8927_9CC4_4E65_B970_C256_0FB5_C289;
```

`ProviderSpec::new` 固定以 `TRACE_LEVEL_INFORMATION`（=4，`constants.rs:72-73`）作为 level，GUID 由 `windows_sys::core::GUID::from_u128` 转换（`etw.rs:128-129`）。`label` 仅用于日志诊断，不写入事件字段（`etw.rs:45-53`）。

### 2.2 关键字清单

`backend/crates/collector-windows/src/constants.rs:14-42`，来源为 `wevtutil gp Microsoft-Windows-Kernel-File` 权威清单：

```rust
pub const FILE_KEYWORD_FILENAME: u64            = 0x10;   // NameCreate / NameDelete
pub const FILE_KEYWORD_FILEIO: u64              = 0x20;   // Create/Cleanup/Close/Read/Write/Rename 等
pub const FILE_KEYWORD_OP_END: u64              = 0x40;   // 不订阅：量大且无路径
pub const FILE_KEYWORD_CREATE: u64              = 0x80;
pub const FILE_KEYWORD_READ: u64                = 0x100;
pub const FILE_KEYWORD_WRITE: u64               = 0x200;
pub const FILE_KEYWORD_DELETE_PATH: u64         = 0x400;
pub const FILE_KEYWORD_RENAME_SETLINK_PATH: u64 = 0x800;
pub const FILE_KEYWORD_CREATE_NEW_FILE: u64     = 0x1000;

/// 默认订阅掩码：结构化文件操作（实测约数百事件/秒）。
pub const FILE_KEYWORDS_DEFAULT: u64 = FILE_KEYWORD_FILENAME
    | FILE_KEYWORD_FILEIO
    | FILE_KEYWORD_CREATE
    | FILE_KEYWORD_CREATE_NEW_FILE
    | FILE_KEYWORD_DELETE_PATH
    | FILE_KEYWORD_RENAME_SETLINK_PATH;

/// 高频 I/O 掩码（默认关闭，实测整机约 1 万事件/秒）。
pub const FILE_KEYWORDS_IO: u64 = FILE_KEYWORD_READ | FILE_KEYWORD_WRITE;
```

启动时按配置附加 I/O 位（`file_collector.rs:144-152`）：

```rust
let mut keywords = FILE_KEYWORDS_DEFAULT;
if self.config.include_read_write {
    keywords |= FILE_KEYWORDS_IO;
}
let providers = [ProviderSpec::new(
    KERNEL_FILE_PROVIDER,
    "Microsoft-Windows-Kernel-File",
    keywords,
)];
```

**注意**：`FILE_KEYWORDS_IO` 位不是读写开关的生效机制，原因见 §5。

### 2.3 本机实测事件 ID 与字段

来自 `architecture-audit.md` §3.3（逐字段打印 TDH 属性名）：

| 事件 ID | 任务 | 携带路径 | FileObject | FileKey | 其它属性 |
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
#12 open  ...\usp-file-probe-<pid>            （打开目录）
#30 create ...\usp-file-probe-<pid>           （创建目录）
#10 name  ...\usp-file-probe-<pid>
#12 open  ...\probe.txt
#30 create ...\probe.txt
#10 name  ...\probe.txt
#15 read  obj=0xffffab8475377540 key=0xffff8201d4b588d0 IOSize=32
#27 rename obj=... FilePath=...\probe-renamed.txt   （只有新路径）
#11 name  ...\probe.txt                             （旧名释放，非独立业务事件）
#10 name  ...\probe-renamed.txt
#26 delete obj=... FilePath=...\probe-renamed.txt   （真实删除）
#11 name  ...\probe-renamed.txt
```

### 2.4 实测事件量（3.5 秒采样）

| 事件组 | 整机计数 | 说明 |
| --- | --- | --- |
| Read + Write（15/16） | ≈ 31,000（约 9,000/秒） | 高频，默认不采集 |
| OperationEnd（24） | ≈ 43,000 | 每次 I/O 一条，不订阅 |
| Create（12）+ CreateNewFile（30） | ≈ 400 | 主要路径来源 |
| Close（13/14）+ QueryInformation（22） | ≈ 1,300 | — |
| DeletePath（26）+ RenamePath（27） | 个位数 | 低频、高价值 |

默认掩码（不含 READ/WRITE）实测约**数百事件/秒**，与 Read+Write 相差约三个数量级。这是 `include_read_write` 默认关闭、`OP_END` 从不订阅的直接依据。

---

## 3. 会话生命周期

通用实现位于 `backend/crates/collector-windows/src/etw.rs`，M1 与 M2 共用同一份会话代码。

### 3.1 启动序列（`EtwSession::start`，`etw.rs:95-207`）

```text
providers 非空校验
  → 同名残留会话探测并停止（session_exists → stop_named_session）
  → StartTraceW（私有实时会话；ERROR_ALREADY_EXISTS 时停旧会话并重试）
  → 逐提供程序 EnableTraceEx2（level=4, keywords=掩码）
  → OpenTraceW（PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD）
  → 起独立线程 ProcessTrace（线程名 usp-etw-<会话名 sanitize 后>）
```

关键实现细节：

- **残留清理**：`etw.rs:107-114` 在启动前用 `ControlTraceW(..., EVENT_TRACE_CONTROL_QUERY, ...)` 查询同名会话；存在则先 `stop_named_session`，避免上次异常退出留下的孤儿会话导致 `StartTraceW` 返回 `ERROR_ALREADY_EXISTS`（183）。`start` 内在 `ERROR_ALREADY_EXISTS` 时还有一次重试（`etw.rs:119-123`）。
- **失败即回滚**：`EnableTraceEx2`、`OpenTraceW`、线程创建任一失败，都会 `stop_named_session` / `CloseTrace` 后再返回错误（`etw.rs:142-145, 163-169, 179-186`）。
- **会话属性**（`TraceProperties::new`，`etw.rs:278-312`）：`EVENT_TRACE_PROPERTIES` 后紧跟 UTF-16 会话名；`Wnode.ClientContext = 2`（事件时间戳为系统时间 FILETIME/UTC）；`BufferSize = 64 KB`、`MinimumBuffers = 16`、`MaximumBuffers = 64`、`FlushTimer = 1`（秒）、`LogFileMode = EVENT_TRACE_REAL_TIME_MODE`。对应常量见 `constants.rs:81-86`。
- **上下文生命周期**：`CallbackContext` 以 `Arc` 持有 `RecordSink`，`logfile.Context` 存裸指针，`_logfile` 必须在 `ProcessTrace` 返回前保持有效（`etw.rs:66-84, 154-163`）。
- **权限映射**：`StartTraceW`/`EnableTraceEx2` 返回 `ERROR_ACCESS_DENIED` 时映射为 `USPError::PermissionDenied`，提示需要管理员或 LocalSystem 权限（`etw.rs:363-383`）。

### 3.2 停止序列（`EtwSession::stop`，`etw.rs:222-266`）

```rust
// backend/crates/collector-windows/src/etw.rs:229-252（摘录）
unsafe { CloseTrace(self.trace_handle); }              // 唤醒 ProcessTrace
let code = unsafe {
    ControlTraceW(self.session_handle, self.name.as_ptr(),
        properties.as_mut(), EVENT_TRACE_CONTROL_STOP) // 关闭会话
};
if let Some(thread) = self.thread.take() {
    match thread.join() { ... }                        // 回收消费线程
}
self.context = None;                                   // 关闭桥接生产端，通知分发排空
```

停止后还校验会话确实被移除：若 `ControlTraceW` 返回非 `ERROR_SUCCESS` 且非 `ERROR_WMI_INSTANCE_NOT_FOUND`（4201，`constants.rs:75-76`），或 `session_exists` 仍为真，则返回错误（`etw.rs:254-263`）。`Drop` 实现调用 `stop()` 兜底，确保任何路径都不遗留 ETW 会话（`etw.rs:269-275`）。

`session_exists_named(session_name)` 是对外公开的诊断接口，通过 QUERY 查询同名会话，无副作用（`etw.rs:331-348`）。

### 3.3 回调边界（`etw.rs:385-412`）

```rust
// backend/crates/collector-windows/src/etw.rs:387-401
unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    ...
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| sink.on_event(&*record)));
    if outcome.is_err() {
        error!("ETW record callback panicked; event dropped");
    }
}
```

`on_buffer` 把提供程序累计的 `EventsLost` 交给 `sink.on_events_lost` 记账（`etw.rs:403-412`）。双层 `catch_unwind`——ETW 层（`on_event`）与文件解码层（`FileCallbackContext::on_event`，`file_decode.rs:101-110`）——保证单个事件异常既不越过 FFI 边界，也不退出采集器。

---

## 4. 事件分类与解码

### 4.1 `classify(event_id)`（严格白名单）

`backend/crates/collector-windows/src/file_decode.rs:38-51`：

```rust
pub(crate) fn classify(event_id: u16) -> Option<Decoded> {
    match event_id {
        EVENT_FILE_NAME_CREATE | EVENT_FILE_NAME_DELETE => Some(Decoded::NameOnly),
        EVENT_FILE_CREATE          => Some(Decoded::Event(FileEventKind::Open)),
        EVENT_FILE_CREATE_NEW_FILE => Some(Decoded::Event(FileEventKind::Create)),
        EVENT_FILE_READ            => Some(Decoded::Event(FileEventKind::Read)),
        EVENT_FILE_WRITE           => Some(Decoded::Event(FileEventKind::Write)),
        EVENT_FILE_RENAME_PATH     => Some(Decoded::Event(FileEventKind::Rename)),
        EVENT_FILE_DELETE_PATH     => Some(Decoded::Event(FileEventKind::Delete)),
        EVENT_FILE_CLOSE           => Some(Decoded::Event(FileEventKind::Close)),
        _ => None,
    }
}
```

事件 ID 常量定义于 `constants.rs:44-65`（10/11 NameCreate/NameDelete、12 Create、13 Cleanup、14 Close、15 Read、16 Write、26 DeletePath、27 RenamePath、30 CreateNewFile）。未列出的 ID 一律忽略——例如 `OperationEnd`（24）、`QueryInformation`（22）、`SetInformation`（17），单测 `file_decode.rs:273-279` 明确列出 `[17,18,19,20,21,22,23,24,25,31,32,34,0,99]` 都必须返回 `None`。`NameOnly`（10/11）只更新关联缓存，不发布业务事件，否则一次重命名会因 27+11+10 重复记账（`file_decode.rs:291-297`）。

**语义说明**：事件 12 在 ETW 中名为 `Create`，但不携带处置方式（`FILE_OPEN`/`FILE_OVERWRITE_IF` 等），因此映射为 `FileEventKind::Open` 而非 `Create`，不声称是创建还是打开（`file_event.rs:56-62`）。真正的创建信号是事件 30。

### 4.2 `decode_record` 解码流程

`backend/crates/collector-windows/src/file_decode.rs:125-254`：

1. **提供程序过滤**：GUID 不匹配直接返回（`guid_matches`，`file_decode.rs:118-123, 127-130`）。
2. **分类与读写开关**：`classify` 为 `None` 返回；`Decoded::Event` 且被 `is_suppressed` 命中时计入 `read_write_skipped` 并返回（§5）。
3. **时间戳**：`time::filetime_to_utc(record.EventHeader.TimeStamp)` 后 `truncate_to_micros`；失败计 `decode_failures`（`file_decode.rs:143-148`）。
4. **TDH 解析**：`EventSchema::resolve(record)` 取得属性描述符；失败计 `decode_failures`（`file_decode.rs:149-152`）。每个事件 ID 首次出现时通过 `schema_seen: AtomicU64` 位掩码打印一次 schema 日志，避免刷屏（`file_decode.rs:73-74, 154-167`）。
5. **进程字段取自事件头**：`pid = record.EventHeader.ProcessId`，`pid == 0` 计 `decode_failures`；`tid = Some(ThreadId)`（`file_decode.rs:169-176`）。缓存回写可能记到系统进程名下，本采集器如实记录，不"纠正"为原始调用者。
6. **按属性名取值**（`file_decode.rs:178-182`）：

```rust
let file_object = schema.first_u64(record, &["FileObject"]);
let file_key    = schema.first_u64(record, &["FileKey"]);
let raw_path    = schema.first_string(record, &["FileName", "FilePath"]);
let path        = raw_path.as_deref().and_then(paths::normalize_nt_path);
```

   路径规范化把 NT 设备路径转为 Win32 盘符路径；失败即为缺失，不用原始值冒充。TDH 按属性名而非二进制偏移取值，因此 Windows 版本差异由 TDH 承担（审计 §3.4）。

7. **`NameOnly` 分支**：构造 `FileSignal::NameObserved { file_object, file_key, path, at }` 投递到桥接队列；队列满计 `bridge_dropped`，关闭不计丢失（`file_decode.rs:184-201`）。
8. **缺失标记**（`file_decode.rs:208-228`）：`path`、`raw_path`、`file_object` 任一为 `None` 就向 `missing` 推入 `file_fields::PATH` / `RAW_PATH` / `OBJECT_ID`（常量见 `file_event.rs:31-46`）。`io_size` 仅对 `kind.is_io()` 读取 `IOSize`；`create_attributes` 仅对 `Create`/`Open` 读取 `CreateAttributes`。
9. **投递**：构造 `RawFileEvent`（含 `provider_event_id`、`provider_event_version`）以 `FileSignal::Event` 调用 `bridge.try_offer`；`Accepted` 计 `decoded`，`DroppedFull` 计 `bridge_dropped`，`Closed` 不计（`file_decode.rs:230-253`）。

### 4.3 `FileCallbackContext`

定义于 `file_decode.rs:67-90`，由会话以 `Arc` 持有，回调通过 `EVENT_RECORD.UserContext` 取回；字段为 `metrics`、`bridge`、`include_read_write`、`schema_seen`。它同时实现 `RecordSink`（`file_decode.rs:101-116`）。

---

## 5. 解码层读写开关（`include_read_write` 的真实语义）

这是本模块最容易被误解的一点，务必准确理解。

**关键字掩码挡不住 Read/Write**（`file_decode.rs:92-99`、`config.rs:89-99`、审计 §3.3 实现补充）：

- 事件 15（Read）与 16（Write）同时受 `FILEIO`（0x20）门控；
- `FILEIO` 还覆盖 `Cleanup`（13）、`Close`（14）等**必需事件**，不能从默认掩码中移除；
- 因此单靠 `ENABLE_TRACE_PARAMETERS` 的 `MatchAnyKeyword` 无法排除读写——实测默认掩码下仍收到整机约 **9,000 事件/秒**的读写。

**真正的开关在解码入口**（`file_decode.rs:92-99`）：

```rust
/// 高频 `Read`/`Write` 是否应按配置跳过。
///
/// 关键字掩码**不能**可靠排除这两类事件：它们同时受 `FILEIO`（0x20）门控，
/// 而 `FILEIO` 还覆盖 `Cleanup`/`Close` 等必需事件。因此开关落在解码层，
/// 跳过数计入 `read_write_skipped`（有意过滤，不计为丢失）。
pub(crate) fn is_suppressed(kind: FileEventKind, include_read_write: bool) -> bool {
    kind.is_io() && !include_read_write
}
```

`decode_record` 在分类后立即调用（`file_decode.rs:135-141`）：

```rust
if let Decoded::Event(kind) = decoded {
    if is_suppressed(kind, context.include_read_write) {
        FileCollectorMetrics::inc(&context.metrics.read_write_skipped);
        return;
    }
}
```

因此关闭时读写事件**不进入桥接队列也不进入流水线**，只计入 `read_write_skipped`（有意过滤，`has_loss()` 不把它算作丢失，`file_metrics.rs:93-101`）。关键字侧在 `include_read_write=true` 时附加 `READ|WRITE`（0x100/0x200）位，但该位**不是本开关的生效机制**，只是让提供程序侧也按读写关键字使能。单测 `file_decode.rs:299-317` 验证：关闭时 Read/Write 被跳过，开启时放行，其余五类事件不受开关影响。

---

## 6. 有界桥接与背压

实现位于 `backend/crates/collector-core/src/bridge.rs`。泛型 `Bridge<T>` 供进程与文件共用类型、各自独立实例化（`bridge.rs:84-87`）：

```rust
pub type EventBridge = Bridge<RawProcessEvent>;
pub type FileEventBridge = Bridge<FileSignal>;
```

### 6.1 非阻塞投递

`Bridge::try_offer` 使用 `tokio::sync::mpsc::Sender::try_send`（`bridge.rs:52-68`），返回三种结果：

```rust
pub enum BridgeOffer {
    Accepted,     // 入队
    DroppedFull,  // 队列已满：必须计入指标
    Closed,       // 接收端已关闭（采集器正在停止），不计丢失
}
```

`channel<T>(capacity)` 用 `capacity.max(1)` 创建有界队列（`bridge.rs:70-82`）。**回调线程绝不阻塞**：队列满即丢弃并计数，避免 ETW 缓冲区积压导致真实丢事件（`bridge.rs:1-7`）。下游背压由流水线队列承担（`EventProducer::send` 的 `Accepted | Dropped | ProtectionFailed | Closed` 语义，审计 §3.6）。

### 6.2 独立队列

文件与进程各有一条桥接队列。单测 `bridge.rs:156-167`（`file_and_process_queues_are_independent`）验证：文件队列满时进程队列仍可正常投递。文件洪峰不会挤占进程事件的桥接容量，两类丢弃分别计数。

### 6.3 分发循环（`dispatch_loop`，`file_collector.rs:316-376`）

单线程按到达顺序处理 `FileSignal`：

```rust
while let Some(signal) = receiver.recv().await {
    let raw = match signal {
        FileSignal::NameObserved { file_object, file_key, path, at } => {
            lock(&cache).observe(file_object, file_key, &path, at);
            continue;
        }
        FileSignal::Event(raw) => raw,
    };
    ...
}
```

**顺序性至关重要**：`Create` 必须先于同句柄的 `Read`/`Write` 处理，否则路径无法关联（`file_collector.rs:318`）。`NameObserved` 只更新关联缓存，不产生事件。随后：

- `raw.validate()` 失败 → 计 `invalid`，跳过（`file_collector.rs:340-344`）；
- `resolve()` 后 `path.is_none()` → 计 `path_unresolved`；`!process.is_matched()` → 计 `process_unmatched`（两者事件仍保留，单测 `file_metrics.rs:140-146` 明确不算作 loss）；
- `sink.submit(resolved).await` 按 `SubmitOutcome` 分账：`Accepted → submitted`、`Dropped → pipeline_dropped`、`ProtectionFailed → pipeline_protection_failed`、`Closed → pipeline_closed` 并退出循环、`Err → sink_errors`（`file_collector.rs:354-373`）。

---

## 7. 采集器状态与健康

### 7.1 编排与状态机

`WindowsFileCollector` 结构见 `file_collector.rs:32-47`，字段包括 `config`、`sink`、`metrics`、`cache`、`tracker`、`session`、`bridge`、`dispatcher`、`device_id`、`state`、`last_error`、`probe`。

状态枚举 `CollectorState` 定义于 `backend/crates/collector-windows/src/lib.rs:58-81`：`Stopped / Starting / Running / Degraded / Stopping / Failed`（序列化为 snake_case）。

- **启动**（`start_with_device`，`file_collector.rs:107-192`）：幂等（Running/Degraded 直接返回）；置 `Starting`；**每次启动重建路径缓存**（旧关联不跨会话复用）；调用 `probe()` 检查权限与残留会话并记录 `elevated`/`stale_session`；未提升时告警；创建桥接队列与回调上下文；启动 ETW 会话；按需取共享 `tracker`；spawn 分发任务；置 `Running`。任一失败置 `Failed` 并写 `last_error`。
- **停止**（`stop_collector`，`file_collector.rs:194-255`）：置 `Stopping`；把会话停止放进 `spawn_blocking`（因为要 join 消费线程，不能占用异步执行器）；`drop(bridge)` 关闭生产端；以 `shutdown_timeout_ms` 为上限等待分发任务排空，超时返回 `USPError::Timeout`；最终置 `Stopped` 或 `Failed`。
- **Module 实现**（`file_collector.rs:297-314`）：`name()` 返回 `"collector-file"`；`start`/`stop` 委托上述方法；`health()` 返回 `ModuleHealth`。

### 7.2 健康映射

`health_status()`（`file_collector.rs:257-271`）：

| `CollectorState` | `HealthStatus` |
| --- | --- |
| `Starting` | `Starting` |
| `Running` 且 `snapshot.has_loss()` | `Degraded` |
| `Running` 且无 loss | `Healthy` |
| `Degraded` | `Degraded` |
| `Stopping` / `Stopped` | `Stopped` |
| `Failed` | `Unhealthy` |

`health_message()`（`file_collector.rs:273-294`）拼接 `state/session/elevated/read_write/process_tracking`、指标摘要，以及可用的缓存统计（hits/misses/evictions/objects）与 `last_error`，不含路径等敏感内容。

`status()` 返回 `FileCollectorStatus`（`lib.rs:113-127`）：`state`、`session_name`、`session_started_at`、`session_active`、`provider_enabled`、`include_read_write`、`process_tracking`、`last_error`、`metrics`（含可选 `path_cache`）。缓存统计用 `try_lock()` 获取，取不到锁时为 `None`，不阻塞状态读取（`file_collector.rs:86-88`）。

### 7.3 启动/停止顺序与健康任务（`bootstrap.rs`）

- **启动顺序**（`bootstrap.rs:46` 注释）：配置 → 日志 → 令牌 → 数据库 → 健康注册 → API。进程采集器先启动（`bootstrap.rs:141-200`），文件采集器后启动（`bootstrap.rs:202-274`）并从进程采集器取出**共享 tracker**（`bootstrap.rs:213-219`）；进程采集器未运行时告警并以无进程归因继续。两者启动失败默认降级（`required=false`），`required=true` 时关停 monitor 后强失败。
- **健康任务**（`bootstrap.rs:24-25, 351-372`）：`spawn_file_collector_health` 以 `COLLECTOR_HEALTH_INTERVAL = 10 秒` 周期刷新，只调用 `guard.health().await` 并更新 `HealthAggregator`，不改变采集行为；`MissedTickBehavior::Skip`。
- **优雅关闭**（`bootstrap.rs:303-349`）：先 abort 两个健康任务，然后**先停文件采集器**（它的进程归因依赖进程采集器实例表），再停进程采集器，接着 `monitor.shutdown()`、abort API、关闭数据库。

---

## 8. 配置项

`FileCollectorConfig` 定义于 `backend/crates/collector-core/src/config.rs:79-110`（`#[serde(default, deny_unknown_fields)]`），作为 `AppConfig.file_collector` 嵌入。默认值（`config.rs:112-126`）：

| 字段 | 默认值 | 含义 | 校验范围（`config.rs:128-168`） |
| --- | --- | --- | --- |
| `enabled` | `true` | 是否启用；关闭时其余功能照常 | — |
| `required` | `false` | 启动失败是否阻断服务；默认降级 | — |
| `session_name` | `"USP-FileCollector"` | ETW 会话名 | 非空、≤200 字节、且**不得等于进程会话名** `USP-ProcessCollector` |
| `include_read_write` | `false` | 是否采集高频 Read/Write（见 §5） | — |
| `bridge_capacity` | `16_384` | 桥接队列容量（事件数） | `64..=8_388_608` |
| `path_cache_capacity` | `16_384` | 路径关联缓存条目上限 | `64..=1_048_576` |
| `path_cache_ttl_sec` | `120` | 关联缓存存活时间（秒） | `1..=3_600` |
| `resolve_process_instance` | `true` | 是否按 PID 关联进程实例 | — |
| `shutdown_timeout_ms` | `5_000` | 停止时等待分发排空的最长时间（毫秒） | `100..=120_000` |

`validate()` 特别校验会话名不得与 `DEFAULT_SESSION_NAME`（`USP-ProcessCollector`）相同——同名会话会被后启动者抢占（`config.rs:140-145`）。`include_read_write` 默认关闭的理由在 `config.rs:89-99` 有明确注释：实测整机 Read+Write 约 9,000 事件/秒，是其它事件量级的上千倍，默认开启会压垮持久化。

`Session` 缓冲区参数不在配置中，而是编译期常量（`constants.rs:81-86`）：64 KB 缓冲、16–64 个缓冲、1 秒 FlushTimer。

---

## 9. 指标清单

`FileCollectorMetrics` 全部为单调递增原子量（`AtomicU64`, `Relaxed`），定义于 `backend/crates/collector-core/src/file_metrics.rs:9-38`；快照 `FileMetricsSnapshot` 见 `file_metrics.rs:70-89`。

| 字段 | 含义 | 递增位置 |
| --- | --- | --- |
| `decoded` | 解码成功并入桥接队列的事件数 | `file_decode.rs:249` |
| `decode_failures` | 解码失败（schema 不可用、时间戳异常、PID=0、panic） | `file_decode.rs:109,146,150,173` |
| `etw_events_lost` | ETW 报告的提供程序侧累计丢缓冲数，取最大值避免回退 | `observe_events_lost`（`file_metrics.rs:45-48`）；经 `on_events_lost`（`file_decode.rs:113-115`） |
| `bridge_dropped` | 桥接队列满而丢弃 | `file_decode.rs:195,250` |
| `invalid` | `raw.validate()` 失败被拒 | `file_collector.rs:342` |
| `path_unresolved` | 路径无法关联（事件仍保留） | `file_collector.rs:348` |
| `process_unmatched` | 进程实例未关联/复用拒绝（事件仍保留） | `file_collector.rs:351` |
| `submitted` | 成功交给下游流水线 | `file_collector.rs:355` |
| `pipeline_dropped` | 流水线背压丢弃 | `file_collector.rs:357` |
| `pipeline_protection_failed` | 受保护事件队列满投递失败 | `file_collector.rs:361` |
| `pipeline_closed` | 下游已关闭未能投递 | `file_collector.rs:365` |
| `sink_errors` | 下游返回错误 | `file_collector.rs:370` |
| `read_write_skipped` | 按配置主动跳过的高频 Read/Write（**有意过滤，不算丢失**） | `file_decode.rs:138` |
| `path_cache`（快照可选） | `PathCacheStats`：`insertions/hits/misses/evictions/expired/releases/objects/keys`（`file_resolver.rs:51-62`） | 由 `status()`/`health_message()` 传入 |

`has_loss()`（`file_metrics.rs:91-101`）把 `etw_events_lost`、`bridge_dropped`、`pipeline_dropped`、`pipeline_protection_failed`、`decode_failures`、`invalid`、`sink_errors` 视为丢失/异常；`path_unresolved`、`process_unmatched`、`read_write_skipped` **不计入**。`summary()`（`file_metrics.rs:103-118`）输出不含路径的紧凑串，供健康消息使用。

---

## 10. 已知限制

以下限制来自已实现代码的显式设计与审计记录，均非缺陷隐瞒：

1. **高频 Read/Write**：默认关闭（`include_read_write=false`）；开启后约 9,000 事件/秒，需通过 `bridge_capacity` 与流水线背压控制内存。
2. **路径关联可能失败**：`Read`/`Write`/`Close` 无路径，必须靠 `FileObject`/`FileKey` 关联；未观测过的对象保留事件但 `path` 缺失（`file_collector.rs:526-533` 单测）。缓存回写可能记到系统进程名下，采集器如实记录。
3. **RenamePath 只有新路径**：旧路径必须在写入新路径**之前**从缓存解析，否则会误把新路径当旧路径（`file_collector.rs:391-401`）。无法关联时标记 `old_path` 缺失。
4. **名称事件不发布**：`NameCreate`/`NameDelete`（10/11）只用于关联，避免与 27/26 重复记账。
5. **指针复用风险**：`Close` 时调用 `guard.release()` 释放映射，配合 TTL（120 秒）与容量上限（16,384）降低串号风险（`file_collector.rs:411-414`）。
6. **`size`/`file_attributes` 结构性不可得**：`IOSize` 是本次 I/O 传输长度、`CreateAttributes` 是创建时请求的属性位，都不是文件大小/属性；按审计 §3.5 恒标记缺失，不通过读取文件补全。
7. **进程归因依赖进程采集器**：未共享 tracker 时 `ProcessAttribution::Unmatched`（`file_collector.rs:434-436`）；启动顺序保证文件采集器后启动、关闭时先停。
8. **事件 12 语义**：映射为 `Open` 而非 `Create`，因 ETW 不携带处置方式；真正的创建信号是事件 30。
9. **`OperationEnd`（24）不订阅**：量最大（3.5 秒 ≈ 43,000）且无路径/文件对象，价值低。
10. **非管理员权限路径未实测**：审计 §3.11 明确该验证未执行；实现侧有 `ERROR_ACCESS_DENIED` → `PermissionDenied` 映射与启动前 `probe.elevated` 告警，但未做本机拒绝路径实测。
11. **会话参数不可配置**：缓冲区 64 KB / 16–64 缓冲 / 1 秒 FlushTimer 为编译期常量，洪峰调优需改代码。
12. **状态机不主动进入 `Degraded`**：当前 `start`/`stop` 路径只设置 `Stopped/Starting/Running/Stopping/Failed`；`Degraded` 分支由 `health_status()` 依据 `has_loss()` 产生 `HealthStatus::Degraded`，而非写入 `CollectorState`。
