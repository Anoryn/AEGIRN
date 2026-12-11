# 阶段 3 / M2：Windows 文件系统事件标准化（Event Normalization）

日期：2026-12-11
范围：`ResolvedFileEvent` → `UnifiedEvent` 的字段映射、操作语义、完整性标记、确定性事件 ID 与幂等
实现依据（仅以下源码，不引入推测数据）：

- `backend/crates/collector-core/src/file_normalize.rs`（`FileEventNormalizer::build` / `event_id` / `payload`、`ResolvedFileEvent`、`ProcessAttribution`、`path_source_name`）
- `backend/crates/collector-core/src/file_event.rs`（`FileEventKind`、`FileOperation` 映射、`is_io` / `is_rename`、`hex_id`、`file_fields`）
- `backend/crates/collector-core/src/instance.rs`（`InstanceTracker::resolve_pid`、`RecentExit`、`PidResolution`、PID 复用保护）
- `backend/crates/collector-core/src/file_metrics.rs`（采集指标全集）
- `backend/crates/event-model/src/payloads.rs`（`FilePayload`、`FileCollectorMetadata`、`FileOperation::as_str` / `parse`）
- `backend/crates/app/src/monitoring.rs`（`processing_dedup_config()` 与端到端测试中的归因自洽断言）
- `backend/crates/collector-windows/src/file_decode.rs` / `constants.rs`（事件 ID → `FileEventKind` 的解码分类）
- `docs/phase3/m2/architecture-audit.md`（去重修正说明与实测数据）

---

## 1. 标准化目标

文件事件标准化层位于「路径关联 + 进程归因」之后、「流水线投递」之前：`FilePipelineEventSink::submit` 调用 `FileEventNormalizer::build` 生成 `UnifiedEvent`，再交给既有 `EventProducer`（`file_pipeline_sink.rs:35-39`）。本层不读文件、不补全事实，目标固定为六条：

1. **复用既有模型**：沿用 M1 的 `usp_event_model::FilePayload`，只填充 M2 追加的可选字段，保持 JSON 向后兼容（`file_normalize.rs:3-6`；`payloads.rs:72-74`）。
2. **只用已解析事实**：路径无法确定时写空串并标记 `path`，绝不写入推测路径；进程实例关联失败时保留事件并标记 `process_instance`，不丢弃、不伪造（`file_normalize.rs:8-9`）。
3. **语义不越界**：`size` / `file_attributes` 是本数据源结构性不可得字段，恒定进入 `completeness`；ETW 的 `IOSize` 是本次 I/O 传输长度，`CreateAttributes` 是创建时请求的属性位，二者都不得冒充文件大小/文件属性（`file_event.rs:40-43`；`file_normalize.rs:205-207,221-223`；`architecture-audit.md §3.5`）。
4. **时间对齐**：事件时间与 `collector.recorded_at` 均截断到微秒，与 `DATETIME(6)` 和查询接口校验一致（`file_normalize.rs:7,147,231`；`file_event.rs:143-147`）。
5. **确定性幂等**：事件 ID 由固定字段确定性派生（UUID v5），重复投递与 WAL 重放得到同一 `event_id`，由数据库 `INSERT IGNORE` 吸收（`file_normalize.rs:5-6,119-138`；`architecture-audit.md §3.7`）。
6. **状态可自洽审计**：归因状态写入 `collector.process_attribution`，与事件外层 `process_instance_id` / `correlation_id` 及 `completeness` 三者必须一致（`monitoring.rs:998-1037`）。

`build` 的入口校验：`resolved.kind` 必须与 `resolved.raw.kind` 一致，否则返回 `USPError::InvalidInput`（`file_normalize.rs:142-146`）。

---

## 2. UnifiedEvent 字段映射表

`UnifiedEvent` 由 `UnifiedEvent::new(device_id, EventType::File, event_time, source, Severity::Info, payload)` 构造，随后 `build` 覆盖 `event_id`、填入 `process_instance_id` 与 `correlation_id`（`file_normalize.rs:159-172`；`model.rs:UnifiedEvent`）。

| 目标字段 | 位置 | 来源 / 取值规则 | 依据 |
| --- | --- | --- | --- |
| `event_id` | `UnifiedEvent` | `FileEventNormalizer::event_id(...)` 的 UUID v5，覆盖 `new()` 生成的 v4 | `file_normalize.rs:150-157,169` |
| `device_id` | `UnifiedEvent` | `FileEventNormalizer::new(device_id)` 持有的设备标识，构造时传入 | `file_normalize.rs:112-116,160` |
| `event_type` | `UnifiedEvent` | 固定 `EventType::File` | `file_normalize.rs:161` |
| `severity` | `UnifiedEvent` | 固定 `Severity::Info` | `file_normalize.rs:164` |
| **PID** | **不落地为独立字段** | `RawFileEvent.pid`（事件头 `ProcessId`）只用于①`event_id` 派生输入②`resolve_pid` 归因查询；`UnifiedEvent` 与 `FilePayload` 均无 `pid` 字段，查询侧文件过滤 `payload_pid` 为 `None` | `file_normalize.rs:152-156,211-212`；`payloads.rs:77-106`；`monitoring.rs:666-669` |
| `process_instance_id` | `UnifiedEvent` | `ProcessAttribution::instance_id()`：`Live` / `RecentExit` 带实例，`Unmatched` / `Mismatch` 为 `None` | `file_normalize.rs:56-63,170` |
| `correlation_id` | `UnifiedEvent` | `ProcessAttribution::correlation()`：与实例同步，来自继承的进程谱系关联标识 | `file_normalize.rs:65-72,171`；`instance.rs:264-272` |
| `parent_instance_id` | `UnifiedEvent` | 文件标准化不设置，保留 `new()` 的 `None` | `file_normalize.rs:159-172` |
| `event_time` | `UnifiedEvent` | `RawFileEvent::event_time()` = `recorded_at`，统一截断到微秒 | `file_normalize.rs:147,149,162`；`file_event.rs:149-152` |
| `ingest_time` / `schema_version` / `dedup_key` | `UnifiedEvent` | 由 `UnifiedEvent::new` 填充（入库时刻、schema 版本、`None`）；文件层不改写 | `model.rs:UnifiedEvent::new` |
| **路径** | `FilePayload.path` | `resolved.path.clone().unwrap_or_default()`：标准化 Win32 路径；无法解析为空串并标记 `path` | `file_normalize.rs:215`；`payloads.rs:79-80` |
| **原始路径** | `FilePayload.raw_path` | `raw.raw_path.clone()`：提供程序原值（通常 `\Device\HarddiskVolumeN\...`），未规范化 | `file_normalize.rs:216`；`payloads.rs:81-83` |
| 重命名前路径 | `FilePayload.old_path` / `old_raw_path` | `resolved.old_path` / `raw.raw_old_path`；仅重命名事件有意义，缺失时标记 `old_path` | `file_normalize.rs:217-218,196-198` |
| **操作类型** | `FilePayload.operation` | `resolved.kind.operation()` → `FileOperation`（见 §3） | `file_normalize.rs:214`；`file_event.rs:84-94` |
| **对象标识** | `FilePayload.object_id` | `raw.object_id()`，即 `file_object` 经 `hex_id` 格式化；64 位指针文本化（见 §5） | `file_normalize.rs:148,219`；`file_event.rs:154-157,187-189` |
| **大小** | `FilePayload.size` | **恒定 `None`**，`IOSize` 不填充；标记 `size` 结构性缺失 | `file_normalize.rs:221-222,206`；`payloads.rs:95-97` |
| **属性** | `FilePayload.collector.create_attributes` | `raw.create_attributes` 仅作创建请求位的取证原值；对外文件属性恒标记 `file_attributes` 缺失 | `file_normalize.rs:236,207`；`payloads.rs:131-133` |
| **来源** | `UnifiedEvent.source` | 固定 `ETW_FILE_SOURCE = "etw.kernel_file"`；提供程序名 `"Microsoft-Windows-Kernel-File"` 只写入 `collector.provider` 供诊断，不写入事件字段 | `file_normalize.rs:114-116,163,228`；`file_event.rs:48-51` |
| **完整性** | `FilePayload.completeness` | `missing` 经排序去重后的稳定标识集合（见 §7） | `file_normalize.rs:179-211,226` |
| 哈希 / 签名 / 风险标签 | `FilePayload.sha256` / `signature_status` / `risk_tags` | `None` / `0`（未校验）/ 空向量；本模块不做哈希或签名校验 | `file_normalize.rs:220,223-225` |
| 采集器元数据 | `FilePayload.collector` | `FileCollectorMetadata`：`provider`、`provider_event_id`、`provider_event_version`、`recorded_at`、`file_object`、`file_key`、`path_source`、`process_attribution`、`create_attributes` | `file_normalize.rs:227-237`；`payloads.rs:111-134` |

补充：`path_source_name()` 决定 `collector.path_source`——有 `path_source` 时取其 `as_str()`（`event` / `file_object` / `file_key`），无来源但有路径/原始路径时返回 `event`，否则 `None`（`file_normalize.rs:94-101`；`file_resolver.rs:34-42`）。

---

## 3. 操作类型映射（含事件 ID）

解码层把 ETW 事件 ID 分类为 `FileEventKind`（`file_decode.rs:39-50`），`FileEventKind::operation()` 再一对一映射到 `FileOperation`（`file_event.rs:84-94`）。`FileEventKind::as_str()` 用于 `event_id` 派生，`FileOperation::as_str()` 用于落库与查询过滤，两套文本口径一致（`file_event.rs:71-81`；`payloads.rs:156-190`）。

| 事件 ID（ETW） | 任务 | `FileEventKind` | `FileOperation` / `as_str()` | 是否自带路径 | 备注 |
| --- | --- | --- | --- | --- | --- |
| 30 | CreateNewFile | `Create` | `Create` / `create` | 是（`FileName`） | 真正的新建 |
| 12 | Create | `Open` | `Open` / `open` | 是（`FileName`） | 事件不携带处置方式，**按“打开”记录**，不得声称创建 |
| 15 | Read | `Read` | `Read` / `read` | 否 | 高频 I/O，`is_io() = true`，默认解码期跳过 |
| 16 | Write | `Write` | `Write` / `write` | 否 | 高频 I/O，`is_io() = true`，默认解码期跳过 |
| 27 | RenamePath | `Rename` | `Rename` / `rename` | 仅新路径 | 旧路径依赖关联缓存，缺失标记 `old_path` |
| 26 | DeletePath | `Delete` | `Delete` / `delete` | 是（`FilePath`） | 真实删除信号 |
| 14 | Close | `Close` | `Close` / `close` | 否 | 句柄关闭 |
| 10 / 11 | NameCreate / NameDelete | 不生成事件（`FileSignal::NameObserved`） | — | 是（`FileName`） | 仅用于 `FileKey` 路径关联，否则与 26/27 重复记账 |

未列出的事件 ID（例如 `OperationEnd` 24）被分类为 `None` 并忽略（`file_decode.rs:49`；`architecture-audit.md §3.3`）。`FileEventKind` 共 7 个可发布变体；`is_rename()` 仅 `Rename` 为真，`is_io()` 仅 `Read` / `Write` 为真（`file_event.rs:96-103`）。

`FileOperation` 枚举还包含 `Modify` / `Move` / `Access` / `AttributeChange`，其 `as_str()` 分别为 `modify` / `move` / `access` / `attribute_change`，`parse()` 大小写敏感、未知值返回 `None`；**本采集器不产生这四个值**（`payloads.rs:138-190`）。

---

## 4. 对象标识为何用字符串

内核 `FileObject` / `FileKey` 是 64 位指针，超出 JSON 数字的安全整数范围（IEEE 754 双精度仅能精确表示至 2^53）。若作为 JSON 数字写入，末尾精度会被截断，导致同一对象在不同事件中出现不同取值，破坏按对象关联与取证比对。因此 `hex_id(value: u64) -> String` 统一格式化为 `format!("0x{value:016x}")`：固定 `0x` 前缀 + 16 位小写十六进制，补零到固定宽度，便于按值检索与字符串比较（`file_event.rs:154-157,186-189`；`payloads.rs:89-93`）。测试断言 `hex_id(0) == "0x0000000000000000"`、`hex_id(0xffff_ab84_62d9_ad90) == "0xffffab8462d9ad90"`（`file_event.rs:255-261`）。同一值同时写入 `FilePayload.object_id` 与 `FileCollectorMetadata.file_object`，`file_key` 亦以相同格式落库（`file_normalize.rs:219,232-233`）。

---

## 5. 进程实例关联（不按 PID）与四种归因状态

### 5.1 为什么不能按 PID

PID 会复用，不能作为跨事件唯一标识。`InstanceId` 由「设备 + PID + 进程创建时间」经 UUID v5 确定性派生，创建时间相差 1 微秒即为不同实例（`instance.rs:171-184,472-483`）。`CorrelationId` 表示进程谱系：根进程由实例标识确定性派生，子进程继承父进程值，因此同一进程树内的事件归入同一调查链（`instance.rs:264-272,552-564`）。

文件事件没有创建事件，只能通过 `InstanceTracker::resolve_pid(pid, at)` 查询内存追踪表（`instance.rs:205-242`）：

- `pid == 0` 或 `u32::MAX`：直接 `unmatched`，连查询都不做；
- 命中存活实例：若 `at < created_at - 2s`（`CREATE_TIME_TOLERANCE_SEC = 2`），判定 PID 复用/时钟异常 → `mismatched`，**拒绝关联**；否则返回 `live`；
- 存活表未命中：回落到「近期退出」表（FIFO 容量 `RECENT_EXIT_CAPACITY = 2_048`、有效期 `RECENT_EXIT_TTL_SEC = 120` 秒），事件时间与退出时间差 ≤ 120 秒才命中 `recent`；
- 都不命中：`unmatched`。

这套保护保证“事件早于实例创建时间”时不会把文件事件错误挂到复用后的新进程上（`instance.rs:618-642`）。追踪表有容量上限并按插入顺序淘汰，近期退出表固定容量，均不随运行时长无界增长（`instance.rs:144-157,384-409,653-663`）。

### 5.2 四种归因状态

`ProcessAttribution` 的四个变体与写入 `collector.process_attribution` 的文本由 `as_str()` 固定（`file_normalize.rs:27-77`）：

| 状态 | `as_str()` | `instance_id()` / `correlation()` | `is_matched()` | `completeness` | 事件处置 |
| --- | --- | --- | --- | --- | --- |
| `Live` | `live_instance` | `Some` | `true` | 不标记 `process_instance` | 最可信，事件外层填入实例与关联 ID |
| `RecentExit` | `recent_exit` | `Some` | `true` | 不标记 | 迟到事件归因到刚退出的实例，可信度弱于存活 |
| `Unmatched` | `unmatched` | `None` | `false` | 标记 `process_instance` | 保留事件，不伪造实例 |
| `Mismatch` | `mismatch` | `None` | `false` | 标记 `process_instance` | PID 复用被拒绝，保留事件 |

端到端测试对落库结果做自洽断言：`live_instance` / `recent_exit` 必须带实例且不得标记缺失；`unmatched` / `mismatch` 必须不带实例且必须显式标记 `process_instance`；同一子进程的 create/rename 归因状态必须一致；测试进程未被追踪时删除事件的归因必须是 `unmatched`（`monitoring.rs:998-1057`）。并行下 tracker 是否命中属时序问题，由单元测试覆盖两种分支，端到端只验证结果自洽（`monitoring.rs:1000-1002`）。

注意：文件 I/O 可能被记到系统进程（PID 4）名下（缓存回写、延迟写），此时 PID 反映的是“内核代为执行”，采集器如实记录，不推断原始调用者（`file_event.rs:112-116`）。

---

## 6. 字段完整性规则（含结构性缺失）

`payload()` 按以下顺序构造 `missing`（`file_normalize.rs:175-211`）：

1. **过滤解码期标记**：对 `raw.missing` 逐项过滤——`path` 仅当 `resolved.path.is_none()` 保留、`raw_path` 仅当 `raw.raw_path.is_none()` 保留、`object_id` 仅当 `raw.file_object.is_none()` 保留，其余原样保留。这一步是关键修正：`Read` / `Write` / `Close` 自身不带路径，解码期会标记 `path` 缺失；若分发期已通过文件对象/文件键关联补全路径，就不能再声称 `path` 缺失，否则完整性标记失真（`file_normalize.rs:176-189,337-355`）。`raw_path` 即使路径被补全仍确实缺失，必须保留标记。
2. **补齐当前事实**：`resolved.path` 为空 → 加入 `path`；`raw.raw_path` 为空 → 加入 `raw_path`；`is_rename()` 且 `old_path` 为空 → 加入 `old_path`；`raw.file_object` 为空 → 加入 `object_id`；`!process.is_matched()` → 加入 `process_instance`（`file_normalize.rs:190-204`）。
3. **恒定结构性缺失**：无条件加入 `size` 与 `file_attributes`（`file_normalize.rs:205-207`）。理由：`IOSize` 是本次 I/O 传输长度，`CreateAttributes` 是创建时请求的属性位，均非文件大小/真实属性；补全它们只能靠读取文件，而本模块明确禁止（`file_event.rs:40-43`；`architecture-audit.md §3.5`）。
4. **规范化**：`missing` 转 `String`，`sort()` 后 `dedup()`，保证输出稳定（`file_normalize.rs:209-211`；`push()` 辅助函数自行去重，`file_normalize.rs:242-246`）。

`file_fields` 常量全集（写入 `completeness` 的稳定标识，`file_event.rs:30-46`）：

| 常量 | 文本 | 含义 |
| --- | --- | --- |
| `PATH` | `path` | 标准化路径未解析（值为空串） |
| `RAW_PATH` | `raw_path` | 提供程序原始路径缺失 |
| `OLD_PATH` | `old_path` | 重命名事件缺旧路径 |
| `OBJECT_ID` | `object_id` | 文件对象标识缺失 |
| `FILE_SIZE` | `size` | 结构性缺失（恒定） |
| `FILE_ATTRIBUTES` | `file_attributes` | 结构性缺失（恒定） |
| `PROCESS_INSTANCE` | `process_instance` | 进程实例未关联或不可信 |

`RawFileEvent::validate()` 拒绝不可用事件（`pid == 0`、`pid == u32::MAX`、记录时间年份不在 1000..=9999），返回 `Err` 时调用方必须记录并丢弃（`file_event.rs:164-176`）。这与“关联失败保留事件”是两种不同情形：前者是非法输入，后者是合法事件的信息缺口。

补充：`sha256` 为 `None` 但 `file_fields` 中没有对应常量，因此它不进入 `completeness`；`signature_status = 0` 表示“未校验”，`risk_tags` 为空（`file_normalize.rs:220-225`）。

---

## 7. 确定性 event_id 与幂等

`event_id` 使用固定命名空间 `FILE_EVENT_NAMESPACE = 0x3d719c58_2a44_4f0b_b6e2_5a17_8c93_0d64`，与进程事件命名空间不同，避免两类事件碰撞（`file_normalize.rs:24-25`）。派生公式为（UUID v5）：

```
name = "usp/file-event/{device_id}/{kind.as_str()}/{pid}/{event_time.timestamp_micros()}/{object_id.unwrap_or('-')}/{path.unwrap_or('-')}"
event_id = Uuid::new_v5(FILE_EVENT_NAMESPACE, name.as_bytes())
```

（`file_normalize.rs:119-138`）。`build` 传入的实参为：`self.device_id`、`resolved.kind`（已校验等于 `raw.kind`）、`raw.pid`、**截断到微秒**的 `event_time`、`raw.object_id()`（十六进制文本）与 `resolved.path`（标准化路径），缺失项以 `-` 占位（`file_normalize.rs:142-157`）。注意 `raw_path`、`old_path`、`file_key` **不参与** ID 派生。

性质与验证：

- 相同输入必然同一 UUID；重复投递得到同一 `event_id`（`file_normalize.rs:419-435`）。
- 不同操作、不同路径得到不同 ID（同上测试）。
- 微秒截断先于派生，保证 ID 与库内 `DATETIME(6)` 精度一致。
- WAL 重放与数据库 `INSERT IGNORE` 依赖该确定性即可吸收重复，无需新增去重机制（`architecture-audit.md §3.7`；`monitoring.rs:1135-1190` 端到端用例：按 `event_id` 精确比对，重复写入一批同 ID 事件后计数仍为 1）。

---

## 8. 文件类型为何关闭窗口去重

流水线默认对事件启用 120 秒窗口去重；`processing_dedup_config()` 为 `file` 类型插入 `DedupPolicy { enabled: false, ..Default::default() }`，显式关闭（`monitoring.rs:22-37`）。原因：同一文件在一秒内的多次写会产生**完全相同**的载荷（同设备、同 PID、同路径、同操作、同时间精度），窗口去重会把这些**独立事实合并成一条，等于丢事件**（`monitoring.rs:24-26`；`architecture-audit.md` 第 27–31 行“必须修正的既有行为”）。

关闭去重是安全的，因为幂等性不依赖窗口去重，而由另一套机制保证：确定性 `event_id`（§7）+ 数据库 `INSERT IGNORE`（`file_normalize.rs:5-6`；`architecture-audit.md §3.7`）。换言之：**去重窗口防的是“重复投递”，却误伤了“真实重复操作”；文件类型改用事件 ID 幂等，只防重复投递、不丢真实操作**。去重策略仅作用于 `ProcessingSink`，不改变采集层的丢弃记账。

---

## 9. 采集指标与丢失审计

`FileCollectorMetrics` 全部为单调递增原子量（`AtomicU64`, `Ordering::Relaxed`），`FileMetricsSnapshot` 为其快照（`file_metrics.rs:9-89`）：

| 字段 | 含义 |
| --- | --- |
| `decoded` | 从 ETW 收到并通过解码的原始事件数 |
| `decode_failures` | 解码失败（schema 不可用、关键字段异常）事件数 |
| `etw_events_lost` | ETW 报告的真实丢缓冲事件数（`observe_events_lost` 用 `fetch_max`，不回退） |
| `bridge_dropped` | 有界桥接队列满而丢弃的事件数 |
| `invalid` | 校验失败被拒绝的事件数 |
| `path_unresolved` | 路径无法通过事件或文件对象关联确定的事件数（事件仍保留） |
| `process_unmatched` | 进程实例未关联（含 PID 复用拒绝）的事件数（事件仍保留） |
| `submitted` | 成功交给下游（进入流水线队列）的事件数 |
| `pipeline_dropped` | 流水线背压丢弃的事件数 |
| `pipeline_protection_failed` | 受保护事件在队列满时投递失败的事件数 |
| `pipeline_closed` | 下游已关闭时未能投递的事件数 |
| `sink_errors` | 下游返回错误的事件数 |
| `read_write_skipped` | 按配置主动跳过的高频 `Read` / `Write` 事件数（有意过滤，不计为丢失） |
| `path_cache` | 快照中的可选路径关联缓存统计（`Option<PathCacheStats>`，缺省不序列化） |

`has_loss()` 只在 `etw_events_lost`、`bridge_dropped`、`pipeline_dropped`、`pipeline_protection_failed`、`decode_failures`、`invalid`、`sink_errors` 任一大于 0 时为真；`path_unresolved` / `process_unmatched` / `read_write_skipped` 单独增加**不**计为丢失（`file_metrics.rs:91-101,140-146`）。`summary()` 输出不含路径等敏感内容的紧凑描述（`file_metrics.rs:103-118`）。端到端测试要求解码/投递计数前进、ETW 丢事件/解码失败/无效事件/下游错误为 0，并断言 `decoded + bridge_dropped + read_write_skipped >= submitted + pipeline_dropped`，确保丢弃如实计入审计而非静默消失（`monitoring.rs:1109-1133`）。

---

## 10. 单元测试覆盖清单

以下均为源码内已实现的测试（非计划项）：

**`file_normalize.rs`（标准化，`file_normalize.rs:248-457`）**

- `write_event_maps_to_file_payload_and_associates_the_process`：写事件映射、进程关联、`EventType::File` / source / device、路径与对象标识、`size` 为 `None` 且 `size` / `file_attributes` 显式标记、无 `path` 标记、`live_instance` / `path_source=event`。
- `missing_path_produces_empty_string_and_explicit_marker`：路径缺失写空串并标记 `path` / `raw_path`，但保留 `object_id`。
- `associated_path_clears_the_decode_time_missing_marker`：分发期补全路径后清除解码期 `path` 标记，`raw_path` 仍保留。
- `rename_without_old_path_is_marked_not_invented`：重命名缺旧路径时标记 `old_path` 且不编造。
- `rename_with_old_path_exposes_both_paths`：新旧路径（含原始路径）同时暴露、无 `old_path` 标记。
- `unmatched_process_keeps_the_event_and_marks_the_gap`：归因不匹配时外层无实例/关联 ID，标记 `process_instance`，状态为 `mismatch`。
- `recent_exit_attribution_is_labelled_distinctly`：`recent_exit` 带实例 ID、状态文本正确。
- `event_id_is_stable_for_repeated_delivery`：重复投递 ID 相同，不同操作/不同路径 ID 不同。
- `kind_mismatch_is_rejected`：`resolved.kind` 与原始不一致时报错。
- `path_source_reports_association_channel`：`file_object` / `event` / `None` 三种来源文本。

**`file_event.rs`（模型，`file_event.rs:210-299`）**

- `kinds_map_to_stable_operations`：7 个变体的 `as_str()` 全部断言；仅 `Read` / `Write` 为 `is_io()`。
- `object_ids_are_fixed_width_hex_strings`：固定 16 位十六进制格式。
- `validation_rejects_unusable_pid_and_time`：`pid=0` / `u32::MAX` / 越界年份被拒绝。
- `missing_markers_are_deduplicated`：重复 `mark_missing` 只保留一项。
- `file_name_is_never_fabricated`：路径缺失时 `file_name()` 返回 `None`。
- `micros_truncation_matches_database_precision`：微秒截断与库精度一致。

**`instance.rs`（归因，`instance.rs:426-664`）**：实例 ID 确定性与 PID 无关、退出匹配、PID 复用产生两个实例、过期创建时间不误绑新实例、无创建事件的退出、父实例仅父在追踪表时解析、进程链共享 `correlation`、独立进程不同 `correlation`、重复 start 计数、容量上限淘汰最早、遗漏退出计数，以及四个 `resolve_pid` 用例：命中存活实例、拒绝早于创建时间的事件、迟到事件命中近期退出、未知 PID 报 `unmatched`；近期退出缓存有界。

**`payloads.rs`（模型兼容，`payloads.rs:267-392`）**：`file_payload_roundtrips_with_m2_fields`（含 `as_str()` / `completeness` / `process_attribution`）、`legacy_file_payload_still_deserializes`（阶段 2 载荷无 M2 字段仍可反序列化）。

**`file_metrics.rs`（指标，`file_metrics.rs:121-147`）**：`snapshot_reflects_counters_and_loss`（丢失计取最大值不回退、`has_loss()` 为真）、`unresolved_paths_alone_are_not_reported_as_loss`。

**`file_pipeline_sink.rs`（投递，`file_pipeline_sink.rs:46-166`）**：`file_events_reach_the_existing_pipeline`（10 条事件全部到达）、`closed_pipeline_is_reported_as_closed`、`submitted_payload_is_a_file_payload`。

**`monitoring.rs`（端到端，`monitoring.rs:625-1465`）**：`real_file_events_reach_wal_mysql_and_recover_after_restart`（create/open/rename/delete/close 五类事件、原始与标准化路径并存、结构缺失显式标记、重命名新旧路径、归因自洽断言、WAL/批量写入指标、丢弃审计恒等式、`event_id` 重复投递幂等、停止后无遗留会话、重启恢复）、`real_file_read_write_events_resolve_paths_by_association`（默认不订阅读写；开启后 read/write 路径来自 `file_object` / `file_key` 关联，事件本身无路径）。综合流水线测试见 `real_pipeline_commits_to_mysql_and_faults_on_unreadable_wal` 与 `publishes_real_wal_only_pipeline_stops`。

---

## 11. 与实测数据的对应关系

`architecture-audit.md §3.3` 的探针证据（Windows 11 26100，`Microsoft-Windows-Kernel-File`）是 §3 映射表的来源：Read+Write（15/16）约 9,000 事件/秒，默认不订阅；`OperationEnd`（24）约 43,000，不订阅；`Create`（12）+ `CreateNewFile`（30）约 400；`Close` + `QueryInformation` 约 1,300；`DeletePath`（26）+ `RenamePath`（27）个位数。`Read` / `Write` / `Close` 无路径、`RenamePath` 仅新路径、`NameCreate` / `NameDelete` 仅用于关联三条结论，直接决定了 `path` / `old_path` 的缺失标记逻辑。联调修正表明关键字掩码无法单独排除读写（二者同受 `FILEIO` 门控），开关落在解码层的 `is_suppressed`，跳过计入 `read_write_skipped`（`architecture-audit.md` 第 163–169 行）。
