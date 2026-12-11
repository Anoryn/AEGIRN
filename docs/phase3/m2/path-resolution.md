# USP 阶段 3 / M2：Windows 文件系统事件路径解析

> 实现基线：`backend/crates/collector-core`、`backend/crates/collector-windows`、`backend/crates/event-model`。本文只描述当前代码已实现的行为；未实现的能力不作推断。实测依据见 `docs/phase3/m2/architecture-audit.md` §3.3。

## 1. 问题陈述

`Microsoft-Windows-Kernel-File` 的路径不是所有事件的固有属性：

- `Read`（15）、`Write`（16）、`Close`（14）不含路径，只带 `FileObject` / `FileKey`（`backend/crates/collector-core/src/file_event.rs:7-24`，`docs/phase3/m2/architecture-audit.md:111-114`）。
- `RenamePath`（27）只携带 `FilePath`，即**新路径**；旧路径必须由关联缓存提供（`docs/phase3/m2/architecture-audit.md:121-122,134-145`）。
- `DeletePath`（26）携带 `FilePath`、文件对象与文件键，是真实删除信号（`docs/phase3/m2/architecture-audit.md:121,137`）。
- `Create`（12）、`CreateNewFile`（30）携带 `FileName`；`NameCreate`（10）、`NameDelete`（11）携带 `FileName` 与 `FileKey`，是文件键关联的主要来源（`backend/crates/collector-core/src/file_event.rs:7-24`）。

因此路径解析的本质是：把**先前已观测到的路径**按文件对象或文件键关联到**当前无路径事件**，并在关联失败时显式标记缺失，而不是拼接、猜测或读取文件内容（`backend/crates/collector-core/src/file_event.rs:1-5`，`backend/crates/collector-core/src/file_normalize.rs:1-10`）。

## 2. NT 设备路径 → Win32 路径规范化

解码阶段先取提供程序原值，再尝试规范化：

```text
raw_path = schema.first_string(record, &["FileName", "FilePath"])
path     = raw_path.as_deref().and_then(paths::normalize_nt_path)
```

见 `backend/crates/collector-windows/src/file_decode.rs:178-182`。字符串通过 TDH 按属性名读取，不依赖固定二进制偏移；`FileName` / `FilePath` 实测为 `UnicodeString`（`TDH_INTYPE_UNICODESTRING = 1`），`first_string` 也接受 `ANSISTRING`，空串按缺失处理（`backend/crates/collector-windows/src/tdh.rs:19-36,201-227`；`docs/phase3/m2/architecture-audit.md:171-178`）。ANSI 路径经 `MultiByteToWideChar(CP_ACP, ...)` 转换，不按 UTF-8 猜测（`backend/crates/collector-windows/src/tdh.rs:312-345`）。

`normalize_nt_path` 的实际分支（`backend/crates/collector-windows/src/paths.rs:79-113`）：

1. 空串 → `None`。
2. 第二个字节为 `:` 的盘符绝对路径（如 `C:\...`）原样返回。
3. `\\?\` 前缀仅剥离前缀后返回。
4. `\??\` 前缀剥离后返回。
5. `\SystemRoot\` 用环境变量 `SystemRoot` 展开，缺失时回退 `C:\Windows`。
6. `\Device\...` 通过 `QueryDosDeviceW` 枚举 A:–Z: 得到设备→盘符映射，按**长前缀优先**匹配后拼接盘符；映射表用 `OnceLock` 缓存（`backend/crates/collector-windows/src/paths.rs:115-139`）。
7. 纯文件名或无法映射的设备路径 → `None`，不构造伪路径。

原始值与标准化值分别保留：`raw_path` 写提供程序原值，`path` 写 Win32 值；规范化失败时 `path = None` 但 `raw_path` 仍可取证（`backend/crates/event-model/src/payloads.rs:70-84`）。

## 3. 文件对象 / 文件键双索引关联缓存

`FilePathCache` 同时维护两个索引（`backend/crates/collector-core/src/file_resolver.rs:83-97`）：

- `objects: HashMap<u64, Entry>`：内核文件对象指针，句柄级、最精确；
- `keys: HashMap<u64, Entry>`：文件键（FCB），跨句柄标识同一文件对象；
- `order: VecDeque<Queued>`：按观测时间排队的 FIFO 顺序，用于容量淘汰与重建；
- `Entry { path, observed_at }`：只保存已观测的标准化路径与时间。

关联结果 `ResolvedPath { path, source }` 带 `PathSource`，取值为 `event` / `file_object` / `file_key`，写入 `FileCollectorMetadata.path_source`，不把关联值伪装成事件自带路径（`backend/crates/collector-core/src/file_resolver.rs:22-49`；`backend/crates/collector-core/src/file_normalize.rs:227-237`）。

三个操作：

- `observe(file_object, file_key, path, at)`：路径 `trim` 后为空则不写；否则分别写对象索引与键索引（标识为 `None` 时跳过对应侧），追加队列项并计入 `insertions`（`backend/crates/collector-core/src/file_resolver.rs:133-175`）。
- `resolve(file_object, file_key, at)`：先查文件对象，未命中再查文件键；命中返回 `PathSource::FileObject` 或 `PathSource::FileKey`，否则 `misses += 1` 并返回 `None`（`backend/crates/collector-core/src/file_resolver.rs:177-204`）。
- `release(file_object, file_key)`：删除对象与文件键条目并计入 `releases`；注释明确关闭句柄后不再产生 I/O，释放文件键用于缩小“指针复用串号”窗口，其它句柄的对象条目不受影响（`backend/crates/collector-core/src/file_resolver.rs:206-221`）。

## 4. 名称事件只用于关联，不发布

事件 10/11 被分类为 `Decoded::NameOnly`，不构造 `RawFileEvent`；仅当规范化路径存在时投递 `FileSignal::NameObserved { file_object, file_key, path, at }`（`backend/crates/collector-windows/src/file_decode.rs:29-51,184-201`；`backend/crates/collector-core/src/file_event.rs:191-208`）。分发循环收到该信号后只执行 `cache.observe(...)` 并 `continue`，不调用 sink、不计入 `decoded`（`backend/crates/collector-windows/src/file_collector.rs:326-338`）。

这样避免一次重命名产生 27 + 11 + 10 三条业务事件；单元测试 `name_events_never_publish_business_events` 与 `name_observations_update_the_cache_without_publishing` 固化了该行为（`backend/crates/collector-windows/src/file_decode.rs:291-297`；`backend/crates/collector-windows/src/file_collector.rs:635-674`）。

## 5. 重命名前后路径顺序

`resolve()` 对重命名采用严格顺序（`backend/crates/collector-windows/src/file_collector.rs:378-401`）：

1. 若 `raw.old_path` 为空，先用当前事件的 `file_object` / `file_key` 调 `guard.resolve(...)` 得到**旧路径**；
2. 再用 `raw.path`（事件 27 的新路径）调 `guard.observe(...)` 更新缓存。

代码注释指出：若先观测新路径，同一文件对象已指向新路径，旧路径会被误报为新路径。测试 `rename_reports_both_paths_from_association` 验证了 `old_path = C:\Temp\old.txt`、`path = C:\Temp\new.txt`，且后续 `Read` 跟随新路径（`backend/crates/collector-windows/src/file_collector.rs:535-546`）。

当前实现中 `raw_old_path` 在解码与 `resolve()` 中均为 `None`，因此 `FilePayload.old_raw_path` 目前为空；重命名旧路径仅以标准化形式提供（`backend/crates/collector-windows/src/file_decode.rs:230-246`；`backend/crates/collector-core/src/file_normalize.rs:217-218`）。

## 6. Close 释放与对象指针复用风险

`Close`（14）自身无路径。分发时它先按普通事件尝试关联出 `path`，随后调用 `guard.release(raw.file_object, raw.file_key)` 再释放缓存（`backend/crates/collector-windows/src/file_collector.rs:402-415`）。

缓存注释如实记录限制：若 `Close` 事件被丢弃，内核可能复用同一对象指针，之后的 I/O 事件会被关联到旧路径，直到该对象再次 `Create` 覆盖或 TTL 到期（`backend/crates/collector-core/src/file_resolver.rs:14-15`）。此外，每次启动都会重建缓存，避免旧会话关联跨会话复用（`backend/crates/collector-windows/src/file_collector.rs:115-119`）。

## 7. 原始路径与标准化路径并存

`FilePayload` 同时保留两套口径（`backend/crates/event-model/src/payloads.rs:70-106`）：

| 字段 | 含义 |
| --- | --- |
| `path` | 标准化 Win32 路径；无法确定时写空串并标记 `path` |
| `raw_path` | 提供程序原值（通常 `\Device\HarddiskVolumeN\...`） |
| `old_path` | 重命名前标准化路径，来自关联 |
| `old_raw_path` | 重命名前原始路径（当前采集链路不填充） |
| `object_id` | `FileObject` 指针的十六进制字符串 |

64 位指针用 `hex_id` 格式化为固定 16 位十六进制文本（如 `0xffffab8462d9ad90`），避免 JSON 数字精度丢失（`backend/crates/collector-core/src/file_event.rs:154-189`）。`path_source` 记录 `event` / `file_object` / `file_key`，使下游能区分“事件自带”与“关联补全”（`backend/crates/collector-core/src/file_normalize.rs:93-102`）。

## 8. 关联失败时的显式缺失标记

解码期根据 `path` / `raw_path` / `file_object` 是否为 `None` 写入 `missing`（`backend/crates/collector-windows/src/file_decode.rs:208-217`）。分发期若 `resolved.path.is_none()`，计数 `path_unresolved` 并继续投递事件（`backend/crates/collector-windows/src/file_collector.rs:346-349`）。

标准化时关键规则是：**已被分发期关联补全的字段不得再声称缺失**（`backend/crates/collector-core/src/file_normalize.rs:175-189`）：

- `path` 缺失标记按 `resolved.path.is_none()` 重新判定，因此解码期的 `path` 标记在关联成功后被清除；
- `raw_path` 仍按 `raw.raw_path.is_none()` 判定，关联不会补出原始路径；
- 重命名且 `old_path` 为空时补 `old_path` 标记；
- `file_object` 为空时补 `object_id` 标记；
- 进程未关联补 `process_instance`；
- `size` 与 `file_attributes` 为本数据源结构性缺失，始终标记；`IOSize` 是传输长度，不冒充文件大小（`backend/crates/collector-core/src/file_event.rs:40-43`；`backend/crates/collector-core/src/file_normalize.rs:190-207`）。

`completeness` 最终排序去重后写入载荷（`backend/crates/collector-core/src/file_normalize.rs:209-211`）。路径无法确定时 `payload.path` 为空串，但 `object_id` 仍保留用于追溯（`backend/crates/collector-core/src/file_normalize.rs:325-335`）。

## 9. 有界、TTL 与 rebuild_order

配置默认值与校验范围（`backend/crates/collector-core/src/config.rs:100-105,112-126,151-159`）：

| 参数 | 默认值 | 配置校验范围 | 实现硬约束 |
| --- | --- | --- | --- |
| `path_cache_capacity` | `16_384` | `64..=1_048_576` | `capacity.max(1)` |
| `path_cache_ttl_sec` | `120` | `1..=3_600` | `ttl_sec.min(86_400)` |

容量控制（`enforce_capacity`，`backend/crates/collector-core/src/file_resolver.rs:236-259`）：

- 当 `objects.len() + keys.len() > capacity` 时，从 `order` 队首弹出；
- 仅当队项记录的 `observed_at` 与当前条目一致才真正删除并计入 `evictions`，避免淘汰已被 `observe` 刷新的新值（队列中的陈旧项直接跳过）；
- 当 `order.len() > (objects.len() + keys.len()).saturating_mul(2) + 64` 时调用 `rebuild_order()`：从两个索引重建队列并按 `observed_at` 排序，防止历史条目长期堆积（`backend/crates/collector-core/src/file_resolver.rs:260-278`）。

TTL 在 `lookup()` 中判定：`(at - entry.observed_at).num_seconds() > ttl_sec` 即视为过期，计入 `expired` 并删除对应索引条目（`backend/crates/collector-core/src/file_resolver.rs:223-235`）。`PathCacheStats` 暴露 `insertions / hits / misses / evictions / expired / releases / objects / keys`，并进入采集器健康状态文本（`backend/crates/collector-core/src/file_resolver.rs:51-62`；`backend/crates/collector-windows/src/file_collector.rs:284-289`）。

## 10. 单元与实测证据

单元测试覆盖（`backend/crates/collector-core/src/file_resolver.rs:289-364`；`backend/crates/collector-windows/src/file_collector.rs:515-674`；`backend/crates/collector-core/src/file_normalize.rs:325-383`）：

- `resolves_reads_by_file_object`：对象索引命中；
- `falls_back_to_file_key_when_object_unknown`：对象未命中时回退文件键；
- `unknown_object_is_a_miss_without_fabrication`、`unknown_object_yields_no_path`：未观测到即缺失；
- `entries_expire_after_the_ttl`：TTL 到期；
- `cache_is_bounded_and_evicts_oldest`：有界并淘汰最旧；
- `close_releases_both_object_and_key` / `close_releases_the_object_mapping`：Close 释放；
- `reobserved_object_wins_over_stale_value`：重复观测覆盖旧值；
- `empty_paths_are_never_cached`：空路径不入库；
- `write_event_inherits_the_path_of_its_create`：Create → Write 关联；
- `rename_reports_both_paths_from_association`：重命名新旧路径顺序；
- `associated_path_clears_the_decode_time_missing_marker`：关联成功后清除解码期 `path` 标记；
- `rename_without_old_path_is_marked_not_invented`：旧路径不可得时标记缺失。

实测序列（Windows 11 26100，管理员会话，`docs/phase3/m2/architecture-audit.md:124-147`）：

| 事件 | 字段证据 | 对解析器的含义 |
| --- | --- | --- |
| 15 Read | `obj` / `key` / `IOSize`，无路径 | 走关联缓存 |
| 27 RenamePath | `obj` / `key` / `FilePath`，且 `FilePath` **只有新路径** | 旧路径先查缓存，再 observe 新路径 |
| 11 NameDelete / 10 NameCreate | `FileName` / `FileKey` | 只更新关联，不发布业务事件 |
| 26 DeletePath | `FilePath` / `obj` / `key` | 事件自带路径，可发布 Delete |

该实测直接支持本文三条核心结论：`Read`/`Write`/`Close` 必须关联；`RenamePath` 旧路径只能关联；名称表变化不重复记账（`docs/phase3/m2/architecture-audit.md:141-147`）。
