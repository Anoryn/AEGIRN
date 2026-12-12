# 阶段 4 / M5-A 现有事件与数据模型审计

审计日期：2026-12-12（源码快照）
审计范围：仅基于当前仓库源码的静态审计，不运行程序、不连接数据库、不推断缺失数据为恶意。
证据口径：所有结论均给出 `文件:行号`；对“当前源码中不存在某实现”的判断同时给出检索口径说明。

---

## 一、结论摘要

1. **可以可靠检测的是“可观测事实”，不是“恶意结论”。** 网络侧可可靠观测协议、地址、端口、方向、字节计数（受 `completeness` 约束）与频次/熵等派生事实；DNS 侧可可靠观测查询名、查询类型、四态结果、应答地址与耗时（同样受 `completeness` 约束）。是否构成风险必须依赖阈值、基线或外部情报，不能由字段本身直接推出。
2. **不可可靠检测的内容**：网络负载内容（HTTP/TLS/SNI/文件传输内容）、加密 DNS（DoH/DoT）查询、进程归因失败时的“哪个进程做的”、DNS NXDOMAIN 与“查询成功但无该类型记录”的细分（`query_status` 已合并为 `no_records`）、连接状态异常（`state` 为方向派生值）。
3. **进程关联的可信主键是 `process_instance_id`，不是 PID，也不是网络事件的 `correlation_id`。** 网络事件在归因成功时每次都新生成 `CorrelationId::new()`（`backend/crates/collector-core/src/network_normalize.rs:94-98`），并不继承进程谱系；DNS 事件则继承追踪器的谱系关联 ID（`backend/crates/collector-windows/src/dns_collector.rs:441-455`）。
4. **`completeness` 非空不等于查询失败，空不等于“进程已归因”。** 网络/DNS 标准化器都会把 `process_instance` 归因失败写进 `completeness`（`network_normalize.rs:155-159`、`dns_normalize.rs:354-356`）；DNS 的 `no_records`/`timeout` 也会把 `answer_ips` 写进 `completeness`（`dns_normalize.rs:329-338`）。
5. **检测结果已有可复用结构但尚未形成闭环。** `AlertPayload`（`payloads.rs:299-307`）、`UnifiedEvent::alert`（`model.rs:122-133`）、`RiskEventPayload`（`payloads.rs:309-335`）和 `security_alert` 表（`0001_init.sql:79-97`）均存在；`correlation`/`detection` crate 当前仍是骨架（`correlation/src/lib.rs:1-2`、`detection/src/lib.rs:1-2`），且当前源码检索未见 `security_alert` 仓储写入路径。

---

## 二、逐项审计发现

### 1. `NetworkPayload` 完整字段、语义、来源与空值风险

字段定义见 `backend/crates/event-model/src/payloads.rs:196-218`；采集器元数据定义见 `payloads.rs:220-229`；实际填充见 `backend/crates/collector-core/src/network_normalize.rs:126-203`；原始模型的 Option 字段见 `backend/crates/collector-core/src/network_event.rs:62-81`；解码期缺失标记见 `backend/crates/collector-windows/src/network_decode.rs:178-200`。

| 字段 | 语义/来源 | 是否可能为 None/空/占位 |
| --- | --- | --- |
| `protocol: String` | 原始协议枚举的稳定文本，来自 `NetworkProtocol::as_str`（`network_event.rs:20-35`），写入 `"tcp"/"udp"/"unknown"`（`network_normalize.rs:178`） | 不会为 None；`"unknown"` 表示未知协议，不应等同于 TCP/UDP |
| `local_addr: String` | `raw.local_addr.to_string()`；原始为 `Option<IpAddr>`（`network_event.rs:69`） | **可能为空串**：缺失时 `unwrap_or_default()` 写入 `""`（`network_normalize.rs:179-182`），并以 `completeness` 中的 `local_addr` 标记 |
| `local_port: u16` | `raw.local_port.unwrap_or(0)`（`network_normalize.rs:183`） | **可能为 0**：0 是缺失占位，不是真实端口；须检查 `completeness` 含 `local_port` |
| `remote_addr: String` | `raw.remote_addr.to_string()`（`network_normalize.rs:184-187`） | 同 `local_addr`，可能为 `""` |
| `remote_port: u16` | `raw.remote_port.unwrap_or(0)`（`network_normalize.rs:188`） | 可能为 0；API 过滤层也拒绝 `remote_port=0`（`backend/crates/app-api/src/events.rs:817-820`） |
| `direction: String` | `NetworkDirection::as_str`：`outbound/inbound/datagram_send/datagram_recv/other`（`network_event.rs:37-60`），写入 `network_normalize.rs:189` | 不会为 None；`other` 语义弱 |
| `bytes_sent/bytes_recv: u64` | 优先用按 `conn_id` 归并的累计值 `raw.bytes_sent/bytes_recv`（`network_event.rs:75-77`）；缺失时按方向把单条 `raw.bytes` 放在发送或接收一侧，另一侧为 0（`network_normalize.rs:163-170`） | **可能为单条记录值而非连接累计值**；若 `completeness` 含 `bytes` 则不得做连接级流量结论 |
| `state: String` | 由方向与事件 ID 派生：outbound→`connect`，inbound→`accept`，`event_id==13` 的 Other→`closed`，其余→`observed`（`network_normalize.rs:171-176`） | 不是提供程序给出的权威连接状态；不能据此判断 RST/超时等异常 |
| `completeness: Vec<String>` | 缺失字段稳定标识集合；空表示所需元数据全部取得（`payloads.rs:206-208`） | **非空也可能是归因失败**（`network_normalize.rs:155-159`）；且不覆盖负载内容（根本没有该字段） |
| `pid: Option<u32>` | 提供程序直接给出的 PID，未做归因修正（`payloads.rs:209-214`）；当前标准化器总是写 `Some(raw.pid)`（`network_normalize.rs:194`） | 归一化后不缺失；采集分发任务会丢弃 `pid==0` 或 `u32::MAX` 的原始网络事件（`backend/crates/collector-windows/src/network_collector.rs:343-345`）；`pid==4`（System）仍保留 |
| `collector: Option<NetworkCollectorMetadata>` | 旧数据兼容字段（`payloads.rs:215-217`）；当前标准化器总写入 provider/event_id/event_version/conn_id/attribution（`network_normalize.rs:195-201`） | 旧数据可能为 None；`conn_id` 自身为 Option（`payloads.rs:227`）；`attribution` 为 `live_instance/unmatched/mismatch`（`network_normalize.rs:42-47`）且网络侧**不产生** `recent_exit`（`network_collector.rs:369-386`） |

补充：网络载荷明确“仅元数据、不含负载”，并有测试断言序列化结果不含 `payload_data`（`payloads.rs:193`、`payloads.rs:398-416`）。

### 2. `DnsPayload` 完整字段与 `query_status`/`completeness`/`attribution` 语义

字段定义见 `payloads.rs:231-269`；填充逻辑见 `backend/crates/collector-core/src/dns_normalize.rs:320-392`；四态定义与判定见 `backend/crates/collector-core/src/dns_event.rs:100-146`；原始事件字段与缺失标记见 `dns_event.rs:22-38`、`dns_event.rs:169-193`；服务侧 PID 来源见 `backend/crates/collector-windows/src/dns_decode.rs:109-115`。

| 字段 | 语义/来源 | 是否可能为 None/空/占位 |
| --- | --- | --- |
| `query_name: String` | 原样保留大小写、末尾点、非 ASCII（`payloads.rs:235-236`；`dns_normalize.rs:363-364`）；归一化副本仅用于配对（`dns_event.rs:205-211`、`dns_event.rs:243-246`） | 原始校验拒绝空名与超过 255 字符（`dns_event.rs:219-231`）；标准化器在缺失时回落 `""`（`dns_normalize.rs:364`），规则使用前仍需防御 |
| `query_type: String` | 已知类型用助记符（`A/AAAA/...`），未知类型写十进制文本（`dns_event.rs:148-167`）；`0` 时写 `"0"` 并标记 `query_type`（`dns_normalize.rs:344-347`） | 可能是纯数字字符串；不可假定一定是助记符 |
| `answer_ips: Vec<String>` | 只来自结束事件 `QueryResults`；缺失或为空即空数组，禁止占位地址（`dns_event.rs:239-240`；`dns_normalize.rs:329-338`） | **可能为空**：`no_records`、`timeout`、无结束事件均如此，且会标记 `answer_ips` |
| `response_code: u16` | 由 `collector.status_code: Option<u32>` 转成 `u16`，超过范围写 `u16::MAX`（`dns_normalize.rs:367-369`） | 缺失时写 `0` 并标记 `response_code`（`dns_normalize.rs:340-343`）；**存在截断风险**，原始值应看 `collector.status_code`（`payloads.rs:264-266`、`dns_normalize.rs:387`） |
| `duration_ms: u64` | 开始到结束的毫秒差；未配对到开始事件为 None，写入时 `unwrap_or(0)`（`dns_normalize.rs:69-70`、`dns_normalize.rs:348-350`、`dns_normalize.rs:370`） | **0 可能表示缺失**，必须结合 `completeness` 中 `duration_ms` |
| `query_status: String` | 四态 `success/no_records/failure/timeout`（`payloads.rs:243-245`；`dns_event.rs:100-123`）。判定顺序：状态码优先，状态缺失才按地址是否为空推断（`dns_event.rs:125-140`） | `no_records` 合并了 NXDOMAIN、Windows `DNS_INFO_NO_RECORDS` 与“状态 0 但空应答”；`timeout` 包含配对超时，不必然是 DNS 服务超时（`dns_event.rs:54-68`） |
| `completeness: Vec<String>` | 合并开始/结束事件的缺失标记，并追加 `answer_ips/response_code/query_type/duration_ms/client_pid/process_instance` 等（`dns_normalize.rs:322-360`；标记常量见 `dns_event.rs:22-38`） | **非空不等于失败**：`no_records` 和未归因都会产生标记 |
| `collector: Option<DnsCollectorMetadata>` | provider/event_id/event_version/status_code/attribution（`payloads.rs:257-269`）；当前标准化器总写入（`dns_normalize.rs:373-389`） | 旧数据可 None；`attribution` 为 `live_instance/recent_exit/unmatched/mismatch`（`backend/crates/collector-core/src/file_normalize.rs:27-77`） |
| `pid: Option<u32>` | 真正发起查询的 PID；客户端事件取事件头，服务侧事件取 `ClientPID`（`dns_event.rs:176-177`、`dns_decode.rs:109-115`；`payloads.rs:252-254`） | **可能缺失**：服务侧无 `ClientPID` 时为 None 并标记 `client_pid`（`dns_decode.rs:111-115`；`dns_normalize.rs:351-353`）；原始校验拒绝 0/`u32::MAX`（`dns_event.rs:226-228`），但**不拒绝 4** |

### 3. 进程与网络/DNS 事件的关联字段

- `pid`：
  - 网络：提供程序直接给出且未修正（`payloads.rs:209-214`），归一化事件恒为 `Some(pid)`（`network_normalize.rs:194`）；0/`u32::MAX` 在采集分发阶段被丢弃（`network_collector.rs:343-345`），4 保留。
  - DNS：客户端事件取事件头 PID，服务侧（3016/3018）取 `ClientPID`（`dns_event.rs:92-98`、`dns_decode.rs:109-115`）；可为 None（`dns_normalize.rs:351-353`）。
  - 语义边界：**PID 是辅助属性，禁止跨事件关联**（`ids.rs:63-66`、`payloads.rs:9`）。
- `process_instance_id`（事件外层）：
  - `InstanceId` 由 UUIDv5 确定性派生，输入为 `device_id + pid + 进程创建时间(微秒)`（`backend/crates/collector-core/src/instance.rs:171-184`；命名空间 `instance.rs:20-23`），因此 PID 复用会产生不同实例（`instance.rs:472-483`）。
  - 注入位置：进程事件 `normalize.rs:89-92`；网络事件 `network_normalize.rs:120-122`；DNS 事件 `dns_normalize.rs:314-316`。
  - 网络归因只接受存活实例（`network_collector.rs:369-386`），DNS 还接受 `recent_exit`（`dns_collector.rs:432-457`）；两者均对时间异常判定 `mismatch` 并拒绝关联（`instance.rs:205-242`）。
- `correlation_id`（事件外层）：
  - 定义用于把进程/文件/网络/告警归入同一调查链（`backend/crates/app-common/src/ids.rs:67-70`）；进程链根由实例 ID 确定性派生，子进程继承父链值（`instance.rs:44-48`、`instance.rs:267-272`），进程事件在 `normalize.rs:92` 注入。
  - **网络事件在归因成功时每次新建随机 `CorrelationId::new()`**（`network_normalize.rs:94-98`），并写入外层（`network_normalize.rs:122`）；它不是进程谱系关联 ID，不应被规则当作跨事件链键。
  - DNS 事件的关联 ID 来自追踪器归因结果（`dns_collector.rs:441-455`），与进程链一致。
- “提供程序给出但关联失败” vs “完全缺失”：
  - **给出但关联失败**：网络 `pid=Some(4/真实 PID)`、`process_instance_id=None`、`collector.attribution=unmatched/mismatch`、`completeness` 含 `process_instance`（`network_normalize.rs:94-100`、`121-122`、`155-159`、`200`）；DNS 同理（`dns_normalize.rs:314-316`、`351-356`、`388`）。事件仍保留，不得丢弃。
  - **完全缺失**：DNS 服务侧事件无 `ClientPID` 时 `pid=None` 且 `completeness` 含 `client_pid`（`dns_decode.rs:109-115`；`dns_normalize.rs:351-353`）。网络侧归一化后不存在“PID 完全缺失”的保留事件（0/`u32::MAX` 被丢弃，`network_collector.rs:343-345`）。
  - 当前源码未提供“进程提供程序给出 PID，但追踪器因容量淘汰而忘记实例”的显式区分标记；统一表现是 `unmatched`（`instance.rs:384-409`、`network_collector.rs:373-386`）。

### 4. `DeviceId`/`InstanceId`/`CorrelationId`/`event_id` 的生成与生命周期

- 三种 ID 的类型定义与通用 `new() = Uuid::new_v4()` 见 `backend/crates/app-common/src/ids.rs:4-15`、`ids.rs:62-70`。
- `DeviceId`：第一版为本机生成并持久化的 UUID（`ids.rs:62`），作为事件、实例、关联命名的设备域。
- `InstanceId`：类型层面可由 `new()` 随机生成，但**生产链路实际使用 UUIDv5 确定性派生**（`instance.rs:171-184`）；生命周期绑定一次进程创建，退出/复用后不复用同一实例（`instance.rs:300-369`）。
- `CorrelationId`：进程链根 UUIDv5 派生、子进程继承（`instance.rs:267-272`）；网络事件使用随机 v4 单事件值（`network_normalize.rs:94-98`）；`UnifiedEvent::alert` 可显式传入关联 ID（`model.rs:122-133`）。
- `event_id`：`UnifiedEvent::new` 默认 `Uuid::new_v4()` 并填充 `ingest_time/schema_version`（`model.rs:83-108`）；生产标准化器均覆盖为确定性 UUIDv5：进程 `normalize.rs:41-58`，网络 `network_normalize.rs:71-87`，DNS `dns_normalize.rs:271-293`。数据库主键为 `(event_id, event_time)`（`0001_init.sql:67`），批量写入 `INSERT IGNORE` 吸收重放重复（`backend/crates/storage/src/batch_writer.rs:224-250`）。`dedup_key` 是独立的可选哈希（`model.rs:110-120`），不能替代 `event_id` 语义。

### 5. 现有 API 查询能力

入口与参数见 `backend/crates/app-api/src/events.rs:20-58`、`events.rs:100-220`、`events.rs:304-337`；SQL 下推见 `backend/crates/storage/src/repositories/event_repo.rs:224-242`、`event_repo.rs:338-503`。

支持：
- 外层字段：`start/end`、`event_type`、`severity`、`device_id`、`process_instance_id`、`event_id`、`order`（asc/desc）、`page_size`、`cursor`（`events.rs:20-58`、`events.rs:222-273`）。
- 时间窗：最大 7 天、微秒对齐、递增，`page_size` 1..=100 且默认 50（`events.rs:119`、`events.rs:178-189`）；cursor 为 keyset 分页（`event_repo.rs:479-497`）。
- payload 过滤：`pid`（`event_repo.rs:400-405`）、进程 `action`（`event_repo.rs:406-413`）、文件 `operation/path/path_prefix`（`event_repo.rs:414-431`）、网络 `protocol/local_address/remote_address/remote_port`（`event_repo.rs:432-455`）、DNS `dns_query_name`（等值或 `%.suffix`，含 LIKE 转义，`event_repo.rs:456-466`、`event_repo.rs:506-518`）、`dns_query_type`、`query_status`（`event_repo.rs:467-478`）。网络与 DNS 过滤不可混用，且会自动收窄或拒绝事件类型冲突（`events.rs:152-173`、`event_repo.rs:356-369`）。
- 列表响应只返回摘要投影，不含 payload/命令行/证据（`event_repo.rs:293-306`；测试断言 `events.rs:494-498`、`events.rs:896-904`）。

不支持（当前源码未见对应查询参数或 SQL 条件）：`bytes_sent/bytes_recv`、`direction`、`state`、`answer_ips`、`response_code`、`duration_ms`、`completeness`、`collector.attribution`、事件外层 `correlation_id`、`parent_instance_id`、`source`、`schema_version`、`dedup_key`、关键词全文检索（`events.rs:420` 明确拒绝 `keyword=unindexed`），以及任何风险/告警字段。按 IP/域名的查询仅覆盖 `remote_addr/local_addr` 与 `query_name`，且不覆盖 DNS 应答 IP。

### 6. 数据库表、字段、索引与 payload 存储

- 事件主表 `security_event`：列见 `backend/migrations/0001_init.sql:54-77`；`payload JSON NOT NULL`（`0001_init.sql:65`）；主键 `(event_id, event_time)` 与 `idx_type_time/idx_severity_time/idx_correlation/idx_process/idx_dedup`（`0001_init.sql:67-72`）；追加 `idx_event_time_id`、`idx_device_event_time`（`backend/migrations/0002_event_query_indexes.sql:1-4`）；按 `event_time` 分区（`0001_init.sql:74-77`）。
- 写入路径：`BatchWriter` 用 `INSERT IGNORE INTO security_event (... payload ...)` 写入，`event.payload` 原样绑定为 JSON（`backend/crates/storage/src/batch_writer.rs:228-243`）。详情查询对超大 payload 返回 NULL：`JSON_STORAGE_SIZE(payload) <= 65536`（`event_repo.rs:316-322`）。
- 其他已定义表：`device_registry`（`0001_init.sql:4-19`）、`identity_user`（21-32）、`process_instance`（34-52）、`security_alert`（79-97）、`file_event`（99-115）、`network_connection`（117-135）、`network_dns_event`（137-149）、`audit_log`（151-165）、`system_ingest_stat`（167-177）、`system_setting`（179-184）。
- 风险/告警相关：迁移中存在 `security_alert`（`0001_init.sql:79-97`）与 `file_event.risk_tags`（`0001_init.sql:110`），但**没有独立的 risk/detection 表**；当前 `backend/crates` 全文检索 `security_alert` 仅命中迁移定义，未见仓储写入/查询路径。`RiskEventPayload` 的命中包括定义/导出（`payloads.rs:316`、`event-model/src/lib.rs:17`）以及 M5-D 的落库幂等测试（`backend/crates/storage/tests/m5_risk_event_idempotency.rs:1`、`...:15`、`...:53`）；该测试验证的是经既有 `BatchWriter` 持久化与幂等，不是生产检测规则对它的消费。
- 专用表 `file_event/network_connection/network_dns_event` 在迁移中定义，但当前标准化流水线写入的是 `security_event.payload`（`batch_writer.rs:228-243`）；`backend/crates` 检索未见这三个表的仓储写入实现。审计结论以实际写入路径为准，不以“表存在”推断数据可用。

### 7. 四类 Lane 的事件传递方式与 sink 接口

- `CollectorLane` 四值 `Process/File/Network/Dns`，顺序固定（`backend/crates/event-pipeline/src/isolation.rs:39-69`）。
- `LaneSet::new` 为每条 lane 创建独立有界 `tokio::sync::mpsc` 队列与独立状态/审计（`isolation.rs:354-393`）；默认容量/权重 process 16384/3、file 32768/2、network 16384/3、dns 8192/2（`isolation.rs:169-195`），总容量上限 1000 万（`isolation.rs:211-235`）。
- `LaneProducer::send` 复用 `queue::enqueue_event`，满队列按 `QueueFullPolicy::Reject` 拒绝并唤醒调度器（`isolation.rs:545-562`）；各 lane 独立水位/丢弃/审计（`isolation.rs:238-273`、`isolation.rs:456-491`），聚合健康只用于总览，不能替代单 lane 判定（`isolation.rs:275-339`）。
- `Intake` 把共享队列兼容路径与 lane 路径统一为 `send`（`backend/crates/event-pipeline/src/intake.rs:19-33`）；两类路径的投递语义一致（`intake.rs:1-9`）。
- sink 接口：通用消费者 `EventSink::consume`（`backend/crates/event-model/src/sink.rs:19-32`）；采集侧 `ResolvedEventSink`（`collector-core/src/sink.rs:46`）、`NetworkEventSink`（`network_sink.rs:51-55`）、`DnsEventSink`（`dns_normalize.rs:401-406`）、`ResolvedFileEventSink`（`file_sink.rs:15`）。流水线接入实现均调用标准化器后用 `Intake::send` 投递并映射结果（`pipeline_sink.rs:54-64`、`network_sink.rs:39-49`、`dns_sink.rs:44-54`）。
- 说明：任务书提到的 `collector-core/src/bridge.rs` 是 ETW 回调线程到异步分发任务的**通用有界桥接队列**（`bridge.rs:1-7`、`bridge.rs:52-82`），进程/文件类型别名见 `bridge.rs:84-87`；原始事件转 `UnifiedEvent` 与进程关联注入实际发生在 `normalize.rs`、`file_normalize.rs`、`network_normalize.rs`、`dns_normalize.rs`（见上文逐项证据）。

### 8. 可复用的检测结果数据结构

- `AlertPayload`：`rule_id/title/trigger_event_id/evidence`（`payloads.rs:299-307`）；`UnifiedEvent::alert` 构造 `EventType::Alert`、`source="detection.engine"` 并可带 `correlation_id`（`model.rs:122-133`；测试 `model.rs:192-203`）。
- `RiskEventPayload`：当前源码已新增，包含 `rule_id/rule_version/risk_level/reason/confidence/evidence/source_event_ids/detected_at/source_event_time`（`payloads.rs:309-335`），并已在 event-model 中导出（`event-model/src/lib.rs:17`）。其注释明确“风险事件是标准 `UnifiedEvent`，经既有流水线 → WAL → MySQL 落库，不新开持久化路径、不改数据库结构”（`payloads.rs:309-313`）。当前命中还包括 `storage/tests/m5_risk_event_idempotency.rs:1`、`...:15`、`...:53`，该测试构造 `Alert + RiskEventPayload` 验证既有 `BatchWriter` 幂等落库；审计时未见生产检测规则代码消费该结构。
- `correlation` crate 与 `detection` crate 当前均为骨架文件，分别只有两行注释（`correlation/src/lib.rs:1-2`、`detection/src/lib.rs:1-2`），不能假设存在可复用的规则引擎/关联数据结构。
- `security_alert` 表提供 `alert_id/rule_id/severity/status/title/description/device_id/correlation_id/trigger_event_id/evidence_json/...`（`0001_init.sql:79-97`），但当前源码未见仓储实现；因此**检测结果的现实落点仍是 `security_event.payload` JSON**，而非该表。

---

## 三、可可靠检测清单（事实层可靠；风险判定仍需策略）

以下“可靠”指字段来源、语义与缺失标记明确；规则仍需阈值/基线/允许列表才能称为风险结论。

1. **网络连接频次与端口/地址聚集**：依据 `event_time/device_id/protocol/remote_addr/remote_port/direction`，在窗口内统计连接数、不同远端数、不同端口数。前提：`completeness` 不含 `remote_addr/remote_port/bytes`（`network_normalize.rs:134-154`），地址非 `""`、端口非 0。证据字段：`event_id/event_time/device_id/protocol/direction/remote_addr/remote_port/pid/process_instance_id/completeness`。
2. **指定协议+端口的连通事实与外联方向**：依据 `protocol/remote_port/direction` 的精确值（`network_normalize.rs:171-189`）；适合“是否发生/数量多少”的事实规则。
3. **DNS 查询事实与频次**：依据原样 `query_name`、`query_type` 与 `event_time/device_id`；规则比较前必须自行做小写化与去末尾点的**归一化副本**，不得改写入库原值（`dns_event.rs:205-211`、`dns_normalize.rs:363-364`）。
4. **DNS 四态结果统计**：`success/no_records/failure/timeout` 语义固定且互斥（`dns_event.rs:100-123`、`dns_normalize.rs:371`）；可可靠统计某域名/类型的失败率、超时率、无记录率。
5. **DNS 应答地址观测**：`answer_ips` 非空时是结束事件给出的真实应答（`dns_normalize.rs:329-338`）；可可靠检测“解析到指定 IP/IP 段”（需外部情报才能判定恶意）。
6. **进程谱系内事件聚合**：进程事件与 DNS 事件的 `correlation_id` 来自同一谱系（`instance.rs:267-272`、`dns_collector.rs:441-455`）；网络事件只能用 `process_instance_id` 与进程事件对齐，见下一节约束。

---

## 四、仅低置信度清单（可产出线索，不可直接定案）

1. **把网络行为归因到具体进程后判定恶意**：当 `collector.attribution=unmatched/mismatch` 或 `pid=4` 时，只能说“观察到来自 PID x 的连接”，不能说“进程 x 实施了攻击”（`payloads.rs:209-214`、`network_normalize.rs:94-100`、`network_collector.rs:369-386`）。
2. **基于字节量的大流量外传**：仅当 `completeness` 不含 `bytes` 时 `bytes_sent/bytes_recv` 才是按 `conn_id` 归并的累计值；否则是单条事件的 `raw.bytes` 且对端为 0（`network_event.rs:73-77`、`network_normalize.rs:150-170`）。
3. **连接异常状态判定**：`state` 是方向/事件 ID 派生（`network_normalize.rs:171-176`），不是权威 TCP 状态；不能据此判定 RST、半开连接或异常断开。
4. **DNS `timeout` 作为网络故障/攻击证据**：`timeout` 包含“开始后未配对到结束事件”的配对超时，结束事件缺失也会产生该状态（`dns_event.rs:66-68`、`dns_normalize.rs:176-195`）；它证明查询发生过，但不证明 DNS 服务异常。
5. **DNS NXDOMAIN 判定**：`query_status=no_records` 合并了 NXDOMAIN、`DNS_INFO_NO_RECORDS` 与状态 0 空应答（`dns_event.rs:54-64`、`dns_event.rs:125-145`）；需要细分时必须读 `collector.status_code`。
6. **高熵域名/疑似 DGA**：`query_name` 原样可得，但缺乏权威域名分类、时间基线与允许列表；只能给出低置信度线索。
7. **网络事件之间的调查链关联**：网络 `correlation_id` 为逐事件随机值（`network_normalize.rs:94-98`）；不得用它把多条网络连接归为同一攻击链。

---

## 五、缺失信息清单

1. **网络负载内容缺失**：模型明确仅元数据（`payloads.rs:193`、`payloads.rs:220`），测试断言无 `payload_data`（`payloads.rs:398-416`）。没有 HTTP URL、Header、TLS SNI/证书、传输文件哈希等；网络元数据检测不是完整内容检测。
2. **加密 DNS 不可见**：当前 DNS 模型只消费 3006/3008/3016/3018，明确不消费 3009/1001 等语义未证实事件（`dns_event.rs:7-18`）；DoH/DoT 查询不会自然出现在该 DNS 事件中。**不得把“没有 DNS 事件”报告为 DNS 异常。**
3. **用户/主机上下文缺失**：网络/DNS payload 只有 PID（可能没有），没有用户 SID/账户名；进程事件才有 `user_name/user_sid`（`payloads.rs:21-31`），且网络/DNS 未把这些信息复制到 payload。
4. **网络侧近期退出进程归因缺失**：网络归因只接受存活实例（`network_collector.rs:376-386`），而 DNS 支持 `recent_exit`（`dns_collector.rs:451-455`）；迟到网络事件可能无 `process_instance_id`。
5. **DNS 原始状态码精度风险**：`response_code: u16` 可能把 `u32` 截断为 `u16::MAX`（`dns_normalize.rs:367-369`），原始值只在 `collector.status_code`（`payloads.rs:264-266`）。
6. **查询能力缺口**：列表 API 不能按 `answer_ips/bytes/completeness/attribution/correlation_id` 等字段过滤（见第二节第 5 项）；无法靠现有 API 做这些字段的回溯检索。
7. **检测结果闭环缺口**：`correlation`/`detection` crate 为骨架（`correlation/src/lib.rs:1-2`、`detection/src/lib.rs:1-2`）；`RiskEventPayload` 目前仅见定义、导出与 M5-D 幂等落库测试（`payloads.rs:316`、`event-model/src/lib.rs:17`、`storage/tests/m5_risk_event_idempotency.rs:53`），未见生产检测规则消费；`security_alert` 表未见仓储写入。当前没有已实现的检测规则引擎可供复用。
8. **采集完整性不可从单条事件推断**：网络/DNS 指标区分了“有意抑制”、丢事件与未归因（`network_metrics.rs:60-68`、`dns_metrics.rs:77-86`），但这些指标不在事件 payload 中；规则不得用“事件少/没有”推断攻击或安全。

---

## 六、字段语义风险（最容易误用之处）

1. **`completeness` 非空常被误读为“查询失败/数据恶意”。** 它同时承载 provider 元数据缺失、配对缺失和进程归因缺失（`network_normalize.rs:128-161`、`dns_normalize.rs:322-360`）；DNS 的 `no_records` 本身也会标记 `answer_ips`（`dns_normalize.rs:336-338`）。
2. **`completeness` 为空也不等于“进程已归因”。** 空白只表示所需元数据齐全的语义由字段注明（`payloads.rs:206-208`），但网络/DNS 把 `process_instance` 失败也放进去；若未失败则确实为空，不能由此推断“检测上下文完整”——仍缺负载内容。
3. **`correlation_id` 在网络事件中是逐事件随机值，不是进程链。** 进程/DNS 继承谱系（`instance.rs:267-272`、`dns_collector.rs:441-455`），网络新生成（`network_normalize.rs:94-98`）。跨事件关联必须用 `process_instance_id`；PID 仅辅助。
4. **`pid=4`（System）与“归因成功”不是一回事。** 网络保留真实 PID 4（`network_normalize.rs:194`；`network_collector.rs:343-345` 仅丢弃 0/`u32::MAX`），DNS 原始校验同样不拒绝 4（`dns_event.rs:226-228`）；`collector.attribution` 才能说明是否命中实例。
5. **`query_status=no_records` 合并多种语义，`timeout` 可能是配对产物。** NXDOMAIN/无记录/状态 0 空应答合并（`dns_event.rs:129-145`）；配对超时仍产出 `timeout` 事件（`dns_normalize.rs:176-195`），两者都不能直接等同“域名不存在”或“DNS 服务异常”。
6. **占位值 0/`""` 与真实值混淆风险。** 网络地址/端口缺失写 `""`/0（`network_normalize.rs:179-188`），DNS 缺失 `duration_ms` 写 0（`dns_normalize.rs:370`），缺失 `response_code` 写 0（`dns_normalize.rs:367-369`）；规则必须先检查 `completeness`。
7. **`state` 与 `bytes` 都不是“看起来那样”。** `state` 由方向和事件 ID 派生（`network_normalize.rs:171-176`）；`bytes_sent/bytes_recv` 在 SEND/RECV 未启用时是单条事件值（`network_normalize.rs:163-170`）。

---

## 七、对 M5 检测规则设计的约束建议

1. **规则输出形态**：优先使用 `RiskEventPayload`（`payloads.rs:309-335`）作为 `EventType::Alert` 的 payload，并借 `UnifiedEvent::alert`（`model.rs:122-133`）回流既有流水线；不要新增持久化路径或表（与 `payloads.rs:309-313` 的既定口径一致）。`AlertPayload`（`payloads.rs:299-307`）可兼容旧格式，但缺少 `confidence/source_event_ids/rule_version`，不利于低置信度治理。
2. **置信度强制字段化**：每条命中必须写 `confidence`、`rule_version`、`evidence`、`source_event_ids`、`detected_at/source_event_time`（`payloads.rs:317-334`）；低置信度线索不得伪装成确定告警。
3. **缺失即跳过或降级，不得反向推断**：规则前置检查 `completeness`；缺少必需字段时跳过规则或降低置信度，**严禁把缺失数据推断为恶意**。特别地，未见 DNS 事件（DoH/DoT 或采集未覆盖）不得报为 DNS 异常；采集 lane 丢弃/背压也不是攻击证据。
4. **网络规则键选择**：跨事件关联用 `process_instance_id`；`pid` 仅作展示/辅助过滤；`correlation_id` 不得用于网络事件链。归因 `unmatched/mismatch` 或 `pid=4` 时只产出“PID 级事实”低置信度线索。
5. **DNS 规则归一化与细分**：比较查询名时使用内部归一化副本（小写、去末尾点、trim，`dns_event.rs:243-246`），保留原样入库值；需要区分 NXDOMAIN/无记录/其他失败时读取 `collector.status_code`（`payloads.rs:264-266`）而非只看 `query_status`。
6. **可做的事实规则**：连接频次/远端聚集/端口扫描型事实、指定协议端口连通、DNS 查询频次、四态占比、指定应答 IP 观测；均需明确窗口、阈值、允许列表与证据字段。
7. **不可做的规则**：网络内容检测（HTTP/TLS/SNI/正文）、DNS 加密可见性判定、仅凭 `state` 的连接异常判定、仅凭 `completeness` 非空或 `timeout` 的恶意判定、用网络 `correlation_id` 串联攻击链、用列表 API 不存在的字段做回溯过滤。
8. **API/落库现实约束**：若检测规则需要被 UI 回溯，当前列表 API 仅支持第二节第 5 项列出的过滤；不要假设可直接按 payload 内 `answer_ips/completeness/risk` 检索。详情接口对超大 payload 返回 NULL（`event_repo.rs:316-322`），证据应主要放在结构化字段而非无限膨胀的 payload。

---

## 八、限制

- 本审计为静态源码审计，未编译、未运行、未连接 MySQL、未做执行计划或运行时行为验证。
- 审计对象为 2026-12-12 的源码快照；审计期间 `payloads.rs` 新增了 `RiskEventPayload`（`payloads.rs:309-335`），报告已按当前快照纳入。后续若实现落地，需重新核对行号与结论。
- 对“当前源码未见某实现”的判断基于对 `backend/crates` 的文本检索，不能排除动态加载、外部服务或未来提交引入的实现。
- 本报告不提出删除或修改现有代码的建议；仅记录审计发现与设计约束。

---

## 本次允许进入 Git 提交的文件清单

- `docs/phase4/m5/data-model-audit.md`
