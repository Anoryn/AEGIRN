# 阶段 3 / M3：Windows 网络连接与 DNS 事件采集 —— 开发前架构审计

日期：2026-12-11
审计对象：`D:\Unified Security Platform`（`main` @ `32d6760`，M2 收尾后基线）
审计方式：阅读源码（19 个 crate）+ 本机 ETW 实测探针（`examples/m3_net_probe.rs`、`examples/m3_dns_probe.rs`）
证据文件：`docs/phase3/m3/provider-probe-evidence.md`（603 行，全部结论均附本机输出）

本审计的结论**不依赖联网文档推断**：可用 Provider、事件 ID、字段名与类型、关键字掩码、
事件量、丢事件计数，全部来自目标 Windows 环境（`10.0.26300.10075`）的真实采集输出，探针可重复执行。

---

## 1. 结论摘要

现有架构**足以支撑** M3，不需要重构分层、不需要新增数据库表/字段、不涉及服务账户变更、不需要系统权限扩张：

- 复用 M1 的 ETW 会话组件（`etw.rs`）、TDH 按属性名解码（`tdh.rs`）、泛型有界桥接队列
  （`bridge::Bridge<T>`）、进程实例追踪（`InstanceTracker`）、确定性 `event_id`（UUID v5）、
  既有 Pipeline → WAL → BatchWriter → `event_repo` → `/api/v1/events`；
- 复用 M2 已验证的落地模式：**一采集器一独立 ETW 会话 + 一独立有界队列 + 一独立指标集 +
  分发任务单线程按序 + 解码层开关 + 审计恒等式代替"丢弃为零"断言**；
- 需要新增的只是**网络/DNS 事件语义**：原始事件模型、五元组/查询归并、标准化、两个采集器编排，
  以及 API 的网络/DNS 筛选维度。

| 项目 | 结论 |
| --- | --- |
| 新增数据库表/列 | **不需要**。`security_event.event_type` 为 `VARCHAR(32)` 无枚举约束，`Network`/`Dns` 已是既有取值 |
| 新增/修改索引 | **本期不迁移**。现有 `(occurred_at)`、`(event_type, occurred_at)`、`(device_id, occurred_at)` 覆盖 M3 查询形态；远程地址/域名的独立索引需以真实数据量评估后再定，见 §9 |
| 服务账户 / 系统权限 | **不变**。仍为 `LocalSystem`；ETW 侧仅需"性能监视器用户/管理员"即可建立会话，不涉及 WFP/驱动/抓包权限 |
| 依赖新增 | **不需要**。`windows-sys 0.101` 已覆盖 `StartTraceW`/`EnableTraceEx2`/`OpenTraceW`/`ProcessTrace`/TDH |
| 内核驱动 | **不引入**（禁止项）。全部走用户态 ETW 消费 |
| 网络抓包/解密 | **不做**（禁止项）。仅采 ETW 提供的流级元数据，不读负载、不解 TLS、不改防火墙、不阻断 |

---

## 2. 基线状态

| 项目 | 值 |
| --- | --- |
| Git | `main` @ `32d6760`（M2 七个 Commit 全部完成，未 Push） |
| 工作区 | 仅 `.workbuddy/memory/2026-12-10.md`（保护，不暂存）、`2026-12-11.md`、M3 探针与文档未提交 |
| Workspace | 19 个 crate，`rust-version = 1.82`，`rustc 1.99.0` |
| 基线编译 | `cargo check --workspace --all-targets` 通过 |
| 数据库 | MySQL 8.4，`127.0.0.1:3306/usp` |
| 服务 | `USPCoreService`（`LocalSystem`），监听 `127.0.0.1:8787` |
| 已有采集器 | `USP-ProcessCollector`（M1）、`USP-FileCollector`（M2），互不共享会话 |

---

## 3. 十二项审计结果

### 3.1 Provider 可用性（实测）

| Provider | GUID | 实测结果 |
| --- | --- | --- |
| `Microsoft-Windows-Kernel-Network` | `{7DD42A49-5329-4832-8DFD-43D979153A88}` | 存在、`enable_code=0`、可实时消费 |
| `Microsoft-Windows-DNS-Client` | `{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}` | 存在、`enable_code=0`、可实时消费 |
| `Microsoft-Windows-Kernel-Socket` | — | **未找到**（本机不可用） |
| `Microsoft-Windows-Network-Connection` | — | **未找到**（本机不可用） |

结论：M3-A 用 `Kernel-Network`，M3-B 用 `DNS-Client`。后两个 Provider 在目标机不存在，
**不得在代码中假设其存在**；`ProviderSpec` 注册失败必须降级为"采集器不可用"而不是服务崩溃。

### 3.2 关键字掩码（实测陷阱）

| Provider | 掩码 | 实测事件数（同窗口） |
| --- | --- | --- |
| Kernel-Network | 全掩码 | 1079 |
| Kernel-Network | `0x30`（`0x10|0x20`） | 1113（同量级，够用） |
| DNS-Client | `0x100` | **0** |
| DNS-Client | `0x8000000000000000` | 10（3006×4、3008×4、1001×2） |

结论：DNS 订阅**必须**包含高位 `0x8000000000000000`（manifest `/gm:true` 未列出该位）；
用 `0x100` 会静默收不到任何事件，是"看起来接上了但永远没数据"的典型故障。
该结论写入 `constants.rs` 并与探针一致，回归测试覆盖。

### 3.3 事件 ID 与语义（实测）

Kernel-Network（本窗口实测出现 10/11/12/13/15/18/42/43）：

| ID | 语义（按 opcode/task 判定） | 本项目处置 |
| --- | --- | --- |
| 10 / 11 | SEND / RECV（TCP、UDP） | **默认关闭**（占事件量 ~88%），开关落在解码层 |
| 12 / 13 | CONNECT / DISCONNECT（TCP） | 采（连接生命周期） |
| 15 / 18 | ACCEPT / TCPCOPY | 采（入站连接建立） |
| 42 / 43 | UDP SEND / RECV | 采（UDP 流级元数据，不含负载） |

DNS-Client（实测出现 3006/3008/3009/3016/3018/1001）：
3006/3008 为查询开始/结束对，3016/3018 为发出/响应对，3009 用于查询失败路径。

结论：**方向**由 opcode 判定、**协议**由 task 判定，均来自实测字段组合，不靠事件名文案
（本机 `wevtutil gp /ge:true` 的 message 为资源 ID，未渲染）。

### 3.4 字段与 IN 类型（实测）

Kernel-Network：`PID:T8`、`saddr/daddr:T8`（UINT32，网络字节序已由 ETW 转为主机序整数）、
`sport/dport:T6`（UINT16）、`size:T8`、`seqnum:T8`、`connid:T8`。

DNS-Client：`QueryName`（UNICODESTRING）、`QueryType:T6`、`QueryStatus`/`Status:T8`、
`QueryResults`（UNICODESTRING，分号分隔）、`ClientPID:T8`。

结论：沿用 `tdh::EventSchema::resolve` + `first_u32/first_u64/first_string` 按属性名取值，
**不按属性序号取值**（属性序号随版本变化，M2 已验证）。地址是整数，需要 `Ipv4Addr::from(u32)`
与 IPv6 分支；`QueryResults` 需按 `;` 切分并过滤空串。

### 3.5 事件量（实测）与背压必要性

| 采集 | 窗口 | 事件数 | 目标进程 | `events_lost` |
| --- | --- | --- | --- | --- |
| Kernel-Network 全掩码 | ~3.5 s | 1079 | 29 | 0 |
| DNS-Client 全掩码 | ~3.5 s | 82 | 受控进程有样本 | 0 |

结论：约 300 事件/秒（仅回环 + 后台），SEND/RECV 占 ~88%。**必须**有独立有界队列 + 可丢弃策略 +
丢审计计数，否则网络洪峰会挤占 M1/M2。`FlushTimer=1`、`128 KB × 64..256` buffer 在本机
`rt_buffers_lost=0`，M3 会话配置沿用该组合。

### 3.6 ETW 会话隔离

`etw.rs` 的 `EtwSession::start(session_name, &[ProviderSpec], Arc<dyn RecordSink>)` 已经是通用组件，
M2 用它建立了 `USP-FileCollector`。结论：

- M3-A 用 `USP-NetworkCollector`，M3-B 用 `USP-DnsCollector`，**各自独立会话**，
  与 M1 `USP-ProcessCollector`、M2 `USP-FileCollector` 无共享；
- 会话名进配置（可改），改名会让旧会话成孤儿 → `session_exists_named()` 的启动前检测与停止后校验照搬 M2；
- 生命周期独立：任一采集器启动失败或停止，不影响另外三个（`required=false` 语义照搬 M2）。

### 3.7 解码与回调线程安全

`RecordSink::on_event(&self, record)` 在 `ProcessTrace` 回调线程上执行，**不得阻塞**。
M2 的做法是"解码 → `try_offer` 进有界队列 → 由独立分发任务做路径关联与标准化"。
M3 网络/DNS 需要同一模型的变体：

- 网络：五元组方向确定、字节数累加需要按 `connid` 归并 → 必须在**分发任务**（单线程按序）里做，
  不能在回调线程里做跨事件状态机；
- DNS：查询开始/结束需要按 `(ClientPID, QueryName, QueryType)` 配对 → 同样在分发任务里做，
  并设**配对超时**（超时即产出"未知结果"而不是丢弃，因为"查询发生了"本身是事实）。

结论：`FileCallbackContext` 的结构（`metrics + bridge + 开关 + schema_seen`）可直接复制成
`NetworkCallbackContext` / `DnsCallbackContext`。

### 3.8 进程归因

`InstanceTracker::resolve_pid(pid, at) -> PidResolution{live, recent, mismatched}` 已覆盖：
活进程、短命进程（近期退出表，TTL 120 s / 容量 2048）、PID 复用（创建时间容差 2 s）。
网络事件自带 `PID`（Kernel-Network 属性 `PID`，DNS 属性 `ClientPID`），归因路径与 M2 一致。

结论：**无需新建归因组件**。但 M3 必须处理两个 M2 没有的情况：

1. 网络事件的 PID 可能为 0 或 4（System/Idle）→ 归因为 `unmatched` 并标记 `pid` 缺失，不伪造实例；
2. 连接跨进程生命周期存活（父进程退出、句柄被继承）→ 归因取**事件发生时刻**的解析结果，
   并在载荷里记录解析状态，不做"回溯修正"。

### 3.9 事件模型与标准化

现状：`event-model::NetworkPayload{protocol, local_addr, local_port, remote_addr, remote_port,
direction, bytes_sent, bytes_recv, state}`、`DnsPayload{query_name, query_type, answer_ips,
response_code, duration_ms}` 已存在，但缺少 M2 `FilePayload` 已验证的三件东西：

1. `completeness: Vec<String>` —— 结构性缺失字段的稳定标识（M3 要求"真实采集优先于字段完整"）；
2. `collector: Option<...Metadata>` —— 提供程序、事件 ID/版本、connid、归因状态；
3. `#[serde(default)]` —— 旧数据反序列化兼容。

结论：以**可选字段扩展**同一 payload，保持 JSON 向后兼容，不新建事件类型（`EventType::Network`/
`EventType::Dns` 已是既有枚举值）。

### 3.10 幂等与去重（关键风险）

现状：`DedupConfig::default` 对 `network`/`dns` 开启 30 秒窗口去重。这对 M3 是**错误语义**：

- 同一进程对同一远端 30 秒内的多次连接是**多个独立事实**，合并即丢事件；
- DNS 对同一域名的重复查询（缓存未命中场景）同样是独立事实。

结论：与 M2 对 `file` 的处理一致，在 `processing_dedup_config()` 中**关闭 `network`/`dns`
窗口去重**，幂等性由确定性 `event_id`（UUID v5，键含 connid / 查询序号）+ MySQL `INSERT IGNORE` 保证。
**不同连接不得因五元组相同而被合并** —— 这是 M3 的硬性验收点。

### 3.11 流水线、WAL 与数据库

`Pipeline` 是**全局单队列**（`PipelineConfig.queue_capacity`，默认 100 000，四级水位 + 优先级丢弃）。
`Bridge<T>` 是**每采集器一条**的有界队列。

结论与待决点见 §4（这是本次审计唯一需要用户决策的架构问题）。

### 3.12 API 查询

`/api/v1/events` 已有 `RBAC` + `ErrorCode` + `request_id` + 分页上限 + `escape_like` 的既有实现，
M2 已扩展 `operation`/`path`/`path_prefix`。M3 需新增的筛选维度：`protocol`、`local_address`、
`remote_address`、`remote_port`、`pid`、`process_instance_id`、`dns_query_name`、`dns_query_type`、
`query_status`、`start_time`/`end_time`。

结论：扩展既有过滤参数与详情白名单（脱敏），**不新增端点**、不做无索引前缀模糊匹配
（`dns_query_name` 仅支持后缀/等值，避免 `LIKE '%x%'` 全表扫描）。

---

## 4. 待决点：M3-D "不得占用 M1/M2 专用队列" 的落地边界

**现状事实**：采集器侧已经天然隔离（每个采集器一条独立 `Bridge<T>`，容量独立、丢弃独立计数）。
但下游 `Pipeline` 是**全局单队列**，四个采集器的输出最终进同一个 `queue_capacity`。

**任务书要求**：网络与 DNS 各自独立有界队列，不得占用 M1/M2 队列；丢弃必须计数审计；
压力测试须证明网络/DNS 洪峰不挤占 M1/M2。

**两种落地方式**：

| 方案 | 内容 | 代价 | 风险 |
| --- | --- | --- | --- |
| A（默认建议） | 保持全局单 Pipeline，M3 只做采集器级隔离 + 独立指标/健康 + 优先级背压（`BackpressureConfig` 已支持高危事件保护），压力测试以"采集器队列水位与丢弃计数"为隔离证据 | 小，无架构变更 | 下游队列仍是共享资源；极端洪峰下 M1/M2 事件可能在 Pipeline 入队处被丢弃（有优先级保护但非隔离） |
| B | 在 `RuntimeMonitor` 为网络/DNS 各建独立 `Pipeline`（独立队列 + 独立消费者），存储层共享 | 大：需新增 `PipelineManager`/多 `EventProducer`，消费者数 ×4，WAL 写入并发模型改变 | 触碰 M2 刚验收的持久化链路；写放大与 WAL 争用需重新压测 |

**审计建议：采用方案 A**。理由：任务书禁止项要求"不得绕过 Pipeline"，方案 B 的独立 Pipeline
仍在 Pipeline 内、不违规，但会改变已验收的持久化并发模型，收益（隔离）与风险（回归）不成比例；
M3 的隔离验收可以用**采集器队列 + 优先级背压 + 丢弃审计**三层证据证明，
并且在压力测试中显式测量"M1/M2 事件在洪峰期间是否仍被提交与持久化"。

**决策结果（2026-12-11，已获用户批准）：采用方案 A**。

据此确定 M3-D 的隔离验收口径为三层证据：

1. **采集器队列隔离**：`USP-NetworkCollector` 与 `USP-DnsCollector` 各自一条 `Bridge<T>`
   （容量独立配置），丢弃分别计入 `network_metrics.bridge_dropped` / `dns_metrics.bridge_dropped`，
   不进入 M1/M2 的队列计数；
2. **下游背压保护**：既有 `BackpressureConfig` 的四级水位与优先级丢弃对全部采集器一致生效，
   高危事件受保护（不因网络洪峰被优先丢弃）；
3. **压力测试实测**：网络/DNS 洪峰期间，同时观测 M1（进程）与 M2（文件）采集器的
   `submitted` 是否继续增长、WAL `appended_events` 是否继续增长，作为"未被挤占"的硬证据；
   同时输出三方丢弃计数的审计恒等式，不做"丢弃为零"的美化断言。

方案 B 不在本期实施，如需彻底流水线级隔离，作为阶段 4 的独立提案（需连带重新压测持久化并发模型）。

---

## 5. 需要增量修改的缺口清单

| 编号 | 缺口 | 影响 | 最小处理方式 |
| --- | --- | --- | --- |
| G1 | `NetworkPayload`/`DnsPayload` 无 `completeness`/`collector`/`serde(default)` | 无法表达缺失字段与采集器元数据 | 以可选字段扩展，向后兼容 |
| G2 | 无网络/DNS 原始事件模型与标准化 | 无法映射到 `UnifiedEvent` | 新增 `network_event.rs`/`dns_event.rs` + 对应 `*_normalize.rs`，照 `file_*` 结构 |
| G3 | 无网络/DNS 采集器与解码器 | 无法采集 | 新增 `network_decode.rs`/`network_collector.rs`、`dns_decode.rs`/`dns_collector.rs` |
| G4 | `CollectorConfig` 无 `network_collector`/`dns_collector` 段 | 无法配置与降级 | 各增一段配置（`enabled`/`required`/`session_name`/`bridge_capacity`/开关/超时） |
| G5 | 流水线对 `network`/`dns` 开启 30 s 窗口去重 | **丢事件** | `processing_dedup_config()` 关闭两类型 |
| G6 | `/api/v1/events` 无网络/DNS 筛选维度 | 无法核验 | 扩展现有过滤 + 详情白名单 |
| G7 | 无网络/DNS 独立指标与健康状态 | 无法证明隔离 | 新增 `network_metrics.rs`/`dns_metrics.rs`，纳入 `has_loss()` 口径 |

---

## 6. 新增文件清单（按模块）

```
backend/crates/collector-core/src/
  network_event.rs       原始网络事件模型（RawNetworkEvent + 缺失标记）
  network_normalize.rs   RawNetworkEvent → UnifiedEvent（NetworkPayload）
  network_metrics.rs     采集/提交/丢弃/合并/缺失 计数 + summary()
  dns_event.rs           原始 DNS 事件模型
  dns_normalize.rs       RawDnsEvent → UnifiedEvent（DnsPayload）
  dns_metrics.rs         DNS 计数（含 pair_timeout_miss、query_failed 分档）
backend/crates/collector-windows/src/
  network_decode.rs      EVENT_RECORD → RawNetworkEvent（+ 解码层开关）
  network_collector.rs   会话/分发任务/归并/状态/停止
  dns_decode.rs          EVENT_RECORD → RawDnsEvent
  dns_collector.rs       会话/分发任务/查询配对/状态/停止
```

修改：`collector-core/{config,lib}.rs`、`collector-windows/lib.rs`、`event-model/payloads.rs`、
`app/src/monitoring.rs`（装配 + 去重配置 + 端到端测试）、`app-api/src/events.rs`、
`app-api/src/event_detail.rs`、`storage/src/repositories/event_repo.rs`。

---

## 7. 安全边界（不可越界项）

- 只采 ETW 提供的**流级元数据**（五元组、字节数、方向、connid、查询名/类型/状态/结果）；
- **不读负载内容**：Kernel-Network 的 `size`/`seqnum` 是计数与序号，不含数据；
- **不解密 TLS**、**不做 MITM**、**不改防火墙**、**不阻断连接**、**不 ARP 欺骗**、**不重定向流量**；
- **不引入** WFP Callout Driver、自有网络驱动、Npcap、任何抓包库；
- DNS **不上传外部**、不伪造响应地址；日志中域名按规则脱敏（保留原始值入库、日志只留摘要）；
- 权限不扩张：不新增服务账户、不修改数据根 ACL。

---

## 8. 测试范围（对照 M3-G）

| 组 | 项数 | 关键点 |
| --- | --- | --- |
| 网络连接 | 11 | 连接建立/断开、方向、协议、字节数、connid 归并、同五元组多次连接不合并、归因状态、缺失标记、无负载、停止无残留会话、重启恢复 |
| DNS | 10 | 查询成功/无记录(NXDOMAIN)/失败/超时 四态区分、原始大小写与 IDN 保留、缓存命中不误判为外部 DNS、结果地址不伪造、配对超时、脱敏、无外部上传 |
| 服务 | 7 | 启停、Provider 缺失降级、非管理员拒绝路径、单采集器故障不影响其它、会话无孤儿、重启恢复、生命周期独立 |
| 压力 | — | 网络/DNS 洪峰下 M1/M2 提交与持久化仍前进；丢弃全部计数可审计；`events_lost=0` |

补充 M2 未覆盖项：**非管理员启动拒绝路径**、**解码 panic 注入不崩溃**、**网络/DNS 独立乱序压力**。

---

## 9. 索引评估（结论：本期不迁移）

M3 新增筛选维度里只有 `remote_address`、`dns_query_name` 具有高选择性。当前表结构与索引：

- `(occurred_at)`、`(event_type, occurred_at)`、`(device_id, occurred_at)` 已覆盖"按类型 + 时间窗"；
- 网络事件的远程地址若作为 JSON 内字段查询，需 `JSON_UNQUOTE` 表达式索引才有效，
  而 M2 已验证 `LOWER(JSON_UNQUOTE(...))` 保持列排序规则、可加函数索引；
- **但本期数据量不足以证明索引收益**，且任务书要求"不得擅自迁移"。

结论：M3 的 `remote_address`/`dns_query_name` 过滤**只在时间窗 + 事件类型收窄后生效**（SQL 层
用 `event_type` + `occurred_at` 先缩小范围，再对 JSON 字段过滤），并在 `api-verification.md`
中记录 EXPLAIN 结果；索引迁移留待数据量评估后单独提案。

---

## 10. 审计结论

1. 架构无需重构，M3 是 M2 模式的**平行复制**而非改造；
2. 唯一需要用户决策的是 §4 的队列隔离边界（建议方案 A）；
3. 唯一会直接造成"丢事件"的既有行为是 §3.10 的去重配置，必须与 M2 一样关闭；
4. 全部技术选型有本机实测证据支撑，未验证项已在证据文件 §7 如实列出
   （IPv6 事件、其余 DNS 事件 ID、非管理员场景、长时间高压）。
