# M3-C：网络与 DNS 事件的标准化

日期：2026-12-11
代码：`backend/crates/collector-core/src/{network_normalize.rs, dns_normalize.rs}`、
`backend/crates/event-model/src/payloads.rs`
契约来源：`docs/phase3/m3/architecture-audit.md` §3.9、§3.10

---

## 1. 事件类型与载荷（不新增类型）

`EventType::Network` 与 `EventType::Dns` 是既有枚举值，数据库列 `security_event.event_type`
为 `VARCHAR(32)` 无枚举约束，因此**不需要迁移**。本期只扩展载荷字段（全部可选、`serde(default)`）。

### 1.1 `NetworkPayload`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `protocol` | String | `tcp` / `udp`（无法判定时为 `unknown`） |
| `local_addr` / `remote_addr` | String | 标准化文本地址；缺失时为空串并标记 `local_addr`/`remote_addr` |
| `local_port` / `remote_port` | u16 | 缺失为 `0` 并标记 |
| `direction` | String | `connect` / `close` / `accept` / `data` / `datagram` |
| `bytes_sent` / `bytes_recv` | u64 | 按 `connid` 累计；关闭 SEND/RECV 时为 `0` 并标记 `bytes` |
| `state` | String | 连接/事件状态文本，取自事件种类而非推测 |
| `completeness` | Vec\<String> | 结构性缺失字段的稳定标识 |
| `pid` | Option\<u32> | 提供程序给出的真实 PID（**独立于归因结果**） |
| `collector` | Option\<NetworkCollectorMetadata> | `provider`/`event_id`/`event_version`/`conn_id`/`attribution` |

### 1.2 `DnsPayload`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `query_name` | String | **原样**查询名（大小写/末尾点/非 ASCII 不改写） |
| `query_type` | String | `A` / `AAAA` / … ；未知类型用十进制文本，不猜助记符 |
| `answer_ips` | Vec\<String> | 响应地址；缺失为空数组并标记 `answer_ips` |
| `response_code` | u16 | 状态码（超出 u16 时饱和并标记） |
| `duration_ms` | u64 | 开始→结束的毫秒差；无开始事件时为 0 并标记 `duration_ms` |
| `query_status` | String | 四态：`success` / `no_records` / `failure` / `timeout` |
| `completeness` | Vec\<String> | 缺失字段标识 |
| `collector` | Option\<DnsCollectorMetadata> | `provider`/`event_id`/`event_version`/`status_code`/`attribution` |
| `pid` | Option\<u32> | 真实客户端 PID |

---

## 2. 缺失字段的原则

**真实采集优先于字段完整**：

- 结构上拿不到的字段（例如关闭 SEND/RECV 后的字节数、无开始事件的时长）**不填 0 冒充真实值**，
  而是进入 `completeness`；
- `completeness` 的取值是**稳定字符串常量**（`network_fields::*` / `dns_fields::*`），
  不是自由文本，便于查询与统计；
- 归因失败时标记 `process_instance_id`，而不是编造实例。

---

## 3. 确定性事件 ID

| 类型 | UUID v5 键 |
| --- | --- |
| 网络 | `usp/network-event/{device}/{kind}/{pid}/{direction}/{事件时刻微秒}/{connid}` |
| DNS | `usp/dns-event/{device}/{pid}/{归一化查询名}/{query_type}/{开始时刻微秒}/{序号}` |

**不参与键的**：五元组（网络）、原始大小写（DNS）。

理由：五元组相同不代表同一次连接；两条 `127.0.0.1:51000 → 127.0.0.1:8080` 的连接是**两次独立事实**，
若五元组入键就会算出同一个 `event_id`，被 `INSERT IGNORE` 静默合并 —— 这正是任务书禁止的
"不同连接不得因五元组相同而被错误合并"。

---

## 4. 去重配置（关键修正）

`DedupConfig::default` 为 `network`/`dns` 启用 30 秒窗口去重。这对 M3 是错误语义：
同一进程对同一远端的多次连接、对同一域名的多次查询都是独立事实。

`app/src/monitoring.rs::processing_dedup_config()` 与 M2 对 `file` 的处理一致，
对 `file`/`network`/`dns` 三者统一 `enabled: false`。幂等性由两部分保证：

1. 确定性 `event_id`（同一事实重放 → 同 ID）；
2. MySQL `INSERT IGNORE`（重复 ID → 无副作用）。

因此关闭窗口去重**不会产生重复行**，只会避免"把不同事实合成一条"。

---

## 5. 统一事件的公共字段

| 字段 | 网络 | DNS |
| --- | --- | --- |
| `source` | `etw.kernel_network` | `etw.dns_client` |
| `severity` | `Info`（连接元数据不构成告警） | `Info`（失败/超时不升为高危，避免噪声；检测逻辑留给检测引擎） |
| `event_time` | 事件时间（UTC，微秒精度） | 查询开始时间（无开始则结束时间） |
| `process_instance_id` | 归因成功时填写 | 同 |
| `payload` | 见 §1.1 | 见 §1.2 |

`event_time` 使用 ETW 自带时间戳，不用入库时间：否则乱序/积压会把历史事件标成"刚发生"。

---

## 6. 向后兼容

- 所有新增字段都带 `#[serde(default)]`，旧记录（M1/M2 时期写入的 `network`/`dns` 行）反序列化不失败；
- 字段名不改名（`local_addr`/`remote_addr` 保持原名），API 的筛选参数名（`local_address`/`remote_address`）
  在仓储层映射到 JSON 键，避免存储格式变更；
- `schema_version` 按既有规则递增，不改已有语义。

---

## 7. 不变式（测试断言口径）

1. 同一连接不产生两条事件；不同连接不产生同一条事件；
2. `query_status` 只能是四态之一；
3. `answer_ips` 为空 ⇔ `completeness` 含 `answer_ips`（除旧数据）；
4. `bytes_*` 为 0 ⇔ `completeness` 含 `bytes`（仅关闭 SEND/RECV 时）；
5. 载荷中**不含**任何数据负载字段（`payload_data`/`data`/`raw`）。
