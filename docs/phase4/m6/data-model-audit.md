# 阶段 4 / M6-A 关联数据模型与架构审计

审计日期：2026-12-12
审计范围：`security_event` / `process_instance` / `network_connection` / `network_dns_event` 表结构与真实数据；
`UnifiedEvent`、各 `*Payload` 结构；`usp-storage` 现有仓储；`usp-app-api` 现有查询层。
证据来源：**真实 MySQL 8.4 只读探针**（`crates/storage/src/audit_m6.rs`）+ 源码静态审计。

> 审计原则：先审计现有数据，再设计关联模型；先保证关联准确性，再追求关联数量。
> 本报告中所有"数据质量"结论都来自实测计数，不来自猜测；不可得的数据明确标注为缺失。

---

## 1. 结论摘要（先读这一节）

| 项 | 结论 | 影响 |
| --- | --- | --- |
| `parent_instance_id` 是否持久化 | **否**。`UnifiedEvent` 有该字段，`security_event` 表**无此列**，`INSERT` 语句也未写入 | 进程谱系只能由 `payload.parent_pid` + 设备 + 时间窗推导，最高证据等级为 Strong |
| `process_instance` 表是否被写入 | **否**。实测 `COUNT(*) = 0`，`ProcessRepository::upsert` 在生产链路中**无调用点** | 不得依赖该表；进程实例必须由 `security_event` 聚合得出 |
| 进程事件归因质量 | 优。最近 20000 条样本中 `has_pid=19992`、`has_parent_pid=19990`、`process_instance_id` 缺失仅 18 条 | M6-B 可建立可靠谱系 |
| 网络事件归因质量 | **差**。`has_instance=46 / 66082`（0.07%），`collector.attribution = unmatched` 占 66012 条 | M6-C 无法使用 InstanceId 精确匹配，只能走 PID + 时间窗，证据等级受限 |
| DNS 事件归因质量 | 中。`has_instance=236 / 604`（39.1%），`with_answer_ips=227`（37.6%） | M6-D 的 DNS→进程可对 39% 数据达到 Exact；DNS→IP 仅对 37.6% 数据可建立 |
| PID 复用是否真实存在 | **是，且严重**。48 小时内同一 PID 最多对应 **26 个不同实例** | 禁止任何以 PID 为唯一标识的关联 |
| 是否需要数据库变更 | **本阶段不需要**（结论见 §9） | 不新增表、不新增索引、不新增迁移 |
| 全表 JSON 聚合是否可行 | **不可行**。4.5M 行上单次全表扫描约 5–20 秒，超 20 秒被 `MAX_EXECUTION_TIME` 中断 | 所有关联查询必须有 `event_type` 限定 + 时间窗 |

---

## 2. 真实数据规模与分布

探针命令：

```bash
USP_DATABASE_URL=... cargo test -p usp-storage --lib -- --ignored m6_a_audit --nocapture
```

实测（2026-12-12，采集持续运行中）：

| 指标 | 值 |
| --- | --- |
| `security_event` 总行数 | ≈ 4,513,702 |
| `event_time` 范围 | 2026-12-10 06:32:43 → 2026-12-12 09:55:04（约 51 小时） |
| 写入速率（观测期） | ≈ 1,400 事件/秒（审计期间总量从 2.9M 增至 4.5M） |

按 `event_type` 分布：

| event_type | 行数 | 占比 | 说明 |
| --- | --- | --- | --- |
| `file` | 4,381,567 | 97.1% | 绝对主体，任何未限定类型的 JSON 扫描都会命中它 |
| `process` | 66,681 | 1.48% | 关联分析的核心实体 |
| `network` | 66,082 | 1.46% | 关联分析的核心实体 |
| `system` | 2,731 | 0.06% | 指标类 |
| `dns` | 604 | 0.013% | 量很小，但含真实响应 IP |
| `alert` | 37 | 0.0008% | 风险事件 |
| `api` / `security` / `audit` | 0 | 0% | 未产生 |

**推论（性能约束）**：`process + network + dns + alert` 合计约 133,404 行，仅占 2.96%。
只要查询强制带 `event_type` 条件，即可把可选行数从 4.5M 压到 13 万，代价差 30 倍以上。
这是本阶段所有关联查询的**第一性能约束**。

---

## 3. 字段清单与数据来源

### 3.1 事件外层（`UnifiedEvent` → `security_event`）

| 字段 | 来源 / 生成位置 | 可靠 | 可能缺失 | 唯一 | 时间语义 | 已持久化 | 已索引 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `event_id` | `UnifiedEvent::new` 生成 UUIDv4（`event-model/src/model.rs:94`） | 高 | 否 | 是 | — | 是 | 复合主键首列 |
| `device_id` | 采集器装配 | 高 | 否 | 设备维度 | — | 是 | `idx_device_event_time` |
| `event_type` | 采集器按 lane 固定 | 高 | 否 | 否 | — | 是 | `idx_type_time` |
| `event_time` | 提供程序事件时间（ETW 记录时间） | 中高 | 否 | 否 | **业务发生时间** | 是 | 复合主键 + 多索引尾列 |
| `ingest_time` | `Utc::now()`（`model.rs:98`） | 高 | 否 | 否 | **入库时间**，恒 ≥ `event_time` | 是 | 否 |
| `source` | 采集器标识（如 `etw.kernel_process`） | 高 | 否 | 否 | — | 是 | 否 |
| `process_instance_id` | `collector-core/instance.rs` 存活实例归因 | **按类型差异极大** | 是 | 是（UUID） | — | 是 | `idx_process` |
| `parent_instance_id` | `normalize.rs:91` 从存活实例继承 | 中 | 是 | 是 | — | **否（表无此列）** | — |
| `severity` | 采集器/规则 | 高 | 否 | 否 | — | 是 | `idx_severity_time` |
| `correlation_id` | 检测引擎（告警聚合） | 高 | 是 | 否 | — | 是 | `idx_correlation` |
| `schema_version` | 常量 `SCHEMA_VERSION = 1` | 高 | 否 | 否 | — | 是 | 否 |
| `payload` | 各采集器构造 | 见 §3.2 | 否 | 否 | — | 是（JSON） | **否**（无法建普通索引） |
| `dedup_key` | `compute_dedup_key` | 高 | 是 | 否 | — | 是 | `idx_dedup` |

**时间语义结论**：
- 延迟关联（进程存活窗口判定）必须用 `event_time`，**不能**用 `ingest_time`，否则会因入库延迟把事件错判到别的实例。
- `ingest_time` 只用于"数据新鲜度/是否补采"判断，不参与关联。

### 3.2 payload 字段可用性（实测，最近 20000 条 / 全量）

| 载荷 | 字段 | 可用率 | 证据等级上限 |
| --- | --- | --- | --- |
| `ProcessPayload` | `pid` | 19992 / 20000（99.96%） | 仅辅助（PID 复用） |
| `ProcessPayload` | `parent_pid` | 19990 / 20000（99.95%） | 需配合时间窗才达 Strong |
| `ProcessPayload` | `action` | start 9922 / exit 10074 | 用于区分创建/退出 |
| `ProcessPayload` | `process_name` / `image_path` | 高 | **禁止**作唯一标识 |
| `NetworkPayload` | `pid` | 66013 / 66082（99.9%） | 仅辅助 |
| `NetworkPayload` | `collector.conn_id` | 66012 / 66082（99.9%） | 同一连接实例的 Strong 依据 |
| `NetworkPayload` | `collector.attribution` | `unmatched` 66012、缺失 70 | **`unmatched` 表示采集器未归因到存活实例** |
| `DnsPayload` | `pid` | 541 / 604（89.6%） | 仅辅助 |
| `DnsPayload` | `answer_ips` 非空 | 227 / 604（37.6%） | DNS→IP 关联的前提 |
| `DnsPayload` | `answer_ips` 多于 1 个 | 89 / 604（14.7%） | 多 A 记录 / 负载均衡证据 |
| `DnsPayload` | `query_status` | 604 / 604 | 四态：`failure` 233、`success` 227、`timeout` 144 |

### 3.3 关键结论：网络事件几乎无实例归因

实测 `network` 事件中 `process_instance_id IS NOT NULL` 仅 **46** 条（0.07%），
且 `collector.attribution = unmatched` 占 66012 条。

含义：
1. **不能用 InstanceId 建立 进程↔网络 关联**（没有数据，不是查询写法问题）。
2. 只能退化为 `device_id` + `pid` + 进程存活时间窗，证据等级最高到 **Strong**，
   且当同一 PID 存在时间重叠的多个实例时必须降级为 **Probable** 或拒绝关联。
3. `unmatched` 本身是**有价值的负证据**：说明采集器在该时刻没有匹配到存活实例，
   因此"事件时间落在某实例存活窗口内"这一判定的可信度低于 `live_instance` 场景。

---

## 4. 数据库结构审计

### 4.1 分区

实测 `information_schema.PARTITIONS`：

| 分区 | 方法 | 表达式 | 上界 |
| --- | --- | --- | --- |
| `p2026_12` | `RANGE COLUMNS` | `event_time` | < 2027-01-01 |
| `pmax` | `RANGE COLUMNS` | `event_time` | MAXVALUE |

结论：分区裁剪只在 `event_time` 条件可静态求值时生效。因此关联查询**必须**始终带
`event_time` 范围常量，否则会跨两个分区（当前等价于全表）扫描。

### 4.2 `security_event` 列定义（实测）

| 列 | 类型 | NULL |
| --- | --- | --- |
| `event_id` | `char(36)` ascii | NO |
| `device_id` | `char(36)` ascii | NO |
| `event_type` | `varchar(32)` | NO |
| `event_time` | `datetime(6)` | NO |
| `ingest_time` | `datetime(6)` | NO |
| `source` | `varchar(64)` | NO |
| `process_instance_id` | `char(36)` ascii | YES |
| `severity` | `tinyint` | NO |
| `correlation_id` | `char(36)` ascii | YES |
| `schema_version` | `smallint` | NO |
| `payload` | `json` | NO |
| `dedup_key` | `varchar(128)` ascii | YES |

**`parent_instance_id` 不在列清单中** —— 这是本阶段最重要的结构缺口。

### 4.3 索引清单与关联查询适配性

| 索引 | 列 | 能否支撑本阶段查询 |
| --- | --- | --- |
| `PRIMARY` | (`event_id`, `event_time`) | 单事件详情（需同时给 `event_time`） |
| `idx_process` | (`process_instance_id`, `event_time`) | **核心**：实例维度时间线/关联事件，实测 `ref` + `Using index` |
| `idx_type_time` | (`event_type`, `event_time`) | **核心**：类型 + 窗口限定，实测 `range` + `Using index` |
| `idx_event_time_id` | (`event_time`, `event_id`) | 全库时间线、`MIN/MAX(event_time)`（实测 1 ms） |
| `idx_device_event_time` | (`device_id`, `event_time`, `event_id`) | 设备维度时间线 |
| `idx_severity_time` | (`severity`, `event_time`) | 告警筛选 |
| `idx_correlation` | (`correlation_id`, `event_time`) | 告警关联（同一 correlation_id） |
| `idx_dedup` | (`dedup_key`, `event_time`) | 去重，不用于关联 |

**没有任何索引覆盖 `payload` 内字段**（`pid`、`parent_pid`、`remote_addr`、`query_name`）。

### 4.4 `EXPLAIN` 实测（真实库）

| 查询 | type | key | Extra | 结论 |
| --- | --- | --- | --- | --- |
| A 按 `process_instance_id` 查事件 | `ref` | `idx_process` | `Backward index scan; Using index` | 覆盖索引，实测 0–4 ms ✅ |
| B `event_type` + 时间窗 | `range` | `idx_type_time` | `Using where; Backward index scan; Using index` | 覆盖索引 ✅ |
| C JSON `remote_addr` 精确过滤 | `ref` | `idx_type_time` | `Using where` | 索引只用于类型，**逐行解析 JSON** ⚠️ |
| D JSON `parent_pid` 过滤 | `ref` | `idx_type_time` | `Using where` | 同上，按类型全扫 ⚠️ |
| E 实例 + 类型过滤 | `ref` | `idx_process` | `Using where` | 实例前缀索引后过滤类型 ✅ |

**推论**：
- JSON 字段过滤在 `network`/`dns` 上可接受（各 6.6 万 / 604 行）；
- 一旦落到 `file`（438 万行）就不可接受，因此 **JSON 字段搜索必须限制 `event_type`**。
- 实测"同 device+pid 的实例集合"查询（无索引、需扫 6.6 万行 JSON）耗时 **18.4 秒**，
  必须改为带时间窗的受限查询，见 §7。

---

## 5. 数据质量分析

### 5.1 进程实例完整性

| 指标 | 实测 | 含义 |
| --- | --- | --- |
| `process` 事件 `process_instance_id` 缺失 | 18 / 20000（0.09%） | 极少数无法归因 |
| `process_instance` 表行数 | **0** | 该表从未被写入 |
| 最近 20000 条样本中"缺 start 或 exit 之一"的实例 | 372 | 必须显式标记为数据不完整，不得推断运行状态 |

### 5.2 PID 复用（实测 Top10，48 小时窗口）

| PID | 不同实例数 |
| --- | --- |
| 2852 | 26 |
| 15828 | 25 |
| 21384 | 25 |
| 22092 | 25 |
| 4544 | 23 |
| 22012 | 23 |
| 25720 | 23 |
| 29208 | 23 |
| 11628 | 22 |
| 15840 | 22 |

**结论**：PID 复用不是理论风险而是高频事实（同一 PID 48 小时内 20+ 个实例）。
任何以 PID 为键的关联都会把不同进程合并为一个实体，属于**错误关联**。
`ADR D3`（`process_instance` 以 `instance_id` 为主键）在本阶段必须被严格执行。

### 5.3 DNS 状态语义

实测分布：`failure` 233、`success` 227、`timeout` 144（窗口内无 `no_records` 样本）。

必须保留四态，**不得**把 `no_records` / `timeout` / `failure` 统一为"失败"：
- `no_records`：域名存在但无该类型记录 → 域名可能真实存在；
- `timeout`：无法判定（DoH/DoT 或网络受阻）；
- `failure`：解析失败（可能 NXDOMAIN）。

三者在调查语义上完全不同，合并会直接产生错误结论。

### 5.4 域名/IP 共享

实测：被多个域名共用的 IP 数 = **1**（窗口内）；多响应 IP 查询 89 条。

样本量小，但足以证明**共享 IP 真实存在**，因此"IP 相同 ⇒ 同一域名/同一连接"的推断
在本数据集上已被证伪，必须禁止。

---

## 6. MySQL 8.4 + SQLx 类型陷阱（实测复现）

本阶段实测复现了**两类**静默失败，二者都会让"缺失"伪装成"0"或"NULL"：

### 6.1 `JSON_UNQUOTE(...)` 返回 LONGBLOB

```
JSON_UNQUOTE(JSON_EXTRACT(payload,'$.remote_addr'))  → sqlx decode as String = false
CAST(JSON_UNQUOTE(JSON_EXTRACT(payload,'$.remote_addr')) AS CHAR CHARACTER SET utf8mb4)
                                                     → sqlx decode as String = true
```

**强制规则**：所有 JSON 字符串投影必须 `CAST(... AS CHAR CHARACTER SET utf8mb4)`。
既有 `monitor_repo.rs`（`NETWORK_COLUMNS` / `DNS_COLUMNS` / `PROCESS_AGGREGATE_COLUMNS`）
已遵循该规则，本阶段继续沿用，不得例外。

### 6.2 `SUM(CASE ...)` 返回 DECIMAL（本次新发现）

```
CAST(SUM(CASE WHEN ... THEN 1 ELSE 0 END) AS SIGNED)  → 可解码为 i64
SUM(CASE WHEN ... THEN 1 ELSE 0 END)                  → 解码为 i64 失败，代码回退到 0
```

本次审计中该陷阱一度让"`has_pid`"输出为 `0`，与事实（99.9%）完全相反。
**强制规则**：
1. 所有聚合计数必须 `CAST(... AS SIGNED)`；
2. 覆盖率/缺失率类指标**不得**用 `unwrap_or(0)` 兜底 —— 必须区分"真的是 0"与"解码失败"。

### 6.3 `CHAR(36)` 主键解码

```
process_instance_id → sqlx decode as String = true, as Uuid = false
```

**强制规则**：UUID 一律以 `.bind(id.to_string())` 传参、以 `String` 取回后再解析，
不得依赖 sqlx 的 UUID 直接映射。

---

## 7. 性能实测与约束

| 场景 | 实测耗时 | 判定 |
| --- | --- | --- |
| `MIN/MAX(event_time)`（松散索引） | 1 ms | ✅ |
| `COUNT(*)` 全表（4.5M，分区扫描） | 4.8–6.1 s | ❌ 禁止用于 API |
| `event_type='file'` 计数（index-only） | 6.1–7.7 s | ❌ |
| `event_type='process'` 计数（index-only） | 44–120 ms | ✅ |
| 实例维度事件时间线（`idx_process`） | **0–4 ms** | ✅ 核心路径 |
| 实例 + 类型过滤（网络/DNS） | 0 ms | ✅ |
| 同 `device+pid` 实例集合（JSON 过滤，全 48h） | **18.4 s** | ❌ 必须加时间窗 |
| JSON `remote_addr` 反查（15 分钟窗） | 3–4 ms | ✅（窗口是关键） |
| JSON `query_name` 反查（15 分钟窗） | 0–1 ms | ✅ |
| `SUM(CASE … JSON_EXTRACT)` 全量 6.6 万行 | 13–20 s（采集高负载下） | ⚠️ 需有界窗口 |

**本阶段性能红线**：
1. 关联查询必须同时满足：`event_type` 限定 + `event_time` 窗口 + `LIMIT`。
2. 禁止任何无 `event_type` 的 `payload` 扫描。
3. 禁止 OFFSET 深分页；统一 keyset（`event_time, event_id`）游标。
4. 实例维度的关联（M6-B/C/D 主路径）走 `idx_process`，实测毫秒级。

---

## 8. 关联证据模型（本阶段设计）

### 8.1 证据等级

| 等级 | 定义 | 允许的展示口径 |
| --- | --- | --- |
| `Exact` | 唯一标识直接匹配 | 可作为确定事实 |
| `Strong` | 多个可靠字段共同匹配 | 可作为确定事实 |
| `Probable` | 时间与上下文支持，缺唯一标识 | 必须标注"较可能/推测" |
| `Weak` | 仅有限时间或地址相似 | 必须标注"弱证据/推测" |
| `Unconfirmed` | 证据不足 | **不建立关联**，不进入结果集 |

### 8.2 依据 → 等级映射（实现见 `crates/correlation/src/evidence.rs`）

| 依据 | 单独成立时的最高等级 | 理由 |
| --- | --- | --- |
| `instance_id_match` | `Exact` | 唯一标识 |
| `within_process_lifetime` | `Strong` | 时间窗是强约束 |
| `same_connection_id` | `Strong` | 内核连接标识 |
| `dns_answer_contains_remote` | `Strong` | 真实 DNS 响应证据 |
| `dns_precedes_connection` | `Strong` | 因果顺序成立 |
| `parent_lifetime_covers_child` | `Strong` | 存活覆盖 |
| `collector_live_instance` / `collector_recent_exit` | `Probable` | 只有归因字符串，无实例标识 |
| `same_pid` / `same_tuple` / `same_device` / `same_normalized_domain` / `same_parent_pid` | `Weak` | 可复用、非唯一 |

组合规则：`instance_id_match` → `Exact`；否则"≥2 个依据且含 Strong 级"→ `Strong`；
否则含 Strong 级或采集器归因 → `Probable`；其余 → `Weak`；无依据 → `Unconfirmed`。

### 8.3 每条关联必须记录

关联类型、依据列表、证据等级、起止时间、来源事件 ID、算法版本（`m6.1`）。

---

## 9. 是否需要数据库变更：结论

**本阶段不需要新增表、索引或迁移。** 理由：

1. **M6-B（进程谱系）**：可由 `parent_pid` + `device_id` + 实例存活窗口推导。
   实测 `parent_pid` 覆盖率 99.95%，推导路径走 `idx_process` + `idx_type_time`，毫秒级。
   缺少 `parent_instance_id` 列只降低证据等级（`Exact` → `Strong`），不阻断功能。
2. **M6-C（进程↔网络）**：网络事件几乎无 `process_instance_id`，加索引也**无数据可用**；
   真正缺口在**采集侧归因**，不在数据库结构。
3. **M6-D（DNS/域名/IP）**：`answer_ips` 是 JSON 数组，`JSON_TABLE` 在 604 行上 130 ms 可接受；
   域名/IP 反查靠时间窗 + `event_type` 限定已可满足（3–4 ms）。
4. 新增 `payload` 生成列索引会引入**写放大**（当前 1,400 事件/秒）并需要在线 DDL，
   在数据量仅 51 小时的阶段属于过早优化。

若未来数据量增长到单类型超过百万行，优先方案是**采集侧结构化落列**（`network_connection` / `network_dns_event` 两张表已存在但未写入），
而不是在 JSON 上建索引。该选择需单独技术决策与用户批准。

---

## 10. 数据缺口（必须显式呈现，不得用占位值掩盖）

| 缺口 | 现状 | 前端必须表现 |
| --- | --- | --- |
| 网络事件的进程实例归因 | 0.07% 有值；66,012 条 `unmatched` | 显示"进程归因不可用（采集器未匹配到存活实例）"，不得显示"未知进程"这类拟人化结论 |
| 网络事件与 DNS 的因果链 | 无 `conn_id` → 无法证明"该连接使用了该域名" | 仅当 `dns_answer_contains_remote` + 时间窗同时成立时展示，并标注 `Probable`/`Strong` |
| DNS 响应 IP | 仅 37.6% 查询有响应地址 | 无响应 IP 时 DNS→IP 关联为"不存在证据"，不是"无风险" |
| DNS TTL | 完全未采集 | 无法按真实 TTL 判定缓存有效期，采用固定 5 分钟保守窗，并在文档/UI 说明 |
| 进程退出事件 | 372 个实例缺 start 或 exit | 状态标"数据不完整"，**不得**推断"仍在运行" |
| `parent_instance_id` 持久化 | 表无该列 | 谱系标注"由 PID + 时间窗推导" |

---

## 11. 推荐实施方案

| 模块 | 实现位置 | 数据来源 | 最高证据等级 |
| --- | --- | --- | --- |
| M6-A 审计 | `docs/` + `storage/src/audit_m6.rs`（test-only） | — | — |
| 证据模型 | `crates/correlation`（纯逻辑） | — | — |
| M6-B 谱系 | `storage::repositories::correlation_repo` + `correlation::lineage` | `security_event` (`process`) | `Strong` |
| M6-C 进程↔网络 | 同上 | `security_event` (`network`) | `Exact`（46 条）/ `Strong`/`Probable`/`Weak` |
| M6-D DNS/IP | 同上 | `security_event` (`dns`/`network`) | `Exact`（236 条）/ `Strong`/`Probable` |
| M6-E API | `app-api/src/correlation.rs` | Storage API | — |
| M6-F 前端 | `frontend/src/features/investigation` | API | — |

**关联算法一律在查询时计算**（不落库、不缓存无界状态），符合 M6 §10 要求。

---

## 12. 性能风险与缓解

| 风险 | 触发条件 | 缓解 |
| --- | --- | --- |
| 跨分区全表扫描 | 查询缺 `event_time` 常量 | 强制窗口校验（≤7 天），仓储层拒绝无窗口调用 |
| `file` 事件淹没 | JSON 搜索未限定 `event_type` | 仓储层按类型固定 SQL 模板，不接受调用方传类型 |
| 同 PID 实例集合查询过慢（18.4 s） | 无时间窗 | 改为"实例存活窗口交集"受限查询 + `LIMIT` |
| 采集高负载下查询抖动 | 1,400 事件/秒写入 | 沿用 `event_queries` 并发闸门（Semaphore=1）+ 查询截止时间 |
| N+1 | 逐个实例查子进程 | 单 SQL 用 `IN (...)` 批量解析候选父/子 |
| 深分页 | OFFSET | keyset 游标 (`event_time, event_id`) |

---

## 13. 兼容性与回滚

- **无数据库变更** ⇒ 无迁移、无回滚脚本、无 DDL 风险。
- 新增 API 端点均为**只读 GET**，注册在新路径前缀 `/api/v1/correlation`，
  不影响既有端点与前端路由。
- 新增 RBAC 权限 `ReadCorrelation` 只授予已有角色，不改变既有权限判定
  （`required_permission` 对未列出路径仍默认拒绝）。
- 新增 `usp-correlation` 逻辑不参与采集热路径，采集器与 WAL 代码零改动。
- 回滚方式：删除新增路由注册即可回到 M5 行为；数据层无残留。

---

## 14. 审计产物与清理

- 探针 `crates/storage/src/audit_m6.rs` 为 `#[cfg(test)]` 模块，**不进入生产二进制**。
- 探针全程只读：仅 `SELECT` / `EXPLAIN` / `information_schema`，不写库、不建表。
- 探针自身不产生临时文件；本次审计未创建测试数据库、未启动额外服务。
- 清理记录见 `docs/testing/test-artifact-cleanup.md`。
