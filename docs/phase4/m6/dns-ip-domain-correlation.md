# M6-D DNS、域名与 IP 关联

提交：`98913ea`（DNS→连接 判定）、`ebeb63f`（数据访问）、`9eb58aa`（API）

---

## 1. 数据现实

| 指标 | 实测 | 含义 |
| --- | --- | --- |
| `dns` 事件数 | 604 | 量小但真实 |
| `process_instance_id` 有值 | **236（39.1%）** | 可建立 Exact 关联 |
| `payload.pid` 有值 | 541（89.6%） | 其余可走 PID + 时间窗 |
| `answer_ips` 非空 | **227（37.6%）** | 只有这部分能做 DNS→IP |
| `answer_ips` 多于 1 个 | 89（14.7%） | 多 A 记录 / 负载均衡 |
| 被多个域名共用的 IP | 1（窗口内） | 共享 IP 真实存在 |
| `query_status` | success 227 / failure 233 / timeout 144 | 四态均出现 |

**结论**：DNS→域名 恒可用；DNS→进程 可用 89.6%；**DNS→IP→连接 只有 37.6% 的查询具备前提**。
因此本模块必须能返回"无法建立关联"的空结果，而不是给一个看似完整的链路。

---

## 2. 关联路径与判定

```
DNS 查询 ──(定义性)──► 域名
   │                     │
   │(实例/pid+窗)        │(应答地址)
   ▼                     ▼
进程实例              IP 地址 ──(应答含目标 IP + 查询在前)──► 网络连接
```

### 2.1 DNS 查询 → 进程实例

与 M6-C 完全复用 `attribute_by_pid` / `attribute_by_instance_id`：
实例标识存在 → `Exact`；否则设备 + PID + 存活窗 → `Strong`；重叠 → `Weak`。

### 2.2 DNS 查询 → 域名

`normalize_domain`：小写 + 去**一个**尾点。存储侧原样保留（实测存在 `Example.COM.`），
因此 SQL 侧比较前统一 `TRIM(TRAILING '.' FROM ...)`，否则 `example.com` 匹配不到带尾点的记录。
该缺陷由真实库集成测试发现并修复（提交 `47308fd`）。

### 2.3 DNS → 连接（本模块最关键的保守判定）

`link_dns_to_connection` 的前置条件（任一不满足即**不建立关联**，返回 `None`）：

1. DNS 与连接属于**同一设备**；
2. 连接的 `remote_addr` 出现在该 DNS 的 `answer_ips` 中；
3. DNS 查询时间 ≤ 连接事件时间，且间隔 ≤ **5 分钟**（`WindowPolicy::dns_to_connection`）。

等级上限（`CorrelationReason::new_capped`）：

| 情形 | 依据 | 上限 | 实际等级 |
| --- | --- | --- | --- |
| 同进程实例 | `dns_answer_contains_remote` + `same_process_instance` + `dns_precedes_connection` | Strong | **Strong** |
| 同 PID | 上述 + `same_pid` | Strong | **Strong** |
| 无进程关联 | 仅 `dns_answer_contains_remote` + `dns_precedes_connection` | Probable | **Probable** |
| 查询晚于连接 | 仅同实例时保留 | Weak | **Weak** |

**为什么同实例也不给 Exact**：DNS 缓存、CDN、共享 IP、负载均衡使"这条连接使用了该域名"
无法被单次观测证明。把它标为事实会直接导致错误结论。

---

## 3. 必须考虑的边界（全部显式处理）

| 边界 | 处理 |
| --- | --- |
| DNS 缓存 | 未采集 TTL → 固定 5 分钟保守前向窗；超出即不关联，并在 `gaps` 说明 |
| CDN / 共享 IP | 不因 IP 相同推断同一域名；`ip_sharing` 缺口显式提示 |
| 多域名共享 IP | 每个域名独立成边，不做合并 |
| IP 变化 / 负载均衡 | 逐个应答 IP 单独成边，`occurrence_count` 记录次数 |
| IPv4 / IPv6 | 两者都不归一化；`::ffff:a.b.c.d` **不**等价于 `a.b.c.d`（有单测） |
| DNS 记录缺失 | `answer_ips` 为空 → 不建立 DNS→IP；`no_dns_answer` 缺口 |
| DoH / DoT 不可见 | 采集不可见即无事件；不推断、不补全 |
| 四态状态 | `success` / `no_records` / `failure` / `timeout` 原样保留，提供 `status_breakdown` |

---

## 4. API

### 4.1 `GET /api/v1/correlation/domains/{domain}`

返回：`summary`（`dns_query_count`、`status_breakdown` 四态计数、`answer_ips`、
`queries_with_response`）+ `processes[]` + `ips[]`（每个 IP 一条边，含等级）+ `timeline` + `gaps`。

`ips[].evidence` 的等级规则：

- 该 IP 在窗口内**存在**网络事件 → `Probable`（`Weak` 之上，因为多了时间/实体侧支持）；
- 该 IP 在窗口内**无**网络事件 → `Weak`（只有应答包含关系）。

### 4.2 `GET /api/v1/correlation/ip/{address}`

返回 `summary`（网络事件数 / DNS 查询数 / 涉及实例数 / 协议分布 / 端口分布）+
`processes[]` + `dns_evidence[]`（DNS→连接 链）+ `timeline` + `gaps`。

时间线两分支（UNION ALL，各自 keyset 分页）：

1. `event_type='network'` 且 `remote_addr = ?`
2. `event_type='dns'` 且 `JSON_CONTAINS(answer_ips, JSON_QUOTE(?))`

---

## 5. 真实 MySQL 验证

`m6_mysql_tests.rs` 断言：

- 域名 `example.com` 能匹配存储中的 `Example.COM.`（尾点 + 大小写）；
- `dns_events_for_correlation` 按 `domain` + `query_status='success'` + `with_answer_only`
  只返回 1 条，且 `answer_ips_json` 含 `203.0.113.7`；
- `ip_timeline` 同时返回 network 事件**与**应答含该 IP 的 DNS 事件（两类 event_type 均出现）。

真实服务端到端（隔离只读实例）：

```
GET /correlation/domains/a.example.com
summary = {dns_query_count: 4, status_breakdown: {success: 3, timeout: 1},
           answer_ips: ["203.0.113.9"], queries_with_response: 3}
ips     = [("203.0.113.9", "weak", 3)]
gaps    = ["dns_cache_and_cdn", "dns_status_mixed"]
```

四态语义保留（success 3 + timeout 1，未合并为"失败"）；IP 关联等级为 `weak`，
因为该 IP 在窗口内没有网络事件——**这是诚实的降级，不是缺陷**。

---

## 6. 测试清单

| 用例 | 断言 |
| --- | --- |
| 应答含目标 IP + 同实例 + 查询在前 | `Strong`（非 Exact） |
| 应答含目标 IP、无进程关联 | `Probable` |
| 应答不含目标 IP | 不建立关联（`None`） |
| `answer_ips` 为空 | 不建立关联 |
| 查询晚于连接（无同实例） | 不建立关联 |
| 查询晚于连接（同实例） | `Weak` |
| 跨设备 | 不建立关联 |
| IPv4-mapped IPv6 vs IPv4 | 不视为相同 |
| 域名规范化 | 小写 + 去一个尾点，不吞空 label |
| 真实库尾点匹配 | `example.com` 命中 `Example.COM.` |

---

## 7. 已知问题

1. **无 TTL**：前向窗是固定 5 分钟的经验值。真实 TTL 可能更短（→ 漏关联）或更长（→ 误关联）。
   采集 TTL 需要 DNS 客户端提供 TTL 字段，属采集侧增强。
2. **DNS 量小**（604 条 / 51 小时）：当前样本不足以评估关联策略在真实企业流量下的表现。
3. 无法区分"该进程使用了该域名"与"该域名被系统其他进程解析后命中了同一 IP"——
   这正是等级封顶 `Strong` 的原因，也是本模块的核心诚实性保障。
