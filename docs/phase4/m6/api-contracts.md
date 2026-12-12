# M6-E 关联查询 API 契约

实现：`crates/app-api/src/correlation.rs`，路由注册于 `crates/app-api/src/routes.rs`。
提交：`9eb58aa`（端点）、`47308fd`（查询形态修正）。

---

## 0. 通用约定

| 项 | 约定 |
| --- | --- |
| 方法 | 仅 `GET`（只读）；非 GET 默认拒绝（`required_permission` 返回 `None`） |
| 监听 | 仍为 `127.0.0.1`（配置校验保证 loopback） |
| 认证 | 统一 Bearer 令牌中间件 |
| 权限 | 新权限 `ReadCorrelation`（仅授予 `Administrator` / `Observer`，`Auditor` 无） |
| 错误体 | `{"code":"E_XXX","message":"..."}`，不含 SQL / 连接串 / 令牌 |
| 关联 ID | 响应头 `x-request-id`，与审计日志关联 |
| 时间格式 | RFC3339，**微秒对齐**（非对齐返回 400） |
| 时间窗 | `start < end` 且跨度 ≤ 7 天；缺省 `end=now`、`start=end-24h` |
| 分页 | keyset 游标 `after=<RFC3339 event_time>\|<uuid>`，`limit` 1..=100（默认 50） |
| 排序 | `event_time DESC, event_id DESC`（确定性次级排序，分页不漏不重） |
| SQL | 全部 `.bind()` / `push_bind()`；唯一拼接的是 `IN (?,?...)` 占位符与常量片段 |
| 数据访问 | 全部经 `usp_storage::repositories`，API 层不持有 SQLx 连接池 |

---

## 1. 端点总览

| 端点 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/v1/correlation/processes/{instance_id}` | `ReadCorrelation` | 进程调查包（谱系 + 关联 + 时间线） |
| `GET /api/v1/correlation/processes?pid=&device_id=` | `ReadCorrelation` | PID 历史实例（PID 复用） |
| `GET /api/v1/correlation/events/{event_id}?event_time=` | `ReadCorrelation` | 事件 → 关联进程实例 + DNS 证据链 |
| `GET /api/v1/correlation/ip/{address}` | `ReadCorrelation` | IP 调查包 |
| `GET /api/v1/correlation/domains/{domain}` | `ReadCorrelation` | 域名调查包 |
| `GET /api/v1/correlation/alerts/{event_id}` | `ReadCorrelation` | 告警调查包 |
| `GET /api/v1/correlation/timeline?entity=&entity_id=` | `ReadCorrelation` | 统一时间线 |

---

## 2. 通用参数

| 参数 | 类型 | 约束 | 缺失行为 |
| --- | --- | --- | --- |
| `start` | RFC3339 | 微秒对齐、有限年份 | 默认 `end - 24h` |
| `end` | RFC3339 | 同上 | 默认当前时间 |
| `limit` | u16 | 1..=100 | 50 |
| `after` | keyset | `<time>\|<uuid>`，必须在窗口内 | 首页 |
| `device_id` | UUID | 可选 | 实体类查询**不按设备过滤**（见 §7） |

未知 query 字段一律 400（`deny_unknown_fields`）。

---

## 3. 进程调查包

`GET /api/v1/correlation/processes/{instance_id}`

```json
{
  "entity": {"type": "process_instance", "id": "...", "label": "notepad.exe"},
  "device_id": "80e8bd81-...",
  "window": {"start": "...", "end": "..."},
  "process": {
    "instance_id": "...", "pid": 9002, "process_name": "notepad.exe",
    "image_path": "C:\\Windows\\notepad.exe",
    "create_time": "...", "exit_time": null, "last_observed": "...",
    "status": "unclosed", "completeness": "missing_exit",
    "event_count": 5, "process_event_count": 1
  },
  "parent": {"state": "resolved", "evidence": {...}, "candidates": [ ... ]},
  "children": {"state": "resolved", "evidence": {...}, "candidates": [ ... ]},
  "links": [ {relation, target_type, target_id, label, evidence, occurrence_count, first_seen, last_seen} ],
  "timeline": {"items": [ ... ], "limit": 50, "next_cursor": null},
  "gaps": [ {"code": "...", "message": "..."} ],
  "generated_at": "..."
}
```

状态语义（**不得改写**）：

- `process.status`：`exited` | `unclosed`（后者表示"未观测到退出"，**不代表仍在运行**）。
- `parent.state` / `children.state`：`resolved` | `ambiguous` | `missing` | `unresolved`。
  只有 `resolved` 才提供确定的候选；`ambiguous` 列出全部候选且等级为 `weak`。

`links[].relation` 取值：`process_parent` / `process_child` / `network_remote_ip` /
`domain_dns_history` / `alert_to_event`。

---

## 4. PID 历史

`GET /api/v1/correlation/processes?pid=2852&device_id=<uuid>`

```json
{"device_id":"...","pid":2852,"window":{...},
 "instances":[{...}],
 "gaps":[{"code":"pid_reuse_detected","message":"..."}],
 "generated_at":"..."}
```

`device_id` **必填**（PID 只在单设备命名空间内有意义），缺失返回 400。
`pid` 为 0 或 `u32::MAX` 返回 400。

---

## 5. 事件 → 进程

`GET /api/v1/correlation/events/{event_id}?event_time=<RFC3339>`

`event_time` **必填**（事件主键为复合键 `event_id + event_time`），缺失或非微秒对齐 → 400。

```json
{
  "event": { ...原始要素，含 pid / conn_id / collector_attribution / answer_ips... },
  "attribution": "exact" | "attributed" | "ambiguous" | "unattributable",
  "evidence": {...},
  "candidates": [ {...} ],
  "connections": [ {relation:"dns_answer_to_connection", target_type:"domain", ...} ],
  "gaps": [ ... ],
  "generated_at": "..."
}
```

`connections` 是"可能解释该连接的 DNS 查询"，等级最高 `strong`。

---

## 6. 实体调查包（IP / 域名 / 告警）

### 6.1 IP

`GET /api/v1/correlation/ip/{address}`　　地址需可打印 ASCII、≤64 字节。

`summary`：`network_event_count` / `dns_query_count` / `distinct_process_instances` /
`protocols[]` / `remote_ports[]`（各取 top 10）。

`dns_evidence[]`：DNS→连接 证据链，每条含 `evidence.level`。

### 6.2 域名

`GET /api/v1/correlation/domains/{domain}`

`summary`：`dns_query_count` / `status_breakdown`（四态计数）/ `answer_ips` /
`queries_with_response`。

`ips[]`：每个应答 IP 一条边；窗口内无网络事件时为 `weak`，有则为 `probable`。

### 6.3 告警

`GET /api/v1/correlation/alerts/{event_id}`

`alert`：`rule_id` / `risk_level` / `reason` / `confidence` / `severity` /
`evidence_event_count`（**全部来自真实 payload**，缺失为 `null`，不填占位值）。

告警不存在 → **404**（`E_EVENT_NOT_FOUND`），不返回空壳 200。

---

## 7. 统一时间线

`GET /api/v1/correlation/timeline?entity=process|ip|domain|alert&entity_id=...`

```json
{
  "entity": {"type": "domain", "id": "a.example.com", "label": null},
  "device_id": null,
  "window": {...},
  "timeline": {"items":[...], "limit":50, "next_cursor":null},
  "gaps": [...],
  "generated_at": "..."
}
```

时间线条目字段：`event_id` / `event_time` / `event_type` / `severity` / `source` /
`process_instance_id` / `related_entity` / `evidence`。

`evidence` 说明该事件与调查实体的关系强度：

- 实例标识与调查实例相同 → `exact`（`instance_id_match`）；
- 由 PID 推断分支纳入 → 重新按 `attribute_by_pid` 计算（可能是 `weak`）；
- IP/域名/告警实体 → `entity_field_match`（定义性精确匹配）。

### 7.1 关于 `device_id` 的取舍（重要）

实体类查询（IP / 域名 / 告警 / 统一时间线）**不强制**按设备过滤：

- 本机单机部署下 `device_id` 只是安装标识，重装、分阶段采集都会产生多个值；
- 实测 `device_registry` 为空，若强制"最近设备"会把真实实体隔离在外
  （验证阶段首次实现即踩到该问题：IP 查询返回 0 条而库中确有该 IP 的事件）。

显式传入 `device_id` 时才收窄。实例维度的关联始终携带该实例自身的设备。
多设备部署需显式传参，否则跨设备事实会被合并——这一点在 `security-review.md` 中作为
已知风险记录。

---

## 8. 错误码

| code | HTTP | 触发 |
| --- | --- | --- |
| `E_UNAUTHORIZED` | 401 | 缺少/无效令牌 |
| `E_FORBIDDEN` | 403 | 角色无 `ReadCorrelation`（如 `Auditor`） |
| `E_INVALID_INPUT` | 400 | 参数/窗口/游标/域名/IP 非法、未知 query 字段 |
| `E_EVENT_NOT_FOUND` | 404 | 实例/事件/告警不存在于窗口 |
| `E_DATABASE` | 503 | 数据库不可用或查询失败 |
| `E_QUERY_BUSY` | 503 | 查询并发已满 |
| `E_QUERY_TIMEOUT` | 504 | 超过查询截止时间 |

---

## 9. 分页完整性验证（实测）

真实库上对 `a.example.com`（4 条事件）用 `limit=2` 连续翻页：

```
page1: 9bf66568 (08:42:25.388160), 7c69189b (08:42:25.388160)  next_cursor=...7c69189b
page2: 50b070c4 (08:21:15.066455), a8758ff7 (08:21:13.000010)  next_cursor=null
```

两条事件时间戳**完全相同**（08:42:25.388160），依靠 `event_id` 次级排序区分；
两页合计 4 条 = 总数，**无重复、无遗漏**。这直接验证了 M5-H 曾出现的
"粗筛后内存过滤导致单页不足 limit"问题的修复形态：过滤全部下推到 SQL，
没有"先取 50 再丢 30"的写法。

---

## 10. 安全约束对应

| 要求 | 实现 |
| --- | --- |
| 统一认证 | 路由组内 `authenticate` 中间件 |
| RBAC 只读 | `ReadCorrelation` 为只读能力，`is_high_risk() == false` |
| 统一错误码 | `ApiFailure` + `ErrorCode` 表 |
| 参数校验 | 窗口、游标、limit、域名、IP、UUID 全部前置校验 |
| SQL 绑定 | 无字符串拼接用户输入 |
| 最大查询范围 | ≤7 天、`limit` ≤100、`MAX_EXECUTION_TIME` 提示 |
| 避免全表扫描 | 强制 `event_type` 限定 + `FORCE INDEX (idx_type_time)` |
| 避免 N+1 | IP 包用一次时间线查询取齐要素；进程按不同 PID 去重后查询 |
| 经 Storage API | 无 SQLx 直连 |
| 不泄露敏感信息 | 响应无令牌、无命令行明文、无连接串 |
