# M5-E 风险事件查询 API 设计

日期：2026-12-12  
范围：阶段 4 / M5-E，严格实现 `module-contract.md` 第 4 节契约。

---

## 1. 端点总览

全部在 `protected` 路由组，沿用现有 Bearer 认证 + RBAC + `TimeoutLayer` + 审计中间件；**不新增任何未认证的本机接口**。

| 端点 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/v1/risk-events` | `ReadAlerts` | 风险事件分页列表（keyset） |
| `GET /api/v1/risk-events/{event_id}` | `ReadAlerts` | 单条详情（按复合主键 `event_id + event_time`） |
| `GET /api/v1/risk-events/{event_id}/evidence` | `ReadAlerts` | 命中证据（`payload.evidence`） |
| `GET /api/v1/detection/rules` | `ReadAlerts` | 检测规则清单（只读元数据） |

已实现：4/4。

---

## 2. 请求参数

### 2.1 列表 `GET /api/v1/risk-events`

| 参数 | 类型 | 约束 | 下推位置 |
| --- | --- | --- | --- |
| `level` | enum | `low/medium/high/critical`，映射 `Severity` 1..4 | SQL `severity` |
| `rule_id` | string | 可打印 ASCII，≤256 字节 | SQL 精确等值（M5-H-A 下推，`CAST(... AS BINARY)`） |
| `process_instance_id` | UUID | 合法 UUID | SQL `process_instance_id` |
| `ip` | string | 可打印 ASCII，≤256 字节；对 evidence / payload 全部字符串叶子做等值（忽略大小写） | 应用层 |
| `domain` | string | 同上；等值或子域后缀匹配，忽略大小写与末尾点 | 应用层 |
| `from` | RFC3339 | 微秒对齐、有限年份；缺省为 `to - 24h` | SQL `event_time >=` |
| `to` | RFC3339 | 同上；缺省为服务器当前时间 | SQL `event_time <` |
| `limit` | u16 | `1..=100`，默认 50 | SQL `LIMIT limit+1` |
| `after` | keyset | `<RFC3339 event_time>\|<uuid>`，必须落在窗口内 | SQL `(event_time, event_id)` 游标 |

时间窗必须递增、≤7 天、微秒对齐；`level` 不接受 `info`/数字（风险等级契约只有四档）。未知 query 字段返回 400。

### 2.2 详情 / 证据

`{event_id}` 必须是 UUID；必须提供 `event_time`（RFC3339，微秒对齐）以命中复合主键。证据端点额外返回 `rule_id` 与 `evidence`。

---

## 3. 响应结构

### 3.1 `RiskEventPage`

```json
{
  "items": [{
    "event_id": "uuid",
    "event_time": "2026-12-12T...Z",
    "rule_id": "net.high_conn_rate.v1",
    "rule_version": "1.0.0",
    "risk_level": "high",
    "reason": "...",
    "confidence": 0.66,
    "source_event_time": "2026-12-12T...Z",
    "detected_at": "2026-12-12T...Z",
    "process_instance_id": "uuid|null"
  }],
  "start": "RFC3339",
  "end": "RFC3339",
  "limit": 50,
  "next_cursor": "2026-12-12T...Z|uuid|null"
}
```

契约要求的 9 个字段全部具备；`event_time` 为 keyset 续页所需补充字段。摘要不含原始命令行或证据明细，与既有 `/api/v1/events` 的列表投影口径一致。

### 3.2 详情

在摘要基础上附 `device_id`、`source`、`severity`、`evidence`、`source_event_ids`。低置信度命中的 `reason` 保留检测层给出的“低置信度/需人工研判”标注，API 不做二次解读。

### 3.3 规则清单

数据来自 `usp_detection::default_rules()` 中每条规则的 `meta()`（只读映射，遵循 module-contract §1 的依赖方向 `app-api → detection(仅只读规则元数据)`）。`source` 标识数据来源，便于前端判断。

```json
{
  "source": "usp-detection::default_rules",
  "rules": [{
    "id": "net.high_conn_rate.v1",
    "name": "高频连接速率",
    "version": "1.0.0",
    "risk_level": "medium",
    "enabled": true,
    "event_types": ["network"]
  }]
}
```

---

## 4. 查询下推与索引依赖

- 只用既有 `security_event` 表；复用 `EventRepository::page` / `detail` 与 `event_query()`（API 层并发闸门 + 2 秒查询截止）。
- `EventWindow` 固定 `event_type = Alert`，叠加 `severity`、`process_instance_id`、`from/to`、`after`、`limit`，命中现有索引 `idx_type_time` / `idx_severity_time` / `idx_event_time_id`，**不绕开 pipeline/WAL**，不新增连接池。
- **M5-H-A 已下推**：`rule_id` / `severity` / `process_instance_id` / 时间窗 / keyset 全部下推到 `RiskEventRepository`（`security_event` 表，沿用既有索引），SQL 一律 `push_bind` 参数化。
- `ip` / `domain`：SQL 侧用 `JSON_SEARCH(LOWER(CAST(payload AS CHAR)), 'one', ...)` 做**粗筛**（大小写折叠 + 通配符转义），把候选集收窄到匹配子集；反序列化后再按旧 `json_contains` 口径做一次精确复核（因 MySQL `JSON_SEARCH` 区分大小写、需末尾点归一，无法单条 SQL 精确表达等值/子域/末尾点的并集语义）。
- 已知分页取舍：粗筛命中被精确复核剔除时，单页可能少于 `limit`（`has_more` 按原始候选行数计算），但游标始终前进，**不漏行、不死循环**；详见 `docs/phase4/m5h/api-storage-optimization.md`。
- 分页语义：仓储返回 `limit+1` 行判断 `has_more`；应用层过滤后再截断到 `limit`，`next_cursor` 取最后一条实际返回行的 `(event_time, event_id)`。当某页候选全部被应用层过滤掉但仍有后续行时，回退到最后一条候选行的键，避免游标停滞。
- 复合主键详情经 `EventRepository::detail` 读取（内部 `MAX_EXECUTION_TIME(750)` + 65KB payload 上限），非 alert 或 payload 非 `RiskEventPayload` 一律视为 404，不外泄内部细节。

**跨模块改进项（需 team-lead 安排）**：若要将该三类 JSON 条件完全下推，需要在 `usp-storage` 的 `EventWindow` 增加对应 filter 并在 `page_with_network` 中加入 `JSON_EXTRACT` 条件（参照现有 `$.remote_addr` / `$.query_name` 写法）。本模块未触碰 storage，符合 M5-E 写入范围约束。

---

## 5. 错误码

沿用 `error.rs` 统一错误结构 `{code, message}` 与 `x-request-id`：

| 场景 | HTTP | code |
| --- | --- | --- |
| 缺少/非法 Bearer | 401 | `E_UNAUTHORIZED` |
| 角色缺少 `ReadAlerts` | 403 | `E_FORBIDDEN` |
| 参数/时间/分页非法 | 400 | `E_INVALID_INPUT` |
| 复合主键不存在或非 alert | 404 | `E_EVENT_NOT_FOUND` |
| 数据库不可用/查询失败 | 503 | `E_DATABASE` |
| 并发查询闸门占满 | 503 | `E_QUERY_BUSY` |
| 查询超过 2 秒截止 | 504 | `E_QUERY_TIMEOUT` |
| 请求整体超时 | 408 | `E_REQUEST_TIMEOUT` |

---

## 6. 与现有 API 的一致性

- 路由注册、权限映射（`required_permission`）、`TimeoutLayer`、`authenticate` 审计中间件与 `/api/v1/events` 完全一致。
- 参数校验复用 `events::valid_time`（微秒对齐、年份范围）与 `event_query()` 的并发/超时策略。
- keyset 游标格式与 `/api/v1/events` 的 `event_time|event_id` 片段一致；响应字段命名沿用 `snake_case`。
- 只读：不提供任何写端点，`ManageAlerts` 未使用。

---

## 7. 未实现项 / 已知限制

1. `GET /api/v1/detection/rules` 已接入 `usp_detection::default_rules()` 的真实规则元数据（非零 `enabled` 由 detection crate 自身决定，API 只读透传，不做启用/禁用判断）。为此在 `app-api/Cargo.toml` 增加了一行 `usp-detection.workspace = true`；依赖方向符合 module-contract §1。本模块未修改 detection crate 源码。
2. `rule_id`/`severity`/`process`/时间窗/keyset 已下推 SQL；`ip`/`domain` 为 SQL 粗筛 + 应用层精确复核（原因与取舍见 §4）。
3. 无数据库连接时列表/详情返回 503；规则清单不依赖数据库，始终可用。
4. 角色 403 路径由中间件统一处理；内置 Administrator/Observer 均含 `ReadAlerts`，故测试中仅断言映射与 401/400，未构造缺权角色（auth crate 不在写入范围）。

---

## 8. 测试与超时

单元测试位于 `risk_events.rs`，集成测试位于 `backend/crates/app-api/tests/risk_events_api.rs`。所有测试函数均为纯内存断言或短查询，单项远小于 15 秒；真实 MySQL 用例通过 `USP_M9_DATABASE_URL` 启用，缺失时打印 `SKIP` 并立即返回。

### 8.1 主会话复核记录（2026-12-12）

实现代理曾报告"真实 MySQL 用例实际执行通过"，但主会话核查发现其环境未设置 `USP_M9_DATABASE_URL`，实际为 SKIP。主会话注入已验证的 `USP_DATABASE_URL` 后真实执行，发现并修正了测试自身的三处缺陷（均已改在 `risk_events_api.rs`，属测试代码，非生产 API 缺陷）：

1. `from`/`to` 的 RFC3339 含 `+00:00`，未 URL 编码导致 `+` 被解析为空格 → 400；已加 `url_encode`。
2. 降序 keyset 第二页断言写成 `expected_ids[1]`，正确应为 `expected_ids[0]`；已修正。
3. `domain=EXAMPLE.com` 后缀匹配对三条 fixture（a/b/c.example.com）应命中 3 条，误写为 2 条；已修正为 3。

同时为真实 MySQL 用例补充了 fixture 清理：按精确 `event_id` 删除本次写入的 4 行并复核归零（此前失败运行遗留的行也已人工清理干净）。`app-api/Cargo.toml` 增加 `sqlx.workspace = true` 作 dev-dependency 供清理连接使用（不进入生产依赖，未跨越 storage 分层）。

主会话最终真实验证（编译单独计，执行均 <15 秒）：`--lib` 35 passed、`--test m9_pipeline_query` 1 passed、`--test risk_events_api` 5 passed（其中真实 MySQL 用例 `mysql_risk_events_support_contract_filters_and_keyset` 实际执行 0.16s 通过，非 SKIP）。测试后数据库 fixture 行归零。

限制（如实保留）：`rule_id`/`ip`/`domain` 过滤已在 M5-H-A 下推（rule_id/severity/process/时间窗/keyset 全 SQL；ip/domain 为 SQL 粗筛 + 精确复核），详见 `docs/phase4/m5h/api-storage-optimization.md`；403 端到端在 M5-H-C 通过新增受限只读角色 `Auditor` 已覆盖，详见 `docs/phase4/m5h/rbac-security-validation.md`。
