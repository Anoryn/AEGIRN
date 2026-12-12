# 阶段 4 / M5-FE API 契约（唯一权威）

> 本文件是前端子代理与后端实现的共同依据。任何字段增删必须先改本文件与 `frontend/src/types/api.ts`，
> 不得在页面或 handler 中私自约定。所有端点只读、认证保护、loopback、审计，返回统一错误码。

## 0. 通用约定

- 基址 `http://127.0.0.1:8787`（Tauri 生产由安全 IPC 注入令牌；浏览器开发读 `VITE_USP_API_TOKEN`）。
- 认证：`Authorization: Bearer <token>`。失败 `E_UNAUTHORIZED` / `E_FORBIDDEN`。
- 所有查询端点：时间窗必填或默认回溯 24 小时，**跨度上限 7 天**（`E_INVALID_INPUT`）。
- 分页：`limit` 1–100（默认 50）；keyset 游标 `after`，格式与时窗绑定；`next_cursor` 为 `null` 表示末页。
- 时间：RFC3339 UTC，微秒对齐。前端展示统一转本地时区（`lib/format.ts`）。
- 严重程度：后端 `severity` 数值沿用 `usp_event_model::Severity`（0 info / 1 low / 2 medium / 3 high / 4 critical）。
- 风险等级 `risk_level`：`low` / `medium` / `high` / `critical`，写库投影到 `severity` 列（1/2/3/4）。
- **空数据语义**：`items: []` + `next_cursor: null` 是"真实空数据"，与接口失败（`Alert` 错误态）严格区分。
- **不得伪造**：无数据源的字段返回 JSON `null` 并附 `*_source: "not_implemented"`，前端显示"暂不可用"，绝不显示 0 或空串冒充。

## 1. 既有端点（复用，不修改兼容性）

| 端点 | 权限 | 用途 |
|---|---|---|
| `GET /api/v1/events` | ReadEvents | 事件列表；支持 `event_type`、`severity`、`pid`、`action`、`process_instance_id`、`protocol`、`remote_address`、`remote_port`、`dns_query_name`、`dns_query_type`、`query_status`、`start`/`end`、`page_size`、`order`、`cursor` |
| `GET /api/v1/events/{id}?event_time=` | ReadEvents | 单事件详情（载荷按字段策略脱敏） |
| `GET /api/v1/risk-events` | ReadAlerts | 风险事件列表（level/rule_id/ip/domain/from/to/limit/after） |
| `GET /api/v1/risk-events/{id}?event_time=` | ReadAlerts | 风险事件详情 |
| `GET /api/v1/risk-events/{id}/evidence?event_time=` | ReadAlerts | 证据载荷 |
| `GET /api/v1/detection/rules` | ReadAlerts | 规则元数据 |
| `GET /api/v1/health` / `metrics` / `pipeline/status` / `pipeline/metrics` | ReadHealth | 健康与流水线指标（含逐采集器 `collectors[]`） |
| `GET /api/v1/system/status` / `version` | ReadHealth | 系统状态与版本 |

## 2. 新增端点（本阶段最小只读集合）

### 2.1 `GET /api/v1/risk-events/stats` — 告警统计（M5-FE-01）

权限 `ReadAlerts`。参数：`from`、`to`（可选，默认回溯 24h，跨度 ≤7 天）。

```json
{
  "start": "2026-12-12T00:00:00.000000Z",
  "end": "2026-12-12T16:00:00.000000Z",
  "total": 12,
  "by_level": { "low": 2, "medium": 3, "high": 5, "critical": 2 },
  "today_new": 4,
  "unhandled": null,
  "unhandled_source": "not_implemented",
  "generated_at": "2026-12-12T16:00:01.000000Z"
}
```

- `by_level`：严格按 `severity` 列分组（`event_type='alert'` + 具备 `RiskEventPayload` 必需字段），与 `/risk-events` 口径一致。
- `today_new`：UTC 当日 `00:00:00` 至 `end` 的风险事件数；`end` 早于当日零点时为 0（真实空值）。
- `unhandled` **恒为 `null`**：检测链路产出 `RiskEventPayload` 回流 `security_event`，不写 `security_alert` 表，故"当前未处理告警"无真实数据源。`unhandled_source="not_implemented"`。前端显示"暂不可用"，**不得显示 0**。
- 已知口径边界：SQL 以 `JSON_CONTAINS_PATH` 粗筛 `RiskEventPayload` 必需字段，与列表端点的完整反序列化可能存在极少量畸形载荷差异；文档披露，不用假数据掩盖。

### 2.2 `GET /api/v1/processes` — 进程实例列表（M5-FE-04）

权限 `ReadProcesses`。参数：`start`/`end`（默认 24h，≤7d）、`pid`（u32）、`process_name`（不区分大小写子串）、`status`（`running`|`exited`）、`limit`、`after`。

```json
{
  "items": [{
    "instance_id": "uuid",
    "device_id": "uuid",
    "pid": 4242,
    "process_name": "cmd.exe",
    "image_path": "C:\\Windows\\System32\\cmd.exe",
    "parent_pid": 4,
    "parent_instance_id": null,
    "create_time": "2026-12-12T08:00:00.000000Z",
    "exit_time": null,
    "last_event_time": "2026-12-12T09:00:00.000000Z",
    "event_count": 7,
    "status": "running",
    "command_line_available": false,
    "completeness": ["command_line"]
  }],
  "start": "...", "end": "...", "limit": 50, "next_cursor": null
}
```

数据源：`security_event` 中 `event_type='process'`，按 `process_instance_id` 分组（**ADR D3：InstanceId 才是实例标识，PID 仅属性**）。
- `create_time` = 该实例最早 start 事件时间；`exit_time` = 最晚 exit 事件时间；二者皆无则 `null`。
- `status`：`exit_time` 非空 = `exited`，否则 `running`（存在未退出事件即运行）。
- `command_line_available`：仅当某事件 `completeness` 不含 `command_line` 且载荷含非空 `command_line` 时为 true；**任何情况下都不在响应中返回命令行明文内容**。
- `process_instance_id` 为 NULL 的事件无法唯一标识实例，不进入列表（文档披露）。
- keyset 按 `(last_event_time, instance_id)` 倒序；分页与过滤在 SQL 完成，无 N+1。

### 2.3 `GET /api/v1/processes/{instance_id}?start=&end=` — 进程实例详情

权限 `ReadProcesses`。返回 2.2 的单条基础字段 + `timeline`：

```json
{
  "instance_id": "uuid", "...": "同 ProcessSummary",
  "timeline": [
    { "event_id": "uuid", "event_time": "...", "action": "start", "source": "etw.kernel_process" }
  ],
  "command_line_available": false
}
```

时间线来自同一实例的原始进程事件（只读，不做跨进程关联 — 属 M6）。

### 2.4 `GET /api/v1/network/events` — 网络事件列表（M5-FE-05）

权限 `ReadNetwork`。参数：`start`/`end`、`protocol`、`local_address`、`remote_address`、`remote_port`、`pid`、`limit`、`after`。

```json
{
  "items": [{
    "event_id": "uuid", "event_time": "...", "process_instance_id": "uuid|null",
    "severity": 0, "protocol": "tcp", "local_addr": "10.0.0.5", "local_port": 50000,
    "remote_addr": "1.1.1.1", "remote_port": 443, "direction": "outbound",
    "state": "connect", "pid": 4242, "completeness": []
  }],
  "start": "...", "end": "...", "limit": 50, "next_cursor": null
}
```

字段全部来自真实 `NetworkPayload`（SQL `JSON_EXTRACT` 投影，无 N+1）。**不返回 bytes_sent/bytes_recv**（V1 无真实流量计量语义）。过滤语义复用 `NetworkEventFilter`（大小写不敏感、通配符转义）。

### 2.5 `GET /api/v1/network/stats` — 网络统计（M5-FE-05）

权限 `ReadNetwork`。参数 `from`/`to`（默认 24h，≤7d）。

```json
{
  "start": "...", "end": "...", "total": 120,
  "by_protocol": [{ "name": "tcp", "count": 90 }, { "name": "udp", "count": 30 }],
  "top_remote_ips": [{ "name": "1.1.1.1", "count": 40 }],
  "top_remote_ports": [{ "name": "443", "count": 35 }],
  "trend": [{ "bucket": "2026-12-12T15:00:00.000000Z", "count": 12 }]
}
```

Top N 上限 10，趋势按 1 小时桶（≤168 桶），均 `ORDER BY count DESC LIMIT` 有界。UDP 数据报事件按事件计数，**不解释为完整连接生命周期**；IP 仅为采集到的地址，不解释设备身份。

### 2.6 `GET /api/v1/dns/events` — DNS 事件列表（M5-FE-06）

权限 `ReadEvents`（DNS 属事件域，沿用既有事件权限）。参数：`start`/`end`、`dns_query_name`、`dns_query_type`、`query_status`、`pid`、`limit`、`after`。

```json
{
  "items": [{
    "event_id": "uuid", "event_time": "...", "process_instance_id": "uuid|null",
    "severity": 0, "query_name": "a.example.com", "query_type": "A",
    "query_status": "success", "response_code": 0, "duration_ms": 3,
    "answer_ips": ["203.0.113.9"], "has_response": true, "pid": 4242,
    "completeness": []
  }],
  "start": "...", "end": "...", "limit": 50, "next_cursor": null
}
```

字段全部来自真实 `DnsPayload`。`query_status` 四态严格透传：`success` / `no_records` / `failure` / `timeout`，**不得把 timeout 显示为 NXDOMAIN，不得把 no_records 显示为成功**。`has_response = answer_ips 非空`；空数组显示"未采集到应答"，绝不解释为空串=无风险。

### 2.7 `GET /api/v1/dns/stats` — DNS 统计（M5-FE-06）

权限 `ReadEvents`。参数 `from`/`to`。

```json
{
  "start": "...", "end": "...", "total": 80,
  "by_query_type": [{ "name": "A", "count": 60 }],
  "by_status": [{ "name": "success", "count": 50 }],
  "top_domains": [{ "name": "a.example.com", "count": 20 }],
  "trend": [{ "bucket": "...", "count": 8 }]
}
```

DoH/DoT 加密流量不可见：前端须展示采集能力限制说明（不伪造这些查询）。

## 3. 权限映射增量（routes.rs）

- `/api/v1/risk-events/stats` → `ReadAlerts`
- `/api/v1/processes`、`/api/v1/processes/{id}` → `ReadProcesses`（既有前缀规则覆盖）
- `/api/v1/network/events`、`/api/v1/network/stats` → `ReadNetwork`（既有前缀规则覆盖）
- `/api/v1/dns/events`、`/api/v1/dns/stats` → `ReadEvents`（**新增精确映射**）

`Auditor` 角色故意不含 `ReadAlerts` / `ReadProcesses`，端到端须 403。

## 4. 前端页面文件范围（子代理独占，禁止跨界修改）

| 子代理 | 独占文件 | 禁止修改 |
|---|---|---|
| 主代理（公共） | `app/App.tsx`、`types/api.ts`、`lib/format.ts`、`styles.css`、`services/http.ts`、`package.json`、全部 backend、全部 docs | — |
| A Dashboard | `features/dashboard/Overview.tsx` 及自建 `features/dashboard/*` | 上述公共文件 |
| B 事件动态 | `features/events/EventExplorer.tsx` 及自建 `features/events/activity/*` | `features/events/query.ts`（如需新增查询函数放 `activity/`） |
| C 系统健康 | 自建 `features/health/*` | `features/pipeline/*` |
| D 进程监控 | 自建 `features/processes/*` | — |
| E 网络+DNS | 自建 `features/network/*`、`features/dns/*` | — |

图表组件：各子代理在自有目录内按需封装（基于已装 `echarts`），或复用 `components/TrendChart.tsx` / `RiskTrendChart.tsx`；不得修改公共组件。
