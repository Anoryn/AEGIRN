# 阶段 4 / M5-FE 架构设计

## 1. 目标与边界

在不改变现有技术栈与核心架构的前提下，为 Tauri 桌面端 SOC 前端补齐六个展示模块，使已实现的
Windows 采集、事件流水线、检测规则与风险告警以**真实数据**呈现。

- 不进入 M6：只做基础数据展示与单实体详情，不做进程树、攻击链、跨域关联引擎。
- 不改架构：Rust Workspace / crate 分层 / 事件流水线 / WAL / 存储架构保持不变。
- 不加迁移：不新增表、索引、迁移；所有查询只读取既有 `security_event` 表。

## 2. 分层与数据流

```
Windows ETW/WFP 采集器
        │  UnifiedEvent（事件流水线 → WAL → MySQL security_event）
        ▼
Rust Storage（usp-storage，唯一持连接池）
        │  仓储：EventRepository / RiskEventRepository / ProcessRepository(既有) / monitor_repo(新增)
        ▼
Axum API（usp-app-api，只读 handler → event_query 闸门/超时）
        │  /api/v1/health  /events  /risk-events  /risk-events/stats
        │  /processes  /network/events|stats  /dns/events|stats  /pipeline/*
        ▼  Tauri loopback + Bearer Token + RBAC + 审计
React 前端（按页面独立请求，AbortController 守卫）
        │  Overview / EventExplorer / SystemHealth / Processes / NetworkMonitor / DnsMonitor
        ▼
暗色 SOC 界面（加载/刷新/成功/空/错误/部分/未实现 七态）
```

## 3. 关键决策

### 3.1 复用优先
- 事件列表、风险事件列表、健康快照等既有端点能力完整，直接复用，不改兼容性。
- `/api/v1/events` 已支持 process/network/dns 的多维过滤（payload JSON 提取、通配符转义、
  7 天窗口、keyset），是事件动态与详情跳转的数据源。
- `/api/v1/pipeline/metrics` 已含逐采集器 `collectors[]`、WAL、数据库、丢弃等真实指标，
  系统健康页直接消费；CPU/内存/磁盘后端未采集，显示"未接入"。

### 3.2 最小只读新增
新增一个 storage 仓储 `monitor_repo.rs`（独立于既有仓储，冲突面最小），提供：
- 告警 severity 聚合（按 `idx_type_time` / `idx_severity_time`）。
- 进程实例按 `process_instance_id` 聚合（ADR D3：InstanceId 才是实例键，PID 仅属性）。
- 网络/DNS 结构化字段投影与分组统计（payload JSON_EXTRACT，Top N 与 hourly trend 均有界）。

新增 handler 集中在 `app-api/src/monitoring_queries.rs`，全部经 `events::event_query` 复用
并发闸门（`Semaphore(1)`）与查询超时；权限映射、路由、审计在 `routes.rs` 统一注册。

### 3.3 数据真实性红线
- **未处理告警**：风险事件以 `EventType::Alert` 回流 `security_event`，不写 `security_alert` 表；
  该表无写入路径，故"当前未处理告警"无真实数据源。API 返回 `unhandled: null` +
  `unhandled_source: "not_implemented"`，前端显示"暂不可用"，**绝不显示 0**。
- **命令行**：列表与详情只返回 `command_line_available: bool`，永不返回明文。
- **流量字节**：`NetworkPayload` 虽有 bytes 字段，但 V1 无真实流量计量语义，网络端点不投影。
- **DNS 四态**：success/no_records/failure/timeout 严格透传，不互相解释。
- **系统资源**：CPU/内存/磁盘无后端采集，禁止用浏览器 performance API 冒充。

### 3.4 分页稳定性（吸取 M5-H 教训）
- 所有新端点使用 `(event_time, event_id)` 或 `(last_event_time, instance_id)` keyset，
  与过滤条件和时间窗绑定，游标内嵌窗口校验，避免 IP/domain 粗筛导致的单页不足 limit 问题。
- 聚合统计仅在有界时间窗内 `GROUP BY`，Top N `LIMIT 10`、趋势 `LIMIT 168`，不会无界扩张。

### 3.5 安全
- 所有端点 loopback + Bearer Token + RBAC（processes→ReadProcesses，alerts/stats→ReadAlerts，
  network→ReadNetwork，dns→ReadEvents）；Auditor 角色对 process/alert 端点 403。
- 所有 SQL 用 `QueryBuilder::push_bind` 绑定，用户输入不进入 SQL 文本；LIKE 通配符转义。
- 错误统一 `{code,message}`，敏感信息只进日志，不进响应体；x-request-id 关联审计。

## 4. 前端一致性与稳定性

- 七态数据模型统一：Initial Loading / Refreshing / Success / Empty / Error / Partial / Not Implemented。
- 所有页面用 `apiGetSignal` + `AbortController`：卸载时 abort，请求重叠用 in-flight ref 守卫，
  `signal.aborted` 后不写状态。
- 表格统一 keyset 分页、搜索、筛选、加载/空/错误态、长字段截断。
- 时间筛选真实影响请求参数；后端不支持的筛选显式标注，不前端伪造结果。

## 5. 文件范围与并行

五个前端子代理各自独占页面目录，主代理独占公共文件（App.tsx / types / format / styles /
services / package.json）、全部后端与文档。详见 `api-contracts.md` §4。

## 6. 修改文件清单（最终以 Git 提交为准）

- 后端新增：`storage/src/repositories/monitor_repo.rs`、`app-api/src/monitoring_queries.rs`、
  `app-api/tests/m5fe_monitoring_api.rs`。
- 后端修改：`storage/src/repositories/mod.rs`、`app-api/src/lib.rs`、`app-api/src/routes.rs`、
  `app-api/src/error.rs`（如需新错误码，本阶段未新增）。
- 前端公共：`types/api.ts`、`lib/format.ts`、`app/App.tsx`。
- 前端页面：`features/dashboard/*`、`features/events/activity/*`、`features/health/*`、
  `features/processes/*`、`features/network/*`、`features/dns/*`。
