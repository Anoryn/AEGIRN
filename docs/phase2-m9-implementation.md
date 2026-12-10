# 阶段 2 · M9 实现与交付

## 1. 范围与结论

M9 在 M1–M8 之上补齐事件查询与流水线可视化：两个事件读取接口、两个流水线监控接口、桌面端监控页与事件检索页，以及真实 MySQL 与前后端联调测试。Windows 采集阶段未启动。

真实基线为 main 的 `0c4eb26`（M8 完成），M9 提交见第 9 节。

## 2. 架构

```
collector / producer
   └─ PipelineManager ──► 过滤 → 标准化 → 去重 → WalSink → BatchSink ──► MySQL
                                     │                │
                             PipelineState      BatchWriter 指标
                                     └──── RuntimeMonitor（1s 采样）────► MonitoringSnapshot
                                                                          │ watch
                                    GET /api/v1/pipeline/status  ◄────────┤
                                    GET /api/v1/pipeline/metrics ◄────────┘
                                    GET /api/v1/events[/{id}]  ──► EventRepository ──► MySQL
                                                                  （只读，经 Storage API）
```

约束落实：

- API 层不直接持有 SQL，事件读取全部经 `usp_storage::EventRepository`。
- 监控接口只读取 M8 已发布的快照，不在查询路径上重新计算累计指标。
- 查询使用独立并发许可（信号量 1）与 2s 截止时间，`MAX_EXECUTION_TIME(750)` 提示，与写入路径（WAL、批写器、消费者）无共享锁。

## 3. API 设计

### 3.1 `GET /api/v1/events`

| 参数 | 类型 | 约束 |
| --- | --- | --- |
| `start` / `end` | RFC3339 | 默认最近 1 小时；`start < end`；跨度 ≤ 7 天；微秒对齐 |
| `event_type` | 枚举 | process/file/network/dns/system/api/security/alert/audit |
| `severity` | 0–4 或 info/low/medium/high/critical | 非法值返回 400 |
| `device_id` / `process_instance_id` / `event_id` | UUID | 非法值返回 400 |
| `page_size` | 1–100 | 默认 50 |
| `order` | asc/desc | 默认 desc（事件时间倒序） |
| `cursor` | 复合游标 | 与时间窗口、排序绑定，跨窗口复用返回 400 |

排序固定为 `(event_time, event_id)` 同向，游标编码 `start|end|event_time|event_id|order`，取 `page_size + 1` 条判断是否有下一页，因此分页不会重复或遗漏记录。

响应：

```json
{
  "items": [{
    "event_id": "…", "device_id": "…", "event_type": "process",
    "event_time": "2026-12-10T13:12:01.947304Z", "ingest_time": "…",
    "source": "collector-windows", "process_instance_id": "…", "severity": 3,
    "correlation_id": null, "schema_version": 1,
    "summary": "C:\\Windows\\System32\\cmd.exe"
  }],
  "start": "…", "end": "…", "page_size": 50, "next_cursor": "…|desc"
}
```

列表不返回 `payload`。`summary` 由 SQL 侧按事件类型挑选单个标识字段（镜像路径、文件路径、远端地址、查询域名、规则标题等），上限 160 字符；命令行、脱敏参数与证据字段不进入投影。关键词检索未开放：现有索引对载荷文本无效，避免全表扫描。

### 3.2 `GET /api/v1/events/{event_id}?event_time=…`

数据库主键为 `(event_id, event_time)`，因此两个条件都是必需的：缺 `event_time` 或格式非法返回 400，命中不到返回 404 `E_EVENT_NOT_FOUND`。响应在列表字段之外增加：

| 字段 | 说明 |
| --- | --- |
| `processing_status` | `persisted`：行已提交，处理链已完成 |
| `payload_status` | `redacted`（仅保留白名单标量字段）/ `withheld`（字段全部被策略隐藏）/ `unavailable`（载荷缺失或超过 64 KiB 不传输） |
| `payload` | 按事件类型白名单重建的新对象：只保留已知标量字段与枚举取值，命令行、脱敏参数、证据与嵌套结构不返回 |

### 3.3 `GET /api/v1/pipeline/status`

```json
{
  "health": { "status": "healthy", "sampled_at": "…", "queue": "healthy",
              "backpressure": "healthy", "wal": "healthy", "mysql": "healthy",
              "batch_writer": "healthy", "last_persisted_at": null,
              "last_error_at": null, "degradation_reasons": [], "critical_faults": [] },
  "queue": { "received": 0, "queue_len": 0, "queue_capacity": 100000,
             "utilization_pct": 0.0, "watermark": "normal",
             "consumers": { "configured": 4, "alive": 4, "busy": 0, "backing_off": 0 } },
  "consumers": { "state": "running", "configured": 4, "alive": 4, "busy": 0, "backing_off": 0 },
  "database_connected": true
}
```

消费者计数来自任务生命周期：`ConsumerGuard` 在消费者任务内维护 alive，处理单条事件时维护 busy，退避等待时维护 backing_off。快照过期或未发布时返回 503 `E_MONITOR_UNAVAILABLE`，不返回零值冒充健康。

### 3.4 `GET /api/v1/pipeline/metrics`

直接序列化 M8 的 `MonitoringSnapshot`：`health`、`metrics`（队列、丢弃分布、处理计数、WAL、数据库、批写器、重放）与 `history`（默认 300 个采样点）。查询层不做累加、不做差分；速率由前端使用相邻采样点计算，因此接口不会因调用频率改变语义。

### 3.5 认证与错误

两个事件接口需要 `ReadEvents`，两个监控接口需要 `ReadHealth`，均沿用现有 Bearer 令牌中间件与能力型 RBAC，审计中间件记录已匹配路由与状态码。统一错误体：

```json
{ "code": "E_INVALID_INPUT", "message": "page_size must be between 1 and 100" }
```

| 状态 | 代码 | 触发 |
| --- | --- | --- |
| 400 | `E_INVALID_INPUT` | 参数、时间窗口、游标非法 |
| 401 | `E_UNAUTHORIZED` | 缺令牌或令牌错误 |
| 403 | `E_FORBIDDEN` | 角色缺少能力 |
| 404 | `E_EVENT_NOT_FOUND` | 复合主键未命中 |
| 503 | `E_DATABASE` | 数据库不可用或查询失败 |
| 503 | `E_QUERY_BUSY` | 查询并发已满 |
| 503 | `E_MONITOR_UNAVAILABLE` | 监控快照缺失或过期 |
| 504 | `E_QUERY_TIMEOUT` | 超过 2s 截止时间 |

桌面 webview 与本地开发来源通过 `CorsLayer` 白名单放行（`tauri://localhost`、`http(s)://tauri.localhost`、`http://localhost:1420`、`http://127.0.0.1:1420`），仅允许 `GET` 与 `Authorization`/`Accept`。

## 4. 数据库方案与索引

未修改主键、未更换选型、未新增表。`migrations/0002_event_query_indexes.sql` 仅新增两个索引：

```sql
ALTER TABLE security_event
    ADD INDEX idx_event_time_id (event_time, event_id),
    ADD INDEX idx_device_event_time (device_id, event_time, event_id),
    ALGORITHM=INPLACE, LOCK=NONE;
```

- `idx_event_time_id` 支撑无分类时间窗口的 `ORDER BY event_time, event_id` 与键集游标，避免 filesort。
- `idx_device_event_time` 支撑按设备过滤的时间窗口。
- 沿用 `idx_type_time`、`idx_severity_time`、`idx_correlation`、`idx_process`、`idx_dedup`。

执行计划断言见 `event_repo.rs` 的 `mysql_time_window_plan_uses_range_index`：窗口、类型、严重程度三种查询都必须命中索引且 `type != ALL`。`mysql_event_indexes_match_the_access_paths` 校验索引列序，防止后续迁移破坏访问路径。迁移已在真实 MySQL 8.4 开发库执行完成，采用 `INPLACE`/`LOCK=NONE`，不阻塞事件写入；分区表结构未变。上线前仍需按实际数据量评估 DDL 窗口。

## 5. 前端结构

| 文件 | 职责 |
| --- | --- |
| `src/lib/format.ts` | 时间、严重程度、字节、延迟、状态与错误码的统一口径 |
| `src/components/TrendChart.tsx` | 通用 ECharts 折线（双 Y 轴、无数据空状态、卸载 dispose） |
| `src/features/pipeline/PipelineDashboard.tsx` | 侧栏「系统健康」页：总览、事件统计、系统状态、运行趋势 |
| `src/features/events/EventExplorer.tsx` | 侧栏「系统事件」页：筛选、游标分页、详情抽屉 |
| `src/features/events/query.ts` | 查询串构造与时间窗口校验（纯函数，可单测） |
| `src/services/http.ts` | 增加可中断的 `apiGetSignal` |
| `src/types/api.ts` | 与后端字段逐项对齐的类型定义 |

交互约定：

- 两个页面各自持有 `AbortController`，刷新、切换筛选、卸载时中断在途请求；自动刷新（监控 5s、事件 15s）可暂停并清理计时器。
- 刷新失败时保留上一次成功结果并标注为「上一次成功采样/查询」，不静默清空。
- 缺失指标一律显示「暂无样本」，不做零值填充；事件表不伪造总数，翻页按钮由 `next_cursor` 决定可用性。
- 筛选变化即回到第一页并清空游标栈；事件页对时间跨度做前置校验，超 7 天不发请求。

## 6. 修改文件清单

后端：

- `crates/app-api/src/routes.rs`：新增两个监控路由、权限映射、CORS 白名单与端到端路由测试。
- `crates/app-api/src/events.rs`：列表接口、游标、参数校验、错误映射、严重程度数值/名称解析。
- `crates/app-api/src/event_detail.rs`：复合主键详情接口与载荷策略。
- `crates/app-api/tests/m9_pipeline_query.rs`：流水线→WAL→MySQL→API 端到端测试。
- `crates/storage/src/repositories/event_repo.rs`：键集分页、详情查询、摘要列、索引与执行计划断言。
- `crates/storage/src/repositories/mod.rs`：导出查询类型。
- `crates/event-pipeline/src/health.rs`、`manager.rs`：消费者配置/存活/忙碌/退避计数。
- `migrations/0002_event_query_indexes.sql`：两个查询索引。
- `Cargo.toml`：`tower-http` 启用 `cors`。

前端：

- `src/app/App.tsx`：把「系统健康」「系统事件」指向真实页面。
- `src/types/api.ts`、`src/services/http.ts`、`src/lib/format.ts`、`src/components/TrendChart.tsx`、`src/styles.css`、`index.html`。
- `src/features/pipeline/*`、`src/features/events/*`（含 `query.ts` 与测试）。
- `src/test/setup.ts`、`src/test/fixtures.ts`、`src/test/live.integration.test.tsx`、`vite.config.ts`、`package.json`。

## 7. 编译与测试结果

| 项目 | 结果 |
| --- | --- |
| `cargo check --workspace --all-targets` | 通过 |
| `cargo test --workspace`（`USP_M9_DATABASE_URL` 指向真实 MySQL 8.4） | 163 通过 / 0 失败 |
| `cargo clippy -p usp-app-api -p usp-event-pipeline --all-targets` | 无新增告警（余量为既有 `field_reassign_with_default` 等） |
| `npm run build`（`tsc --noEmit` + vite） | 通过；echarts/antd 使主 chunk > 500 kB（既有告警） |
| `npm test`（vitest） | 28 通过 / 0 失败 |
| 前后端联调（真实 Axum + MySQL，`USP_M9_LIVE_API=1`） | 2 通过 / 0 失败 |

覆盖的后端行为：时间范围、类型/严重程度筛选、分页、双向稳定排序、详情定位、不存在事件、重复 `event_id`（同 id 不同 `event_time` 分别定位）、非法分页、非法时间窗口、注入型输入、未授权、数据库不可用、大范围查询拒绝、监控状态与指标返回、快照过期。

覆盖的前端行为：正常渲染、接口失败、空列表、分页与游标、筛选参数、手动/自动刷新与暂停、详情抽屉、卸载中断、连接中断、不可用指标展示、查询串构造与时间窗口校验。

真实 MySQL 验证方式：

```powershell
$env:USP_M9_DATABASE_URL = "<mysql url>"
cargo test --workspace
```

联调验证方式：

```powershell
# 另开控制台实例，避免影响已安装服务
$env:USP_CONSOLE_MODE = "1"; $env:USP_CONFIG_PATH = "<临时配置，端口 8788>"
.\target\m9live\debug\usp-service.exe
# 前端
$env:USP_M9_LIVE_API="1"; $env:USP_M9_API_TOKEN="<token>"
npx vitest run src/test/live.integration.test.tsx
```

实测该实例返回 `build: phase2-m9`、`consumers.alive=4/4`、`/api/v1/events` 返回真实 MySQL 行并携带 `summary`；联调测试从真实 API 取到事件并在页面上打开详情。

## 8. 已知问题

1. 本机已安装的 Windows 服务仍在运行 `phase1-m4` 旧构建，`/api/v1/pipeline/*` 返回 404。联调使用独立控制台实例（端口 8788）完成；要上线 M9 接口需重新安装/重启服务，属部署动作，本次未执行。
2. 服务运行时会锁定 `target/debug/usp-service.exe`，`cargo build` 无法覆盖该文件（Windows 文件锁，非编译错误）。`cargo check` 与 `cargo test` 正常。
3. 关键词检索按要求未实现：载荷无文本索引，开放会导致全表扫描。
4. `system` 等类型在载荷缺少 `metric`/`value` 时 `summary` 为 `null`，页面显示「载荷无可用标识」。
5. jsdom 缺少 `getComputedStyle` 的伪元素实现，antd Table 会打印 `Not implemented` 噪声，不影响断言结果。

## 9. 提交记录

| Commit | Message |
| --- | --- |
| `89fc1c4` | feat(api): add stable event query endpoint |
| `f4b0cdc` | feat(api): add composite-key event detail endpoint |
| `796d886` | feat(api): add pipeline status and metrics endpoints |
| `ae9c192` | feat(storage): add bounded event summary to list projection |
| `da1574b` | feat(ui): add pipeline monitoring dashboard |
| `2c12873` | feat(ui): add event list and detail views |
| `12e292d` | fix(api): accept numeric severity filter values |
| `92b7726` | test(m9): add end-to-end pipeline query tests |

未执行 `git push`。
