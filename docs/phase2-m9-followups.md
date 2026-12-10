# 阶段 2 · M9 收尾：F5/F6/F7 修复与服务部署记录

执行日期：2026-12-10
依据：`docs/phase2-audit-m8-m9.md`（F5、F6、F7 原始描述）、`docs/phase2-acceptance.md`
起点：`main` @ `2f27b6d`

## 1. F5：`database_ok` 依赖监控快照

### 1.1 原始问题

`GET /api/v1/health` 以 `pipeline.mysql == Healthy` 推导 `database_ok`；监控快照缺失或过期时，即使数据库真实可达也返回 `false`。

### 1.2 根因

健康接口把“监控采样结果”当作数据库可用性的唯一来源。监控采样由后台线程每秒发布，服务刚启动、采样未发布、或 WAL-only 模式（无监控）时都会缺少快照。

### 1.3 修复

`backend/crates/app-api/src/routes.rs::health_handler`：

```rust
let database_ok = match state.database.as_ref() {
    Some(database) => database.health_check().await.is_ok(),
    None => false,
};
```

- 以 `Database::health_check()`（`SELECT 1`，受连接池 acquire 超时约束）作为权威判断；
- `pipeline` 快照仍原样返回，作为流水线侧补充信息，不再参与 `database_ok`；
- 未配置数据库（WAL-only）时仍返回 `false`，语义为“无可用数据库连接”。

未改动的语义：整体 `status` 仍按“模块健康 + 流水线状态”保守推导，快照缺失时为 `degraded`，避免在无法确认流水线状态时宣称健康。

### 1.4 测试

| 用例 | 断言 |
| --- | --- |
| `authenticated_health_reflects_the_published_runtime_status` | 新增 `database_ok == false`（无数据库连接） |
| `health_reports_database_reachability_without_monitor_snapshot`（新增，需真实 MySQL） | 无监控快照但连接池可用 → `database_ok == true`、`pipeline == null`；关闭连接池后 → `database_ok == false` |

第二条用例用“关闭池后必须变为 false”证明该字段确实来自实时探测，而不是常量或快照残留。

### 1.5 结果

- `cargo test -p usp-app-api`：19 通过 / 0 失败（含真实 MySQL 用例）。
- Commit：`fix(m9): resolve F5 audit finding`（见第 4 节记录）。

## 2. F7：遗留未使用查询接口

### 2.1 原始问题

`EventRepository::insert_batch/list/count` 已无调用方（仅测试注释引用），其中 `insert_batch` 使用普通 `INSERT`（非幂等），与 `BatchWriter` 的 `INSERT IGNORE` 语义相反。

### 2.2 根因

M5 引入 `BatchWriter` 后，M1 时期的仓储写入/列表方法未同步删除；`insert_batch` 保留了非幂等实现，存在被误用后破坏幂等重放的风险。

### 2.3 修复

删除以下已无引用的符号（全仓检索确认无调用方）：

| 符号 | 处理 |
| --- | --- |
| `EventQuery`（含 `page()`） | 删除 |
| `EventRow` | 删除 |
| `EventRepository::insert_batch` | 删除 |
| `EventRepository::list` | 删除 |
| `EventRepository::count` | 删除 |
| `repositories/mod.rs` 对应导出 | 同步移除 |
| 三个相关测试（`query_page_clamps_values` 等） | 删除，替换为 `batch_and_summary_limits_are_defined` |

保留并继续使用：`detail`、`page`（键集分页）、`EventSummary`、`EventDetailRow`、`EventOrder`、`EventWindow`。

修复后事件写入的唯一路径是 `BatchWriter::write_batch`（`INSERT IGNORE` + 事务 + 退避），不存在第二条非幂等写入通道。

### 2.4 测试与影响

- `cargo check -p usp-storage -p usp-app-api --all-targets`：通过（无未使用导入告警）。
- `cargo test -p usp-storage -p usp-app-api`：存储 58 通过、API 19 通过、集成 1 通过。
- API 与前端无变化：被删符号从未出现在任何 HTTP 响应或前端类型中。

## 3. F6：统一错误码与错误响应结构

### 3.1 原始问题

实现返回 `E_AUTH`、`E_PERMISSION`，文档写作 `E_UNAUTHORIZED`、`E_FORBIDDEN`；`/api/v1/metrics` 的 503 响应为 `{"status":"unavailable"}`，与统一 `{code,message}` 结构不同；`/api/v1/health` 的 500 分支直接把内部错误码与文本返回给调用方。

### 3.2 根因

- 认证中间件在 `middleware.rs` 内联构造错误体，未复用统一错误类型，命名与文档漂移；
- 监控与健康处理函数各自拼装响应，未走同一契约；
- 早期没有“错误码 → HTTP 状态 → 用户消息”的唯一映射表。

### 3.3 修复

新增 `backend/crates/app-api/src/error.rs`，把错误码、HTTP 状态与响应体收敛为一处：

| code | HTTP | 语义 | 是否可重试（前端语义） |
| --- | --- | --- | --- |
| `E_UNAUTHORIZED` | 401 | 缺少或无效的 Bearer 令牌 | 否，需修复凭据 |
| `E_FORBIDDEN` | 403 | 令牌有效但角色缺少能力 | 否 |
| `E_INVALID_INPUT` | 400 | 参数、时间窗口、游标非法 | 否 |
| `E_EVENT_NOT_FOUND` | 404 | 复合主键未命中 | 否 |
| `E_DATABASE` | 503 | 数据库不可用或查询失败 | 是，稍后重试 |
| `E_QUERY_BUSY` | 503 | 事件查询并发已满 | 是，稍后重试 |
| `E_QUERY_TIMEOUT` | 504 | 查询超过截止时间 | 是，缩小窗口后重试 |
| `E_MONITOR_UNAVAILABLE` | 503 | 监控快照缺失或过期 | 是 |
| `E_REQUEST_TIMEOUT` | 408 | 请求整体超时 | 是 |
| `E_INTERNAL` | 500 | 未分类内部失败 | 否，需查日志 |

配套改动：

1. `ApiFailure` 由 `(StatusCode, code 字符串, message)` 改为 `(ErrorCode, message)`，状态码由 `ErrorCode::status()` 唯一决定，杜绝状态码与错误码错配。
2. 认证中间件改用 `E_UNAUTHORIZED`/`E_FORBIDDEN`，并统一为每个请求生成 `x-request-id`（UUID），写入响应头与审计日志；错误响应体不包含令牌、SQL、连接串或内部堆栈。
3. 超时层返回的空 408 由中间件补成统一 JSON 体（`E_REQUEST_TIMEOUT`），前端不再拿到无 body 的响应。
4. `/api/v1/metrics` 快照缺失改为 `E_MONITOR_UNAVAILABLE` + 503，与其他接口一致。
5. `/api/v1/health` 内部错误改为 `E_INTERNAL` + 500 通用消息，错误详情只写日志。
6. 前端 `ApiError` 增加 `requestId`，错误展示追加“关联编号”，便于把界面提示与 `usp::audit` 日志对齐；错误分类只依据 `code`，不解析英文 message。
7. 前端错误提示表补齐 `E_REQUEST_TIMEOUT`、`E_INTERNAL` 等码，未登记的码原样展示。

### 3.4 测试

| 用例 | 断言 |
| --- | --- |
| `error::tests::codes_are_unique_and_map_to_expected_status` | 10 个码的字符串与状态码一一对应 |
| `responses_carry_request_id_and_unified_error_codes` | 401（无令牌/错令牌）返回 `E_UNAUTHORIZED`、UUID 关联头、响应体不含令牌；200 也带关联头 |
| `metrics_requires_auth_and_reports_unavailable_before_first_sample` | 503 体为 `{code:"E_MONITOR_UNAVAILABLE", message}` |
| `http.test.ts` 新增“捕获关联 ID 与稳定错误码” | `ApiError` 保留 403/`E_FORBIDDEN`/`x-request-id` |

### 3.5 兼容性影响

- `E_AUTH` → `E_UNAUTHORIZED`、`E_PERMISSION` → `E_FORBIDDEN`：属于契约变更。仓库内唯一消费方（桌面前端）按 `code` 分支，且此前文档即声明为 `E_UNAUTHORIZED`/`E_FORBIDDEN`，无历史客户端依赖旧值。
- 401/403 的 `message` 文案变化（`role lacks the required capability`），前端不依赖该文本。
- 其他接口的状态码与路径不变。

### 3.6 结果

- `cargo test -p usp-app-api`：21 通过 / 0 失败。
- `npm test`：29 通过 / 2 跳过。
