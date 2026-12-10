# 阶段 3 / M1-E：API 与最小可验证查询

日期：2026-12-10
范围：`crates/app-api/src/{events,event_detail}.rs`、`crates/storage/src/repositories/event_repo.rs`
目标：确认真实进程事件已进入系统并持久化，可验证"采集 → 流水线 → WAL → MySQL → API"全链路。

## 1. 复用既有接口（未新增路由）

| 方法 | 路径 | 权限 | 用途 |
| --- | --- | --- | --- |
| GET | `/api/v1/events` | `ReadEvents` | 事件列表，新增 `pid` / `action` 两个可选过滤参数 |
| GET | `/api/v1/events/{event_id}?event_time=` | `ReadEvents` | 事件详情，payload 白名单新增完整性/退出码/会话字段 |

未新增端点、未改变既有认证方式（Bearer Token + 统一错误体 + `x-request-id`）、
未改变既有分页/游标/时间窗口约束。**无需新增审计要求**：两者都是只读查询，
沿用既有认证中间件与请求关联 ID。

## 2. 新增查询参数（`/api/v1/events`）

| 参数 | 类型 | 约束 | 说明 |
| --- | --- | --- | --- |
| `pid` | u32 | `1..=4294967294` | 匹配 `payload.pid` |
| `action` | 枚举字面量 | `start` \| `exit`（区分大小写） | 匹配 `payload.action` |

两者可单独或组合使用；与既有 `start/end/event_type/severity/device_id/process_instance_id/event_id/page_size/order/cursor` 完全共存。

SQL 形态（限定在时间窗口内，不新增 JSON 索引）：

```sql
... AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')) = ?
... AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) = ?
```

时间窗口上限仍是 7 天、`page_size ≤ 100`、微秒对齐、keyset 游标（游标内不含 `pid`/`action`，
跨页时须重复携带，与既有 `event_type` 等过滤参数行为一致）。

## 3. 错误码

| 场景 | HTTP | 错误码 |
| --- | --- | --- |
| 缺少/错误令牌 | 401 | `E_UNAUTHORIZED` |
| `action` 非 `start`/`exit` | 400 | `E_INVALID_INPUT` |
| `pid` 为 `0` / `4294967295` / 非数字 | 400 | `E_INVALID_INPUT` |
| 时间窗口/分页/游标非法 | 400 | `E_INVALID_INPUT` |
| 数据库不可用 | 503 | `E_DATABASE` |
| 查询超时 | 503 | `E_QUERY_TIMEOUT` |
| 事件不存在（详情） | 404 | `E_EVENT_NOT_FOUND` |

错误体沿用既有统一结构（`code` + `message` + 关联 ID），不返回内部细节。

## 4. 详情接口新增可见字段（`payload`）

| 字段 | 规则 |
| --- | --- |
| `session_id` | 数字，原样返回 |
| `exit_status` | 64 位有符号整数（NTSTATUS 可能为负） |
| `completeness` | 字符串数组，最多 16 项；只接受"小写字母 + 下划线、≤32 字节"的标记，其余过滤 |
| `source` | 事件来源（在摘要层，值为 `etw.kernel_process`） |
| `processing_status` | 固定 `persisted` |

**仍然不可见**：`command_line`、`user_sid`、`image_name_raw`、`collector` 元数据对象、
`signer`、`sha256`。命令行属敏感字段，白名单机制保持默认拒绝。

## 5. 列表摘要优化

进程事件的摘要字段由 `image_path` 改为
`COALESCE(NULLIF(image_path,''), process_name)`：
退出事件无法解析路径时仍展示进程名，避免空摘要。

## 6. 一条完整的验证路径

```
GET /api/v1/events?start=...&end=...&event_type=process&action=start&page_size=50   → 取 event_id + process_instance_id
GET /api/v1/events?start=...&end=...&event_type=process&pid=1234                    → 同一 PID 的创建与退出
GET /api/v1/events?start=...&end=...&process_instance_id=<uuid>                     → 该实例的全部事件
GET /api/v1/events/{event_id}?event_time=...                                        → 来源 + 完整性问题清单
```

可据此确认：事件确实来自 `etw.kernel_process`、PID 与实例对应关系真实、
创建与退出共享同一 `process_instance_id`、缺失字段被显式标记。

## 7. 修改文件

| 文件 | 变更 |
| --- | --- |
| `crates/app-api/src/events.rs` | `ListParams` 新增 `pid`/`action` 与校验；新增 2 项测试用例 |
| `crates/app-api/src/event_detail.rs` | payload 白名单新增 `session_id`/`exit_status`/`completeness`；新增详情测试 |
| `crates/storage/src/repositories/event_repo.rs` | `EventWindow` 新增 `payload_pid`/`process_action` 与 SQL 过滤；摘要回落进程名 |

## 8. 测试（真实 MySQL）

```
USP_M9_DATABASE_URL="<mysql://...>" cargo test -p usp-app-api
```

结果：23 通过 / 0 失败（含集成测试 1 项）。

新增覆盖：
- `rejects_bad_bounds_and_missing_permission_token`：新增 `action=explode`、`action=START`、
  `pid=0`、`pid=4294967295`、`pid=not-a-number` 五类非法输入均返回 400 `E_INVALID_INPUT`；
- `mysql_pid_and_action_filters_select_the_right_process_events`：真实写入三条件
  （PID 4242 start/exit、PID 4343 start），`pid=4242` 返回 2 条、`pid=4242&action=exit` 返回 1 条、
  `action=start` 返回 2 条、`pid=9999` 返回空；
- `mysql_detail_exposes_completeness_and_exit_status_only`：详情返回
  `exit_status=-1073741510`、`session_id=1`、`completeness=["command_line","user_sid"]`
  （非法标记被过滤），响应中不含命令行原文。

端到端（真实采集 → WAL → MySQL → API）的实测记录见 `test-report.md`。
