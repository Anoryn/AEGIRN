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
