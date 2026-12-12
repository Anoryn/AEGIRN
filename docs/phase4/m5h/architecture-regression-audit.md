# M5-H-E 整体架构与安全回归审计

日期：2026-12-12
范围：M5-H-A/B/C/D 集成后的架构边界、WAL 语义、幂等、隔离、权限、脱敏、服务生命周期回归。

---

## 1. 依赖方向（crate 边界）

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| detection 不依赖 storage | **通过** | `detection/Cargo.toml` 仅 `usp-app-common`/`usp-event-model`/serde/chrono/sha2/tracing/uuid；无 storage/sqlx |
| storage 不依赖 pipeline / detection | **通过** | `storage/Cargo.toml` 无 `usp-event-pipeline`/`usp-detection` |
| app-api 依赖 storage + detection（上层） | **通过** | `app-api/Cargo.toml` 含两者，方向为 API → 数据/检测 |
| 仅 storage 持有 SQLx 连接池 | **通过** | `Database::pool()` 为 `pub(crate)`（测试越界访问 `db.pool()` 已在 M5-H-A filter 测试中改为独立连接） |
| 检测模块不持 SQLx、不执行命令/脚本 | **通过** | detection 仅消费 `UnifiedEvent` |

**M5-H-A**：查询下推在 `storage::RiskEventRepository` 内完成，API 层通过绑定参数调用，未在 API 拼接 SQL；`rule_id` 精确等值、`ip/domain` JSON 粗筛 + 精确复核，均 `push_bind`。

## 2. WAL sequence 与 Ack 连续前缀

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| sequence 单调连续无空洞（记录级） | **通过** | `m4_batch_crash_recovery` 4 用例；storage lib 70 通过 |
| Ack 只推进连续已确认前缀 | **通过** | `wal::manager::out_of_order_commits_do_not_confirm_across_a_gap` |
| 高 sequence 不越过缺口确认 | **通过** | `take_while(done)` 逻辑未被本阶段改动 |
| 风险事件走既有 stage/commit/Ack | **通过** | `m5_risk_event_idempotency`（真实 MySQL） |
| 本阶段未改 WAL/sequence/Ack 语义 | **通过** | `persistence.rs` 仅含 M4-H-F 的 shutdown abort 修复（前置），M5-H 未新增改动 |

## 3. 风险事件幂等

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| 确定性 dedup_key / event_id | **通过** | `m5_risk_event_idempotency`：首写 inserted=1、重复 inserted=0/duplicates=1 |
| 分页下推后结果与旧逻辑一致 | **通过** | `risk_events_filter`：12 种过滤组合逐项对比旧应用层逻辑 |

## 4. 规则异常隔离与有界性

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| 单规则 panic 不影响采集/其他规则 | **通过** | detection `catch_unwind` + `rule_errors`；`tests/engine.rs` |
| 窗口/主体/去重有界 | **通过** | `HARD_MAX_*` clamp；overload 淘汰最旧主体 |
| 无无界队列 | **通过** | 全仓 `grep unbounded_channel` 无命中 |

## 5. 权限与认证（M5-H-C）

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| 未认证 401 | **通过** | `rbac_security` 6 端点全覆盖 |
| 已认证无 ReadAlerts → 403 | **通过** | 新增 `Role::Auditor`（仅 ReadHealth/ReadEvents），4 告警端点 + detection/rules 均 403 |
| 只读角色可查不可改 | **通过** | Observer 只读 200、写能力 `authorize` 返回 Err |
| 管理员能力齐备 | **通过** | Administrator 全覆盖 |
| 错误体不泄漏令牌/内部信息 | **通过** | 键集恒为 `{code,message}`；未泄漏指纹前缀 |
| 权限先于 DB 访问 | **通过** | `database=None` 时仍 401/403 而非 503 |
| 访问审计 | **通过** | `usp::audit` + `api_request` 含 request_id/path/status |

## 6. 日志脱敏与服务生命周期

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| 日志不打印 token | **通过** | `middleware.rs` 仅记录 path/status，不记录 Bearer |
| Windows 服务生命周期不受影响 | **通过** | app 拆分后 `main.rs` 仍走 `usp_app::service::run_service()`；`unit_lifecycle` 2 passed |
| 拆分后 app 行为不变 | **通过** | lib 0 单测（测试已迁 tests/）；7 个 tests 二进制全部通过，含 9 个真实 ETW/MySQL |

## 7. M1–M5 功能未破坏（回归汇总）

| crate | 测试结果 |
| --- | --- |
| detection | 19 passed |
| auth | 17 passed |
| event-model | 11 passed |
| storage | 70 passed / 1 ignored |
| event-pipeline | 63 passed |
| collector-core | 101 passed |
| collector-windows | 53 passed |
| app-api lib | 36 passed |
| rbac_security | 11 passed |
| risk_events_filter（真实 MySQL） | 2 passed |
| risk_events_api（真实 MySQL） | 5 passed |
| usp-app（7 个 tests 二进制） | 11 passed（真实 ETW/MySQL） |
| 前端（分批） | 全部通过（45+ passed） |

**结论：M1–M5 功能未因本阶段优化被破坏；未发现数据丢失 / WAL Ack 异常 / 权限绕过 / 数据库迁移。**
