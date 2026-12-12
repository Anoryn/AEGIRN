# M5-H-C RBAC 与安全测试补强验证报告

日期：2026-12-12  
范围：阶段 4 / M5-H-C（授权边界与认证安全回归）。代码写入范围：`backend/crates/auth/src/permissions.rs`、`backend/crates/auth/tests/rbac_boundaries.rs`、`backend/crates/app-api/tests/rbac_security.rs`、`backend/crates/app-api/Cargo.toml`（仅 dev-dependency）。`middleware.rs`、`token.rs` 经审计后**未修改**。

---

## 1. 结论

| 项 | 结果 |
| --- | --- |
| 未认证访问受保护端点 | 401 `E_UNAUTHORIZED`（6 个只读端点逐一验证） |
| 已认证但缺 `ReadAlerts` | 403 `E_FORBIDDEN`（新增受限角色 `Auditor` 端到端验证） |
| 401 / 403 先于数据库访问 | 通过（`database=None` 时仍返回 401/403，而非 503 `E_DATABASE`） |
| 只读角色 / 管理员能力矩阵 | 符合预期，且既有两角色能力集未被改动 |
| 无效 / 缺失 / 格式错误令牌 | 一律 401 |
| 令牌过期 | **当前机制无过期语义**，无法构造过期用例（如实记录为限制） |
| 敏感字段泄漏 | 未发现：错误体恒为 `{code,message}`，不含令牌、指纹、SQL、堆栈 |
| 访问审计 | 已记录：`usp::audit` / `api_request` + `request_id` / `path` / `status` |
| 测试 | `usp-auth` 17 passed；`usp-app-api --test rbac_security` 11 passed；均 0 failed，单条命令 < 1.1 s |

---

## 2. RBAC 现状审计

### 2.1 能力与角色

`Permission` 共 13 项（`permissions.rs:7`），其中 5 项被标记为高风险（`KillProcess`、`QuarantineFile`、`ModifyNetworkAccess`、`ExportEvidence`、`DeleteData`）。高风险标记当前**仅用于分类**，中间件未据此追加二次确认要求（V1 也没有写路由，无实际暴露面）。

角色能力（`permissions.rs`）：

| 角色 | 能力数 | 读能力 | 写 / 高风险 |
| --- | --- | --- | --- |
| `Administrator` | 13 | 全部 | 全部（含 `ModifyNetworkAccess`） |
| `Observer` | 6 | Health / Events / Processes / Files / Network / Alerts | 无 |
| `Auditor`（新增） | 2 | Health / Events | 无，且**不含 `ReadAlerts`** |

> 审计发现（文档不一致，未改动行为）：`Role::authorize` 的注释与 `permissions.rs:78` 声称网络阻断能力"不授予任何角色（ADR R3）"，但 `Administrator` 的列表实际包含 `ModifyNetworkAccess`。实现与注释二者必须有一方调整；因涉及能力语义变更，本任务只记录不改动。

### 2.2 认证与授权链路

`middleware::authenticate`（`middleware.rs:29`）顺序为：提取 `Bearer` → 指纹常数时间比对 → `required_permission(method, path)` → `role.has(permission)` → 处理器 → 统一附加 `x-request-id` 并写审计。任一环节失败都会在到达处理器前返回，因此 `database=None` 时仍得 401/403 而非 503（已测试固化）。

`required_permission`（`routes.rs:49`）为白名单式映射，未列出的 `(method, path)` 返回 `None`，中间件对 `None` 一律 403（默认拒绝）。这使 `POST /api/v1/risk-events` 得到 **403**（而非 405），已验证。

### 2.3 令牌机制

- 32 字节 CSPRNG（256 bit 熵），URL-safe Base64；
- 服务端只保存 SHA-256 指纹（`TokenVerifier { fingerprint_hex }`），比较使用 `constant_time_eq`；
- **不含签发时间 / 过期时间 / 撤销状态**：令牌一旦写入配置即永久有效，只能通过人工轮换配置文件失效（`token.rs` 全文核验）。

---

## 3. 新增受限角色的兼容性说明

`Role` 新增 `Auditor` 变体（`permissions.rs:44`）：

1. **序列化向后兼容**：`#[serde(rename_all = "snake_case")]`，新值序列化为 `"auditor"`；既有数据只可能含 `"administrator"` / `"observer"`，反序列化结果不变（`legacy_role_payloads_still_deserialize` 断言）。未知角色字符串仍然反序列化失败，不会静默降级为更宽松角色。
2. **无穷尽匹配破坏**：全仓检索 `match`/`Role::` 使用点，`Role` 的穷尽匹配仅存在于 `permissions()` 自身；其余为常量构造（`bootstrap.rs`、`routes.rs` 测试）与 `has()` 调用。`cargo check --workspace` 通过（4.1 s）。
3. **既有角色能力不变**：`existing_roles_keep_their_capabilities` 固化 `Administrator=13`、`Observer=6`，以及 `Observer` 保留 `ReadAlerts`。
4. **未接入生产引导流程**：`Auditor` 目前只用于测试与能力矩阵证明，`bootstrap.rs` 仍固定 `Administrator`，不影响线上角色行为。

---

## 4. 验证项逐条结果

测试文件：`backend/crates/auth/tests/rbac_boundaries.rs`、`backend/crates/app-api/tests/rbac_security.rs`。

| # | 验证项 | 结果 | 证据（测试名） |
| --- | --- | --- | --- |
| 1 | 未认证 → 401 `E_UNAUTHORIZED`（4 个 risk 端点 + `/detection/rules` + `/events`） | 通过 | `unauthenticated_requests_are_401_before_any_database_access` |
| 2 | 已认证但无 `ReadAlerts` → 403 `E_FORBIDDEN` | 通过（4 端点） | `restricted_role_is_forbidden_on_alert_routes` |
| 3 | 只读角色可执行授权查询（`ReadHealth`/`ReadEvents`/`ReadAlerts`） | 通过：`/version`、`/health`、`/detection/rules` = 200；`/events`、`/risk-events` 进入处理器后因无库返回 503 | `restricted_role_is_allowed_on_health_and_events_routes`、`observer_role_reads_but_cannot_manage` |
| 4 | 只读角色不能执行未授权修改 | 通过：`authorize(ManageAlerts/ManagePolicies/KillProcess/QuarantineFile/ExportEvidence/DeleteData)` 全部 `Err`；`POST /api/v1/risk-events` → 403 | `observer_role_reads_but_cannot_manage`、`deny_by_default_matrix` |
| 5 | 管理员可执行管理操作 | 通过（能力层 `Ok`，只读端点 200） | `administrator_holds_management_capabilities` |
| 6 | 无效 / 空 / 缺失 / 错 scheme 令牌 → 401 | 通过（7 种畸形凭证 + 前缀截断令牌） | `invalid_credentials_are_always_unauthorized` |
| 7 | 过期行为 | **不适用**：`token.rs` 无时间语义。已结构化断言 `TokenVerifier` 只含 `fingerprint_hex`，且无 `expir/ttl/issued_at` 字段；同一令牌可无限重复使用 | `token_mechanism_cannot_express_expiry`、`token_verifier_stores_only_a_fingerprint_and_has_no_expiry` |
| 8 | 敏感字段不泄漏 | 通过：错误体键集恒为 `{code,message}`，`message` < 120 字符；不含令牌明文、指纹前缀、`bearer`、`sqlx`、`select`、`mysql`、`panicked`、`backtrace`、crate 名；`content-type: application/json` | `assert_clean_error_body`（用于 4 个用例）、`error_responses_never_echo_secrets_or_internals` |
| 9 | 访问审计 | 通过：401 与 403 均产生 `target="usp::audit"`、`event="api_request"`，含 `request_id`（36 位 UUID，与响应头一致）、`path`、`status`；日志不含令牌 | `audit_events_are_emitted_for_rejected_requests` |
| 10 | 只读受限角色访问 `/detection/rules` 也 403 | 通过（含在 #2 的 4 端点内） | 同 #2 |

补充固化：`required_permission` 对 `POST/PUT/PATCH/DELETE` 与未登记路径恒为 `None`（`permission_mapping_is_deny_by_default`）。

---

## 5. 测试执行结果

| 命令 | 结果 | 耗时（`timeout 15s`） |
| --- | --- | --- |
| `cargo test -p usp-auth` | 12（lib）+ 5（`rbac_boundaries`）= **17 passed / 0 failed** | 0.61 s |
| `cargo test -p usp-app-api --test rbac_security` | **11 passed / 0 failed**（连续 3 次一致） | 0.99 s |
| `cargo test -p usp-app-api --test risk_events_api`（既有回归） | 5 passed / 0 failed | 4.0 s（含编译） |
| `cargo check --workspace` | 通过 | 4.1 s |

真实 MySQL：**未执行**。当前环境 `USP_M9_DATABASE_URL` 未设置，`mysql_observer_can_complete_readonly_queries` 走 SKIP 分支（`--nocapture` 已确认输出 `SKIP: USP_M9_DATABASE_URL not set`）。该用例已写好完整链路（写入 1 条 alert fixture → `Observer` 列表 200 → 证据 200 → 同一数据对 `Auditor` 403 → 按 `event_id` 精确删除 fixture 并校验归零）。启用方式：

```bash
cd "D:/Unified Security Platform/backend"
USP_M9_DATABASE_URL='mysql://user:pass@127.0.0.1:3306/usp' timeout 15s cargo test -p usp-app-api --test rbac_security
```

> 测试基础设施注意事项：审计捕获取证必须用**全局** subscriber（`set_global_default`）。使用线程局部 `set_default` 时，并行测试进程内其他线程重建 tracing callsite 兴趣缓存会把事件静默丢弃，导致该用例偶发失败（本次已实测复现并修正）。

---

## 6. 已知限制

1. **令牌无过期 / 无撤销**：无 `exp`、无 `issued_at`、无角色绑定，泄漏后只能靠人工轮换配置文件。这是当前最大的认证侧风险。
2. **角色是进程级单例**：`AppState.role` 为单个 `Role`，一个服务实例只承载一种角色与一个令牌；无法按调用者区分（"多用户"不成立）。因此 RBAC 只能表达"这台主机的令牌角色"。
3. **无写路由**：V1 只有 `GET`，`ManageAlerts`/`KillProcess` 等能力没有对应端点，第 4/5 项只能同时用能力层 + 默认拒绝（POST→403）证明。
4. **审计字段偏少**：仅有 `request_id`/`path`/`status`，缺少 `role`、`required_permission`、`decision`（401 vs 403 的判定依据）、`remote`（loopback 场景意义有限）与令牌指纹前缀，事后难以做越权追溯。
5. **高风险能力无二次确认**：`is_high_risk()` 目前没有消费者。
6. **注释与实现不一致**：`ModifyNetworkAccess` 是否授予管理员（见 §2.1）。

---

## 7. 建议

1. 为令牌增加 `expires_at` 与可撤销的 `fingerprint` 吊销名单（`token.rs` 里加可选字段即可兼容旧配置：旧数据缺字段按"永不过期"处理需谨慎，建议显式迁移）。
2. `authenticate` 审计补齐 `role`、`required_permission`、`decision`（`allow|unauthorized|forbidden`）三个字段，成本极低、追溯价值高。
3. 失败 401 时对同一来源做简单计数与告警，避免令牌被暴力猜测（当前无名额限制）。
4. `AppState` 从"单角色"演进为"令牌指纹 → 角色"映射，为多角色/多客户端做好准备。
5. 统一 `ModifyNetworkAccess` 的注释与实现；若坚持 ADR R3，应从 `Administrator` 移除该能力（需要单独的变更评审）。
6. 在 CI 中设置 `USP_M9_DATABASE_URL` 以启用真实数据库用例（含本报告的 `mysql_observer_can_complete_readonly_queries`）。
