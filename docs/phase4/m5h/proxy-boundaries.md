# M5-H 子代理文件边界与审查记录（主代理）

日期：2026-12-12

## 代理与独占写入范围（互不冲突）

| 代理 | 任务 | 独占写入 |
| --- | --- | --- |
| A | M5-H-A API 条件下推 | `backend/crates/storage/src/repositories/`（event_repo 或新 risk_repo + mod.rs）、`backend/crates/app-api/src/risk_events.rs`、`backend/crates/app-api/tests/risk_events_filter.rs`、`docs/phase4/m5h/api-storage-optimization.md` |
| B | M5-H-B 前端关联 | `frontend/src/features/detection/`、`frontend/src/types/api.ts`、`frontend/src/services/http.ts`、`docs/phase4/m5h/frontend-association.md` |
| C | M5-H-C RBAC 安全 | `backend/crates/auth/src/{permissions,token}.rs`、`backend/crates/app-api/src/middleware.rs`、`backend/crates/app-api/tests/rbac_security.rs`、`backend/crates/auth/tests/`、`docs/phase4/m5h/rbac-security-validation.md` |
| D | M5-H-D 测试性能 | `frontend/vite.config.ts`、`frontend/package.json`、`frontend/src/test/`、`backend/crates/app/{Cargo.toml,src/main.rs,src/bootstrap.rs,src/monitoring.rs,tests/}`、`docs/phase4/m5h/test-performance-optimization.md` |

## 冲突裁决

- A 与 C 都触及 `app-api`，但 A 改 `risk_events.rs`，C 改 `middleware.rs` 与新增 `tests/rbac_security.rs`，不重叠。
- B 与 D 都触及 `frontend`，但 B 改 `features/detection/` 与 `types/api.ts`/`services/http.ts`，D 改 `vite.config.ts`/`package.json`/`src/test/`，不重叠。**风险点**：D 若要优化 detection 组件测试的 collect，会涉及 B 的测试文件——约定 D 只调配置与通用 mock 辅助，不改 B 的测试断言；两者若冲突由主代理统一集成。
- D 改 `app/src/main.rs` 结构（bin→lib+bin）可能影响 app crate 编译，但不影响 A/C 的 crate。

## 主代理审查清单（每个代理回收后）

1. 真实代码 diff（不只看报告）。
2. 对应 crate 编译 + 目标测试（<15s）实跑。
3. 是否越界修改他人文件。
4. 是否删除/削弱断言、是否 skip 失败测试。
5. 是否引入无界、绕 WAL、改 schema、改依赖方向。
6. 用户未提交文件与记忆文件未被触碰。
