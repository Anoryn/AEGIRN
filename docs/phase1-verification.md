# 阶段 1 实现与验证记录

日期：2026-12-10
状态：**阶段 1 全部 6 个模块已交付并完成本环境可执行的验证**

---

## 环境

| 项目 | 版本 |
|------|------|
| rustc / cargo | 1.99.0 |
| Node / npm | 22.23.4 / 10.9.9 |
| MySQL | 8.4 服务运行中（root 需密码，未用于本次验证） |
| OS | Windows（MINGW64_NT-10.0-26300） |

---

## 逐模块交付与验证

### M1 — Rust Workspace 骨架 + app-common + app-core
- 文件：`backend/Cargo.toml`、`backend/crates/app-common/{Cargo.toml,src/lib.rs,src/error.rs,src/ids.rs}`、`backend/crates/app-core/{Cargo.toml,src/lib.rs,src/module.rs}`，其余 15 个 crate 骨架。
- 职责：统一错误类型与稳定错误码；`DeviceId`/`InstanceId`/`CorrelationId` 标识类型；`Module` 生命周期 trait。
- 编译：`cargo check --workspace` → 成功。
- 测试：`cargo test --workspace` → app-common 5 项、app-core 2 项通过。
- 运行：库模块，无独立运行步骤。

### M2 — config + diagnostics
- 文件：`backend/crates/config/*`、`backend/crates/diagnostics/*`、`backend/config/default.json`。
- 职责：配置加载/校验、数据库 URL 仅从环境变量读取；Tracing 控制台 + 滚动文件日志；健康状态聚合。
- 编译/测试：`cargo test -p usp-config -p usp-diagnostics` → 10 项通过。
- 关键约束：配置校验拒绝非 loopback 绑定；配置文件不含密码字段。

### M3 — event-model + storage
- 文件：`backend/crates/event-model/*`、`backend/crates/storage/*`、`backend/migrations/0001_init.sql`。
- 职责：`UnifiedEvent` 与 9 类 payload；SQLx 连接池、批量插入、仓储接口、11 张初始表与按月分区。
- 编译/测试：首次编译发现 `i64 / u64` 类型错误，已修复；`cargo test -p usp-event-model -p usp-storage` → 14 项通过，无警告。
- 未验证：真实 MySQL 迁移执行（需应用账户凭据）。

### M4 — auth + app-api
- 文件：`backend/crates/auth/*`、`backend/crates/app-api/*`。
- 职责：256-bit CSPRNG 令牌、SHA-256 指纹 + 常数时间比较、Windows DPAPI 保护、能力型 RBAC；Axum 本地 API、令牌中间件、超时层、审计日志钩子。
- 编译/测试：修复 `StatusCode` 路径、`Request<Body>` 泛型、`ModuleHealth` 导出、超时层弃用 API 后，`cargo test -p usp-auth -p usp-app-api` → 17 项通过。
- 特别验证：DPAPI `CryptProtectData`/`CryptUnprotectData` 在本机往返成功。

### M5 — app Windows 服务入口
- 文件：`backend/crates/app/{Cargo.toml,src/main.rs,src/bootstrap.rs,src/service.rs}`。
- 职责：SCM 服务注册/启动/停止状态机；控制台模式；配置→日志→令牌→数据库→健康注册→API 的启动顺序；优雅关闭。
- 编译/测试：`cargo test -p usp-app` → 2 项通过；`cargo build -p usp-app` → 成功。
- **实际运行验证**：
  - 启动：`USP_CONSOLE_MODE=1 USP_CONFIG_PATH=config/default.json USP_API_TOKEN=... ./target/debug/usp-service.exe`
  - `GET /api/v1/version` → `200`，返回 `version 0.1.0`、`schema_version 1`
  - `GET /api/v1/health` → `200`，`app-api=healthy`、`app-core=healthy`、`storage=degraded`（未配置 DB URL，如实反映）
  - `GET /api/v1/system/status` → `200`，`capture_enabled=false`、`network_block_enabled=false`（对应 ADR R1/R3）
  - 无令牌 / 错误令牌 → `401`
  - 修复缺陷：初版 `HealthAggregator` 被克隆为快照导致状态不更新，已改为 `Arc` 共享并复验通过。

### M6 — Tauri 2 + React + TypeScript + Vite + Ant Design + ECharts
- 文件：`frontend/*`、`src-tauri/*`、`scripts/generate-icon.mjs`。
- 职责：暗色 SOC 导航壳、Overview 真实接口页面、未实现页面显式标注、类型化 API 客户端、最小 Tauri 能力声明与安全 IPC 令牌命令。
- 编译/构建：
  - `npm install` → 成功（143 个包）
  - `npm run build`（含 `tsc --noEmit`）→ 成功，产物 `frontend/dist`
  - `src-tauri`: `cargo check` 与 `cargo build` → 成功
  - 修复：Tauri 2.13 不接受 `dark` 字段，改为 `theme: "Dark"`；补充 ICO 资源生成脚本。

---

## 全量验证汇总

```
backend:  cargo test --workspace   → 50 passed, 0 failed
backend:  cargo build -p usp-app   → success
frontend: npm run build            → success
desktop:  cargo check / cargo build → success
runtime:  HTTP 接口鉴权与能力状态  → 实测通过
mysql:    真实迁移 11 张表 + 应用账户连接  → 实测通过
```

## MySQL 真实连接验证（已完成）

- 使用 root 凭据连接到本机 MySQL 8.4.11，创建数据库 `usp`。
- 按最小权限原则创建应用账户 `usp_app`@`127.0.0.1` 与 `localhost`，仅授予 `usp.*` 的
  `SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP, INDEX`，**使用随机生成的十六进制密码**，
  保存在 `backend/.dev-db-password`，ACL 仅允许当前用户与 SYSTEM 读取。应用未使用 root 账户。
- 以 `usp_app` 连接串启动核心服务，`sqlx migrate` 成功创建 12 个对象（含 `_sqlx_migrations`
  与 11 张业务表）。
- `GET /api/v1/health` 返回 `status=healthy`、`database_ok=true`、三个模块均 `healthy`。

启动命令（供复现，密码从受保护文件读取）：
```
cd backend
USP_DATABASE_URL="mysql://usp_app:$(cat .dev-db-password)@127.0.0.1:3306/usp?charset=utf8mb4" \
USP_API_TOKEN="<token>" USP_CONFIG_PATH="config/default.json" \
USP_CONSOLE_MODE=1 ./target/debug/usp-service.exe
```

## 尚未验证 / 需用户环境执行

1. **批量写入性能与 WAL 恢复**：阶段 2 实现流水线后进行。
2. **Windows 服务安装/启动**：**已验证通过（2026-12-10）**。用户在管理员 PowerShell 中依次执行 `configure-service-env.ps1` 与 `install-service.ps1`，服务注册成功并设为 Automatic。实测：服务状态 Running、`status=healthy`、`database_ok=true`、三个模块均 healthy、运行时长持续增长。抓包与主动阻断均为 False（符合 ADR R1/R3）。安装脚本见 `scripts/`，已修复 PS 5.1 编码解析问题（纯 ASCII 版本）。
3. **Tauri GUI 实际窗口渲染**：已完成编译构建，未启动图形界面。
4. **前端与运行服务的端到端联调**：需同时启动核心服务与 `npm run dev`，并设置 `VITE_USP_API_TOKEN`。

## 重要说明

- 所有未实现能力在 UI 中明确标注，未使用虚构监控数据。
- `core:default` Tauri 能力集将在后续阶段收敛为最小显式权限集合。
- 阶段 2 将实现事件流水线可靠性机制（队列、背压、WAL、保留策略），阶段 3 开始 Windows 采集。
