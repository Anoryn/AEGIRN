# AEGIRN 品牌替换报告

执行时间：2026-12-14
范围：`backend/`、`frontend/`、`docs/`、`scripts/`、`src-tauri/`

## 一、已执行的自动替换

| 项目 | 结果 |
| --- | --- |
| `Unified Security Platform` | 全部改为 `AEGIRN Security` |
| `USP` / `usp` / `Usp` | 全部改为 `AEGIRN` / `aegirn` / `Aegirn` |
| Rust crate 包名 | 17 个 `usp-*` → `aegirn-*`；桌面包 `usp-desktop` → `aegirn-desktop` |
| Rust 模块引用 | `usp_app` 等 → `aegirn_app` 等（含测试、示例、bench） |
| 二进制名 | `usp-service` → `aegirn-service` |
| 类型名 | `USPError` / `USPResult` → `AEGIRNError` / `AEGIRNResult` |
| Windows 服务名 | `USPCoreService` → `AEGIRNCoreService` |
| 环境变量 | `USP_*` → `AEGIRN_*`（含 `VITE_USP_*` → `VITE_AEGIRN_*`） |
| ETW 会话名 | `USP-ProcessCollector` 等 → `AEGIRN-ProcessCollector` 等 |
| 日志 target / 事件 ID 前缀 | `usp::audit` → `aegirn::audit`、`usp/process-event/…` → `aegirn/process-event/…` |
| 前端 localStorage 键 | `usp.appearance` 等 → `aegirn.appearance` 等 |
| `frontend/package.json` | `usp-frontend` → `aegirn-frontend` |
| `src-tauri/tauri.conf.json` | `productName = AEGIRN`、标题 `AEGIRN 安全中枢`、`identifier = com.aegirn.desktop` |
| 数据库名 `usp` | **未修改**（连接 URL 的值来自环境变量，源码内无该字面量） |
| `suspend` / `suspected` / `Suspense` 等英文词 | **已保护，未破坏** |

共修改 184 个文本文件；`backend/Cargo.lock` 与 `src-tauri/Cargo.lock` 同步更新。前端 `dist/` 已通过 `npm run build` 重新生成，避免产物残留旧文案。

验证：`cargo metadata --locked` 在两个工作区均通过；TypeScript 编译与 Vite 构建通过。

## 二、已解决的遗留事项（第二批）

| 事项 | 处理结果 |
| --- | --- |
| 环境变量 | 已在 User 作用域设置 `AEGIRN_API_TOKEN`、`AEGIRN_DATABASE_URL`、`AEGIRN_CONFIG_PATH`、`AEGIRN_DATA_DIR`，值从旧变量原样迁移（数据库 URL 中的库名 `usp` 未改）。`AEGIRN_CONFIG_PATH` 修正为 `D:\AEGIRN\backend\config\default.json`。Machine 作用域写入被本会话权限拒绝，脚本已加入自动回退到 User 作用域的逻辑。 |
| Windows 服务 | 检查确认当前系统不存在 `USPCoreService`/`AEGIRNCoreService`，无需卸载或重装。服务脚本已与新名称一致。 |
| 服务二进制 | 已执行 `cargo build -p aegirn-app`，生成 `backend/target/debug/aegirn-service.exe`，可直接被 `scripts/install-service.ps1` 使用。 |
| Cargo 缓存 junction | 原 `src-tauri/target` 是指向已不存在旧目录的悬空 junction。已移除该链接并用 `prepare-desktop-cargo-cache.ps1` 重建为 `D:\AEGIRN-cargo-cache-b903aac11dca\src-tauri-target`；`cargo check --locked` 在桌面工作区通过。 |
| 配置绝对路径 | `configure-service-env.ps1` 改为从脚本位置动态推导仓库根目录，写入真实路径 `D:\AEGIRN\backend\config\default.json`，不再包含硬编码的产品名目录。 |
| 前端偏好迁移 | `useLocalPreference` 加入一次性迁移：首次读取时把旧 `usp.*` 键复制到 `aegirn.*` 并删除旧键；新键已存在时不被覆盖。新增两条回归测试，全部通过；已重新构建 `dist/`。 |

## 三、仍需你手动处理的事项

1. **crate 目录名无需改动**：`backend/crates/` 下的目录原本就是 `app`、`auth`、`storage` 等中性名称，不含 `usp-` 前缀。本次只改了包名与依赖名，未重命名任何目录，路径依赖仍然有效。

2. **Machine 作用域环境变量**：本会话权限不足，只在 User 作用域写入。若服务以 LocalSystem 运行且需要机器级变量，请以提升权限运行 `scripts/configure-service-env.ps1 -Token ... -DatabaseUrl ...`（脚本已支持 Machine 写入失败时自动回退 User）。

3. **旧 `ProgramData` 数据目录**：`C:\ProgramData\Unified Security Platform`（约 86MB，含 `var/device.id`、日志与 WAL 段）未移动或删除。当前运行数据已位于 `D:\AEGIRN-data\runtime`，由 `AEGIRN_DATA_DIR` 指向。如需归档旧目录，请你确认后再处理。

4. **数据库名保持 `usp`**：按你的要求未改动。后续你手动改名数据库后，只需更新 `AEGIRN_DATABASE_URL` 的值，代码无需再改。

5. **历史运行日志未改动**：`backend/var/log/usp-service.log.*`、`var/` 下的测试记录属于运行时产物，保留原样；代码中的日志文本已全部更新。

## 四、数据库改名方法与关键发现

### 执行结果（2026-12-14 已完成）

数据库改名已实际执行并通过端到端验证：

| 步骤 | 结果 |
| --- | --- |
| 完整备份 | `D:\AEGIRN-data\runtime\db-backup\usp-before-rename-20261214-112831.sql`（16.6 MB，12 张表） |
| 原子搬移 | 12 张表全部从 `usp` 搬到 `aegirn`，零数据丢失 |
| 账号改名 | `usp_app`@`127.0.0.1` → `aegirn_app`@`127.0.0.1`；`usp_app`@`localhost` → `aegirn_app`@`localhost`；密码保持不变 |
| 权限 | 两个账号均只保留 `aegirn.*` 权限，旧的 `usp.*` 授权已撤销 |
| 环境变量 | `AEGIRN_DATABASE_URL` 已更新为 `aegirn` 库 + `aegirn_app` 账号（User 作用域） |
| 旧库 | `usp` 已确认为空后删除 |
| 应用验证 | 后端启动日志显示 `database connected and migrations verified`，事件持续写入 `persisted=N` |

> 注意：首次启动曾报 `migration 1 was previously applied but has been modified`。原因是 `sqlx::migrate!` 在**编译期**嵌入迁移文件校验和——二进制是在迁移文件恢复之前编译的。重新 `cargo build -p aegirn-app` 后问题解决。若将来改动迁移文件，必须重新编译。

> `information_schema.TABLE_ROWS` 是 InnoDB 估算值；实际 `security_event` 行数为 10,590。

待你手动处理：Machine 作用域仍残留旧 `USP_CONFIG_PATH`、`USP_API_TOKEN`、`USP_DATABASE_URL`（本会话无权写入 Machine 作用域）。应用读取的是 User 作用域，不受影响；如需彻底清理，请以管理员身份删除这三个变量。

### 关键发现：迁移文件校验和（已修复）

`backend/migrations/0001_init.sql` 首行注释在品牌替换时被改为 `AEGIRN initial schema`，导致该文件 SHA-384 与数据库中 `_sqlx_migrations` 记录的校验和不一致。SQLx 在启动时会拒绝已应用迁移的校验和变更，服务将无法启动。**已将该行恢复为原始的 `-- USP initial schema`**，校验和现已与数据库记录完全一致。

> 结论：已应用的迁移文件属于不可变历史，其中的旧品牌字样必须保留。改名数据库时用 `RENAME TABLE` 搬移 `_sqlx_migrations` 表，校验和随之迁移，无需重跑迁移。

### 当前数据库状态（实测）

| 项目 | 值 |
| --- | --- |
| 服务器 | MySQL 8.4.11，`MYSQL84` 服务运行中，127.0.0.1:3306 |
| 库名 / 账号 | `usp` / `usp_app` |
| 账号权限 | 仅 `usp.*` 的 SELECT/INSERT/UPDATE/DELETE/CREATE/DROP/INDEX/ALTER |
| 表数量 | 12 张（含 `_sqlx_migrations`），约 7,514 行 |
| 外键 / 视图 / 触发器 / 例程 | 全部为 0，适合直接搬移 |
| 字符集 | utf8mb4 / utf8mb4_0900_ai_ci |
| 管理员凭据 | 本地未找到，root 无密码登录被拒绝；需要你提供 |

### 推荐做法

MySQL 不支持 `RENAME DATABASE`。使用 `RENAME TABLE` 单条原子语句搬移全部 12 张表——元数据操作、瞬时完成、数据零丢失，且 `_sqlx_migrations` 连同校验和一起迁移。

**可直接运行的脚本**：`scripts/rename-database.ps1`

```powershell
.\scripts\rename-database.ps1 -AdminUser root
```

脚本会提示输入 MySQL 管理员密码，然后依次：预检（目标库不存在、无活动连接）→ 创建 `aegirn` 库 → 原子搬移全部表 → 把账号 `usp_app` 改名为 `aegirn_app`（密码哈希保留）并授予新库权限 → 更新 `AEGIRN_DATABASE_URL` → 用应用账号验证行数与迁移记录。默认保留旧的空 `usp` 库；确认无误后加 `-DropOldDb` 删除，或手动删除。

常用参数：`-NewDb aegirn_security` 指定其他库名；`-KeepOldUser` 保留旧账号名；`-NoEnvUpdate` 不自动改环境变量。

运行前请先停止后端服务与桌面端，避免元数据锁冲突。运行后重启应用使新 URL 生效。

### 手动 SQL 等价步骤

```sql
CREATE DATABASE aegirn CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
RENAME TABLE
  usp._sqlx_migrations   TO aegirn._sqlx_migrations,
  usp.audit_log          TO aegirn.audit_log,
  usp.device_registry    TO aegirn.device_registry,
  usp.file_event         TO aegirn.file_event,
  usp.identity_user      TO aegirn.identity_user,
  usp.network_connection TO aegirn.network_connection,
  usp.network_dns_event  TO aegirn.network_dns_event,
  usp.process_instance   TO aegirn.process_instance,
  usp.security_alert     TO aegirn.security_alert,
  usp.security_event     TO aegirn.security_event,
  usp.system_ingest_stat TO aegirn.system_ingest_stat,
  usp.system_setting     TO aegirn.system_setting;
RENAME USER 'usp_app'@'127.0.0.1' TO 'aegirn_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, INDEX, ALTER
  ON aegirn.* TO 'aegirn_app'@'127.0.0.1';
FLUSH PRIVILEGES;
-- 验证无误后：DROP DATABASE usp;
```

随后更新环境变量：

```powershell
# 密码保持不变，只换账号名与库名
.\scripts\configure-service-env.ps1 -Token "<现有令牌>" -DatabaseUrl "mysql://aegirn_app:<现有密码>@127.0.0.1:3306/aegirn?charset=utf8mb4"
```

## 五、可复用脚本

- `scripts/rebrand-aegirn.ps1` —— PowerShell 批量替换（幂等，可重复运行）
- `scripts/rebrand-aegirn.sh` —— bash 批量替换（幂等，可重复运行）
- `AEGIRN-CARGO-TOMLS.md` —— 全部 19 个 Cargo.toml 的完整内容

两个脚本均保护 `susp` 词族，跳过 `target`、`node_modules`、`dist`、`var` 等目录，不会触碰数据库名。
