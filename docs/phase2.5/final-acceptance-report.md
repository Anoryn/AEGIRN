# 阶段 2.5 最终审计报告

日期：2026-12-10
基线：`main` @ `c479593`（本报告提交后为最终基线）
范围：M1 数据目录、M2 账户与权限、M3 运行稳定性、M4 桌面端联调
结论：**阶段 2.5 完成**（1 项安全发现需后续处置，不阻断阶段 3）

## 1. 交付判定

| 模块 | 状态 | 依据 |
| --- | --- | --- |
| M1 WAL/日志数据目录修正 | 完成 | 代码 + 配置 + 部署实测，旧目录零写入 |
| M2 服务账户与目录权限 | 完成 | ACL 实测、脚本可复现、读写/重启验证 |
| M3 WAL 与日志稳定性 | 完成（3 项未执行，已标注） | 45 项 WAL 测试 + 隔离实例崩溃重启 |
| M4 桌面端真实服务联调 | 完成（GUI 点击未执行） | 10 项验收，四类状态各 2/2 通过 |
| M5 最终审计 | 完成 | 本报告 |

## 2. 回归结果

| 项目 | 命令/方式 | 结果 |
| --- | --- | --- |
| 后端编译 | `cargo check --workspace --all-targets` | 通过 |
| 后端测试（全新空库 MySQL 8.4.11） | `cargo test --workspace` | **175 通过 / 0 失败** |
| 前端构建 | `npm run build`（`tsc --noEmit` + vite） | 通过 |
| 前端测试 | `npm test` | **29 通过 / 2 跳过**（联调用例按环境变量跳过） |
| 真实 MySQL | 隔离实例 MySQL 8.4.11，迁移 0001/0002 success | 通过 |
| WAL 恢复与幂等 | `cargo test -p usp-storage --lib wal` | 45 通过 / 0 失败 |
| 服务接口 | `/version`、`/health`、`/system/status`、`/pipeline/status`、`/events` | 均 200；无令牌 401 |
| 桌面端 | Tauri 构建 + 启动 + 四类状态 | 通过（10/10 项，GUI 点击未执行） |

阶段 1、阶段 2 M1–M9 功能未回归：健康、系统状态、事件查询、监控接口、认证均正常，`security_event` 查询结果与部署前一致。

## 3. 运行环境

| 项目 | 值 |
| --- | --- |
| 服务 | `USPCoreService`，`Running`，`LocalSystem`，启动类型 `Auto` |
| 二进制 | `backend\target\debug\usp-service.exe`，SHA256 `CCA965DF…DDB71A2`（阶段 2.5 构建） |
| 版本 | `/api/v1/version` → `phase2-m9`，schema 1 |
| 监听 | 仅 `127.0.0.1:8787`（`Get-NetTCPConnection` 实测） |
| 数据根目录 | `C:\ProgramData\Unified Security Platform`（服务模式默认） |
| WAL | `…\var\wal`（`.wal.lock` + `wal-…0003.seg`） |
| 日志 | `…\var\log\usp-service.log.2026-12-10` |
| 旧目录 | `C:\Windows\System32\var` 保留原现场，重启后无新写入 |
| 数据库 | MySQL 8.4.11 现有实例，12 张表，迁移 1/2 已应用，本阶段无迁移 |

## 4. 安全审计

| 检查 | 结果 |
| --- | --- |
| API 监听范围 | 仅 loopback；配置 `bind=127.0.0.1` 且 `validate()` 拒绝非回环地址 |
| 认证与 RBAC | 无令牌 401 `E_UNAUTHORIZED`；观察者只读；审计日志带 `request_id` |
| 日志敏感信息 | 对当日日志全文扫描：不含 `USP_API_TOKEN` 值、不含 DSN/密码、无 secret 模式匹配 |
| 目录权限 | 根目录 SYSTEM/Administrators 完全控制、Users 只读；继承已切断 |
| 凭据来源 | 服务与桌面端均读机器级环境变量；未写入配置文件、未写入日志、未进 Git |
| 备份文件 | `backend\target\backup\`（gitignore），未提交 |
| 发现 | 桌面端 `get_api_token` 读环境变量而非 DPAPI（见第 6 节 F-1） |

## 5. Git 状态

| Commit | Message |
| --- | --- |
| `d1730c4` | feat(config): resolve WAL and log paths under an explicit data root |
| `73fc651` | docs(phase2.5): record service account and data directory permissions |
| `8cd96b5` | docs(phase2.5): record WAL and log stability verification |
| `c479593` | docs(phase2.5): record desktop integration against the live service |
| 本提交 | docs(phase2.5): final acceptance audit |

- 工作区仅 `.workbuddy/memory/2026-12-10.md` 未提交（任务前既有修改，按要求未触碰）。
- 未执行 `git push`；未改写历史。

## 6. 遗留问题

| 编号 | 问题 | 级别 | 说明 |
| --- | --- | --- | --- |
| F-1 | 桌面端令牌读机器级环境变量，无 DPAPI 保护 | 中 | 本机任意进程可读该令牌，仅能访问 loopback 只读接口；建议改为用户级 DPAPI 存储 |
| F-2 | 日志跨日轮转未验证 | 低 | `rolling::daily`，需次日复核文件切换 |
| F-3 | 磁盘耗尽行为未实测 | 中 | 启动预检 64 MiB；运行态依赖配额与告警，未做耗尽实验 |
| F-4 | WAL 段运行态轮转未触发 | 低 | 无事件源；测试覆盖，阶段 3 采集接入后复测 |
| F-5 | 旧 WAL 目录遗留在 `System32\var` | 低 | 仅 36 B 段头 + 空锁文件，含 0 条事件；未删除未迁移 |
| F-6 | 数据目录仍在系统盘 | 低 | 事件量大时建议 `paths.data_root` 指向数据盘 |
| F-7 | 日志无保留期限 | 低 | 建议阶段 3 前补清理策略 |
| F-8 | 403/408 展示未实测 | 低 | 现有角色无法构造 403，接口无慢路径构造 408 |

## 7. 进入阶段 3 的前置条件

必须：无（阶段 2.5 验收通过）。

建议在阶段 3 采集接入前完成：

1. F-1 令牌存储加固（用户级 DPAPI），或明确接受“本机可信”假设；
2. F-3 磁盘耗尽实验（隔离卷），确认配额与降级行为；
3. F-4 采集接入后复测 WAL 段轮转与配额；
4. F-7 日志保留策略，避免长期累积。

## 8. 回滚方式

| 对象 | 方式 |
| --- | --- |
| 服务二进制 | 还原 `backend\target\backup\usp-service-20261210-223304.exe`（阶段 2 M9 版本），重启服务 |
| 数据目录 | 改 `paths.data_root` 回显式路径或删除 ProgramData 目录（确认无 WAL 后） |
| ACL | `icacls "…\Unified Security Platform" /inheritance:e` 恢复继承 |
| 数据库 | 本阶段无迁移，无需回滚 |
