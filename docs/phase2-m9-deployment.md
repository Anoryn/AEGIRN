# 阶段 2 · M9 服务部署与回滚方案

编制：2026-12-10
目标服务：`USPCoreService`（Unified Security Platform Core Service）
状态：**已执行（2026-12-10 22:23–22:25）**，验收通过；执行记录见第 7 节

## 1. 部署前核查（已执行，只读）

### 1.1 服务身份

| 项目 | 值 |
| --- | --- |
| 服务名 / 显示名 | `USPCoreService` / Unified Security Platform Core Service |
| 状态 / 启动类型 | `Running` / `Auto` |
| 服务账户 | `LocalSystem` |
| 二进制路径 | `D:\Unified Security Platform\backend\target\debug\usp-service.exe` |
| 进程 PID | 4564（进程启动于 2026-12-10 14:04:41） |
| 当前二进制 SHA256 | `093D934017A102EE142E1E97EBF77AAE7CEFE229B393AD7AFA1705844E51B674` |
| 当前二进制大小 / 写入时间 | 9,170,944 字节 / 2026-12-10 13:39:27 |

核对方式：`Get-CimInstance Win32_Service`（服务名、`PathName`、`StartName`、`ProcessId`）+ `Get-FileHash`。未使用 PID 或文件名单独判断服务身份。

### 1.2 关键发现：磁盘上的二进制是旧版

- 运行中的服务 `/api/v1/version` 返回 `build: phase1-m4`（M9 接口 404）。
- 将磁盘二进制以控制台模式启动并指向含 `metrics` 段的配置时，启动失败：
  `invalid config file ...: unknown field 'metrics' ... (E_CONFIG)` —— 说明该二进制的配置模型早于 M8。
- 结论：**必须替换二进制**，仅重启服务无法启用 M9。

### 1.3 配置与凭据

| 项目 | 观察值 |
| --- | --- |
| 配置路径（机器级环境变量） | `USP_CONFIG_PATH = D:\Unified Security Platform\backend\config\default.json` |
| 配置文件 | 599 字节，2026-12-10 16:14:53，含 `metrics` 段 |
| 令牌来源（机器级环境变量） | `USP_API_TOKEN`，长度 64（未读取明文、未复制、未重生成） |
| 数据库连接（机器级环境变量） | `USP_DATABASE_URL`，指向 MySQL `usp` 库 |
| 服务工作目录效果 | 相对路径以 `C:\Windows\System32` 为基准：日志实际写入 `C:\Windows\System32\var\log\usp-service.log.2026-12-10` |

令牌与数据库凭据均由机器级环境变量提供，**替换二进制不会影响**；未执行任何 DPAPI 重新生成或覆盖操作。

### 1.4 数据库

| 项目 | 观察值 |
| --- | --- |
| MySQL 版本 | 8.4.11（与项目基线一致） |
| 迁移记录 | `0001 init` = 1；`0002 event query indexes` = 1 |
| 表数量 | 12 |

M9 不需要新迁移；替换二进制后 `migrate_on_start=true` 会重复校验已应用迁移，无破坏性操作。

### 1.5 WAL 与数据现状

- 旧二进制（`phase1-m4`）不含 WAL，`C:\Windows\System32\var\wal` 不存在，**无未确认事件需要保留**。
- 部署后首次启动会创建 WAL 目录（相对路径落在 `C:\Windows\System32\var\wal`）。
- 建议（非本次执行）：后续把 `collection.wal_dir` 与 `logging.dir` 改为数据盘绝对路径，避免系统盘写入；当前保持相对路径以最小化变更。

### 1.6 部署产物（已验证）

| 项目 | 值 |
| --- | --- |
| 暂存路径 | `backend\target\staging-m9\usp-service.exe` |
| SHA256 | `5F05C925B681E63AD8D0B3C6348A86B2F3E21EA34ACB538D704B3F76DCC50639` |
| 大小 | 11,428,352 字节 |
| 校验方式 | 独立端口 8797 + 隔离 MySQL 8.4.11 控制台实例实测：`/version` = `phase2-m9`、`/api/v1/events` = 200（2 条）、`/pipeline/status` = `healthy`（consumers 4/4）、无令牌 = `E_UNAUTHORIZED` |
| 构建基线 | 含 F5/F6/F7 修复（提交 `9b4fc0b`、`028733f`、`a7c59d4`） |

## 2. 备份与回滚准备

停止服务前必须完成（管理员 PowerShell）：

```powershell
$ts = Get-Date -Format 'yyyyMMdd-HHmmss'
$bin = 'D:\Unified Security Platform\backend\target\debug\usp-service.exe'
$bak = "D:\Unified Security Platform\backend\target\backup\usp-service-$ts.exe"
New-Item -ItemType Directory -Force (Split-Path $bak) | Out-Null
Copy-Item $bin $bak
Copy-Item 'D:\Unified Security Platform\backend\config\default.json' `
          "D:\Unified Security Platform\backend\target\backup\default-$ts.json"
Get-FileHash $bak -Algorithm SHA256   # 必须等于 093D9340...
```

- 备份文件位于 `backend\target\`（已被 `.gitignore` 忽略），**不提交 Git**。
- 不复制令牌、数据库密码或任何凭据；备份仅含二进制与配置文件。
- 回滚条件：新版本启动失败、健康检查失败、接口不可用、或出现 WAL/数据库异常。

## 3. 部署步骤（需管理员）

```powershell
# 1) 停止服务并确认
sc.exe stop USPCoreService
sc.exe query USPCoreService        # 期望 STATE = STOPPED

# 2) 替换二进制（先确认无进程占用）
Copy-Item 'D:\Unified Security Platform\backend\target\staging-m9\usp-service.exe' `
          'D:\Unified Security Platform\backend\target\debug\usp-service.exe' -Force
(Get-FileHash 'D:\Unified Security Platform\backend\target\debug\usp-service.exe').Hash
# 期望 5F05C925B681E63AD8D0B3C6348A86B2F3E21EA34ACB538D704B3F76DCC50639

# 3) 启动服务
sc.exe start USPCoreService
sc.exe query USPCoreService        # 期望 STATE = RUNNING
```

不修改 `PathName`（保持既有安装路径），不重建服务、不修改服务账户。

## 4. 部署后验收

| 类别 | 检查 | 期望 |
| --- | --- | --- |
| 服务 | `sc query USPCoreService` | `RUNNING` |
| 版本 | `GET /api/v1/version` | `build = phase2-m9` |
| 健康 | `GET /api/v1/health` | 200，`database_ok = true` |
| 事件 | `GET /api/v1/events?page_size=5` | 200，返回既有测试事件 |
| 详情 | `GET /api/v1/events/{id}?event_time=…` | 200 或 404（主键规则） |
| 监控 | `GET /api/v1/pipeline/status`、`/pipeline/metrics` | 200，`consumers 4/4` |
| 安全 | 无令牌请求 | 401 `E_UNAUTHORIZED` + `x-request-id` |
| 安全 | 监听地址 | 仅 `127.0.0.1:8787` |
| 日志 | `C:\Windows\System32\var\log\usp-service.log.<today>` | 无 ERROR，含 `pipeline started`、`local API server started` |
| 桌面端 | 启动 Tauri 客户端 | 流水线页与事件页显示真实数据 |
| 关闭客户端 | 关闭 Tauri 后再次请求 API | 仍为 200（服务独立运行） |

## 5. 回滚方案

```powershell
sc.exe stop USPCoreService
Copy-Item 'D:\Unified Security Platform\backend\target\backup\usp-service-<ts>.exe' `
          'D:\Unified Security Platform\backend\target\debug\usp-service.exe' -Force
sc.exe start USPCoreService
sc.exe query USPCoreService
```

回滚后旧版本行为：`/api/v1/version` = `phase1-m4`，M9 接口 404。数据库无需回滚（本次无迁移变更）。若新版本已写入 WAL，回滚后旧版不读取该目录，数据保留不删除。

## 6. 执行记录（2026-12-10）

### 6.1 时间线与产物

| 时间 | 动作 | 结果 |
| --- | --- | --- |
| 22:23:25 | 预检 | 现装 `093D…B674`（9,170,944 B）；暂存 `5F05…0639`（11,428,352 B）；配置 `C91B…0141` |
| 22:23:26 | 备份 | `target\backup\usp-service-20261210-222325.exe`（哈希与现装一致）、`default-20261210-222325.json` |
| 22:23:27 | `Stop-Service` | `Stopped`，PID 4564 退出，8787 释放；停机约 13 秒 |
| 22:23:38 | 替换二进制 | 部署后哈希 `5F05C925…DCC50639`，大小 11,428,352 B |
| 22:23:39 | `Start-Service` | `Running`，PID 32168，仅监听 `127.0.0.1:8787` |
| 22:24:5x | 重启验证 | `Restart-Service` 后 `Running`，PID 28448，恢复成功 |

备份文件位于 `backend\target\backup\`（gitignore），未提交 Git，未复制任何凭据。

### 6.2 验收结果

| 检查 | 结果 |
| --- | --- |
| 服务状态 | `Running`（重启后仍为 `Running`） |
| 版本 | `/api/v1/version` → 200，`build = phase2-m9` |
| 健康 | `/api/v1/health` → 200，`status=healthy`，`database_ok=true` |
| 事件列表 | 默认 1 小时窗口 200 / 0 条（该窗口内确无事件）；显式 2 天窗口 200 / 5 条，`next_cursor` 存在 |
| 类型筛选 | `event_type=system` → 5 条 |
| 详情 | 复合主键查询 200，`processing_status=persisted`，`payload_status=withheld`（system 事件载荷无白名单字段，符合策略） |
| 监控 | `/pipeline/status` 200 `healthy`，consumers 4/4；`/pipeline/metrics` 200（4431 B） |
| 认证 | 无令牌 → 401 `E_UNAUTHORIZED`，带 `x-request-id` |
| 参数校验 | `page_size=999` → 400 `E_INVALID_INPUT` |
| 监听范围 | `Get-NetTCPConnection` 仅 `127.0.0.1:8787` |
| 断言关联 | 日志中 `request_id` 与响应头一一对应（如 401 的 `cb848d23…`） |
| 日志 | 启动序列完整：`bootstrap started` → `database connected and migrations verified` → `wal opened` → `pipeline started` → `local API server started`；尾部落无 ERROR/panic |
| WAL | `C://Windows//System32//var//wal` 已创建（2 个文件，36 B），启动 `replay=0` |
| 重启恢复 | 重启后 build/health/pipeline/WAL 全部正常，无重放错误 |

### 6.3 说明

- 真实库中事件时间为 13:14（本地）；默认 1 小时窗口无数据属预期，页面会正确显示空态。
- 桌面端 UI 与真实 API 的联调在部署前已用隔离实例验证（2 项通过）；本次对真实服务以 API 层验收为准，未改动桌面端。
- WAL 目录当前落在 `C://Windows//System32//var//wal`（相对路径 + LocalSystem 工作目录）。建议后续维护窗口把 `collection.wal_dir` 与 `logging.dir` 改为数据盘绝对路径。

## 7. 当前状态

- 部署完成，服务运行 `phase2-m9`；回滚只需还原第 6.1 节备份二进制并重启服务。
- 数据库无变更，回滚不影响既有数据。

## 8. 原始阻塞说明（已解除）

- **未执行部署**：当前 WorkBuddy 会话非管理员（`IsAdmin=False`，账户 `ANORYN-OS\anysg`），`sc.exe` 亦受本地命令安全规则限制。
- 未触碰：`USPCoreService` 未停止、二进制未替换、服务未重启、MySQL 服务未改动、DPAPI/令牌未重生成。
- 计划：待以管理员身份重新启动工作环境后，由本助手执行第 2–4 节，并回填验收结果；或用户按第 2–5 节自行执行后提供输出。
