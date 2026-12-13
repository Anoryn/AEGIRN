# AEGIRN 核心服务安装说明

本目录提供 Windows 服务安装脚本。由于当前开发环境的进程不是管理员权限，
且工具层禁止提权命令，服务注册需要你在**管理员 PowerShell**中手动执行。

## 前置条件

1. 已完成编译：`cd backend && cargo build -p usp-app`
2. 数据库已就绪：本机 MySQL 8.4，数据库 `usp`，应用账户 `usp_app`
3. 配置文件：`backend/config/default.json`

## 安装步骤

### 1. 以管理员身份打开 PowerShell

右键开始菜单 → Windows PowerShell(管理员) 或 终端(管理员)。

### 2. 配置环境变量

令牌与数据库连接串以系统级环境变量方式提供给服务（服务以 LocalSystem 运行）：

```powershell
cd "D:\Unified Security Platform\scripts"

# 生成高熵令牌（32 字节随机）
$token = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Max 256) })

# 读取应用账户密码（开发环境保存在 .dev-db-password）
$dbpwd = Get-Content "..\backend\.dev-db-password" -Raw
$dburl = "mysql://usp_app:${dbpwd}@127.0.0.1:3306/usp?charset=utf8mb4"

.\configure-service-env.ps1 -Token $token -DatabaseUrl $dburl
```

### 3. 安装服务

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\install-service.ps1
```

脚本会：检查管理员权限 → 检查二进制 → 创建服务 → 设置自动启动 → 启动 → 验证 API。

### 4. 验证

```powershell
Get-Service USPCoreService

# 带令牌调用健康检查
$token = [Environment]::GetEnvironmentVariable('USP_API_TOKEN', 'Machine')
Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/v1/health' `
  -Headers @{ Authorization = "Bearer $token" }
```

预期返回 `status: healthy`、`database_ok: true`。

## 常用运维命令

```powershell
# 查看状态
Get-Service USPCoreService

# 停止 / 启动 / 重启
Stop-Service USPCoreService
Start-Service USPCoreService
Restart-Service USPCoreService

# 查看事件日志（服务异常时）
Get-WinEvent -FilterHashtable @{ LogName='Application'; Level=2 } -MaxEvents 20

# 卸载（保留用户数据）
powershell.exe -ExecutionPolicy Bypass -File .\uninstall-service.ps1
```

## 安全说明

- 服务模式下 API 令牌从 `USP_API_TOKEN` 环境变量读取，由安装程序注入。
- 生产版本中，令牌应由 DPAPI 保护并仅在桌面进程与服务间安全分发（阶段 6 实现）。
- 数据库使用 `usp_app` 账户，非 root，仅授予 `usp.*` 必要权限。
- 环境变量以 Machine 作用域设置，仅管理员可读取。
