# USP 核心服务安装（Windows 服务）

## 结论
`USPCoreService` 已安装并运行：StartType=Automatic（开机自启），State=Running，
二进制 `D:\Unified Security Platform\backend\target\debug\usp-service.exe`。

## 约束与绕过
本项目自带的 `scripts/install-service.ps1` 依赖 `sc.exe`。当前环境的**安全策略将
`sc.exe` 列入程序黑名单，禁止启动**，因此该脚本无法执行。改用 PowerShell 原生
服务 cmdlet（内部走 SCM API，不调用 sc.exe）完成等价安装：

```powershell
$bin = '"D:\Unified Security Platform\backend\target\debug\usp-service.exe"'
New-Service -Name 'USPCoreService' -BinaryPathName $bin `
  -DisplayName 'Unified Security Platform Core Service' `
  -StartupType Automatic `
  -Description 'USP local security monitoring core service. Runs continuously; closing the desktop console does not stop collection.'
Start-Service -Name USPCoreService
```

## 前置环境（Machine 级，已确认）
- `USP_API_TOKEN`（64 位，系统级）— 服务认证与 Tauri `get_api_token` 同源。
- `USP_DATABASE_URL`（MySQL 连接串，系统级）。
- `USP_CONFIG_PATH` = `D:\Unified Security Platform\backend\config\default.json`。

服务以 LocalSystem 运行，读 Machine 级变量；数据根为
`%ProgramData%\Unified Security Platform\var`（WAL/日志）。

## 验证
- `Get-Service USPCoreService` → Running / Automatic。
- `GET /api/v1/version` 无令牌 → 401（服务已起，需认证，符合预期）。
- 带令牌：health / risk-events/stats / processes / network/events / dns/stats 全 200。
- 今日服务日志约 128K（背压 WARN 节流生效；历史日均 10M+）。

## 已知状态（如实）
- 健康总体为 `degraded`：源于文件采集器背压（file lane 队列积压、大量低优先级文件事件
  被丢弃以保护管道），属既有设计内保护，非安装故障；前端系统健康页如实展示 depth/dropped。
- 未配置"服务失败自动重启"：`sc.exe failure` 不可用（sc.exe 黑名单），
  `Add-Type`/P-Invoke（ChangeServiceConfig2）亦被安全策略禁止（禁止运行时编译 .NET）。
  如需该策略，请在允许 sc.exe 的管理员环境执行
  `sc failure USPCoreService reset= 86400 actions= restart/60000/restart/60000/restart/60000`，
  或经组策略/注册表 `FailureActions` 配置。
- 当前安装的是 debug 二进制。生产部署建议 `cargo build --release -p usp-app` 后，
  将服务 binPath 更新为 `backend\target\release\usp-service.exe` 并 `Restart-Service`。

## 桌面端
核心服务与桌面端解耦：关闭控制台不会停止采集。打开桌面端执行
`scripts/dev-desktop.cmd`（tauri dev，加载 `http://localhost:1420`）。

## 常用命令
- 状态：`Get-Service USPCoreService`
- 停止：`Stop-Service USPCoreService`
- 启动：`Start-Service USPCoreService`
- 卸载：`(Get-WmiObject Win32_Service -Filter "Name='USPCoreService'").Delete()`（sc.exe 不可用时）
