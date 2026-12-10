# USP 核心服务安装脚本
# 必须以管理员身份运行（右键 -> 以管理员身份运行 PowerShell）
# 用法: powershell.exe -ExecutionPolicy Bypass -File install-service.ps1

$ErrorActionPreference = 'Stop'

$ServiceName = 'USPCoreService'
$DisplayName = 'Unified Security Platform Core Service'
$BinaryPath = Join-Path $PSScriptRoot '..\backend\target\debug\usp-service.exe'

Write-Host "=== USP 核心服务安装 ===" -ForegroundColor Cyan

# 1. 管理员权限检查
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "此脚本必须以管理员身份运行。请右键 PowerShell -> 以管理员身份运行。"
    exit 1
}
Write-Host "[OK] 管理员权限已确认" -ForegroundColor Green

# 2. 检查二进制文件
if (-not (Test-Path $BinaryPath)) {
    Write-Error "找不到服务程序: $BinaryPath。请先执行 cargo build -p usp-app。"
    exit 1
}
$BinaryPath = (Resolve-Path $BinaryPath).Path
Write-Host "[OK] 服务程序: $BinaryPath" -ForegroundColor Green

# 3. 检查是否已存在服务
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "服务已存在，将先停止并删除旧服务..." -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

# 4. 创建服务（demand 启动，安装后再设置为 auto）
& sc.exe create $ServiceName binPath= "`"$BinaryPath`"" displayName= "`"$DisplayName`"" start= demand
if ($LASTEXITCODE -ne 0) {
    Write-Error "服务创建失败，sc.exe 退出码: $LASTEXITCODE"
    exit 1
}
Write-Host "[OK] 服务已创建" -ForegroundColor Green

# 5. 配置服务描述与恢复策略
& sc.exe description $ServiceName "USP 本机安全监控核心采集服务，常驻运行，关闭桌面控制台不影响采集。" | Out-Null
& sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null

# 6. 设置为自动启动并启动服务
& sc.exe config $ServiceName start= auto | Out-Null
Write-Host "[OK] 已设置为自动启动" -ForegroundColor Green

Write-Host "正在启动服务..." -ForegroundColor Cyan
Start-Service -Name $ServiceName
Start-Sleep -Seconds 3

# 7. 验证服务状态
$service = Get-Service -Name $ServiceName
Write-Host "服务状态: $($service.Status)" -ForegroundColor $(if ($service.Status -eq 'Running') { 'Green' } else { 'Red' })

if ($service.Status -ne 'Running') {
    Write-Error "服务未能正常运行。请检查事件查看器 -> Windows 日志 -> 应用程序。"
    exit 1
}

# 8. 验证 API 可用性
Write-Host "`n验证本地 API..." -ForegroundColor Cyan
try {
    $response = Invoke-WebRequest -Uri 'http://127.0.0.1:8787/api/v1/version' -UseBasicParsing -TimeoutSec 5
    Write-Host "[OK] API 响应: $($response.Content)" -ForegroundColor Green
} catch {
    Write-Warning "API 未响应或需要令牌: $($_.Exception.Message)"
    Write-Host "注意: 服务模式下必须配置 USP_API_TOKEN 环境变量。" -ForegroundColor Yellow
}

Write-Host "`n=== 安装完成 ===" -ForegroundColor Cyan
Write-Host "服务名称: $ServiceName"
Write-Host "启动类型: 自动"
Write-Host "`n常用命令:"
Write-Host "  查看状态: Get-Service $ServiceName"
Write-Host "  停止服务: Stop-Service $ServiceName"
Write-Host "  启动服务: Start-Service $ServiceName"
Write-Host "  卸载服务: sc.exe delete $ServiceName"
