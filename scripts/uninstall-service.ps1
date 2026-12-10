# USP 核心服务卸载脚本
# 必须以管理员身份运行

$ErrorActionPreference = 'Stop'
$ServiceName = 'USPCoreService'

Write-Host "=== USP 核心服务卸载 ===" -ForegroundColor Cyan

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "必须以管理员身份运行。"
    exit 1
}

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $service) {
    Write-Host "服务 $ServiceName 不存在，无需卸载。"
    exit 0
}

Write-Host "停止服务..." -ForegroundColor Yellow
Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

Write-Host "删除服务..." -ForegroundColor Yellow
& sc.exe delete $ServiceName
if ($LASTEXITCODE -ne 0) {
    Write-Error "服务删除失败，退出码: $LASTEXITCODE"
    exit 1
}

Write-Host "[OK] 服务已卸载。用户数据目录 (var/) 已保留。" -ForegroundColor Green
