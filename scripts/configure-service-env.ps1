# 配置 USP 服务所需的环境变量（系统级）
# 必须以管理员身份运行
# 用法: powershell.exe -ExecutionPolicy Bypass -File configure-service-env.ps1 -Token "<token>" -DatabaseUrl "<url>"

param(
    [Parameter(Mandatory = $true)]
    [string]$Token,

    [Parameter(Mandatory = $true)]
    [string]$DatabaseUrl
)

$ErrorActionPreference = 'Stop'

Write-Host "=== 配置 USP 服务环境变量 ===" -ForegroundColor Cyan

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "必须以管理员身份运行。"
    exit 1
}

# 设置系统级环境变量（服务以 LocalSystem 运行时可见）
[Environment]::SetEnvironmentVariable('USP_API_TOKEN', $Token, 'Machine')
[Environment]::SetEnvironmentVariable('USP_DATABASE_URL', $DatabaseUrl, 'Machine')
[Environment]::SetEnvironmentVariable('USP_CONFIG_PATH', 'D:\Unified Security Platform\backend\config\default.json', 'Machine')

Write-Host "[OK] 环境变量已写入系统级配置" -ForegroundColor Green
Write-Host "  USP_API_TOKEN     = (已设置，值已隐藏)"
Write-Host "  USP_DATABASE_URL  = (已设置，值已隐藏)"
Write-Host "  USP_CONFIG_PATH   = D:\Unified Security Platform\backend\config\default.json"

Write-Host "`n注意: 环境变量变更需要重启服务才能生效。" -ForegroundColor Yellow
Write-Host "  Restart-Service USPCoreService" -ForegroundColor Cyan
