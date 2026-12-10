# Configure machine-level environment variables for the USP core service.
# Must be run as Administrator.
# Usage: configure-service-env.ps1 -Token "<token>" -DatabaseUrl "<url>"

param(
    [Parameter(Mandatory = $true)]
    [string]$Token,

    [Parameter(Mandatory = $true)]
    [string]$DatabaseUrl
)

$ErrorActionPreference = 'Stop'

Write-Host "=== Configure USP service environment ===" -ForegroundColor Cyan

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator."
    exit 1
}

[Environment]::SetEnvironmentVariable('USP_API_TOKEN', $Token, 'Machine')
[Environment]::SetEnvironmentVariable('USP_DATABASE_URL', $DatabaseUrl, 'Machine')
[Environment]::SetEnvironmentVariable('USP_CONFIG_PATH', 'D:\Unified Security Platform\backend\config\default.json', 'Machine')

Write-Host "[OK] Environment variables set at Machine scope" -ForegroundColor Green
Write-Host "  USP_API_TOKEN     = (set, value hidden)"
Write-Host "  USP_DATABASE_URL  = (set, value hidden)"
Write-Host "  USP_CONFIG_PATH   = D:\Unified Security Platform\backend\config\default.json"
Write-Host ""
Write-Host "NOTE: Restart the service for changes to take effect:" -ForegroundColor Yellow
Write-Host "  Restart-Service USPCoreService" -ForegroundColor Cyan
