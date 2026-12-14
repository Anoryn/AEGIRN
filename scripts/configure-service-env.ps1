# Configure the AEGIRN core service bootstrap environment.
# Must be run as Administrator.
# Usage: configure-service-env.ps1 -Token "<token>" -DatabaseUrl "<url>"
#
# Why a file instead of setx /M:
#   LocalSystem services inherit the environment block that services.exe built at
#   boot (Microsoft KB821761). Machine environment variables written with setx /M
#   are not guaranteed to reach a LocalSystem service without a reboot. The service
#   reads %ProgramData%\AEGIRN Security\service.env at process start instead, so
#   changes take effect on the next service start, no reboot required.

param(
    [Parameter(Mandatory = $true)]
    [string]$Token,

    [Parameter(Mandatory = $true)]
    [string]$DatabaseUrl
)

$ErrorActionPreference = 'Stop'

Write-Host "=== Configure AEGIRN service environment ===" -ForegroundColor Cyan

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator."
    exit 1
}

# Derive the config path from the repository layout so it stays correct after
# the folder rename; no hardcoded product-name directory is involved.
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$ConfigPath = Join-Path $RepoRoot 'backend\config.json'
$DataDir = 'D:\AEGIRN-data\runtime'

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    Write-Error "Config file not found: $ConfigPath"
    exit 1
}

$EnvDir = Join-Path $env:ProgramData 'AEGIRN Security'
New-Item -ItemType Directory -Path $EnvDir -Force | Out-Null

$EnvFile = Join-Path $EnvDir 'service.env'
$lines = @(
    '# AEGIRN service bootstrap environment (read by aegirn-service.exe at start).',
    '# Tokens are written here, not to the config file or logs.',
    "AEGIRN_API_TOKEN=$Token",
    "AEGIRN_DATABASE_URL=$DatabaseUrl",
    "AEGIRN_CONFIG_PATH=$ConfigPath",
    "AEGIRN_DATA_DIR=$DataDir"
)
# ASCII keeps the file readable by both the service and the desktop UI.
Set-Content -LiteralPath $EnvFile -Value $lines -Encoding Ascii

# Least privilege: only SYSTEM/Administrators may write; Users keep read access
# so the unelevated desktop UI can obtain the loopback API token.
# SIDs are locale-independent.
& icacls.exe $EnvFile /inheritance:r /grant:r "*S-1-5-18:(R)" "*S-1-5-32-544:(F)" "*S-1-5-32-545:(R)" | Out-Null

Write-Host "[OK] Service bootstrap file written: $EnvFile" -ForegroundColor Green
Write-Host "  AEGIRN_API_TOKEN     = (set, value hidden)"
Write-Host "  AEGIRN_DATABASE_URL  = (set, value hidden)"
Write-Host "  AEGIRN_CONFIG_PATH   = $ConfigPath"
Write-Host "  AEGIRN_DATA_DIR      = $DataDir"
Write-Host ""
Write-Host "Apply changes by restarting the service (no reboot required):" -ForegroundColor Yellow
Write-Host "  Restart-Service AegirnService" -ForegroundColor Cyan
