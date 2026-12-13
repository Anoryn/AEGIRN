# AEGIRN core service uninstaller.
# Must be run as Administrator.
# User data under var/ is preserved.

$ErrorActionPreference = 'Stop'
$ServiceName = 'USPCoreService'

Write-Host "=== AEGIRN core service uninstaller ===" -ForegroundColor Cyan

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator."
    exit 1
}

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $service) {
    Write-Host "Service $ServiceName does not exist. Nothing to uninstall."
    exit 0
}

Write-Host "Stopping service..." -ForegroundColor Yellow
Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

Write-Host "Removing service..." -ForegroundColor Yellow
& sc.exe delete $ServiceName
if ($LASTEXITCODE -ne 0) {
    Write-Error "Service removal failed. Exit code: $LASTEXITCODE"
    exit 1
}

Write-Host "[OK] Service removed. User data directory (var/) preserved." -ForegroundColor Green
