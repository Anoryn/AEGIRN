# AEGIRN core service installer.
# Must be run as Administrator (right-click PowerShell -> Run as Administrator).
# Usage: powershell.exe -ExecutionPolicy Bypass -File .\install-service.ps1

$ErrorActionPreference = 'Stop'

$ServiceName = 'AegirnService'
$DisplayName = 'AEGIRN Core Service'
$BinaryPath = Join-Path $PSScriptRoot '..\backend\target\release\aegirn-service.exe'

Write-Host "=== AEGIRN core service installer ===" -ForegroundColor Cyan

# 1. Check administrator privileges
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "This script must be run as Administrator."
    exit 1
}
Write-Host "[OK] Administrator privileges confirmed" -ForegroundColor Green

# 2. Check binary exists
if (-not (Test-Path $BinaryPath)) {
    Write-Error "Service binary not found: $BinaryPath. Run 'cargo build -p aegirn-app --release' first."
    exit 1
}
$BinaryPath = (Resolve-Path $BinaryPath).Path
Write-Host "[OK] Service binary: $BinaryPath" -ForegroundColor Green

# 3. Remove existing service if present
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Service exists. Stopping and removing old service..." -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

# 4. Create service (demand start first, set to auto later)
& sc.exe create $ServiceName binPath= "`"$BinaryPath`"" displayName= "`"$DisplayName`"" start= demand
if ($LASTEXITCODE -ne 0) {
    Write-Error "Service creation failed. sc.exe exit code: $LASTEXITCODE"
    exit 1
}
Write-Host "[OK] Service created" -ForegroundColor Green

# 5. Configure description and recovery policy
& sc.exe description $ServiceName "AEGIRN local security monitoring core service. Runs continuously; closing the desktop console does not stop collection." | Out-Null
& sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null

# 6. Set automatic start and start service
& sc.exe config $ServiceName start= auto | Out-Null
Write-Host "[OK] Automatic start configured" -ForegroundColor Green

Write-Host "Starting service..." -ForegroundColor Cyan
Start-Service -Name $ServiceName
Start-Sleep -Seconds 3

# 7. Verify service state
$service = Get-Service -Name $ServiceName
Write-Host "Service state: $($service.Status)" -ForegroundColor $(if ($service.Status -eq 'Running') { 'Green' } else { 'Red' })

if ($service.Status -ne 'Running') {
    Write-Error "Service failed to start. Check Event Viewer -> Windows Logs -> Application."
    exit 1
}

# 8. Verify local API (token is required, so a 401 also means the service is up)
Write-Host "" -ForegroundColor Cyan
Write-Host "Verifying local API..." -ForegroundColor Cyan
try {
    $response = Invoke-WebRequest -Uri 'http://127.0.0.1:8787/api/v1/version' -UseBasicParsing -TimeoutSec 5
    Write-Host "[OK] API responded: $($response.Content)" -ForegroundColor Green
} catch {
    $status = $_.Exception.Response.StatusCode.value__
    if ($status -eq 401) {
        Write-Host "[OK] API is up (401 = token required, expected without header)" -ForegroundColor Green
    } else {
        Write-Warning "API check failed: $($_.Exception.Message)"
        Write-Host "NOTE: In service mode the bootstrap file %ProgramData%\AEGIRN Security\service.env must exist." -ForegroundColor Yellow
        Write-Host "      Run configure-service-env.ps1 (or scripts\dev-desktop.cmd) to create it." -ForegroundColor Yellow
    }
}

Write-Host "" -ForegroundColor Cyan
Write-Host "=== Installation complete ===" -ForegroundColor Cyan
Write-Host "Service name: $ServiceName"
Write-Host "Start type: Automatic"
Write-Host ""
Write-Host "Common commands:"
Write-Host "  Status:   Get-Service $ServiceName"
Write-Host "  Stop:     Stop-Service $ServiceName"
Write-Host "  Start:    Start-Service $ServiceName"
Write-Host "  Uninstall: sc.exe delete $ServiceName"
