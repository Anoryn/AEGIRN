#Requires -Version 5.1
# AEGIRN one-click bundle installer invoked by NSIS_HOOK_POSTINSTALL.
# Copies the bundled core service into %ProgramData%\AEGIRN Security and
# delegates service registration, token bootstrap and ACL checks to
# install-service.ps1. All output is pure ASCII for Windows PowerShell 5.1.
param(
    [Parameter(Mandatory = $true)]
    [string]$BundleDir
)

$ErrorActionPreference = 'Stop'

Write-Host "=== AEGIRN one-click installation ===" -ForegroundColor Cyan

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Administrator privileges are required to install the AEGIRN core service."
    exit 1
}

$ServiceExeSource = Join-Path $BundleDir 'aegirn-service.exe'
$ConfigSource = Join-Path $BundleDir 'config.json'
$InstallScript = Join-Path $BundleDir 'scripts\install-service.ps1'
foreach ($required in @($ServiceExeSource, $ConfigSource, $InstallScript)) {
    if (-not (Test-Path -LiteralPath $required)) {
        Write-Error "Bundled file missing: $required"
        exit 1
    }
}

$RuntimeDir = Join-Path $env:ProgramData 'AEGIRN Security'
$BinDir = Join-Path $RuntimeDir 'bin'
$ServiceExe = Join-Path $BinDir 'aegirn-service.exe'
$ConfigPath = Join-Path $RuntimeDir 'config.json'
$DataDir = Join-Path $RuntimeDir 'data'
$ServiceName = 'AegirnService'

New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null

# Stop a running service before replacing its executable to release the file lock.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne 'Stopped') {
    Write-Host "Stopping existing $ServiceName before updating..." -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force -ErrorAction Stop
    for ($i = 0; $i -lt 15; $i++) {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -eq 'Stopped') { break }
        Start-Sleep -Seconds 1
    }
}

Copy-Item -LiteralPath $ServiceExeSource -Destination $ServiceExe -Force
Copy-Item -LiteralPath $ConfigSource -Destination $ConfigPath -Force
Write-Host "[OK] Core service files deployed to $RuntimeDir" -ForegroundColor Green

$global:LASTEXITCODE = 0
& $InstallScript -BinaryPath $ServiceExe -ConfigPath $ConfigPath -DataDir $DataDir
if ($LASTEXITCODE -ne 0) {
    Write-Error "Core service installation failed (exit code $LASTEXITCODE)."
    exit 1
}

Write-Host "[OK] One-click installation complete. Core service is running." -ForegroundColor Green
exit 0
