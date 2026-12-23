#Requires -Version 5.1
# AEGIRN core service uninstaller.
# Must be run as Administrator.
# Removes the service and its credential files under %ProgramData%\AEGIRN Security.
# User data is preserved unless -Purge is specified.

param(
    [switch]$Purge,
    [string]$DataDir = '',
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'AegirnService'
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($DataDir)) {
    $DataDir = Join-Path $RepoRoot 'data\runtime'
}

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
} else {
    Write-Host "Stopping service..." -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    $stopped = $false
    for ($i = 0; $i -lt 15; $i++) {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -eq 'Stopped') {
            $stopped = $true
            break
        }
        Start-Sleep -Seconds 1
    }
    if (-not $stopped) {
        Write-Error "Service $ServiceName is still running; credentials will not be removed."
        exit 1
    }

    Write-Host "Removing service..." -ForegroundColor Yellow
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Service removal failed. Exit code: $LASTEXITCODE"
        exit 1
    }
    for ($i = 0; $i -lt 15; $i++) {
        & sc.exe query $ServiceName 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { break }
        Start-Sleep -Seconds 1
    }
    $stillExists = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($stillExists) {
        Write-Error "Service $ServiceName still exists after delete; credentials will not be removed."
        exit 1
    }
}

# Remove credentials only after the service has stopped and been deleted.
$credFiles = @(
    (Join-Path $env:ProgramData 'AEGIRN Security\service.env'),
    (Join-Path $env:ProgramData 'AEGIRN Security\service.public.env'),
    (Join-Path $env:ProgramData 'AEGIRN Security\desktop.token')
)
foreach ($credFile in $credFiles) {
    if (Test-Path -LiteralPath $credFile) {
        Remove-Item -LiteralPath $credFile -Force
        Write-Host "[OK] Removed credential file: $credFile" -ForegroundColor Green
    }
}

if ($Purge) {
    if (Test-Path -LiteralPath $DataDir) {
        Write-Host "" -ForegroundColor Red
        Write-Host "Purge will permanently delete the following data directory:" -ForegroundColor Red
        Write-Host "  $DataDir" -ForegroundColor Red
        if (-not $Force) {
            $answer = Read-Host "Type YES to confirm permanent deletion"
            if ($answer -ne 'YES') {
                Write-Host "Purge cancelled; data directory preserved."
                exit 0
            }
        }
        Remove-Item -LiteralPath $DataDir -Recurse -Force
        Write-Host "[OK] Removed data directory: $DataDir" -ForegroundColor Green
    } else {
        Write-Host "Data directory does not exist: $DataDir"
    }
}

Write-Host "[OK] Service removed and credentials cleaned. User data directory preserved." -ForegroundColor Green
