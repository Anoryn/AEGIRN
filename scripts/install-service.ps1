#Requires -Version 5.1
# AEGIRN core service installer.
# Must be run as Administrator (right-click PowerShell -> Run as Administrator).
# Usage: powershell.exe -ExecutionPolicy Bypass -File .\install-service.ps1
#        [-BinaryPath "<exe>"] [-ConfigPath "<json>"] [-DataDir "<dir>"] [-Token "<admin-token>"]
# All paths default to the repository containing this script, so the scripts can
# be copied to another directory and installed with overridden paths.

param(
    [string]$DesktopUserSid = '',
    [string]$BinaryPath = '',
    [string]$ConfigPath = '',
    [string]$DataDir = '',
    [string]$Token = ''
)

$ErrorActionPreference = 'Stop'

$ServiceName = 'AegirnService'
$DisplayName = 'AEGIRN Core Service'
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($BinaryPath)) {
    $BinaryPath = Join-Path $RepoRoot 'backend\target\release\aegirn-service.exe'
}
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $RepoRoot 'backend\config.json'
}
if ([string]::IsNullOrWhiteSpace($DataDir)) {
    $DataDir = Join-Path $RepoRoot 'data\runtime'
}

function Resolve-InstallPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $Path }
    if (Test-Path -LiteralPath $Path) { return (Resolve-Path -LiteralPath $Path).Path }
    return [System.IO.Path]::GetFullPath($Path)
}

$BinaryPath = Resolve-InstallPath $BinaryPath
$ConfigPath = Resolve-InstallPath $ConfigPath
$DataDir = Resolve-InstallPath $DataDir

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
if (-not (Test-Path -LiteralPath $BinaryPath)) {
    Write-Error "Service binary not found: $BinaryPath. Run 'cargo build -p aegirn-app --release' first, or pass -BinaryPath."
    exit 1
}
Write-Host "[OK] Service binary: $BinaryPath" -ForegroundColor Green

# 2.1 Production bootstrap secrets + ACL verification (least privilege)
$identitySid = $identity.User.Value
if ([string]::IsNullOrWhiteSpace($DesktopUserSid)) {
    $DesktopUserSid = $identitySid
}
$EnvDir = Join-Path $env:ProgramData 'AEGIRN Security'
$EnvFile = Join-Path $EnvDir 'service.env'
$PublicEnvFile = Join-Path $EnvDir 'service.public.env'
$DesktopTokenFile = Join-Path $EnvDir 'desktop.token'

if (-not (Test-Path -LiteralPath $EnvFile)) {
    $ConfigScript = Join-Path $PSScriptRoot 'configure-service-env.ps1'
    if (-not (Test-Path -LiteralPath $ConfigScript)) {
        Write-Error "Missing $EnvFile and $ConfigScript. Run scripts\configure-service-env.ps1 -Token <admin-token> first."
        exit 1
    }
    if ([string]::IsNullOrWhiteSpace($Token)) {
        $tokenBytes = New-Object byte[] 32
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($tokenBytes)
        $Token = [Convert]::ToBase64String($tokenBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        Write-Host "" -ForegroundColor Yellow
        Write-Host "Generated a new random admin API token (32 bytes). Save it securely now; it is never hardcoded or shown again:" -ForegroundColor Yellow
        Write-Host "  AEGIRN_API_TOKEN=$Token" -ForegroundColor Yellow
        Write-Host "" -ForegroundColor Yellow
    }
    Write-Host "Generating service bootstrap environment via $ConfigScript ..." -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    try {
        & $ConfigScript -Token $Token -ConfigPath $ConfigPath -DataDir $DataDir -DesktopUserSid $DesktopUserSid
        if ($LASTEXITCODE -ne 0) {
            throw "configure-service-env.ps1 exited with code $LASTEXITCODE"
        }
    } catch {
        Write-Error "Failed to configure service environment: $($_.Exception.Message)"
        exit 1
    }
}

# Ensure directory itself is not user-writable.
& icacls.exe $EnvDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null

$envLines = Get-Content -LiteralPath $EnvFile
$configPath = ($envLines | Where-Object { $_ -match '^AEGIRN_CONFIG_PATH=' } | Select-Object -First 1)
$dataDir = ($envLines | Where-Object { $_ -match '^AEGIRN_DATA_DIR=' } | Select-Object -First 1)
$desktopLine = ($envLines | Where-Object { $_ -match '^AEGIRN_DESKTOP_TOKEN=' } | Select-Object -First 1)
if (-not $desktopLine) {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $desktopToken = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    Add-Content -LiteralPath $EnvFile -Value "AEGIRN_DESKTOP_TOKEN=$desktopToken" -Encoding Ascii
} else {
    $desktopToken = $desktopLine.Substring('AEGIRN_DESKTOP_TOKEN='.Length)
}
$publicLines = @(
    '# AEGIRN non-sensitive runtime config (no secrets).',
    $(if ($configPath) { $configPath } else { '' }),
    $(if ($dataDir) { $dataDir } else { '' })
) | Where-Object { $_ -ne '' }
Set-Content -LiteralPath $PublicEnvFile -Value $publicLines -Encoding Ascii
$desktopLines = @(
    '# AEGIRN desktop scoped token (limited role; never the admin token).',
    "AEGIRN_DESKTOP_TOKEN=$desktopToken"
)
Set-Content -LiteralPath $DesktopTokenFile -Value $desktopLines -Encoding Ascii

# Secrets: SYSTEM read, Administrators full; Users no access.
& icacls.exe $EnvFile /inheritance:r /remove:g "*S-1-5-32-545" "*S-1-1-0" "*S-1-5-11" | Out-Null
& icacls.exe $EnvFile /grant:r "*S-1-5-18:(R)" "*S-1-5-32-544:(F)" | Out-Null
# Public non-sensitive config: Users read.
& icacls.exe $PublicEnvFile /inheritance:r /remove:g "*S-1-1-0" "*S-1-5-11" | Out-Null
& icacls.exe $PublicEnvFile /grant:r "*S-1-5-18:(R)" "*S-1-5-32-544:(F)" "*S-1-5-32-545:(R)" | Out-Null
# Desktop scoped token: only the desktop user SID (if not elevated as that user).
& icacls.exe $DesktopTokenFile /inheritance:r /remove:g "*S-1-5-32-545" "*S-1-1-0" "*S-1-5-11" | Out-Null
& icacls.exe $DesktopTokenFile /grant:r "*S-1-5-18:(R)" "*S-1-5-32-544:(F)" "*${DesktopUserSid}:(R)" | Out-Null

function Get-PathSids {
    param([string]$Path)
    return @((Get-Acl -LiteralPath $Path).Access | ForEach-Object {
        try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
        catch { [string]$_.IdentityReference }
    })
}
$usersSid = 'S-1-5-32-545'
if ((Get-PathSids $EnvFile) -contains $usersSid) { throw "ACL verification failed: service.env readable by Users" }
if ((Get-PathSids $DesktopTokenFile) -contains $usersSid) { throw "ACL verification failed: desktop.token readable by Users" }
if ((Get-PathSids $DesktopTokenFile) -notcontains $DesktopUserSid) { throw "ACL verification failed: desktop.token lacks desktop user SID" }
if ((Get-PathSids $PublicEnvFile) -notcontains $usersSid) { throw "ACL verification failed: service.public.env lacks Users read" }
Write-Host "[OK] Production ACL verified (service.env/desktop.token isolated; public config readable)" -ForegroundColor Green

# 3. Record existing service state before deleting it, so a failed install can roll back.
$StartTypeMap = @{
    'AUTO_START'   = 'auto'
    'DEMAND_START' = 'demand'
    'DISABLED'     = 'disabled'
    'BOOT_START'   = 'boot'
    'SYSTEM_START' = 'system'
}

function Invoke-InstallRollback {
    param(
        [string]$Reason,
        [bool]$HadOldService,
        [string]$OldBinPath,
        [string]$OldStartType,
        [string]$OldState,
        [string]$OldDescription
    )
    Write-Host "=== Installation rollback: $Reason ===" -ForegroundColor Yellow
    try {
        $current = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($current) {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            & sc.exe delete $ServiceName | Out-Null
            for ($i = 0; $i -lt 15; $i++) {
                & sc.exe query $ServiceName 2>$null | Out-Null
                if ($LASTEXITCODE -ne 0) { break }
                Start-Sleep -Seconds 1
            }
        }
        if ($HadOldService) {
            if ([string]::IsNullOrWhiteSpace($OldBinPath)) {
                Write-Error "Rollback failed: old service BINARY_PATH_NAME could not be read from sc qc."
                return $false
            }
            $rawBinPath = $OldBinPath.Trim('"')
            & sc.exe create $ServiceName binPath= "`"$rawBinPath`"" displayName= "`"$DisplayName`"" start= demand
            if ($LASTEXITCODE -ne 0) {
                Write-Error "Rollback failed: could not recreate old service (sc.exe exit code: $LASTEXITCODE)."
                return $false
            }
            if (-not [string]::IsNullOrWhiteSpace($OldDescription)) {
                & sc.exe description $ServiceName $OldDescription | Out-Null
            }
            $scStart = $StartTypeMap[$OldStartType]
            if (-not [string]::IsNullOrWhiteSpace($scStart)) {
                & sc.exe config $ServiceName start= $scStart | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    Write-Error "Rollback warning: failed to restore start type $scStart (sc.exe exit code: $LASTEXITCODE)."
                }
            }
            if ($OldState -eq 'Running') {
                Start-Service -Name $ServiceName -ErrorAction Stop
                Start-Sleep -Seconds 2
                $restored = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
                Write-Host "[OK] Rollback complete: old service restored (binPath=$rawBinPath, start=$OldStartType, state=$($restored.Status))." -ForegroundColor Green
            } else {
                Write-Host "[OK] Rollback complete: old service restored (binPath=$rawBinPath, start=$OldStartType, state=Stopped)." -ForegroundColor Green
            }
            return $true
        }
        Write-Host "[OK] Rollback complete: newly created service removed (no previous service existed)." -ForegroundColor Green
        return $true
    } catch {
        Write-Error "Rollback failed: $($_.Exception.Message)"
        return $false
    }
}

$HadOldService = $false
$OldBinPath = ''
$OldStartType = ''
$OldState = ''
$OldDescription = ''

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    $HadOldService = $true
    $OldState = $existing.Status.ToString()
    $qcText = (& sc.exe qc $ServiceName 2>$null | Out-String)
    $qdText = (& sc.exe qdescription $ServiceName 2>$null | Out-String)
    if ($qcText -match '(?m)^\s*BINARY_PATH_NAME\s*:\s*(.+?)\s*$') { $OldBinPath = $Matches[1].Trim() }
    if ($qcText -match '(?m)^\s*START_TYPE\s*:\s*(?:\d+\s+)?(\S+)') { $OldStartType = $Matches[1].Trim() }
    if ($qdText -match '(?m)^\s*DESCRIPTION\s*:\s*(.+?)\s*$') { $OldDescription = $Matches[1].Trim() }
    Write-Host "Existing service recorded: binPath=$OldBinPath, start=$OldStartType, state=$OldState" -ForegroundColor Yellow
    Write-Host "Stopping and removing old service..." -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to delete old service. sc.exe exit code: $LASTEXITCODE"
        exit 1
    }
    for ($i = 0; $i -lt 15; $i++) {
        & sc.exe query $ServiceName 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { break }
        Start-Sleep -Seconds 1
    }
}

# 4-7. Create, configure and start the service; roll back on any failure.
try {
    & sc.exe create $ServiceName binPath= "`"$BinaryPath`"" displayName= "`"$DisplayName`"" start= demand
    if ($LASTEXITCODE -ne 0) {
        throw "Service creation failed. sc.exe exit code: $LASTEXITCODE"
    }
    Write-Host "[OK] Service created" -ForegroundColor Green

    & sc.exe description $ServiceName "AEGIRN local security monitoring core service. Runs continuously; closing the desktop console does not stop collection." | Out-Null
    & sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null

    & sc.exe config $ServiceName start= auto | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to configure automatic start. sc.exe exit code: $LASTEXITCODE"
    }
    Write-Host "[OK] Automatic start configured" -ForegroundColor Green

    Write-Host "Starting service..." -ForegroundColor Cyan
    Start-Service -Name $ServiceName
    Start-Sleep -Seconds 3

    $service = Get-Service -Name $ServiceName
    Write-Host "Service state: $($service.Status)" -ForegroundColor $(if ($service.Status -eq 'Running') { 'Green' } else { 'Red' })
    if ($service.Status -ne 'Running') {
        throw "Service failed to start (state: $($service.Status)). Check Event Viewer -> Windows Logs -> Application."
    }
} catch {
    $originalError = $_.Exception.Message
    $rolledBack = Invoke-InstallRollback -Reason $originalError -HadOldService $HadOldService -OldBinPath $OldBinPath -OldStartType $OldStartType -OldState $OldState -OldDescription $OldDescription
    if ($rolledBack) {
        Write-Error "Installation failed and was rolled back. Original error: $originalError"
    } else {
        Write-Error "Installation failed and rollback was incomplete. Original error: $originalError"
    }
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
