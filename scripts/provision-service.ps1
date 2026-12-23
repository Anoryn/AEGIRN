#Requires -Version 5.1
# Provision the AEGIRN service bootstrap environment (tokens, config/data paths, ACLs).
#
# Invoked by the MSI installer right after the service files are laid down and
# before the service is started; can also be run manually from an elevated
# PowerShell. Kept pure ASCII so Windows PowerShell 5.1 parses it safely.
#
# Usage:
#   provision-service.ps1 [-ConfigPath "<json>"] [-DataDir "<dir>"] [-DesktopUserSid "<SID>"]
#
# Behavior:
#   - Existing API/desktop tokens are preserved so an already configured desktop
#     client keeps working across installs and upgrades.
#   - An existing AEGIRN_DATA_DIR in service.env is preserved (runtime data stays
#     where it was); a fresh install uses -DataDir.
#   - AEGIRN_CONFIG_PATH always points at the config shipped with this installer.

param(
    [string]$ConfigPath = '',
    [string]$DataDir = '',
    [string]$DesktopUserSid = ''
)

$ErrorActionPreference = 'Stop'

Write-Host '=== Provision AEGIRN service environment ==='

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'This script must be run as Administrator.'
    exit 1
}

$ServiceRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $ServiceRoot 'backend\config.json'
}
if ([string]::IsNullOrWhiteSpace($DataDir)) {
    $DataDir = Join-Path $env:ProgramData 'AEGIRN Security\data'
}
$ConfigPath = [System.IO.Path]::GetFullPath($ConfigPath)
$DataDir = [System.IO.Path]::GetFullPath($DataDir)

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    Write-Error "Config file not found: $ConfigPath"
    exit 1
}

$EnvDir = Join-Path $env:ProgramData 'AEGIRN Security'
$EnvFile = Join-Path $EnvDir 'service.env'
$PublicEnvFile = Join-Path $EnvDir 'service.public.env'
$DesktopTokenFile = Join-Path $EnvDir 'desktop.token'

function Read-KeyValue {
    param([string]$Path, [string]$Key)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $pattern = '^' + [regex]::Escape($Key) + '='
    $line = Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue |
        Where-Object { $_ -match $pattern } | Select-Object -First 1
    if (-not $line) { return '' }
    return ([string]$line -replace $pattern, '').Trim()
}

function New-Token {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

$ApiToken = Read-KeyValue -Path $EnvFile -Key 'AEGIRN_API_TOKEN'
$DesktopToken = Read-KeyValue -Path $DesktopTokenFile -Key 'AEGIRN_DESKTOP_TOKEN'
if ([string]::IsNullOrWhiteSpace($DesktopToken)) {
    $DesktopToken = Read-KeyValue -Path $EnvFile -Key 'AEGIRN_DESKTOP_TOKEN'
}

$ExistingDataDir = Read-KeyValue -Path $EnvFile -Key 'AEGIRN_DATA_DIR'
if (-not [string]::IsNullOrWhiteSpace($ExistingDataDir)) {
    try {
        $DataDir = [System.IO.Path]::GetFullPath($ExistingDataDir)
    } catch {
        Write-Error "Existing AEGIRN_DATA_DIR is not a valid path: $ExistingDataDir"
        exit 1
    }
}
if (-not (Test-Path -LiteralPath $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
}

$SystemSid = 'S-1-5-18'
if ([string]::IsNullOrWhiteSpace($DesktopUserSid)) {
    $currentSid = $identity.User.Value
    if ($currentSid -ne $SystemSid) {
        $DesktopUserSid = $currentSid
    }
    else {
        # Non-interactive SYSTEM deployment: grant the scoped desktop token to
        # the interactive console user when it can be determined.
        try {
            $owner = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue |
                ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue } |
                Where-Object { $_.Domain -and $_.User } | Select-Object -First 1
            if ($owner) {
                $account = New-Object System.Security.Principal.NTAccount(($owner.Domain + '\' + $owner.User))
                $DesktopUserSid = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
            }
        }
        catch { }
        if ([string]::IsNullOrWhiteSpace($DesktopUserSid)) {
            Write-Error 'Cannot determine the desktop user SID; run scripts\install-service.ps1 -DesktopUserSid <SID> as Administrator.'
            exit 1
        }
    }
}

if ([string]::IsNullOrWhiteSpace($ApiToken)) {
    $ApiToken = New-Token
    Write-Host '[OK] Generated a new admin API token (value hidden)'
}
else {
    Write-Host '[OK] Reusing existing admin API token (value hidden)'
}
if ([string]::IsNullOrWhiteSpace($DesktopToken)) {
    $DesktopToken = New-Token
    Write-Host '[OK] Generated a new desktop scoped token (value hidden)'
}
else {
    Write-Host '[OK] Reusing existing desktop scoped token (value hidden)'
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (Test-Path -LiteralPath $EnvFile) {
    Copy-Item -LiteralPath $EnvFile -Destination (Join-Path $EnvDir ('service.env.bak.' + $stamp)) -Force
}
if (Test-Path -LiteralPath $PublicEnvFile) {
    Copy-Item -LiteralPath $PublicEnvFile -Destination (Join-Path $EnvDir ('service.public.env.bak.' + $stamp)) -Force
}

$configureScript = Join-Path $PSScriptRoot 'configure-service-env.ps1'
if (-not (Test-Path -LiteralPath $configureScript)) {
    Write-Error "Missing helper script: $configureScript"
    exit 1
}

$global:LASTEXITCODE = 0
& $configureScript -Token $ApiToken -DesktopToken $DesktopToken -DesktopUserSid $DesktopUserSid -ConfigPath $ConfigPath -DataDir $DataDir
if ($LASTEXITCODE -ne 0) {
    Write-Error "configure-service-env.ps1 failed with exit code $LASTEXITCODE"
    exit 1
}

Write-Host "[OK] Service environment provisioned: $EnvFile"
Write-Host "  AEGIRN_CONFIG_PATH = $ConfigPath"
Write-Host "  AEGIRN_DATA_DIR    = $DataDir"
Write-Host "  Desktop user SID   = $DesktopUserSid"
exit 0
