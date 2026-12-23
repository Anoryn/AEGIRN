#Requires -Version 5.1
# Configure the AEGIRN core service bootstrap environment.
# Must be run as Administrator.
# Usage: configure-service-env.ps1 -Token "<admin-token>" [-DesktopToken "<scoped-token>"] [-DesktopUserSid "<SID>"] [-ConfigPath "<path>"] [-DataDir "<path>"]
#
# Split files:
#   service.env         -> secrets (admin + desktop scoped tokens), SYSTEM/Administrators only
#   service.public.env  -> non-sensitive config path / data dir, readable by Users
#   desktop.token       -> desktop scoped token only, readable by the desktop user SID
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
    [string]$DesktopToken = '',
    [string]$DesktopUserSid = '',
    [string]$ConfigPath = '',
    [string]$DataDir = ''
)

$ErrorActionPreference = 'Stop'

Write-Host "=== Configure AEGIRN service environment ===" -ForegroundColor Cyan

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator."
    exit 1
}

# Derive defaults from the script's own location so deployment is not tied to a
# developer machine path; callers may override both paths via parameters.
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $RepoRoot 'backend\config.json'
}
if ([string]::IsNullOrWhiteSpace($DataDir)) {
    $DataDir = Join-Path $RepoRoot 'data\runtime'
}

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    Write-Error "Config file not found: $ConfigPath"
    exit 1
}

if ([string]::IsNullOrWhiteSpace($DesktopToken)) {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $DesktopToken = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}
if ([string]::IsNullOrWhiteSpace($DesktopUserSid)) {
    $DesktopUserSid = $identity.User.Value
}

$EnvDir = Join-Path $env:ProgramData 'AEGIRN Security'
New-Item -ItemType Directory -Path $EnvDir -Force | Out-Null
# Directory: SYSTEM/Administrators full, Users traverse/read only (no write/delete).
& icacls.exe $EnvDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null

$EnvFile = Join-Path $EnvDir 'service.env'
$PublicEnvFile = Join-Path $EnvDir 'service.public.env'
$DesktopTokenFile = Join-Path $EnvDir 'desktop.token'

$lines = @(
    '# AEGIRN service bootstrap environment (read by aegirn-service.exe at start).',
    '# Secrets only; non-sensitive config lives in service.public.env.',
    "AEGIRN_API_TOKEN=$Token",
    "AEGIRN_DESKTOP_TOKEN=$DesktopToken",
    "AEGIRN_CONFIG_PATH=$ConfigPath",
    "AEGIRN_DATA_DIR=$DataDir"
)
Set-Content -LiteralPath $EnvFile -Value $lines -Encoding Ascii

$publicLines = @(
    '# AEGIRN non-sensitive runtime config (no secrets).',
    "AEGIRN_CONFIG_PATH=$ConfigPath",
    "AEGIRN_DATA_DIR=$DataDir"
)
Set-Content -LiteralPath $PublicEnvFile -Value $publicLines -Encoding Ascii

$desktopLines = @(
    '# AEGIRN desktop scoped token (limited role; never the admin token).',
    "AEGIRN_DESKTOP_TOKEN=$DesktopToken"
)
Set-Content -LiteralPath $DesktopTokenFile -Value $desktopLines -Encoding Ascii

# Secrets: SYSTEM read, Administrators full; Users have no access to service.env.
& icacls.exe $EnvFile /inheritance:r /remove:g "*S-1-5-32-545" "*S-1-1-0" "*S-1-5-11" | Out-Null
& icacls.exe $EnvFile /grant:r "*S-1-5-18:(R)" "*S-1-5-32-544:(F)" | Out-Null
# Public non-sensitive config: Users read.
& icacls.exe $PublicEnvFile /inheritance:r /remove:g "*S-1-1-0" "*S-1-5-11" | Out-Null
& icacls.exe $PublicEnvFile /grant:r "*S-1-5-18:(R)" "*S-1-5-32-544:(F)" "*S-1-5-32-545:(R)" | Out-Null
# Desktop scoped token: only the desktop user SID (plus SYSTEM/Administrators) may read.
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
if ((Get-PathSids $EnvFile) -contains $usersSid) {
    throw "ACL verification failed: service.env is still readable by BUILTIN\\Users"
}
if ((Get-PathSids $DesktopTokenFile) -contains $usersSid) {
    throw "ACL verification failed: desktop.token is readable by BUILTIN\\Users"
}
if ((Get-PathSids $DesktopTokenFile) -notcontains $DesktopUserSid) {
    throw "ACL verification failed: desktop.token lacks desktop user SID $DesktopUserSid"
}
if ((Get-PathSids $PublicEnvFile) -notcontains $usersSid) {
    throw "ACL verification failed: service.public.env is not readable by Users"
}
Write-Host "[OK] ACL verification passed (service.env: no Users; desktop.token: user SID only)" -ForegroundColor Green

Write-Host "[OK] Service bootstrap written: $EnvFile (SYSTEM/Administrators only)" -ForegroundColor Green
Write-Host "[OK] Public config written: $PublicEnvFile (Users read, no secrets)" -ForegroundColor Green
Write-Host "[OK] Desktop scoped token written: $DesktopTokenFile (user $DesktopUserSid read only)" -ForegroundColor Green
Write-Host "  AEGIRN_API_TOKEN     = (set, value hidden)"
Write-Host "  AEGIRN_DESKTOP_TOKEN = (set, value hidden)"
Write-Host "  AEGIRN_CONFIG_PATH   = $ConfigPath"
Write-Host "  AEGIRN_DATA_DIR      = $DataDir"
Write-Host ""
Write-Host "Apply changes by restarting the service (no reboot required):" -ForegroundColor Yellow
Write-Host "  Restart-Service AegirnService" -ForegroundColor Cyan
