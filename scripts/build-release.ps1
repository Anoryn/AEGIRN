#Requires -Version 5.1
<#
AEGIRN one-click release packaging (read-only with respect to installed services).

Order:
  1) cargo build --release -p aegirn-app (backend\target\release\aegirn-service.exe)
  2) frontend tests (unless -SkipTests) and frontend build
  3) Tauri MSI build (unless -SkipMsi)
  4) copy artifacts into dist\AEGIRN-<version>-win64\ and write SHA256SUMS.txt

This script NEVER installs, starts, stops or uninstalls any Windows service.

Optional signing (P1-6) / updater (P1-8) reservation:
  - WINDOWS_SIGN_COMMAND : command prefix for signtool/relic (e.g.
    "signtool sign /sha1 <thumbprint> /tr http://timestamp.digicert.com /td sha256 /fd sha256"),
    WITHOUT %1. Only when set is a temporary Tauri --config passed with
    bundle.windows.signCommand = { cmd: 'cmd.exe',
                                   args: ['/C', '%WINDOWS_SIGN_COMMAND% %1'] }.
    The value is never printed; without it the MSI is built unsigned.
  - TAURI_SIGNING_PRIVATE_KEY / TAURI_SIGNING_PRIVATE_KEY_PASSWORD :
    reserved for updater artifact signing; the updater plugin is NOT enabled
    and values are never printed.

Note: kept pure ASCII so Windows PowerShell 5.1 parses this LF/no-BOM file safely.
#>
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$SkipMsi,
    [string]$Version = ''
)

$ErrorActionPreference = 'Stop'

# NOTE: do not use $PSScriptRoot inside a param() default value; with LF endings
# Windows PowerShell 5.1 evaluates it to an empty string there.
$Root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Invoke-External {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Label
    )
    Write-Host ''
    Write-Host ("==> " + $Label) -ForegroundColor Cyan
    Write-Host ("    " + $Exe + ' ' + ($Arguments -join ' ')) -ForegroundColor DarkGray
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw ($Label + ' failed (exit code ' + $LASTEXITCODE + ').')
    }
}

Write-Host '=== AEGIRN release build & package ===' -ForegroundColor Cyan
Write-Host ("root    : " + $Root)

# --- Version source: src-tauri\tauri.conf.json -------------------------------
$TauriConfPath = Join-Path $Root 'src-tauri\tauri.conf.json'
if (-not (Test-Path -LiteralPath $TauriConfPath)) {
    throw ('Version source file not found: ' + $TauriConfPath)
}
$TauriConf = Get-Content -LiteralPath $TauriConfPath -Raw | ConvertFrom-Json
$ConfVersion = [string]$TauriConf.version
if (-not $Version) {
    $Version = $ConfVersion
}
if (-not $Version) {
    throw 'src-tauri\tauri.conf.json is missing the version field.'
}
if ($Version -ne $ConfVersion) {
    Write-Warning ("-Version (" + $Version + ") differs from tauri.conf.json (" + $ConfVersion +
        "); the MSI version still comes from tauri.conf.json.")
}
Write-Host ("version : " + $Version + " (tauri.conf.json: " + $ConfVersion + ")")

# --- 1. Backend release build ------------------------------------------------
New-Item -ItemType Directory -Force -Path (Join-Path $Root 'data\temp') | Out-Null
$BackendManifest = Join-Path $Root 'backend\Cargo.toml'
$ServiceExe = Join-Path $Root 'backend\target\release\aegirn-service.exe'
Invoke-External -Exe 'cargo' `
    -Arguments @('build', '--release', '-p', 'aegirn-app', '--manifest-path', $BackendManifest) `
    -Label '[1/4] Backend release build (cargo build --release -p aegirn-app)'
if (-not (Test-Path -LiteralPath $ServiceExe)) {
    throw ('Backend build succeeded but service binary is missing: ' + $ServiceExe)
}

# --- 2. Frontend tests + build -----------------------------------------------
$FrontendDir = Join-Path $Root 'frontend'
if (-not (Test-Path -LiteralPath (Join-Path $FrontendDir 'node_modules'))) {
    Invoke-External -Exe 'npm' -Arguments @('ci', '--prefix', $FrontendDir) -Label 'Frontend dependencies (npm ci)'
}
if ($SkipTests) {
    Write-Host '[2/4] Frontend tests skipped (-SkipTests)' -ForegroundColor Yellow
}
else {
    Invoke-External -Exe 'npm' -Arguments @('test', '--prefix', $FrontendDir, '--', '--run') -Label '[2/4] Frontend tests'
}
Invoke-External -Exe 'npm' -Arguments @('run', 'build', '--prefix', $FrontendDir) -Label 'Frontend build (npm run build)'

# --- 3. Tauri MSI build ------------------------------------------------------
$MsiFile = $null
if ($SkipMsi) {
    Write-Host '[3/4] Tauri MSI build skipped (-SkipMsi)' -ForegroundColor Yellow
}
else {
    $TauriCmd = Join-Path $FrontendDir 'node_modules\.bin\tauri.cmd'
    if (-not (Test-Path -LiteralPath $TauriCmd)) {
        throw ('Tauri CLI not found: ' + $TauriCmd + '; run npm ci --prefix frontend first.')
    }

    # tauri.conf.json stays unsigned by default; pass a temporary --config only
    # when WINDOWS_SIGN_COMMAND is present so local builds need no certificate.
    $BuildConfig = [ordered]@{ build = [ordered]@{ beforeBuildCommand = '' } }
    if ($env:WINDOWS_SIGN_COMMAND) {
        # Tauri 2 signCommand object notation: cmd.exe expands the secret env
        # var; Tauri replaces %1 with the MSI path in args.
        $BuildConfig['bundle'] = [ordered]@{
            windows = [ordered]@{
                signCommand = [ordered]@{
                    cmd = 'cmd.exe'
                    args = @('/C', '%WINDOWS_SIGN_COMMAND% %1')
                }
            }
        }
        Write-Host '[3/4] WINDOWS_SIGN_COMMAND detected: MSI signing enabled via temporary --config (command hidden).' -ForegroundColor Green
    }
    else {
        Write-Host '[3/4] WINDOWS_SIGN_COMMAND not set: building unsigned MSI (local build succeeds).' -ForegroundColor DarkGray
    }
    if ($env:TAURI_SIGNING_PRIVATE_KEY) {
        Write-Host '      TAURI_SIGNING_PRIVATE_KEY provided (reserved for updater signing; plugin disabled).' -ForegroundColor DarkGray
    }

    $ConfigPath = Join-Path $env:TEMP ('aegirn-tauri-build-' + [guid]::NewGuid().ToString('N') + '.json')
    [System.IO.File]::WriteAllText($ConfigPath, ($BuildConfig | ConvertTo-Json -Depth 8), $Utf8NoBom)
    try {
        Push-Location -LiteralPath $Root
        try {
            Invoke-External -Exe $TauriCmd -Arguments @('build', '--config', $ConfigPath) -Label '[3/4] Tauri MSI build'
        }
        finally {
            Pop-Location
        }
    }
    finally {
        Remove-Item -LiteralPath $ConfigPath -Force -ErrorAction SilentlyContinue
    }

    $MsiDir = Join-Path $Root 'src-tauri\target\release\bundle\msi'
    if (-not (Test-Path -LiteralPath $MsiDir)) {
        throw ('MSI output directory not found: ' + $MsiDir)
    }
    $MsiFile = Get-ChildItem -LiteralPath $MsiDir -Filter '*.msi' -File |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $MsiFile) {
        throw ('MSI build finished but no .msi file found in ' + $MsiDir)
    }
}

# --- 4. Unified distribution package + SHA256SUMS.txt ------------------------
$PackageName = 'AEGIRN-' + $Version + '-win64'
$PackageDir = Join-Path (Join-Path $Root 'dist') $PackageName
if (Test-Path -LiteralPath $PackageDir) {
    Remove-Item -LiteralPath $PackageDir -Recurse -Force
}
New-Item -ItemType Directory -Path (Join-Path $PackageDir 'backend') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $PackageDir 'scripts\lib') -Force | Out-Null

Copy-Item -LiteralPath $ServiceExe -Destination (Join-Path $PackageDir 'aegirn-service.exe') -Force
Copy-Item -LiteralPath (Join-Path $Root 'backend\config.json') `
    -Destination (Join-Path $PackageDir 'backend\config.json') -Force
Copy-Item -LiteralPath (Join-Path $Root 'README.md') -Destination (Join-Path $PackageDir 'README.md') -Force

foreach ($name in @('install-service.ps1', 'uninstall-service.ps1', 'configure-service-env.ps1', 'provision-service.ps1', 'release-gate.ps1')) {
    Copy-Item -LiteralPath (Join-Path $Root ('scripts\' + $name)) `
        -Destination (Join-Path $PackageDir ('scripts\' + $name)) -Force
}
# release-gate.ps1 dot-sources this library.
Copy-Item -LiteralPath (Join-Path $Root 'scripts\lib\release-gate-core.ps1') `
    -Destination (Join-Path $PackageDir 'scripts\lib\release-gate-core.ps1') -Force

if ($MsiFile) {
    Copy-Item -LiteralPath $MsiFile.FullName -Destination (Join-Path $PackageDir $MsiFile.Name) -Force
}

$SumPath = Join-Path $PackageDir 'SHA256SUMS.txt'
$SumLines = Get-ChildItem -LiteralPath $PackageDir -Recurse -File |
    Where-Object { $_.FullName -ne $SumPath } |
    Sort-Object FullName |
    ForEach-Object {
        $relative = $_.FullName.Substring($PackageDir.Length + 1).Replace('\', '/')
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        ('{0}  {1}' -f $hash, $relative)
    }
[System.IO.File]::WriteAllLines($SumPath, $SumLines, $Utf8NoBom)

Write-Host ''
Write-Host ('=== Distribution package ready: ' + $PackageDir + ' ===') -ForegroundColor Green
Write-Host ('Files (excluding SHA256SUMS.txt): ' + $SumLines.Count)
if ($MsiFile) {
    Write-Host ('MSI: ' + $MsiFile.Name)
}
else {
    Write-Host 'MSI: not included (-SkipMsi)' -ForegroundColor Yellow
}
Write-Host 'SHA256SUMS.txt written.'
Write-Host ''
$DefaultDataDir = Join-Path $env:ProgramData 'AEGIRN Security\data'
Write-Host 'Manual deployment commands (Administrator required; NOT run by this script):' -ForegroundColor Cyan
Write-Host ('  powershell -ExecutionPolicy Bypass -File "' + $PackageDir + '\scripts\configure-service-env.ps1" -Token "<admin-token>" -ConfigPath "' + $PackageDir + '\backend\config.json" -DataDir "' + $DefaultDataDir + '"')
Write-Host ('  powershell -ExecutionPolicy Bypass -File "' + $PackageDir + '\scripts\install-service.ps1" -BinaryPath "' + $PackageDir + '\aegirn-service.exe" -ConfigPath "' + $PackageDir + '\backend\config.json" -DataDir "' + $DefaultDataDir + '"')
