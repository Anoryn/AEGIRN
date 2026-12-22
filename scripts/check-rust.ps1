#Requires -Version 5.1
<#
.SYNOPSIS
    Rust development check entry under the AEGIRN unified path policy.

.DESCRIPTION
    Before any cargo call:
    1) Resolve and validate the unified paths (build cache / temp dir / runtime
       data) and print observable output;
    2) Warn explicitly when a project-controlled path lands on the C: drive
       (never continue silently);
    3) Check actual backend/target usage and free space on the target drive;
       stop when the projected budget is exceeded -- never clean up automatically.

    Constraint (mirrors the project hard rules): no cargo clean, no deletion of
    any build artifacts or caches.
#>
[CmdletBinding()]
param(
    [string]$Package = 'aegirn-app',
    [switch]$AllowCFallback
)

$ErrorActionPreference = 'Stop'

# --- Unified path policy constants -------------------------------------------
$DataRoot = 'E:\Anoryn\AEGIRN\data'
$CargoHome = Join-Path $DataRoot 'cargo-home'
$RustupHome = Join-Path $DataRoot 'rustup-home'
$TempDir = Join-Path $DataRoot 'temp'
$RuntimeDir = Join-Path $DataRoot 'runtime'
$TargetLimitBytes = 10GB

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$BackendRoot = Join-Path $RepoRoot 'backend'
$TargetDir = Join-Path $BackendRoot 'target'

function Get-DirBytes {
    param([string]$Path)
    if (!(Test-Path -LiteralPath $Path)) { return [int64]0 }
    $sum = Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue |
        Measure-Object -Property Length -Sum
    return [int64]($sum.Sum)
}

function Format-Gb {
    param([int64]$Bytes)
    return ('{0:N2} GB' -f ($Bytes / 1GB))
}

function Test-OnSystemDrive {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $systemRoot = [IO.Path]::GetPathRoot($env:SystemDrive).TrimEnd('\')
    $pathRoot = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($Path)).TrimEnd('\')
    return $pathRoot -ieq $systemRoot
}

# --- 1) Directory readiness --------------------------------------------------
foreach ($dir in @($CargoHome, $RustupHome, $TempDir, $RuntimeDir)) {
    if (!(Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Write-Output "created $dir"
    }
}

# --- 2) Process-level environment variables (inherited by all cargo/rustc/test subprocesses) ---
$env:CARGO_HOME = $CargoHome
$env:RUSTUP_HOME = $RustupHome
$env:TMP = $TempDir
$env:TEMP = $TempDir
if (!(Test-Path -LiteralPath (Join-Path $RustupHome 'toolchains'))) {
    throw "RUSTUP_HOME=$RustupHome has no toolchains; set it back or copy the toolchain first."
}

# --- 3) Observable output ----------------------------------------------------
Write-Output "repo root      : $RepoRoot"
Write-Output "cargo home     : $env:CARGO_HOME"
Write-Output "rustup home    : $env:RUSTUP_HOME"
Write-Output "temp (TMP/TEMP): $env:TEMP"
Write-Output "data root      : $env:AEGIRN_DATA_DIR"
Write-Output "target dir     : $TargetDir"

# --- 4) C: drive write warning -----------------------------------------------
$cPaths = @()
foreach ($pair in @(
        @('CARGO_HOME', $env:CARGO_HOME),
        @('RUSTUP_HOME', $env:RUSTUP_HOME),
        @('TMP', $env:TMP),
        @('TEMP', $env:TEMP),
        @('AEGIRN_DATA_DIR', $env:AEGIRN_DATA_DIR),
        @('backend/target', $TargetDir)
    )) {
    if (Test-OnSystemDrive $pair[1]) { $cPaths += "$($pair[0])=$($pair[1])" }
}
if ($cPaths.Count -gt 0) {
    $message = 'AEGIRN path policy violation: project-controlled path resolves to the system drive -> ' +
    ($cPaths -join '; ')
    if ($AllowCFallback) {
        Write-Warning $message
    }
    else {
        throw $message
    }
}
Write-Output 'path policy    : ok (no project-controlled path on C:)'

# --- 5) Disk and target budget -----------------------------------------------
$targetBytes = Get-DirBytes $TargetDir
$volume = Get-Volume -DriveLetter ([IO.Path]::GetPathRoot($TargetDir).TrimEnd('\').TrimEnd(':'))
if (!$volume) { throw "cannot read volume for $TargetDir" }
$freeBytes = [int64]$volume.SizeRemaining
Write-Output ('target usage   : {0} / limit {1}' -f (Format-Gb $targetBytes), (Format-Gb $TargetLimitBytes))
Write-Output ('target volume  : free {0} / total {1}' -f (Format-Gb $freeBytes), (Format-Gb ([int64]$volume.Size)))

if ($targetBytes -ge $TargetLimitBytes) {
    throw ('backend/target already exceeds the 10GB hard limit ({0}); refusing to build. ' +
        'Clean it manually after finishing the current task.' -f (Format-Gb $targetBytes))
}
# Safety margin: keep at least 15GB free so one build cannot fill the target
# drive (this script never cleans up artifacts).
if ($freeBytes -lt 15GB) {
    throw ('free space on the target volume is below the 15GB safety margin ({0})' -f (Format-Gb $freeBytes))
}

# --- 6) Execute --------------------------------------------------------------
# Windows PowerShell 5.1 treats native-command stderr lines as ErrorRecords when
# $ErrorActionPreference is Stop, and in non-interactive mode that aborts the
# script before `$LASTEXITCODE` can be inspected. Keep Stop for our own cmdlets,
# but temporarily use Continue while invoking cargo and relay stderr as text.
$cargoExit = 0
$previousErrorAction = $ErrorActionPreference
Push-Location $BackendRoot
try {
    $ErrorActionPreference = 'Continue'
    & cargo check --locked --package $Package 2>&1 | ForEach-Object {
        if ($_ -is [System.Management.Automation.ErrorRecord]) {
            Write-Output $_.ToString()
        }
        else {
            Write-Output $_
        }
    }
    $cargoExit = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $previousErrorAction
    Pop-Location
    Write-Output ('target usage   : {0} after check' -f (Format-Gb (Get-DirBytes $TargetDir)))
}
if ($cargoExit -ne 0) {
    exit $cargoExit
}
