#Requires -Version 5.1
<#
.SYNOPSIS
    AEGIRN 统一路径策略下的 Rust 开发检查入口。

.DESCRIPTION
    在任何 cargo 调用之前：
    1) 解析并校验统一路径（构建缓存 / 临时目录 / 运行数据），打印可观测输出；
    2) 检测到关键路径落在 C 盘时明确报警（不静默继续）；
    3) 检查 backend/target 实际占用与 D 盘剩余空间；预计超限时停止，绝不自动清理。

    约束（与项目硬性规则一致）：不执行 cargo clean，不删除任何构建产物或缓存。
#>
[CmdletBinding()]
param(
    [string]$Package = 'aegirn-app',
    [switch]$AllowCFallback
)

$ErrorActionPreference = 'Stop'

# --- 统一路径策略常量 --------------------------------------------------------
$DataRoot = 'D:\AEGIRN-data'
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

# --- 1) 目录就绪 ------------------------------------------------------------
foreach ($dir in @($CargoHome, $RustupHome, $TempDir, $RuntimeDir)) {
    if (!(Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Write-Output "created $dir"
    }
}

# --- 2) 进程级环境变量（子进程 cargo/rustc/测试全部继承）--------------------
$env:CARGO_HOME = $CargoHome
$env:RUSTUP_HOME = $RustupHome
$env:TMP = $TempDir
$env:TEMP = $TempDir
if (!(Test-Path -LiteralPath (Join-Path $RustupHome 'toolchains'))) {
    throw "RUSTUP_HOME=$RustupHome has no toolchains; set it back or copy the toolchain first."
}

# --- 3) 可观测输出 ----------------------------------------------------------
Write-Output "repo root      : $RepoRoot"
Write-Output "cargo home     : $env:CARGO_HOME"
Write-Output "rustup home    : $env:RUSTUP_HOME"
Write-Output "temp (TMP/TEMP): $env:TEMP"
Write-Output "data root      : $env:AEGIRN_DATA_DIR"
Write-Output "target dir     : $TargetDir"

# --- 4) C 盘写入报警 --------------------------------------------------------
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

# --- 5) 磁盘与 target 预算 ---------------------------------------------------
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
# 安全余量：至少留 15GB，避免一次构建把目标盘写满（脚本不清理任何产物）。
if ($freeBytes -lt 15GB) {
    throw ('free space on the target volume is below the 15GB safety margin ({0})' -f (Format-Gb $freeBytes))
}

# --- 6) 执行 ----------------------------------------------------------------
Push-Location $BackendRoot
try {
    & cargo check --locked --package $Package
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}
finally {
    Pop-Location
    Write-Output ('target usage   : {0} after check' -f (Format-Gb (Get-DirBytes $TargetDir)))
}
