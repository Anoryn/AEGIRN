#Requires -Version 5.1
<#
AEGIRN R1/R7/R6 joint release gate (G7).

Two-phase structure
-------------------
  Phase A (checks)  : read-only preconditions for R1 (file_collector),
                      R7 (isolation.detection) and R6 (isolation.behavior),
                      config consistency, migration append-only verification
                      and a read-only service state probe.
  Phase B (publish) : REACHABLE ONLY WHEN PHASE A HAS NO CRITICAL FAIL.
                      Backs up the current runnable version (binary + config +
                      migration manifest) into -BackupDir, writes manifest.json
                      with a rollback plan, and prints the manual deploy step.
                      This script NEVER stops/starts the service, never deploys
                      and never executes the rollback.

Blocking semantics: any critical FAIL -> phase B is unreachable, exit 1.
-DryRun / -WhatIf   : runs phase A only; no writes anywhere.

GATE-15 rollback prior-binary compatibility check
-------------------------------------------------
Before the gate may pass, the previously deployed binary is launched against
a disposable COPY of the upgraded SQLite database (isolated data root,
isolated loopback port, own config and fresh token). The API health/version
endpoint must respond; the child is always terminated and the disposable
tree removed. The production database is never opened for writing.

  -PreviousBinaryPath : explicit prior binary to roll back to. When omitted,
                        the newest pre-existing backup binary under
                        var\release-gate is used. Missing prior binary or
                        missing production database are critical FAILs
                        (gate fails closed).
  -SkipRollbackCheck  : OFFLINE/SELFTEST ONLY. Bypasses GATE-15. A release
                        prepared with this switch has NOT been proven
                        rollback-compatible; do not use it for production.

Exit codes: 0 gate passed (phase B completed, or DryRun checks passed)
            1 gate blocked (critical FAIL; publish not attempted)
            2 publish phase failed after backup/verification error
            3 usage error
#>
[CmdletBinding()]
param(
    # Check phase only: no backup, no publish-stage side effects.
    [Alias('WhatIf')]
    [switch]$DryRun,

    # Repository root; defaults to the parent of scripts\.
    [string]$GateRoot = '',

    # Backup directory for phase B. Defaults to var\release-gate\<timestamp>
    # under the repo root (var\ is gitignored).
    [string]$BackupDir = '',

    # Explicit prior (rollback) binary; omitted -> newest backup under var\release-gate.
    [string]$PreviousBinaryPath = '',

    # Explicit upgraded database to roll back against; omitted -> resolved from
    # config/data root/env bootstrap.
    [string]$ProductionDbPath = '',

    # Seconds to wait for the isolated prior-binary instance to serve the API.
    [int]$RollbackCheckTimeoutSec = 20,

    # Offline/selftest only: bypass the GATE-15 rollback compatibility check.
    [switch]$SkipRollbackCheck
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib\release-gate-core.ps1')

if (-not $GateRoot) {
    $GateRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
}
$GateRoot = (Resolve-Path -LiteralPath $GateRoot).Path

Write-Host "=== AEGIRN R1/R7/R6 release gate (G7) ===" -ForegroundColor Cyan
Write-Host ("mode      : " + $(if ($DryRun) { 'DryRun (check phase only)' } else { 'check + publish-prep' }))
Write-Host ("gate root : " + $GateRoot)

# ---------------- Phase A: checks (read-only) --------------------------------
$result = Invoke-GateChecks -GateRoot $GateRoot

# GATE-15: rollback prior-binary compatibility. Runs against a disposable copy
# of the upgraded DB; the production DB and service are never touched.
if ($SkipRollbackCheck) {
    Write-Host "[GATE-15] SKIPPED by -SkipRollbackCheck (offline/selftest only; release NOT proven rollback-compatible)" -ForegroundColor Yellow
}
else {
    $rollback = Invoke-RollbackCompatibilityCheck -GateRoot $GateRoot `
        -PreviousBinaryPath $PreviousBinaryPath -ProductionDbPath $ProductionDbPath `
        -StartupTimeoutSec $RollbackCheckTimeoutSec
    $result.Checks += $rollback.Check
    $result.CriticalFailCount = @($result.Checks | Where-Object { $_.Critical -and $_.Status -eq 'FAIL' }).Count
    $result.WarnCount = @($result.Checks | Where-Object { $_.Status -eq 'WARN' }).Count
}

foreach ($c in $result.Checks) {
    $color = switch ($c.Status) {
        'PASS' { 'Green' }
        'FAIL' { 'Red' }
        'WARN' { 'Yellow' }
        default { 'Gray' }
    }
    $crit = if ($c.Critical) { 'critical' } else { 'advisory' }
    Write-Host ("[{0}] {1,-7} {2} ({3}): {4}" -f $c.Status, $c.Id, $c.Target, $crit, $c.Detail) -ForegroundColor $color
}
Write-Host ("Summary: critical FAILs=" + $result.CriticalFailCount + " warns=" + $result.WarnCount +
    " schema_version=" + $result.SchemaVersion)

# ---------------- Blocking decision: phase B unreachable on FAIL -------------
if (Test-GateBlocked -Result $result) {
    Write-Host ""
    Write-Host "[GATE] BLOCKED: critical gate failure(s) detected. Publish phase is NOT reachable." -ForegroundColor Red
    Write-Host "[GATE] Nothing was published, nothing was backed up, current runnable version untouched." -ForegroundColor Red
    exit 1
}

if ($DryRun) {
    Write-Host ""
    Write-Host "[GATE] DryRun: checks passed; publish phase intentionally skipped (no writes)." -ForegroundColor Cyan
    exit 0
}

# ---------------- Phase B: backup + rollback plan (publish-prep) -------------
# Actual deployment stays manual via scripts\install-service.ps1.
if (-not $BackupDir) {
    $BackupDir = Join-Path $GateRoot ('var\release-gate\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
}

try {
    Write-Host ""
    Write-Host ("[PUBLISH-PREP] backing up current runnable version to: " + $BackupDir) -ForegroundColor Cyan
    $manifest = New-ReleaseBackup -GateRoot $GateRoot -BackupDir $BackupDir -GateResult $result `
        -ScriptName 'scripts/release-gate.ps1'
}
catch {
    Write-Host ("[PUBLISH-PREP][FAIL] backup/verification failed, publish NOT performed: " + $_.Exception.Message) -ForegroundColor Red
    Write-Host "[PUBLISH-PREP][FAIL] current runnable version untouched (backup happens before any publish step)." -ForegroundColor Red
    exit 2
}

Write-Host ("[OK] binary backed up and hash-verified (sha256=" + $manifest.binary_sha256 + ")") -ForegroundColor Green
Write-Host "[OK] config snapshots + migration manifest + manifest.json written" -ForegroundColor Green
Write-Host ("[OK] schema_version recorded: " + $manifest.schema_version) -ForegroundColor Green
Write-Host ""
Write-Host $manifest.rollback_plan -ForegroundColor Yellow
Write-Host ""
Write-Host "Next step (manual, on the deploy machine):" -ForegroundColor Cyan
Write-Host "  powershell -ExecutionPolicy Bypass -File scripts\install-service.ps1" -ForegroundColor Cyan
Write-Host "=== Release gate passed; publish-prep complete ===" -ForegroundColor Cyan
exit 0
