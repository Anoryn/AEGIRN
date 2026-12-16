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
    [string]$BackupDir = ''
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
