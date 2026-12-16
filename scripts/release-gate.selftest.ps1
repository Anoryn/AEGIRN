#Requires -Version 5.1
<#
Regression test for the R1/R7/R6 release gate (scripts/release-gate.ps1 +
scripts/lib/release-gate-core.ps1).

Runs against a SYNTHETIC repository built in %TEMP% (fake binary, fake configs,
fake migrations) and in-process against the core lib. No real service, no real
backend files, nothing deployed. Temp tree is always cleaned up.

Coverage matrix:
  1. happy synthetic repo      -> zero critical FAILs, schema version detected
  2. invalid config.json       -> critical FAIL, gate blocked
  3. dependency order violated -> critical FAIL (R1 off while R7 on)
  4. duplicate migration id    -> critical FAIL (append-only violated)
  5. missing release binary    -> critical FAIL
  6. Test-GateBlocked decision -> true when critical FAIL, false when clean
  7. script -DryRun (clean)    -> exit 0, NO backup dir created
  8. script full run (clean)   -> exit 0, backup created, exe copy hash matches
  9. script full run (broken)  -> exit 1, publish phase unreachable (no backup)
 10. backup manifest           -> manifest.json parses, records sha256 + schema
#>
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib\release-gate-core.ps1')

$script:failures = 0
function Assert-True { param([bool]$Cond, [string]$Name, [string]$Why = '')
    if ($Cond) { Write-Host "[PASS] $Name" }
    else { $script:failures++; Write-Host "[FAIL] $Name $(if ($Why) { '-> ' + $Why })" }
}

# --- synthetic repo builder ---------------------------------------------------
$FakeConfig = @'
{
  "server": { "port": 8787 },
  "database": { "sqlite_path": "var/aegirn.db", "migrate_on_start": true },
  "file_collector": { "enabled": true, "required": false, "excluded_paths": ["c:\\windows\\temp\\"] },
  "isolation": {
    "detection": { "enabled": true, "max_alerts_per_batch": 64 },
    "behavior": { "enabled": true, "max_alerts_per_batch": 32 }
  }
}
'@
$FakeDefault = @'
{
  "server": { "port": 8787, "bind": "127.0.0.1" },
  "database": { "sqlite_path": "var/aegirn.db", "migrate_on_start": true },
  "file_collector": { "enabled": true, "required": false, "excluded_paths": ["c:\\windows\\temp\\"] },
  "isolation": {
    "detection": { "enabled": true, "max_alerts_per_batch": 64 },
    "behavior": { "enabled": true, "max_alerts_per_batch": 32 }
  }
}
'@

function New-FakeGateRepo {
    param([string]$Root, [string[]]$Breaks = @())
    $backend = Join-Path $Root 'backend'
    New-Item -ItemType Directory -Force -Path `
        (Join-Path $backend 'config'), (Join-Path $backend 'migrations-sqlite'), `
        (Join-Path $backend 'target\release') | Out-Null

    $config = $FakeConfig
    if ($Breaks -contains 'config') { $config = '{ "file_collector": ' } # invalid JSON
    if ($Breaks -contains 'depop') {
        $config = $config.Replace('"file_collector": { "enabled": true', '"file_collector": { "enabled": false')
    }
    Write-TextNoBom -Path (Join-Path $backend 'config.json') -Text $config
    Write-TextNoBom -Path (Join-Path $backend 'config\default.json') -Text $FakeDefault

    foreach ($m in @('0001_init.sql', '0002_alert_evidence_refs.sql', '0003_alert_evidence_store.sql')) {
        Set-Content -LiteralPath (Join-Path $backend ('migrations-sqlite\' + $m)) -Value 'CREATE TABLE x(a);' -Encoding Ascii
    }
    if ($Breaks -contains 'migdup') {
        Set-Content -LiteralPath (Join-Path $backend 'migrations-sqlite\0002_duplicate.sql') -Value 'CREATE TABLE y(b);' -Encoding Ascii
    }
    if ($Breaks -notcontains 'nobin') {
        Set-Content -LiteralPath (Join-Path $backend 'target\release\aegirn-service.exe') -Value 'FAKE-BINARY' -Encoding Ascii
    }
    return $Root
}

# --- fresh temp tree ----------------------------------------------------------
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('release-gate-selftest-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null
$script:GateScript = Join-Path $PSScriptRoot 'release-gate.ps1'

try {
    # Case 1: clean repo -> no critical FAILs.
    $repo1 = New-FakeGateRepo -Root (Join-Path $tempRoot 'r1')
    $res1 = Invoke-GateChecks -GateRoot $repo1 -SkipServiceProbe
    Assert-True ($res1.CriticalFailCount -eq 0) 'case1 clean repo: zero critical FAILs' (@($res1.Checks | Where-Object { $_.Status -eq 'FAIL' } | ForEach-Object { "$($_.Id):$($_.Detail)" }) -join '; ')
    Assert-True ($res1.SchemaVersion -eq 3) 'case1 clean repo: schema version = 3' ("actual=" + $res1.SchemaVersion)
    $rIds = @($res1.Checks | Where-Object { $_.Id -in 'GATE-07', 'GATE-08', 'GATE-09' -and $_.Status -eq 'PASS' })
    Assert-True ($rIds.Count -eq 3) 'case1 R1/R7/R6 switch checks all PASS' ("count=" + $rIds.Count)

    # Case 2: invalid config.json -> critical FAIL + blocked.
    $repo2 = New-FakeGateRepo -Root (Join-Path $tempRoot 'r2') -Breaks @('config')
    $res2 = Invoke-GateChecks -GateRoot $repo2 -SkipServiceProbe
    Assert-True ($res2.CriticalFailCount -gt 0) 'case2 invalid config: critical FAIL raised'
    Assert-True (Test-GateBlocked -Result $res2) 'case2 invalid config: gate blocked'

    # Case 3: dependency order violation (R1 off while R7 on).
    $repo3 = New-FakeGateRepo -Root (Join-Path $tempRoot 'r3') -Breaks @('depop')
    $res3 = Invoke-GateChecks -GateRoot $repo3 -SkipServiceProbe
    $dep = $res3.Checks | Where-Object { $_.Id -eq 'GATE-10' }
    Assert-True ($dep.Status -eq 'FAIL' -and $dep.Critical) 'case3 dep-order: GATE-10 critical FAIL' ("status=" + $dep.Status)

    # Case 4: duplicate migration id breaks append-only invariant.
    $repo4 = New-FakeGateRepo -Root (Join-Path $tempRoot 'r4') -Breaks @('migdup')
    $res4 = Invoke-GateChecks -GateRoot $repo4 -SkipServiceProbe
    $mig = $res4.Checks | Where-Object { $_.Id -eq 'GATE-11' }
    Assert-True ($mig.Status -eq 'FAIL') 'case4 migration dupe: GATE-11 FAIL' ("status=" + $mig.Status)

    # Case 5: missing release binary.
    $repo5 = New-FakeGateRepo -Root (Join-Path $tempRoot 'r5') -Breaks @('nobin')
    $res5 = Invoke-GateChecks -GateRoot $repo5 -SkipServiceProbe
    $bin = $res5.Checks | Where-Object { $_.Id -eq 'GATE-01' }
    Assert-True ($bin.Status -eq 'FAIL' -and $bin.Critical) 'case5 missing binary: GATE-01 critical FAIL' ("status=" + $bin.Status)

    # Case 6: decision helper on the clean result.
    Assert-True (-not (Test-GateBlocked -Result $res1)) 'case6 clean repo: gate NOT blocked'

    # Case 7: -DryRun on clean repo -> exit 0, no writes.
    $dryBackupProbe = Join-Path $repo1 'var\release-gate'
    $p7 = Start-Process -FilePath 'powershell.exe' -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:GateScript,
        '-GateRoot', $repo1, '-DryRun') -Wait -PassThru -WindowStyle Hidden
    Assert-True ($p7.ExitCode -eq 0) 'case7 DryRun clean: exit 0' ("exit=" + $p7.ExitCode)
    Assert-True (-not (Test-Path $dryBackupProbe)) 'case7 DryRun clean: no backup written'

    # Case 8: full run on clean repo -> exit 0, backup created, hash verified.
    $backup8 = Join-Path $tempRoot 'backup8'
    $p8 = Start-Process -FilePath 'powershell.exe' -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:GateScript,
        '-GateRoot', $repo1, '-BackupDir', $backup8) -Wait -PassThru -WindowStyle Hidden
    Assert-True ($p8.ExitCode -eq 0) 'case8 full run clean: exit 0' ("exit=" + $p8.ExitCode)
    Assert-True (Test-Path (Join-Path $backup8 'aegirn-service.exe')) 'case8 backup binary exists'
    $srcHash = (Get-FileHash -LiteralPath (Join-Path $repo1 'backend\target\release\aegirn-service.exe') -Algorithm SHA256).Hash
    $bakHash = (Get-FileHash -LiteralPath (Join-Path $backup8 'aegirn-service.exe') -Algorithm SHA256).Hash
    Assert-True ($srcHash -eq $bakHash) 'case8 backup binary hash matches source'

    # Case 9: full run on broken repo -> exit 1 and NO backup (phase B unreachable).
    $backup9 = Join-Path $tempRoot 'backup9'
    $p9 = Start-Process -FilePath 'powershell.exe' -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:GateScript,
        '-GateRoot', $repo2, '-BackupDir', $backup9) -Wait -PassThru -WindowStyle Hidden
    Assert-True ($p9.ExitCode -eq 1) 'case9 broken config: exit 1 (blocked)' ("exit=" + $p9.ExitCode)
    Assert-True (-not (Test-Path $backup9)) 'case9 broken config: publish phase unreachable (no backup dir)'

    # Case 10: manifest contents.
    $manifest = Get-Content -LiteralPath (Join-Path $backup8 'manifest.json') -Raw | ConvertFrom-Json
    Assert-True ($manifest.binary_sha256 -eq $srcHash) 'case10 manifest records binary sha256'
    Assert-True ($manifest.schema_version -eq 3) 'case10 manifest records schema version'
    Assert-True ($manifest.migrations.Count -eq 3) 'case10 manifest records migration manifest'
    Assert-True ($manifest.rollback_plan -like '*Stop-Service AegirnService*') 'case10 manifest contains rollback plan'

    # Case 11: DryRun on broken repo also blocked (check-only still fails closed).
    $p11 = Start-Process -FilePath 'powershell.exe' -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:GateScript,
        '-GateRoot', $repo2, '-DryRun') -Wait -PassThru -WindowStyle Hidden
    Assert-True ($p11.ExitCode -eq 1) 'case11 DryRun broken: exit 1' ("exit=" + $p11.ExitCode)
}
finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failures -gt 0) {
    Write-Host ("RESULT: " + $script:failures + " case(s) failed")
    exit 1
}
Write-Host "RESULT: all cases passed"
exit 0
