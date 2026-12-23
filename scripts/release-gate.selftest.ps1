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
--- G7 boundary extension (this round) ---
 12. forged backup-source hash -> New-ReleaseBackup throws, manifest NOT written
 13. config.json rollback-only key absent from default.json -> GATE-06 WARN
     (advisory, gate NOT blocked)
 14a. migration numbering regression (6,7 never 1..N) -> GATE-11 critical FAIL
 14b. migration numbering gap (1,2,4)                 -> GATE-11 critical FAIL
 14c. migration filename violates numbering pattern   -> GATE-11 critical FAIL
 15. broken repo full run -> rollback plan printed only; gate-root file
     inventory byte-identical before/after; no backup dir; service untouched
 16. rollback plan text is MANUAL prose, no dynamic execution construct
--- GATE-15 rollback prior-binary compatibility (this round) ---
 17a. pass: injected launcher starts prior binary against a copied upgraded
      DB; API probe responds; production DB untouched; child + disposable dir
      cleaned up
 17b. fail: prior binary rejects upgraded schema / API never up -> critical
      FAIL, gate blocked, no publish
 17c. missing prior binary -> critical FAIL with a clear discovery message
 17d. missing production database -> critical FAIL with a clear reason
#>
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib\release-gate-core.ps1')

# Spawn the gate script in the current shell edition: Windows PowerShell 5.1
# uses powershell.exe; on PowerShell 7 (Core) reuse the running pwsh binary so
# the child inherits a complete module set instead of a detached 5.1 host.
$script:GateRunner = if ($PSVersionTable.PSEdition -eq 'Core') {
    (Get-Process -Id $PID).Path
}
else {
    'powershell.exe'
}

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
    if ($Breaks -contains 'extrakey') {
        # adds a rollback-only key to config.json that default.json lacks
        $config = $config.Replace('"server": { "port": 8787 }',
            '"server": { "port": 8787 }, "rollback_only_key": { "legacy": true }')
    }
    Write-TextNoBom -Path (Join-Path $backend 'config.json') -Text $config
    Write-TextNoBom -Path (Join-Path $backend 'config\default.json') -Text $FakeDefault

    if ($Breaks -contains 'migback') {
        # regression variant: sequence is 6,7 (never 1..N, i.e. 7 followed by 6)
        foreach ($m in @('0007_renumbered.sql', '0006_backdated.sql')) {
            Set-Content -LiteralPath (Join-Path $backend ('migrations-sqlite\' + $m)) -Value 'CREATE TABLE x(a);' -Encoding Ascii
        }
    }
    elseif ($Breaks -contains 'migskip') {
        # gap variant: 1,2,4 (0003 missing)
        foreach ($m in @('0001_init.sql', '0002_alert_evidence_refs.sql', '0004_skips_0003.sql')) {
            Set-Content -LiteralPath (Join-Path $backend ('migrations-sqlite\' + $m)) -Value 'CREATE TABLE x(a);' -Encoding Ascii
        }
    }
    elseif ($Breaks -contains 'migname') {
        # filename/numbering inconsistency variant: 0002_mis-named.sql breaks the
        # ^\d{4}_[A-Za-z0-9_]+\.sql$ pattern
        foreach ($m in @('0001_init.sql', '0002_alert_evidence_refs.sql', '0002_mis-named.sql')) {
            Set-Content -LiteralPath (Join-Path $backend ('migrations-sqlite\' + $m)) -Value 'CREATE TABLE x(a);' -Encoding Ascii
        }
    }
    else {
        foreach ($m in @('0001_init.sql', '0002_alert_evidence_refs.sql', '0003_alert_evidence_store.sql')) {
            Set-Content -LiteralPath (Join-Path $backend ('migrations-sqlite\' + $m)) -Value 'CREATE TABLE x(a);' -Encoding Ascii
        }
    }
    if ($Breaks -contains 'migdup') {
        Set-Content -LiteralPath (Join-Path $backend 'migrations-sqlite\0002_duplicate.sql') -Value 'CREATE TABLE y(b);' -Encoding Ascii
    }
    if ($Breaks -notcontains 'nobin') {
        Set-Content -LiteralPath (Join-Path $backend 'target\release\aegirn-service.exe') -Value 'FAKE-BINARY' -Encoding Ascii
    }
    return $Root
}

# Relative-path -> sha256 inventory of every file under $Dir (side-effect probe
# for the rollback-instruction non-execution case).
function Get-TreeSnapshot {
    param([string]$Dir)
    $snap = @{}
    Get-ChildItem -LiteralPath $Dir -Recurse -File -Force | ForEach-Object {
        $snap[$_.FullName.Substring($Dir.Length)] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }
    return $snap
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
    $p7 = Start-Process -FilePath $script:GateRunner -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:GateScript,
        '-GateRoot', $repo1, '-DryRun', '-SkipRollbackCheck') -Wait -PassThru -WindowStyle Hidden
    Assert-True ($p7.ExitCode -eq 0) 'case7 DryRun clean: exit 0' ("exit=" + $p7.ExitCode)
    Assert-True (-not (Test-Path $dryBackupProbe)) 'case7 DryRun clean: no backup written'

    # Case 8: full run on clean repo -> exit 0, backup created, hash verified.
    $backup8 = Join-Path $tempRoot 'backup8'
    $p8 = Start-Process -FilePath $script:GateRunner -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:GateScript,
        '-GateRoot', $repo1, '-BackupDir', $backup8, '-SkipRollbackCheck') -Wait -PassThru -WindowStyle Hidden
    Assert-True ($p8.ExitCode -eq 0) 'case8 full run clean: exit 0' ("exit=" + $p8.ExitCode)
    Assert-True (Test-Path (Join-Path $backup8 'aegirn-service.exe')) 'case8 backup binary exists'
    $srcHash = (Get-FileHash -LiteralPath (Join-Path $repo1 'backend\target\release\aegirn-service.exe') -Algorithm SHA256).Hash
    $bakHash = (Get-FileHash -LiteralPath (Join-Path $backup8 'aegirn-service.exe') -Algorithm SHA256).Hash
    Assert-True ($srcHash -eq $bakHash) 'case8 backup binary hash matches source'

    # Case 9: full run on broken repo -> exit 1 and NO backup (phase B unreachable).
    $backup9 = Join-Path $tempRoot 'backup9'
    $p9 = Start-Process -FilePath $script:GateRunner -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:GateScript,
        '-GateRoot', $repo2, '-BackupDir', $backup9, '-SkipRollbackCheck') -Wait -PassThru -WindowStyle Hidden
    Assert-True ($p9.ExitCode -eq 1) 'case9 broken config: exit 1 (blocked)' ("exit=" + $p9.ExitCode)
    Assert-True (-not (Test-Path $backup9)) 'case9 broken config: publish phase unreachable (no backup dir)'

    # Case 10: manifest contents.
    $manifest = Get-Content -LiteralPath (Join-Path $backup8 'manifest.json') -Raw | ConvertFrom-Json
    Assert-True ($manifest.binary_sha256 -eq $srcHash) 'case10 manifest records binary sha256'
    Assert-True ($manifest.schema_version -eq 3) 'case10 manifest records schema version'
    Assert-True ($manifest.migrations.Count -eq 3) 'case10 manifest records migration manifest'
    Assert-True ($manifest.rollback_plan -like '*Stop-Service AegirnService*') 'case10 manifest contains rollback plan'

    # Case 11: DryRun on broken repo also blocked (check-only still fails closed).
    $p11 = Start-Process -FilePath $script:GateRunner -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:GateScript,
        '-GateRoot', $repo2, '-DryRun', '-SkipRollbackCheck') -Wait -PassThru -WindowStyle Hidden
    Assert-True ($p11.ExitCode -eq 1) 'case11 DryRun broken: exit 1' ("exit=" + $p11.ExitCode)

    # --- G7 boundary extension --------------------------------------------------

    # Case 12: backup-source binary hash differs from the recorded hash ->
    # verification path throws and the manifest is NOT written (blocked).
    $repo12 = New-FakeGateRepo -Root (Join-Path $tempRoot 'r12')
    $res12 = Invoke-GateChecks -GateRoot $repo12 -SkipServiceProbe
    $fakeRes = $res12 | Select-Object *
    $fakeRes.BinaryHash = ('ABCD' * 16)   # forged sha256 != real hash of source
    $backup12 = Join-Path $tempRoot 'backup12'
    $threw12 = $false; $msg12 = ''
    try {
        New-ReleaseBackup -GateRoot $repo12 -BackupDir $backup12 -GateResult $fakeRes -ScriptName 'selftest' | Out-Null
    }
    catch {
        $threw12 = $true
        $msg12 = $_.Exception.Message
    }
    Assert-True $threw12 'case12 hash mismatch: backup verification throws (blocked)' ('threw=' + $threw12)
    Assert-True ($msg12 -like '*hash mismatch*') 'case12 hash mismatch: error names hash mismatch' ($msg12)
    Assert-True (-not (Test-Path (Join-Path $backup12 'manifest.json'))) 'case12 hash mismatch: manifest NOT written (blocked)'

    # Case 13: config.json gains a rollback-only key absent from default.json ->
    # GATE-06 is WARN (advisory, rule unchanged) and does NOT block the gate.
    $repo13 = New-FakeGateRepo -Root (Join-Path $tempRoot 'r13') -Breaks @('extrakey')
    $res13 = Invoke-GateChecks -GateRoot $repo13 -SkipServiceProbe
    $g6 = $res13.Checks | Where-Object { $_.Id -eq 'GATE-06' }
    Assert-True ($g6.Status -eq 'WARN') 'case13 rollback key anomaly: GATE-06 WARN' ("status=" + $g6.Status)
    Assert-True (-not $g6.Critical) 'case13 rollback key anomaly: GATE-06 advisory (non-critical)'
    Assert-True ($g6.Detail -like '*rollback_only_key*') 'case13 rollback key anomaly: WARN names offending key' ($g6.Detail)
    Assert-True (-not (Test-GateBlocked -Result $res13)) 'case13 rollback key anomaly: gate NOT blocked'

    # Case 14a: migration numbering regression (sequence 6,7 - never 1..N).
    $repo14a = New-FakeGateRepo -Root (Join-Path $tempRoot 'r14a') -Breaks @('migback')
    $res14a = Invoke-GateChecks -GateRoot $repo14a -SkipServiceProbe
    $g11a = $res14a.Checks | Where-Object { $_.Id -eq 'GATE-11' }
    Assert-True ($g11a.Status -eq 'FAIL' -and $g11a.Critical) 'case14a migration regression 6,7: GATE-11 critical FAIL' ("status=" + $g11a.Status)

    # Case 14b: migration numbering gap (1,2,4).
    $repo14b = New-FakeGateRepo -Root (Join-Path $tempRoot 'r14b') -Breaks @('migskip')
    $res14b = Invoke-GateChecks -GateRoot $repo14b -SkipServiceProbe
    $g11b = $res14b.Checks | Where-Object { $_.Id -eq 'GATE-11' }
    Assert-True ($g11b.Status -eq 'FAIL' -and $g11b.Critical) 'case14b migration gap 1,2,4: GATE-11 critical FAIL' ("status=" + $g11b.Status)

    # Case 14c: migration filename inconsistent with the numbering pattern.
    $repo14c = New-FakeGateRepo -Root (Join-Path $tempRoot 'r14c') -Breaks @('migname')
    $res14c = Invoke-GateChecks -GateRoot $repo14c -SkipServiceProbe
    $g11c = $res14c.Checks | Where-Object { $_.Id -eq 'GATE-11' }
    Assert-True ($g11c.Status -eq 'FAIL' -and $g11c.Critical) 'case14c migration bad name: GATE-11 critical FAIL' ("status=" + $g11c.Status)
    Assert-True ($g11c.Detail -like '*bad name*') 'case14c migration bad name: detail reports bad name' ($g11c.Detail)

    # Case 15: failure path only PRINTS rollback instructions - zero side
    # effects (file inventory identical, no backup dir, service untouched).
    $repo15 = New-FakeGateRepo -Root (Join-Path $tempRoot 'r15') -Breaks @('config')
    $svcBefore15 = Get-Service -Name 'AegirnService' -ErrorAction SilentlyContinue
    $snap15a = Get-TreeSnapshot -Dir $repo15
    $backup15 = Join-Path $tempRoot 'backup15'
    $p15 = Start-Process -FilePath $script:GateRunner -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:GateScript,
        '-GateRoot', $repo15, '-BackupDir', $backup15, '-SkipRollbackCheck') -Wait -PassThru -WindowStyle Hidden
    Assert-True ($p15.ExitCode -eq 1) 'case15 broken repo: exit 1, rollback instructions printed only' ("exit=" + $p15.ExitCode)
    $snap15b = Get-TreeSnapshot -Dir $repo15
    $same15 = ($snap15a.Count -eq $snap15b.Count)
    if ($same15) {
        foreach ($k in $snap15a.Keys) {
            if (-not $snap15b.ContainsKey($k) -or $snap15b[$k] -ne $snap15a[$k]) { $same15 = $false }
        }
    }
    Assert-True $same15 'case15 failure path: gate root file inventory unchanged' ("before=" + $snap15a.Count + " after=" + $snap15b.Count)
    Assert-True (-not (Test-Path $backup15)) 'case15 failure path: no backup dir (nothing moved/copied)'
    $svcAfter15 = Get-Service -Name 'AegirnService' -ErrorAction SilentlyContinue
    $svcOk15 = (($null -eq $svcBefore15) -and ($null -eq $svcAfter15)) -or
        (($null -ne $svcBefore15) -and ($null -ne $svcAfter15) -and ($svcBefore15.Status -eq $svcAfter15.Status))
    Assert-True $svcOk15 'case15 failure path: AegirnService never touched'

    # Case 16: rollback plan in the manifest is MANUAL prose only - no dynamic
    # execution construct anywhere in the text.
    $plan16 = $manifest.rollback_plan
    Assert-True ($plan16 -like '*MANUAL*') 'case16 rollback plan: marked MANUAL'
    Assert-True ($plan16 -like '*never executes*') 'case16 rollback plan: states script never executes it'
    Assert-True ($plan16 -notmatch 'Invoke-Expression|Invoke-Command|Start-Process|&\s') 'case16 rollback plan: no execution construct'

    # --- GATE-15 rollback prior-binary compatibility -------------------------

    # Write a stand-in "upgraded" production SQLite DB under the synthetic repo's
    # runtime data root (mirrors backend\config.json database.sqlite_path).
    function New-FakeProdDb {
        param([string]$Root)
        $dbDir = Join-Path $Root 'data\runtime\var'
        New-Item -ItemType Directory -Force -Path $dbDir | Out-Null
        $db = Join-Path $dbDir 'aegirn.db'
        Set-Content -LiteralPath $db -Value 'UPGRADED-SCHEMA-DB' -Encoding Ascii
        return $db
    }

    # Case 17a: pass path. Injected launcher records the isolated config it was
    # given; probe returns 200; production DB must stay byte-identical and the
    # child + disposable dir must be cleaned up.
    $repo17a = New-FakeGateRepo -Root (Join-Path $tempRoot 'r17a')
    $prodDb17a = New-FakeProdDb $repo17a
    $priorBin17a = Join-Path $repo17a 'backend\target\release\aegirn-service.exe'
    $hashBefore17a = (Get-FileHash -LiteralPath $prodDb17a -Algorithm SHA256).Hash

    $rec17a = @{ Calls = @(); Stopped = $false }
    $launcher17a = {
        param($BinaryPath, $ConfigPath, $DataDir, $Port, $Token, $LogDir)
        $cfgText = Get-Content -LiteralPath $ConfigPath -Raw
        $rec17a.Calls += [pscustomobject]@{
            BinaryPath = $BinaryPath; ConfigPath = $ConfigPath; ConfigText = $cfgText
            DataDir = $DataDir; Port = $Port; Token = $Token; LogDir = $LogDir
        }
        return [pscustomobject]@{ Id = 4321; Process = $null; HasExited = $false; ExitCode = $null }
    }
    $probe17a = {
        param($BaseUrl, $Token)
        return [pscustomobject]@{ Ok = $true; StatusCode = 200; Body = '{"version":"9.9.9","schema_version":3}' }
    }
    $stopper17a = { param($Child) $rec17a.Stopped = $true }

    $roll17a = Invoke-RollbackCompatibilityCheck -GateRoot $repo17a -PreviousBinaryPath $priorBin17a `
        -ProcessLauncher $launcher17a -ApiProbe $probe17a -ProcessStopper $stopper17a

    Assert-True ($roll17a.Check.Status -eq 'PASS' -and $roll17a.Check.Critical) 'case17a pass: GATE-15 PASS critical' ("status=" + $roll17a.Check.Status)
    Assert-True ($roll17a.StartedOk) 'case17a pass: API startup recorded OK'
    Assert-True ($rec17a.Calls.Count -eq 1) 'case17a pass: prior binary launched exactly once' ("calls=" + $rec17a.Calls.Count)
    $call17a = $rec17a.Calls[0]
    $cfg17a = $call17a.ConfigText | ConvertFrom-Json
    Assert-True ($cfg17a.database.sqlite_path -ne $prodDb17a) 'case17a pass: isolated config points at copied DB, not prod DB'
    Assert-True ([string]$cfg17a.database.sqlite_path -like ($roll17a.DisposableDir + '*')) 'case17a pass: copied DB lives under disposable dir'
    $hashAfter17a = (Get-FileHash -LiteralPath $prodDb17a -Algorithm SHA256).Hash
    Assert-True ($hashBefore17a -eq $hashAfter17a) 'case17a pass: production DB untouched by the check'
    Assert-True ($rec17a.Stopped) 'case17a pass: child process stopped'
    Assert-True ($roll17a.CleanedUp -and -not (Test-Path -LiteralPath $roll17a.DisposableDir)) 'case17a pass: disposable dir cleaned up'

    # Case 17b: fail path. Probe never succeeds -> critical FAIL, gate blocks
    # publish; cleanup still happens and the prod DB is untouched.
    $repo17b = New-FakeGateRepo -Root (Join-Path $tempRoot 'r17b')
    $prodDb17b = New-FakeProdDb $repo17b
    $priorBin17b = Join-Path $repo17b 'backend\target\release\aegirn-service.exe'
    $hashBefore17b = (Get-FileHash -LiteralPath $prodDb17b -Algorithm SHA256).Hash

    $rec17b = @{ Calls = @(); Stopped = $false }
    $launcher17b = {
        param($BinaryPath, $ConfigPath, $DataDir, $Port, $Token, $LogDir)
        $rec17b.Calls += [pscustomobject]@{ ConfigPath = $ConfigPath; Port = $Port }
        return [pscustomobject]@{ Id = 4322; Process = $null; HasExited = $false; ExitCode = $null }
    }
    $probe17b = {
        param($BaseUrl, $Token)
        return [pscustomobject]@{ Ok = $false; StatusCode = 503; Body = 'service unavailable' }
    }
    $stopper17b = { param($Child) $rec17b.Stopped = $true }

    $roll17b = Invoke-RollbackCompatibilityCheck -GateRoot $repo17b -PreviousBinaryPath $priorBin17b `
        -ProcessLauncher $launcher17b -ApiProbe $probe17b -ProcessStopper $stopper17b -StartupTimeoutSec 1

    Assert-True ($roll17b.Check.Status -eq 'FAIL' -and $roll17b.Check.Critical) 'case17b fail: GATE-15 critical FAIL' ("status=" + $roll17b.Check.Status)
    $fakeBlock17b = [pscustomobject]@{ CriticalFailCount = 1 }
    Assert-True (Test-GateBlocked -Result $fakeBlock17b) 'case17b fail: gate blocks publish (no phase B)'
    Assert-True ($rec17b.Stopped) 'case17b fail: child process stopped despite failure'
    Assert-True ($roll17b.CleanedUp -and -not (Test-Path -LiteralPath $roll17b.DisposableDir)) 'case17b fail: disposable dir cleaned up'
    $hashAfter17b = (Get-FileHash -LiteralPath $prodDb17b -Algorithm SHA256).Hash
    Assert-True ($hashBefore17b -eq $hashAfter17b) 'case17b fail: production DB untouched by the check'
    Assert-True ($roll17b.Check.Detail -like '*never came up*') 'case17b fail: detail reports API did not come up'

    # Case 17c: prior binary cannot be located -> critical FAIL with a clear
    # discovery message (gate fails closed, no silent skip).
    $repo17c = New-FakeGateRepo -Root (Join-Path $tempRoot 'r17c')
    $null = New-FakeProdDb $repo17c
    $missingBin17c = Join-Path $repo17c 'no-such\prior-service.exe'
    $roll17c = Invoke-RollbackCompatibilityCheck -GateRoot $repo17c -PreviousBinaryPath $missingBin17c
    Assert-True ($roll17c.Check.Status -eq 'FAIL' -and $roll17c.Check.Critical) 'case17c missing prior binary: critical FAIL' ("status=" + $roll17c.Check.Status)
    Assert-True ($roll17c.Check.Detail -like '*prior binary missing*') 'case17c missing prior binary: detail names missing binary' ($roll17c.Check.Detail)

    # Case 17d: production database cannot be located -> critical FAIL.
    $repo17d = New-FakeGateRepo -Root (Join-Path $tempRoot 'r17d')
    $priorBin17d = Join-Path $repo17d 'backend\target\release\aegirn-service.exe'
    $missingDb17d = Join-Path $repo17d 'data\runtime\var\aegirn.db'
    $roll17d = Invoke-RollbackCompatibilityCheck -GateRoot $repo17d -PreviousBinaryPath $priorBin17d `
        -ProductionDbPath $missingDb17d
    Assert-True ($roll17d.Check.Status -eq 'FAIL' -and $roll17d.Check.Critical) 'case17d missing database: critical FAIL' ("status=" + $roll17d.Check.Status)
    Assert-True ($roll17d.Check.Detail -like '*database not found*') 'case17d missing database: detail reports missing DB' ($roll17d.Check.Detail)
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
