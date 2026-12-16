# Release gate core for the R1/R7/R6 joint release (G7).
#
# Design notes
# ------------
# Pure, testable functions: no `exit`, no service mutation, no deployment.
# Every function is parameterized by -GateRoot so the same code runs against
# the real repository AND against a synthetic fake repository in the selftest
# (mirrors scripts/isolated-instance.selftest.ps1 conventions).
#
# Terminology (module semantics):
#   R1 = file_collector  (collector side: file event filtering / path whitelist)
#   R7 = isolation.detection (detection side: detection rules)
#   R6 = isolation.behavior  (detection side: file behavior rules)
#
# All probes are strictly read-only: Get-Service / Get-NetTCPConnection /
# file reads / file hashes. The backup step (New-ReleaseBackup) only writes
# to the backup directory it is given.

# UTF-8 without BOM: serde_json rejects a BOM (same rationale as
# isolated-instance.ps1).
function Write-TextNoBom([string]$Path, [string]$Text) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $utf8NoBom)
}

function New-GateCheck {
    param(
        [string]$Id,
        [string]$Target,
        [bool]$Critical,
        [ValidateSet('PASS', 'FAIL', 'SKIP', 'WARN')][string]$Status,
        [string]$Detail
    )
    return [pscustomobject]@{
        Id       = $Id
        Target   = $Target
        Critical = $Critical
        Status   = $Status
        Detail   = $Detail
    }
}

function Get-FlatConfigKeys {
    param($Config, [string]$Prefix = '')
    $keys = @()
    if ($Config -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $Config.PSObject.Properties) {
            $path = if ($Prefix) { "$Prefix.$($p.Name)" } else { $p.Name }
            if ($p.Value -is [System.Management.Automation.PSCustomObject]) {
                $keys += Get-FlatConfigKeys -Config $p.Value -Prefix $path
            }
            else {
                $keys += $path
            }
        }
    }
    return $keys
}

function Read-GateJson {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return @{ Ok = $false; Config = $null; Error = "file missing: $Path" }
    }
    try {
        $cfg = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        return @{ Ok = $true; Config = $cfg; Error = '' }
    }
    catch {
        return @{ Ok = $false; Config = $null; Error = $_.Exception.Message }
    }
}

# Core check phase. Read-only. Returns a result object with all check rows.
function Invoke-GateChecks {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$GateRoot,
        # Selftest uses this so the result never depends on whether the local
        # dev machine happens to have AegirnService installed.
        [switch]$SkipServiceProbe
    )

    $BackendRoot = Join-Path $GateRoot 'backend'
    $ConfigPath = Join-Path $BackendRoot 'config.json'
    $DefaultPath = Join-Path $BackendRoot 'config\default.json'
    $MigDir = Join-Path $BackendRoot 'migrations-sqlite'
    $ReleaseBinary = Join-Path $BackendRoot 'target\release\aegirn-service.exe'
    $DebugBinary = Join-Path $BackendRoot 'target\debug\aegirn-service.exe'
    $checks = @()

    # --- GATE-01/02: build artifact present + hash recorded ------------------
    $binaryHash = $null
    if (Test-Path -LiteralPath $ReleaseBinary) {
        $binaryHash = (Get-FileHash -LiteralPath $ReleaseBinary -Algorithm SHA256).Hash
        $checks += New-GateCheck -Id 'GATE-01' -Target 'release binary' -Critical $true -Status 'PASS' `
            -Detail "found: $ReleaseBinary"
        $checks += New-GateCheck -Id 'GATE-02' -Target 'release binary hash' -Critical $true -Status 'PASS' `
            -Detail ("sha256=" + $binaryHash)
    }
    else {
        $why = "missing: $ReleaseBinary (run: cargo build -p aegirn-app --release)"
        if (Test-Path -LiteralPath $DebugBinary) { $why += ' (debug binary exists; release build is required for publishing)' }
        $checks += New-GateCheck -Id 'GATE-01' -Target 'release binary' -Critical $true -Status 'FAIL' -Detail $why
        $checks += New-GateCheck -Id 'GATE-02' -Target 'release binary hash' -Critical $true -Status 'SKIP' `
            -Detail 'skipped: no release binary'
    }

    # --- GATE-03: build freshness (advisory) ---------------------------------
    if ($binaryHash) {
        $binaryTime = (Get-Item -LiteralPath $ReleaseBinary).LastWriteTimeUtc
        $newestSource = Get-ChildItem -LiteralPath (Join-Path $BackendRoot 'crates') -Recurse -Filter '*.rs' -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($newestSource) {
            if ($newestSource.LastWriteTimeUtc -gt $binaryTime) {
                $checks += New-GateCheck -Id 'GATE-03' -Target 'build freshness' -Critical $false -Status 'WARN' `
                    -Detail ('source file newer than binary: ' + $newestSource.Name + ' (rebuild before publishing)')
            }
            else {
                $checks += New-GateCheck -Id 'GATE-03' -Target 'build freshness' -Critical $false -Status 'PASS' `
                    -Detail 'binary is newer than all backend/crates sources'
            }
        }
        else {
            $checks += New-GateCheck -Id 'GATE-03' -Target 'build freshness' -Critical $false -Status 'SKIP' `
                -Detail 'no backend/crates sources found to compare'
        }
    }
    else {
        $checks += New-GateCheck -Id 'GATE-03' -Target 'build freshness' -Critical $false -Status 'SKIP' `
            -Detail 'skipped: no release binary'
    }

    # --- GATE-04/05: config files parse --------------------------------------
    $cfgResult = Read-GateJson -Path $ConfigPath
    $defResult = Read-GateJson -Path $DefaultPath
    if ($cfgResult.Ok) {
        $checks += New-GateCheck -Id 'GATE-04' -Target 'config.json parse' -Critical $true -Status 'PASS' -Detail $ConfigPath
    }
    else {
        $checks += New-GateCheck -Id 'GATE-04' -Target 'config.json parse' -Critical $true -Status 'FAIL' `
            -Detail $cfgResult.Error
    }
    if ($defResult.Ok) {
        $checks += New-GateCheck -Id 'GATE-05' -Target 'config/default.json parse' -Critical $true -Status 'PASS' -Detail $DefaultPath
    }
    else {
        $checks += New-GateCheck -Id 'GATE-05' -Target 'config/default.json parse' -Critical $true -Status 'FAIL' `
            -Detail $defResult.Error
    }

    # --- GATE-06: config rollback compatibility (advisory) -------------------
    if ($cfgResult.Ok -and $defResult.Ok) {
        $cfgKeys = @(Get-FlatConfigKeys -Config $cfgResult.Config)
        $defKeys = @(Get-FlatConfigKeys -Config $defResult.Config)
        $unknown = @($cfgKeys | Where-Object { $defKeys -notcontains $_ })
        if ($unknown.Count -gt 0) {
            $checks += New-GateCheck -Id 'GATE-06' -Target 'config rollback compat' -Critical $false -Status 'WARN' `
                -Detail ('config.json keys absent from default.json (verify the rolled-back binary tolerates them; ' +
                    'serde ignores unknown fields unless deny_unknown_fields): ' + ($unknown -join ', '))
        }
        else {
            $checks += New-GateCheck -Id 'GATE-06' -Target 'config rollback compat' -Critical $false -Status 'PASS' `
                -Detail 'every config.json key exists in default.json'
        }
    }
    else {
        $checks += New-GateCheck -Id 'GATE-06' -Target 'config rollback compat' -Critical $false -Status 'SKIP' `
            -Detail 'skipped: a config file failed to parse'
    }

    # --- GATE-07/08/09: R1 / R7 / R6 switches --------------------------------
    $r1 = $null; $r7 = $null; $r6 = $null
    if ($cfgResult.Ok) {
        $cfg = $cfgResult.Config
        $fc = $cfg.file_collector
        if ($fc -and ($null -ne $fc.enabled) -and ($null -ne $fc.excluded_paths)) {
            $r1 = [bool]$fc.enabled
            $checks += New-GateCheck -Id 'GATE-07' -Target 'R1 file_collector' -Critical $true -Status 'PASS' `
                -Detail ('enabled=' + $r1 + ' excluded_paths=' + @($fc.excluded_paths).Count + ' entries')
        }
        else {
            $checks += New-GateCheck -Id 'GATE-07' -Target 'R1 file_collector' -Critical $true -Status 'FAIL' `
                -Detail 'config.json lacks file_collector.enabled / file_collector.excluded_paths; cannot gate R1'
        }
        $iso = $cfg.isolation
        if ($iso -and $iso.detection -and ($null -ne $iso.detection.enabled)) {
            $r7 = [bool]$iso.detection.enabled
            $checks += New-GateCheck -Id 'GATE-08' -Target 'R7 detection rules' -Critical $true -Status 'PASS' `
                -Detail ('isolation.detection.enabled=' + $r7)
        }
        else {
            $checks += New-GateCheck -Id 'GATE-08' -Target 'R7 detection rules' -Critical $true -Status 'FAIL' `
                -Detail 'config.json lacks isolation.detection.enabled; cannot gate R7'
        }
        if ($iso -and $iso.behavior -and ($null -ne $iso.behavior.enabled)) {
            $r6 = [bool]$iso.behavior.enabled
            $checks += New-GateCheck -Id 'GATE-09' -Target 'R6 behavior rules' -Critical $true -Status 'PASS' `
                -Detail ('isolation.behavior.enabled=' + $r6)
        }
        else {
            $checks += New-GateCheck -Id 'GATE-09' -Target 'R6 behavior rules' -Critical $true -Status 'FAIL' `
                -Detail 'config.json lacks isolation.behavior.enabled; cannot gate R6'
        }
    }
    else {
        foreach ($row in @(
                @{ Id = 'GATE-07'; Target = 'R1 file_collector' },
                @{ Id = 'GATE-08'; Target = 'R7 detection rules' },
                @{ Id = 'GATE-09'; Target = 'R6 behavior rules' })) {
            $checks += New-GateCheck -Id $row.Id -Target $row.Target -Critical $true -Status 'SKIP' `
                -Detail 'skipped: config.json failed to parse'
        }
    }

    # --- GATE-10: R1/R7/R6 dependency order (joint release invariant) --------
    if ($null -ne $r1 -and $null -ne $r7 -and $null -ne $r6) {
        if (-not $r1 -and ($r7 -or $r6)) {
            $checks += New-GateCheck -Id 'GATE-10' -Target 'dependency order' -Critical $true -Status 'FAIL' `
                -Detail ('R1(file_collector) is disabled while R7/R6 consumption is enabled ' +
                    "(detection=$r7 behavior=$r6). Withdraw R7/R6 dependence FIRST (disable detection/behavior), " +
                    'then disable R1. Joint release/rollback order violated.')
        }
        elseif ($r1 -and -not ($r7 -or $r6)) {
            $checks += New-GateCheck -Id 'GATE-10' -Target 'dependency order' -Critical $false -Status 'WARN' `
                -Detail 'R1 enabled but R7/R6 both disabled: collector events are produced with no detection consumer (allowed, but review the rollout intent)'
        }
        else {
            $checks += New-GateCheck -Id 'GATE-10' -Target 'dependency order' -Critical $true -Status 'PASS' `
                -Detail ("consistent: R1=$r1 R7=$r7 R6=$r6")
        }
    }
    else {
        $checks += New-GateCheck -Id 'GATE-10' -Target 'dependency order' -Critical $true -Status 'SKIP' `
            -Detail 'skipped: R1/R7/R6 switch values unavailable (upstream config checks did not PASS)'
    }

    # --- GATE-11: migrations append-only / monotonic numbering ---------------
    $schemaVersion = 0
    $migrationFiles = @()
    if (Test-Path -LiteralPath $MigDir) {
        $migrationFiles = @(Get-ChildItem -LiteralPath $MigDir -Filter '*.sql' -File | Sort-Object Name)
        $problems = @()
        $numbers = @()
        foreach ($f in $migrationFiles) {
            if ($f.Name -notmatch '^(\d{4})_[A-Za-z0-9_]+\.sql$') {
                $problems += ('bad name: ' + $f.Name)
                continue
            }
            $numbers += [int]$Matches[1]
        }
        if ($problems.Count -gt 0) {
            $checks += New-GateCheck -Id 'GATE-11' -Target 'migrations numbering' -Critical $true -Status 'FAIL' `
                -Detail ($problems -join '; ')
        }
        elseif ($numbers.Count -gt 0) {
            $dupes = @($numbers | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
            $sorted = @($numbers | Sort-Object)
            $expect = @(1..$numbers.Count)
            $gap = $false
            for ($i = 0; $i -lt $sorted.Count; $i++) { if ($sorted[$i] -ne $expect[$i]) { $gap = $true } }
            if ($dupes.Count -gt 0 -or $gap) {
                $checks += New-GateCheck -Id 'GATE-11' -Target 'migrations numbering' -Critical $true -Status 'FAIL' `
                    -Detail ('migrations must be strictly 1..N append-only; dupes=' + ($dupes -join ',') + ' numbers=' + ($sorted -join ','))
            }
            else {
                $schemaVersion = $sorted[-1]
                $checks += New-GateCheck -Id 'GATE-11' -Target 'migrations numbering' -Critical $true -Status 'PASS' `
                    -Detail ('strictly increasing 1..' + $schemaVersion + ' (' + $numbers.Count + ' files, append-only preserved)')
            }
        }
        else {
            $checks += New-GateCheck -Id 'GATE-11' -Target 'migrations numbering' -Critical $true -Status 'FAIL' `
                -Detail 'no *.sql migrations found'
        }
    }
    else {
        $checks += New-GateCheck -Id 'GATE-11' -Target 'migrations numbering' -Critical $true -Status 'FAIL' `
            -Detail ('migrations dir missing: ' + $MigDir)
    }

    # --- GATE-12: evidence migrations present (evidence rollback invariant) --
    $evidenceFiles = @($migrationFiles | Where-Object { $_.Name -like '*evidence*' })
    if ($evidenceFiles.Count -gt 0) {
        $checks += New-GateCheck -Id 'GATE-12' -Target 'evidence migrations' -Critical $true -Status 'PASS' `
            -Detail ('new tables added via append-only migrations: ' + (($evidenceFiles | ForEach-Object { $_.Name }) -join ', '))
    }
    else {
        $checks += New-GateCheck -Id 'GATE-12' -Target 'evidence migrations' -Critical $true -Status 'SKIP' `
            -Detail 'no evidence-related migration present (nothing to gate)'
    }

    # --- GATE-13: current service state (read-only probe, never critical) ----
    if ($SkipServiceProbe) {
        $checks += New-GateCheck -Id 'GATE-13' -Target 'service state' -Critical $false -Status 'SKIP' `
            -Detail 'skipped by -SkipServiceProbe (selftest)'
    }
    else {
        $svc = Get-Service -Name 'AegirnService' -ErrorAction SilentlyContinue
        if (-not $svc) {
            $checks += New-GateCheck -Id 'GATE-13' -Target 'service state' -Critical $false -Status 'SKIP' `
                -Detail 'AegirnService not installed on this machine (deploy-machine-only check)'
        }
        else {
            $portListen = [bool](Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue)
            $detail = ('AegirnService status=' + $svc.Status + ' port8787 listening=' + $portListen)
            if ($binaryHash -and (Test-Path -LiteralPath $ReleaseBinary)) {
                $detail += ' (read-only probe; the release binary on disk may or may not be the running version)'
            }
            $checks += New-GateCheck -Id 'GATE-13' -Target 'service state' -Critical $false -Status 'PASS' `
                -Detail $detail
        }
    }

    # --- GATE-14: schema version recorded for the rollback manifest ----------
    $checks += New-GateCheck -Id 'GATE-14' -Target 'schema version' -Critical $true -Status 'PASS' `
        -Detail ('max migration number = ' + $schemaVersion + ' (binary/schema correspondence recorded in the backup manifest)')

    $criticalFails = @($checks | Where-Object { $_.Critical -and $_.Status -eq 'FAIL' })
    return [pscustomobject]@{
        GateRoot          = $GateRoot
        Checks            = $checks
        CriticalFailCount = $criticalFails.Count
        WarnCount         = @($checks | Where-Object { $_.Status -eq 'WARN' }).Count
        SchemaVersion     = $schemaVersion
        BinaryPath        = $ReleaseBinary
        BinaryHash        = $binaryHash
        ConfigPath        = $ConfigPath
        DefaultPath       = $DefaultPath
        MigDir            = $MigDir
        MigrationFiles    = $migrationFiles
    }
}

# Pure decision: any critical FAIL blocks phase B (publish). Phase B code is
# structurally unreachable when this returns $true.
function Test-GateBlocked {
    param($Result)
    if (-not $Result) { return $true }
    return ($Result.CriticalFailCount -gt 0)
}

# Phase B step 1: back up the current runnable version BEFORE anything else.
# Writes ONLY inside -BackupDir. Returns the manifest object; throws on any
# backup/verification failure so the caller exits non-zero before publishing.
function New-ReleaseBackup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$GateRoot,
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [Parameter(Mandatory = $true)]$GateResult,
        [Parameter(Mandatory = $true)][string]$ScriptName
    )

    if (-not (Test-Path -LiteralPath $GateResult.BinaryPath)) {
        throw ('backup aborted: binary vanished between check and backup: ' + $GateResult.BinaryPath)
    }
    New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null

    # 1) Binary backup with post-copy hash verification.
    $binaryCopy = Join-Path $BackupDir 'aegirn-service.exe'
    Copy-Item -LiteralPath $GateResult.BinaryPath -Destination $binaryCopy -Force
    $copyHash = (Get-FileHash -LiteralPath $binaryCopy -Algorithm SHA256).Hash
    if ($copyHash -ne $GateResult.BinaryHash) {
        throw ('backup verification failed: copied binary hash mismatch (' + $copyHash + ' != ' + $GateResult.BinaryHash + ')')
    }

    # 2) Config snapshots.
    $cfgCopy = Join-Path $BackupDir 'config.json'
    $defCopy = Join-Path $BackupDir 'config.default.json'
    Copy-Item -LiteralPath $GateResult.ConfigPath -Destination $cfgCopy -Force
    if (Test-Path -LiteralPath $GateResult.DefaultPath) {
        Copy-Item -LiteralPath $GateResult.DefaultPath -Destination $defCopy -Force
    }

    # 3) Migration manifest (name + sha256) so a later rollback can prove the
    #    migration set was not edited in place (append-only invariant).
    $migRows = @()
    foreach ($f in $GateResult.MigrationFiles) {
        $migRows += [pscustomobject]@{
            name   = $f.Name
            sha256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
        }
    }

    # 4) Rollback plan: printed AND stored. Never executed by this script.
    $rollbackPlan = @(
        'Rollback instructions (MANUAL; this script never executes them):',
        ('  1. Stop service on the deploy machine : Stop-Service AegirnService'),
        ('  2. Restore binary                     : Copy-Item "' + $binaryCopy + '" "' + $GateResult.BinaryPath + '" -Force'),
        ('     verify sha256 == ' + $GateResult.BinaryHash),
        ('  3. Restore config                     : Copy-Item "' + $cfgCopy + '" "' + $GateResult.ConfigPath + '" -Force'),
        ('     (default.json snapshot: ' + $defCopy + ' -> backend\config\default.json)'),
        '  4. Database migrations: DO NOT roll back migration files (append-only).',
        '     The backed-up binary is compatible with the current schema because',
        '     migrations only ADD tables (evidence tables included; old readers ignore new tables).',
        '  5. Start service                      : Start-Service AegirnService',
        '  6. Verify                             : GET http://127.0.0.1:8787/api/v1/version'
    ) -join "`r`n"

    $manifest = [ordered]@{
        created_utc     = (Get-Date).ToUniversalTime().ToString('o')
        created_by      = $ScriptName
        gate_root       = $GateRoot
        binary_path     = $GateResult.BinaryPath
        binary_sha256   = $GateResult.BinaryHash
        config_sha256   = (Get-FileHash -LiteralPath $cfgCopy -Algorithm SHA256).Hash
        default_sha256  = $(if (Test-Path -LiteralPath $defCopy) { (Get-FileHash -LiteralPath $defCopy -Algorithm SHA256).Hash } else { $null })
        schema_version  = $GateResult.SchemaVersion
        migrations      = $migRows
        critical_fails  = $GateResult.CriticalFailCount
        warns           = $GateResult.WarnCount
        rollback_plan   = $rollbackPlan
    }
    Write-TextNoBom -Path (Join-Path $BackupDir 'manifest.json') -Text ($manifest | ConvertTo-Json -Depth 6)
    return [pscustomobject]$manifest
}
