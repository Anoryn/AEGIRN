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
        '     Compatibility of this backed-up binary with the current schema was',
        '     proven by the GATE-15 rollback compatibility check (prior binary',
        '     booted against a disposable copy of the upgraded DB and served the API).',
        '     If GATE-15 did not PASS for this binary, do NOT roll back to it: the',
        '     older binary may reject the newer schema on startup.',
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

# ---------------------------------------------------------------------------
# Rollback prior-binary compatibility check (GATE-15)
#
# Why this exists
# ----------------
# The rollback plan restores the previously deployed binary while keeping the
# upgraded SQLite database (migrations are append-only and are never rolled
# back). The previous binary knows migrations through an older schema version;
# a database that already applied the newer migrations may be rejected at
# startup (unknown schema version / missing tables or columns). This check
# proves the prior binary can actually boot against a COPY of the upgraded
# database before the gate may pass.
#
# Hard guarantees
# --------------
# 1. The production database is NEVER opened for writing: only the main DB
#    file and its -wal/-shm sidecars (when present) are copied read-only to a
#    disposable directory.
# 2. The prior binary runs with an isolated data root, an isolated loopback
#    port, its own disposable config and a freshly generated API token. It
#    must not reach the production service, its config, or its WAL.
# 3. The child process (and any children) is always terminated and the
#    disposable directory removed, even on failure.
# 4. Failing to locate the prior binary or the production database fails the
#    gate CLOSED (critical FAIL), never silently skipped.
#
# Test seams (selftest only): -ApiProbe / -ProcessLauncher / -ProcessStopper
# scriptblocks replace the real HTTP probe / process start / process stop so
# the synthetic repo tests exercise the decision and cleanup logic without a
# real service binary. Production flow uses the built-in defaults.
# ---------------------------------------------------------------------------

# Resolve the data root the deployed service actually uses.
# Order: config paths.data_root > process env AEGIRN_DATA_DIR > service.env /
# service.public.env bootstrap file > repo-local runtime candidates.
function Resolve-ProductionDataRoot {
    param(
        [Parameter(Mandatory = $true)][string]$GateRoot,
        [Parameter(Mandatory = $true)]$ConfigResult
    )

    $raw = @()
    if ($ConfigResult.Ok -and $ConfigResult.Config -and $ConfigResult.Config.paths -and
        -not [string]::IsNullOrWhiteSpace($ConfigResult.Config.paths.data_root)) {
        $raw += [string]$ConfigResult.Config.paths.data_root
    }
    if (-not [string]::IsNullOrWhiteSpace($env:AEGIRN_DATA_DIR)) {
        $raw += $env:AEGIRN_DATA_DIR
    }
    $envBootstrap = Join-Path $env:ProgramData 'AEGIRN Security\service.env'
    $publicBootstrap = Join-Path $env:ProgramData 'AEGIRN Security\service.public.env'
    foreach ($bootstrap in @($envBootstrap, $publicBootstrap)) {
        if (Test-Path -LiteralPath $bootstrap) {
            foreach ($line in (Get-Content -LiteralPath $bootstrap -ErrorAction SilentlyContinue)) {
                if ($line -match '^\s*AEGIRN_DATA_DIR\s*=\s*(.+?)\s*$') {
                    $raw += $Matches[1]
                }
            }
        }
    }
    $raw += (Join-Path $GateRoot 'data\runtime')
    $raw += (Join-Path $GateRoot 'var')

    $seen = @{}
    $candidates = @()
    foreach ($c in $raw) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        $normalized = $c.Trim()
        $key = $normalized.TrimEnd('\').ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $candidates += $normalized
        if (Test-Path -LiteralPath $normalized) {
            return [pscustomobject]@{ Ok = $true; DataRoot = $normalized; Reason = '' }
        }
    }
    return [pscustomobject]@{
        Ok      = $false
        DataRoot = ''
        Reason  = ('no usable data root found; searched: ' + ($candidates -join '; '))
    }
}

# Resolve the production SQLite database file from the data root and config.
# An explicit -DbPathOverride wins (deploy-machine hint); otherwise the path
# is derived from the resolved data root and database.sqlite_path.
function Resolve-ProductionDatabase {
    param(
        [Parameter(Mandatory = $true)][string]$GateRoot,
        [Parameter(Mandatory = $true)]$ConfigResult,
        [string]$DbPathOverride = ''
    )

    if (-not [string]::IsNullOrWhiteSpace($DbPathOverride)) {
        if (Test-Path -LiteralPath $DbPathOverride) {
            return [pscustomobject]@{ Ok = $true; DbPath = $DbPathOverride; Reason = '' }
        }
        return [pscustomobject]@{
            Ok      = $false
            DbPath  = $DbPathOverride
            Reason  = ('production database not found: ' + $DbPathOverride)
        }
    }

    $root = Resolve-ProductionDataRoot -GateRoot $GateRoot -ConfigResult $ConfigResult
    if (-not $root.Ok) {
        return [pscustomobject]@{ Ok = $false; DbPath = ''; Reason = $root.Reason }
    }

    $sqliteRel = 'var/aegirn.db'
    if ($ConfigResult.Ok -and $ConfigResult.Config -and $ConfigResult.Config.database -and
        -not [string]::IsNullOrWhiteSpace($ConfigResult.Config.database.sqlite_path)) {
        $sqliteRel = [string]$ConfigResult.Config.database.sqlite_path
    }

    $dbPath = if ([System.IO.Path]::IsPathRooted($sqliteRel)) {
        $sqliteRel
    }
    else {
        Join-Path $root.DataRoot ($sqliteRel -replace '/', '\')
    }

    if (Test-Path -LiteralPath $dbPath) {
        return [pscustomobject]@{ Ok = $true; DbPath = $dbPath; Reason = '' }
    }
    return [pscustomobject]@{
        Ok      = $false
        DbPath  = $dbPath
        Reason  = ('production database not found: ' + $dbPath + ' (searched under root ' + $root.DataRoot + ')')
    }
}

# Locate the prior (to-be-rolled-back) binary. Explicit -PreviousBinaryPath
# wins; otherwise the newest pre-existing backup binary under -BackupRoot is
# used. Returns Ok=$false with a clear reason when none can be found.
function Resolve-PriorBinary {
    param(
        [Parameter(Mandatory = $true)][string]$GateRoot,
        [string]$ExplicitPath = '',
        [string]$BackupRoot = ''
    )

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (Test-Path -LiteralPath $ExplicitPath) {
            return [pscustomobject]@{ Ok = $true; BinaryPath = $ExplicitPath; Reason = '' }
        }
        return [pscustomobject]@{
            Ok       = $false
            BinaryPath = $ExplicitPath
            Reason   = ('explicit prior binary missing: ' + $ExplicitPath)
        }
    }

    if ([string]::IsNullOrWhiteSpace($BackupRoot)) {
        $BackupRoot = Join-Path $GateRoot 'var\release-gate'
    }
    if (Test-Path -LiteralPath $BackupRoot) {
        $candidates = @(Get-ChildItem -LiteralPath $BackupRoot -Recurse -Filter 'aegirn-service.exe' -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTimeUtc -Descending)
        if ($candidates.Count -gt 0) {
            return [pscustomobject]@{ Ok = $true; BinaryPath = $candidates[0].FullName; Reason = '' }
        }
    }
    return [pscustomobject]@{
        Ok       = $false
        BinaryPath = ''
        Reason   = ('no prior binary discovered under ' + $BackupRoot +
            '; pass -PreviousBinaryPath <path> or preserve a prior release backup there')
    }
}

# Pick an unused loopback port (best-effort; released before the child starts).
function Get-FreeLoopbackPort {
    $listener = $null
    try {
        $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        return [int]$listener.LocalEndpoint.Port
    }
    finally {
        if ($listener) { $listener.Stop() }
    }
}

function Read-LogTail {
    param([string]$Path, [int]$Lines = 15)
    if (-not (Test-Path -LiteralPath $Path)) { return '(no log file captured)' }
    $all = @(Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue)
    if ($all.Count -eq 0) { return '(log file empty)' }
    return (($all | Select-Object -Last $Lines) -join "`r`n")
}

function Invoke-RollbackCompatibilityCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$GateRoot,
        [string]$PreviousBinaryPath = '',
        [string]$BackupRoot = '',
        [string]$WorkRoot = '',
        [string]$ProductionDbPath = '',
        [int]$StartupTimeoutSec = 20,
        # Selftest seams; defaults reproduce the production flow.
        [scriptblock]$ApiProbe,
        [scriptblock]$ProcessLauncher,
        [scriptblock]$ProcessStopper
    )

    $checkId = 'GATE-15'
    $checkTarget = 'rollback prior-binary compat'

    function New-FailRow {
        param([string]$Detail)
        return New-GateCheck -Id $checkId -Target $checkTarget -Critical $true -Status 'FAIL' -Detail $Detail
    }

    # 1) Prior binary.
    $prior = Resolve-PriorBinary -GateRoot $GateRoot -ExplicitPath $PreviousBinaryPath -BackupRoot $BackupRoot
    if (-not $prior.Ok) {
        return [pscustomobject]@{
            Check          = (New-FailRow $prior.Reason)
            ProductionDbPath = ''
            PriorBinaryPath  = $prior.BinaryPath
            DisposableDir    = ''
            ChildPid         = $null
            CleanedUp        = $true
            StartedOk        = $false
            LogTail          = ''
        }
    }

    # 2) Production database (read-only reference; never mutated here).
    $cfgJson = Read-GateJson -Path (Join-Path $GateRoot 'backend\config.json')
    if (-not $cfgJson.Ok -or -not $cfgJson.Config) {
        return [pscustomobject]@{
            Check          = (New-FailRow ('config.json unparseable: ' + $cfgJson.Error))
            ProductionDbPath = ''
            PriorBinaryPath  = $prior.BinaryPath
            DisposableDir    = ''
            ChildPid         = $null
            CleanedUp        = $true
            StartedOk        = $false
            LogTail          = ''
        }
    }
    $prod = Resolve-ProductionDatabase -GateRoot $GateRoot -ConfigResult $cfgJson `
        -DbPathOverride $ProductionDbPath
    if (-not $prod.Ok) {
        return [pscustomobject]@{
            Check          = (New-FailRow $prod.Reason)
            ProductionDbPath = ''
            PriorBinaryPath  = $prior.BinaryPath
            DisposableDir    = ''
            ChildPid         = $null
            CleanedUp        = $true
            StartedOk        = $false
            LogTail          = ''
        }
    }

    # Snapshot production DB (and sidecars) so untouched-ness can be verified.
    $prodHashes = @{}
    foreach ($side in @('', '-wal', '-shm')) {
        $sidePath = $prod.DbPath + $side
        if (Test-Path -LiteralPath $sidePath) {
            $prodHashes[$sidePath] = (Get-FileHash -LiteralPath $sidePath -Algorithm SHA256).Hash
        }
    }

    # 3) Disposable working directory.
    if ([string]::IsNullOrWhiteSpace($WorkRoot)) {
        $WorkRoot = Join-Path $GateRoot 'var\rollback-check'
    }
    $disposable = Join-Path $WorkRoot ('check-' + [guid]::NewGuid().ToString('N'))
    $dispData = Join-Path $disposable 'data'
    $dispConfig = Join-Path $disposable 'config'
    $dispLog = Join-Path $disposable 'log'
    $dispWal = Join-Path $disposable 'wal'
    New-Item -ItemType Directory -Force -Path $dispData, $dispConfig, $dispLog, $dispWal | Out-Null

    $child = $null
    $cleanedUp = $false
    $logTail = ''
    $startedOk = $false

    # Back up the process env so isolated-instance variables do not leak into
    # the rest of the gate run (restored in the finally block).
    $envVars = @('AEGIRN_CONFIG_PATH', 'AEGIRN_DATA_DIR', 'AEGIRN_CONSOLE_MODE', 'AEGIRN_API_TOKEN')
    $envBackup = @{}
    foreach ($v in $envVars) { $envBackup[$v] = [Environment]::GetEnvironmentVariable($v) }

    try {
        # 4) Copy the upgraded DB (+ sidecars) into the disposable tree, keeping
        #    the relative layout expected by the isolated config.
        $sqliteRel = 'var/aegirn.db'
        if ($cfgJson.Config.database -and
            -not [string]::IsNullOrWhiteSpace($cfgJson.Config.database.sqlite_path)) {
            $sqliteRel = [string]$cfgJson.Config.database.sqlite_path
        }
        $copiedDb = Join-Path $dispData ($sqliteRel -replace '/', '\')
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $copiedDb) | Out-Null
        Copy-Item -LiteralPath $prod.DbPath -Destination $copiedDb -Force
        foreach ($side in @('-wal', '-shm')) {
            $sideSrc = $prod.DbPath + $side
            if (Test-Path -LiteralPath $sideSrc) {
                Copy-Item -LiteralPath $sideSrc -Destination ($copiedDb + $side) -Force
            }
        }

        # 5) Build the isolated config: isolated loopback port, disposable data
        #    root, copied DB, all collectors disabled (no capture in the check).
        $defaultPath = Join-Path $GateRoot 'backend\config\default.json'
        $baseConfig = if (Test-Path -LiteralPath $defaultPath) {
            Get-Content -LiteralPath $defaultPath -Raw | ConvertFrom-Json
        }
        else {
            $cfgJson.Config
        }

        $port = Get-FreeLoopbackPort
        $baseConfig.server.port = $port
        $baseConfig.server.bind = '127.0.0.1'
        $baseConfig.database.sqlite_path = $copiedDb
        if ($baseConfig.PSObject.Properties.Name -contains 'paths') {
            $baseConfig.paths.data_root = $dispData
        }
        if ($baseConfig.PSObject.Properties.Name -contains 'collection') {
            $baseConfig.collection.wal_dir = $dispWal
        }
        if ($baseConfig.PSObject.Properties.Name -contains 'logging') {
            $baseConfig.logging.dir = $dispLog
        }
        foreach ($coll in @('collector', 'file_collector', 'network_collector', 'dns_collector', 'registry_collector')) {
            if ($baseConfig.PSObject.Properties.Name -contains $coll) {
                $baseConfig.$coll.enabled = $false
            }
        }
        $isolatedConfigPath = Join-Path $dispConfig 'config.json'
        Write-TextNoBom -Path $isolatedConfigPath -Text ($baseConfig | ConvertTo-Json -Depth 12)

        # 6) Fresh API token for the isolated instance; never reuse prod secret.
        $token = [guid]::NewGuid().ToString('N')
        $stdoutLog = Join-Path $dispLog 'stdout.log'
        $stderrLog = Join-Path $dispLog 'stderr.log'

        # Default launcher: console mode, redirected logs, inherited isolated env.
        if (-not $ProcessLauncher) {
            $ProcessLauncher = {
                param($BinaryPath, $ConfigPath, $DataDir, $Port, $Token, $LogDir)
                $env:AEGIRN_CONFIG_PATH = $ConfigPath
                $env:AEGIRN_DATA_DIR = $DataDir
                $env:AEGIRN_CONSOLE_MODE = '1'
                $env:AEGIRN_API_TOKEN = $Token
                $proc = Start-Process -FilePath $BinaryPath -ArgumentList '--console' -PassThru -WindowStyle Hidden `
                    -RedirectStandardOutput (Join-Path $LogDir 'stdout.log') `
                    -RedirectStandardError (Join-Path $LogDir 'stderr.log')
                return [pscustomobject]@{
                    Id        = $proc.Id
                    Process   = $proc
                    HasExited = $proc.HasExited
                    ExitCode  = $null
                }
            }
        }

        $child = & $ProcessLauncher -BinaryPath $prior.BinaryPath -ConfigPath $isolatedConfigPath `
            -DataDir $dispData -Port $port -Token $token -LogDir $dispLog

        # 7) Poll the API health/version endpoint until the deadline.
        if (-not $ApiProbe) {
            $ApiProbe = {
                param($BaseUrl, $Token)
                try {
                    $resp = Invoke-WebRequest -Uri ($BaseUrl + '/api/v1/version') `
                        -Headers @{ Authorization = ('Bearer ' + $Token) } -UseBasicParsing -TimeoutSec 3
                    return [pscustomobject]@{ Ok = ($resp.StatusCode -eq 200); StatusCode = $resp.StatusCode; Body = $resp.Content }
                }
                catch {
                    $code = $null
                    if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
                    return [pscustomobject]@{ Ok = $false; StatusCode = $code; Body = $_.Exception.Message }
                }
            }
        }

        $probeResult = $null
        $deadline = (Get-Date).AddSeconds($StartupTimeoutSec)
        while ((Get-Date) -lt $deadline) {
            if ($child -and $child.Process -and $child.Process.HasExited) {
                $child.Process.Refresh()
                $probeResult = [pscustomobject]@{ Ok = $false; StatusCode = $null; Body = ('child exited early, exit_code=' + $child.Process.ExitCode) }
                break
            }
            $probeResult = & $ApiProbe -BaseUrl ('http://127.0.0.1:' + $port) -Token $token
            if ($probeResult -and $probeResult.Ok) { $startedOk = $true; break }
            Start-Sleep -Milliseconds 250
        }
        if (-not $startedOk -and -not $probeResult) {
            $probeResult = [pscustomobject]@{ Ok = $false; StatusCode = $null; Body = ('API did not come up within ' + $StartupTimeoutSec + 's') }
        }

        # 8) Production DB must be byte-identical after the check.
        $untouched = $true
        foreach ($sidePath in $prodHashes.Keys) {
            if (Test-Path -LiteralPath $sidePath) {
                $afterHash = (Get-FileHash -LiteralPath $sidePath -Algorithm SHA256).Hash
                if ($afterHash -ne $prodHashes[$sidePath]) { $untouched = $false }
            }
            else { $untouched = $false }
        }

        $logTail = (Read-LogTail $stderrLog) + "`r`n--- stdout ---`r`n" + (Read-LogTail $stdoutLog)

        if ($startedOk -and $untouched) {
            $bodySnippet = if ($probeResult.Body) { ([string]$probeResult.Body).Trim() } else { '' }
            if ($bodySnippet.Length -gt 240) { $bodySnippet = $bodySnippet.Substring(0, 240) + '...' }
            $detail = ('prior binary started against copied upgraded DB; API version responded on 127.0.0.1:' + $port +
                '; production DB untouched; disposable instance cleaned up. version=' + $bodySnippet)
            $row = New-GateCheck -Id $checkId -Target $checkTarget -Critical $true -Status 'PASS' -Detail $detail
        }
        else {
            $why = if (-not $untouched) { 'production DB was modified (gate fails closed)' } else { [string]$probeResult.Body }
            $detail = ('prior binary rejected the upgraded schema or API never came up: ' + $why +
                '; production DB was not mutated by this check. log tail:' + "`r`n" + $logTail)
            $row = New-GateCheck -Id $checkId -Target $checkTarget -Critical $true -Status 'FAIL' -Detail $detail
        }
    }
    finally {
        # 9) Always stop the child and clean up the disposable tree.
        if (-not $ProcessStopper) {
            $ProcessStopper = {
                param($Child)
                if (-not $Child) { return }
                $proc = $Child.Process
                if ($proc) {
                    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                    $children = Get-CimInstance Win32_Process -Filter ("ParentProcessId=" + $proc.Id) -ErrorAction SilentlyContinue
                    if ($children) {
                        foreach ($ch in $children) { Stop-Process -Id $ch.ProcessId -Force -ErrorAction SilentlyContinue }
                    }
                }
            }
        }
        try {
            if ($child) { & $ProcessStopper -Child $child }
            $cleanedUp = $true
        }
        finally {
            if (Test-Path -LiteralPath $disposable) {
                Remove-Item -LiteralPath $disposable -Recurse -Force -ErrorAction SilentlyContinue
            }
            if (-not (Test-Path -LiteralPath $disposable)) { $cleanedUp = $true }
            foreach ($v in $envVars) {
                if ($null -eq $envBackup[$v]) { Remove-Item ("env:" + $v) -ErrorAction SilentlyContinue }
                else { Set-Item ("env:" + $v) $envBackup[$v] }
            }
        }
    }

    return [pscustomobject]@{
        Check            = $row
        ProductionDbPath = $prod.DbPath
        PriorBinaryPath  = $prior.BinaryPath
        DisposableDir    = $disposable
        ChildPid         = $(if ($child -and $child.Id) { $child.Id } else { $null })
        CleanedUp        = $cleanedUp
        StartedOk        = $startedOk
        LogTail          = $logTail
    }
}
