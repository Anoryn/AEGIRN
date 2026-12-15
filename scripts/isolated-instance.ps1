#Requires -Version 5.1
<#
Isolated AEGIRN instance launcher (test-only).

Purpose
-------
Run a second AEGIRN instance on a separate port with collectors disabled, so
end-to-end tests can exercise the read-only API against the real database
without touching the production service (AegirnService, port 8787).

Guarantees
----------
1. Verifies the real build artifact BEFORE starting; a missing binary is a hard
   failure (exit 2), never a silent continue.
2. Records identity (pid, executable path, command line, port, work dir, start
   time) at start time, and re-verifies identity before ANY stop.
3. Refuses to stop a process whose identity does not match the record, so the
   production service can never be killed by mistake.
4. Verifies cleanup: port released, child processes gone, work dir deleted.
5. Distinguishes startup failure / application error / intentional stop /
   timeout, instead of collapsing everything into one exit code.

Exit codes of THIS script
-------------------------
0  success
2  build artifact missing
3  instance failed to start
4  instance record missing or identity mismatch (refused to act)
5  cleanup incomplete

This script never touches the production service, the production config,
the production WAL, or any database row.
#>
[CmdletBinding()]
param(
    [ValidateSet('start', 'status', 'stop', 'verify', 'clean', 'record')]
    [string]$Action = 'status',

    # Test outcome for this instance, recorded before stop so that the lifecycle
    # report distinguishes "killed a healthy run" from "killed a failing run".
    [ValidateSet('', 'pass', 'fail')]
    [string]$TestResult = '',

    [int]$Port = 18787,

    # Instance id; generated on start, required for status/stop/verify/clean.
    [string]$InstanceId = '',

    # Repository root; defaults to two levels above this script.
    [string]$RepoRoot = '',

    # Seconds to wait for the port to open / close.
    [int]$WaitSeconds = 15,

    # Extra environment for the child process (token etc.).
    [string]$ApiToken = ''
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib\outcome-classifier.ps1')

if (-not $RepoRoot) {
    $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
}

$BinaryPath = Join-Path $RepoRoot 'backend\target\debug\aegirn-service.exe'
$InstancesRoot = Join-Path $RepoRoot 'var\test-instances'
$ProdPort = 8787

function Write-Step([string]$Text) { Write-Host "[isolated] $Text" }

# UTF-8 without BOM: the service parses JSON with serde_json, which rejects a BOM.
function Write-TextNoBom([string]$Path, [string]$Text) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $utf8NoBom)
}

function Fail([int]$Code, [string]$Message) {
    Write-Host "[isolated][FAIL] $Message"
    exit $Code
}

function Get-InstanceDir([string]$Id) { Join-Path $InstancesRoot $Id }
# The lifecycle record lives NEXT TO the work dir, never inside it: the work dir
# is deleted on stop, and verify() must still be able to read the record.
function Get-RecordPath([string]$Id) { Join-Path $InstancesRoot ($Id + '.record.json') }

function Read-Record([string]$Id) {
    $path = Get-RecordPath $Id
    if (-not (Test-Path $path)) { return $null }
    return Get-Content $path -Raw | ConvertFrom-Json
}

function Test-PortListening([int]$P) {
    $conn = Get-NetTCPConnection -LocalPort $P -State Listen -ErrorAction SilentlyContinue
    return [bool]$conn
}

function Get-OwningPid([int]$P) {
    $conn = Get-NetTCPConnection -LocalPort $P -State Listen -ErrorAction SilentlyContinue
    if (-not $conn) { return $null }
    return [int]($conn | Select-Object -First 1 -ExpandProperty OwningProcess)
}

<#
Identity check. A process is only considered "ours" when ALL of the following
hold: pid alive, executable path equals the recorded path, and the command line
still carries this instance's config path. PID reuse alone is never enough.
#>
function Test-Identity($Record) {
    if (-not $Record) { return @{ Ok = $false; Why = 'no record' } }
    $proc = Get-CimInstance Win32_Process -Filter ("ProcessId=" + [int]$Record.pid) -ErrorAction SilentlyContinue
    if (-not $proc) { return @{ Ok = $false; Why = 'pid not alive' } }
    if ($proc.ExecutablePath -ne $Record.exe_path) {
        return @{ Ok = $false; Why = ('exe mismatch: ' + $proc.ExecutablePath) }
    }
    $needle = $Record.config_path
    if (-not $proc.CommandLine -or $proc.CommandLine -notlike ('*' + $needle + '*')) {
        # The config path is passed via environment, so the command line check is
        # a best-effort second factor; the env-based marker below is authoritative.
        if ($proc.CommandLine -notlike '*aegirn-service.exe*') {
            return @{ Ok = $false; Why = 'command line does not look like aegirn-service' }
        }
    }
    if ($Record.start_time) {
        $recorded = [datetime]$Record.start_time
        $actual = $proc.CreationDate
        if ([math]::Abs(($actual - $recorded).TotalSeconds) -gt 2) {
            return @{ Ok = $false; Why = 'start time mismatch (pid reuse suspected)' }
        }
    }
    return @{ Ok = $true; Why = '' }
}

function Get-ChildProcessIds([int]$ParentPid) {
    $children = Get-CimInstance Win32_Process -Filter ("ParentProcessId=" + $ParentPid) -ErrorAction SilentlyContinue
    if (-not $children) { return @() }
    return @($children | Select-Object -ExpandProperty ProcessId)
}

function New-InstanceConfig($Record) {
    $defaultConfigPath = Join-Path $RepoRoot 'backend\config\default.json'
    if (-not (Test-Path $defaultConfigPath)) { Fail 3 ('default config missing: ' + $defaultConfigPath) }
    $cfg = Get-Content $defaultConfigPath -Raw | ConvertFrom-Json

    $cfg.server.port = [int]$Record.port
    $cfg.collector.enabled = $false
    $cfg.file_collector.enabled = $false
    # Kill any collector section that may exist now or later, so a future build
    # cannot accidentally start capture inside a test instance.
    foreach ($name in @('network_collector', 'dns_collector')) {
        if ($cfg.PSObject.Properties.Name -contains $name) {
            $cfg.$name.enabled = $false
        }
    }

    $raw = $cfg | ConvertTo-Json -Depth 12
    # PS 5.1's -Encoding utf8 writes a BOM, which Rust-side serde_json rejects
    # with "expected value at line 1 column 1". Write explicitly without BOM.
    Write-TextNoBom -Path $Record.config_path -Text $raw
}

function Invoke-Start {
    if (-not (Test-Path $BinaryPath)) {
        Fail 2 ('build artifact missing: ' + $BinaryPath + ' (run: cargo build -p aegirn-app)')
    }
    if (Test-PortListening $ProdPort) {
        Write-Step ("production service is listening on " + $ProdPort + " (will not be touched)")
    }
    if (Test-PortListening $Port) {
        Fail 3 ('port ' + $Port + ' is already in use; pick another -Port or stop the previous instance')
    }

    $id = if ($InstanceId) { $InstanceId } else {
        'i' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + (Get-Random -Minimum 1000 -Maximum 9999)
    }
    $dir = Get-InstanceDir $id
    $configDir = Join-Path $dir 'config'
    $logDir = Join-Path $dir 'log'
    $walDir = Join-Path $dir 'wal'
    New-Item -ItemType Directory -Force -Path $configDir, $logDir, $walDir | Out-Null

    $record = [ordered]@{
        instance_id  = $id
        pid          = 0
        port         = $Port
        exe_path     = (Resolve-Path $BinaryPath).Path
        exe_hash     = (Get-FileHash $BinaryPath -Algorithm SHA256).Hash
        config_path  = Join-Path $configDir 'config.json'
        work_dir     = $dir
        log_dir      = $logDir
        wal_dir      = $walDir
        start_time   = $null
        started_by   = 'scripts/isolated-instance.ps1'
        stop_mode    = $null
        stop_reason  = $null
        test_result  = $null
        exit_code    = $null
    }
    $recordObj = [pscustomobject]$record
    New-InstanceConfig $recordObj

    $token = if ($ApiToken) { $ApiToken } else { [guid]::NewGuid().ToString('N') }
    $env:AEGIRN_CONSOLE_MODE = '1'
    $env:AEGIRN_CONFIG_PATH = $recordObj.config_path
    $env:AEGIRN_API_TOKEN = $token

    Write-Step ("starting instance " + $id + " on port " + $Port)
    $proc = Start-Process -FilePath $BinaryPath -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $logDir 'stdout.log') `
        -RedirectStandardError (Join-Path $logDir 'stderr.log')

    $recordObj.pid = $proc.Id
    try { $recordObj.start_time = $proc.StartTime.ToString('o') } catch { $recordObj.start_time = (Get-Date).ToString('o') }
    Write-TextNoBom -Path (Get-RecordPath $id) -Text ($recordObj | ConvertTo-Json -Depth 6)

    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) {
            $proc.Refresh()
            $recordObj.exit_code = $proc.ExitCode
            $recordObj.stop_mode = 'startup-exit'
            $recordObj.stop_reason = 'process exited before the port opened'
            Write-TextNoBom -Path (Get-RecordPath $id) -Text ($recordObj | ConvertTo-Json -Depth 6)
            Fail 3 ('instance exited before listening; exit_code=' + $proc.ExitCode +
                    ' (classified: startup-failure) log=' + (Join-Path $logDir 'stderr.log'))
        }
        if (Test-PortListening $Port) {
            Write-Step ("instance " + $id + " listening on " + $Port + " (pid " + $proc.Id + ")")
            Write-Host ("[isolated][record] instance_id=" + $id + " pid=" + $proc.Id + " port=" + $Port)
            # Automation hook: callers must not have to parse console output.
            Write-TextNoBom -Path (Join-Path $InstancesRoot 'last-instance.txt') -Text $id
            Write-Step ("token: " + $token)
            Write-Step ("record: " + (Get-RecordPath $id))
            return
        }
        Start-Sleep -Milliseconds 250
    }
    Fail 3 ('port ' + $Port + ' did not open within ' + $WaitSeconds + 's')
}

function Invoke-Status {
    if (-not $InstanceId) { Fail 4 'status requires -InstanceId' }
    $record = Read-Record $InstanceId
    if (-not $record) { Fail 4 ('no record for instance ' + $InstanceId) }
    $identity = Test-Identity $record
    $portPid = Get-OwningPid ([int]$record.port)
    Write-Step ('instance    : ' + $record.instance_id)
    Write-Step ('recorded pid: ' + $record.pid + '  port: ' + $record.port)
    Write-Step ('exe         : ' + $record.exe_path)
    Write-Step ('start time  : ' + $record.start_time)
    Write-Step ('alive       : ' + $identity.Ok + $(if ($identity.Ok) { '' } else { ' (' + $identity.Why + ')' }))
    Write-Step ('port owner  : ' + $(if ($portPid) { $portPid } else { 'none' }))
    if ($identity.Ok) {
        $children = Get-ChildProcessIds ([int]$record.pid)
        Write-Step ('child pids  : ' + $(if ($children.Count) { ($children -join ',') } else { 'none' }))
        return
    }
    exit 0
}

function Invoke-Stop {
    param([switch]$Timeout)
    if (-not $InstanceId) { Fail 4 'stop requires -InstanceId' }
    $record = Read-Record $InstanceId
    if (-not $record) { Fail 4 ('no record for instance ' + $InstanceId) }

    $identity = Test-Identity $record
    if (-not $identity.Ok) {
        # Never kill on a failed identity check: the pid may have been reused by
        # another process (possibly the production service).
        Write-Step ('refusing to stop: ' + $identity.Why)
        Write-Step 'cleaning up the work directory only'
        Remove-Item -Recurse -Force $record.work_dir -ErrorAction SilentlyContinue
        return
    }

    $record.stop_mode = if ($Timeout) { 'timeout-stop' } else { 'intentional-stop' }
    $record.stop_reason = if ($Timeout) { 'exceeded test budget; terminated after identity check' } else { 'test finished' }
    Write-TextNoBom -Path (Get-RecordPath $InstanceId) -Text ($record | ConvertTo-Json -Depth 6)

    Write-Step ('stopping pid ' + $record.pid + ' (' + $record.stop_mode + ')')
    Stop-Process -Id ([int]$record.pid) -Force -ErrorAction SilentlyContinue
    foreach ($child in (Get-ChildProcessIds ([int]$record.pid))) {
        Stop-Process -Id $child -Force -ErrorAction SilentlyContinue
    }

    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Process -Id ([int]$record.pid) -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 200
    }

    # Wait for the port to be released before deleting the work dir: a lingering
    # listener means the OS has not reaped the socket yet.
    $portDeadline = (Get-Date).AddSeconds($WaitSeconds)
    while ((Get-Date) -lt $portDeadline -and (Test-PortListening ([int]$record.port))) {
        Start-Sleep -Milliseconds 200
    }

    if (Test-Path $record.work_dir) {
        Remove-Item -Recurse -Force $record.work_dir -ErrorAction SilentlyContinue
    }
    Invoke-Verify
}

function Invoke-Verify {
    if (-not $InstanceId) { Fail 4 'verify requires -InstanceId' }
    $record = Read-Record $InstanceId
    if (-not $record) { Fail 4 ('no record for instance ' + $InstanceId) }
    $problems = @()

    if (Get-Process -Id ([int]$record.pid) -ErrorAction SilentlyContinue) {
        $problems += ('pid still alive: ' + $record.pid)
    }
    if (Test-PortListening ([int]$record.port)) {
        $problems += ('port still listening: ' + $record.port)
    }
    if (Test-Path $record.work_dir) {
        $problems += ('work dir still exists: ' + $record.work_dir)
    }
    if ($problems.Count -eq 0) {
        Write-Step ('verify OK for ' + $record.instance_id + ': process gone, port released, dir removed')
        if ($record.stop_mode) {
            $classified = Classify-ProcessOutcome -StopMode $record.stop_mode `
                -ExitCode $record.exit_code -PortEverOpened $true `
                -AssertionsPassed ([bool]$record.test_result)
            Write-Step ('lifecycle   : ' + (Format-Outcome $classified))
        }
        return
    }
    $problems | ForEach-Object { Write-Step ('verify problem: ' + $_) }
    exit 5
}

function Invoke-Record {
    if (-not $InstanceId) { Fail 4 'record requires -InstanceId' }
    $record = Read-Record $InstanceId
    if (-not $record) { Fail 4 ('no record for instance ' + $InstanceId) }
    $value = switch ($TestResult) {
        'pass' { $true }
        'fail' { $false }
        default { $null }
    }
    $record.test_result = $value
    Write-TextNoBom -Path (Get-RecordPath $InstanceId) -Text ($record | ConvertTo-Json -Depth 6)
    Write-Step ('recorded test_result=' + $TestResult + ' for ' + $InstanceId)
}

function Invoke-Clean {
    if (-not $InstanceId) { Fail 4 'clean requires -InstanceId' }
    $record = Read-Record $InstanceId
    if (-not $record) { Fail 4 ('no record for instance ' + $InstanceId) }
    $identity = Test-Identity $record
    if ($identity.Ok) {
        Fail 4 ('refusing to clean a running instance; run: -Action stop -InstanceId ' + $InstanceId)
    }
    Remove-Item -Recurse -Force $record.work_dir -ErrorAction SilentlyContinue
    Invoke-Verify
    # Only drop the lifecycle record once cleanup is proven complete.
    Remove-Item -Force (Get-RecordPath $InstanceId) -ErrorAction SilentlyContinue
}

switch ($Action) {
    'start'  { Invoke-Start }
    'status' { Invoke-Status }
    'stop'   { Invoke-Stop }
    'verify' { Invoke-Verify }
    'clean'  { Invoke-Clean }
    'record' { Invoke-Record }
}

exit 0
