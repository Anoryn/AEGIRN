#Requires -Version 5.1
<#
Regression test for scripts/lib/outcome-classifier.ps1.

Runs entirely in-process (no service, no port, no database) so it stays far
below the 15 second budget. Exit code 0 = all cases pass, 1 = a case failed.

Coverage matrix:
  startup failure        (never opened port, exit 127)   -> startup-failure
  startup failure        (never opened port, exit 0)     -> startup-failure
  intentional kill       (opened port, exit 127)         -> killed-intentional, not an app error
  intentional kill + ok  (opened port, exit 127, pass)   -> killed-intentional, not a failure
  timeout kill           (opened port, exit 137)         -> killed-timeout, failure
  clean shutdown         (opened port, exit 0, pass)     -> clean-shutdown, not a failure
  clean shutdown + fail  (opened port, exit 0, fail)     -> clean-shutdown but failure
  app error              (opened port, exit 3)           -> app-error, failure
  unknown                (opened port, no code)          -> unknown, failure
  raw code always kept                                   -> see assertions
#>
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib\outcome-classifier.ps1')

$cases = @(
    @{ Name = 'startup failure (127)'; Stop = 'startup-exit';     Code = 127; Port = $false; Pass = $false; Expect = 'startup-failure'; Fail = $true },
    @{ Name = 'startup failure (0)';   Stop = 'startup-exit';     Code = 0;   Port = $false; Pass = $false; Expect = 'startup-failure'; Fail = $true },
    @{ Name = 'intentional kill 127';  Stop = 'intentional-stop'; Code = 127; Port = $true;  Pass = $false; Expect = 'killed-intentional'; Fail = $true },
    @{ Name = 'intentional kill 127 + pass'; Stop = 'intentional-stop'; Code = 127; Port = $true; Pass = $true; Expect = 'killed-intentional'; Fail = $false },
    @{ Name = 'timeout kill 137';      Stop = 'timeout-stop';     Code = 137; Port = $true;  Pass = $true;  Expect = 'killed-timeout';  Fail = $true },
    @{ Name = 'clean shutdown';        Stop = 'exited';           Code = 0;   Port = $true;  Pass = $true;  Expect = 'clean-shutdown';  Fail = $false },
    @{ Name = 'clean shutdown + fail';  Stop = 'exited';           Code = 0;   Port = $true;  Pass = $false; Expect = 'clean-shutdown';  Fail = $true },
    @{ Name = 'app error';             Stop = 'exited';           Code = 3;   Port = $true;  Pass = $false; Expect = 'app-error';       Fail = $true },
    @{ Name = 'unknown (no code)';     Stop = 'exited';           Code = $null; Port = $true; Pass = $false; Expect = 'unknown';        Fail = $true }
)

$failures = 0
foreach ($case in $cases) {
    $result = Classify-ProcessOutcome -StopMode $case.Stop -ExitCode $case.Code `
        -PortEverOpened $case.Port -AssertionsPassed $case.Pass
    $okOutcome = ($result.outcome -eq $case.Expect)
    $okFailure = ($result.isFailure -eq $case.Fail)
    if ($okOutcome -and $okFailure) {
        Write-Host ("[PASS] " + $case.Name + " -> " + (Format-Outcome $result))
    } else {
        $failures++
        Write-Host ("[FAIL] " + $case.Name + " expected outcome=" + $case.Expect + " failure=" + $case.Fail)
        Write-Host ("       actual " + (Format-Outcome $result))
    }
}

# The raw exit code must never be swallowed or replaced.
$raw = Classify-ProcessOutcome -StopMode 'intentional-stop' -ExitCode 127 -PortEverOpened $true
if ($raw.raw_exit_code -eq '127') {
    Write-Host '[PASS] raw exit code preserved for killed processes'
} else {
    $failures++
    Write-Host ('[FAIL] raw exit code lost: ' + $raw.raw_exit_code)
}

# A killed process must never be reported as a startup failure.
if ($raw.outcome -ne 'startup-failure') {
    Write-Host '[PASS] killed process is not reported as startup-failure'
} else {
    $failures++
    Write-Host '[FAIL] killed process was misreported as startup-failure'
}

if ($failures -gt 0) {
    Write-Host ("RESULT: " + $failures + " case(s) failed")
    exit 1
}
Write-Host ("RESULT: all " + $cases.Count + " cases passed")
exit 0
