# Pure outcome classification for isolated test instances. No IO, no processes.
#
# Why this exists
# ---------------
# A force-killed process reports whatever exit code the shell wrapper produces
# (127 on this platform for several distinct situations), and a genuine startup
# failure can also surface as 127. Interpreting exit code alone therefore
# produces false conclusions in both directions:
#   * a healthy run that we stopped gets reported as "startup failed";
#   * a real startup failure gets dismissed as "just a killed process".
#
# The classifier therefore requires explicit context: whether the process ever
# opened its port, how it was stopped, whether test assertions passed, and the
# raw exit code. The raw code is always preserved verbatim for the report.

function Classify-ProcessOutcome {
    param(
        # 'intentional-stop' | 'timeout-stop' | 'startup-exit' | 'exited'
        [string]$StopMode = 'exited',
        # Raw exit code as reported by .NET; may be null when unavailable.
        [nullable[int]]$ExitCode = $null,
        # True when the instance ever bound its listening port.
        [bool]$PortEverOpened = $false,
        # True when the test assertions for this instance passed.
        [bool]$AssertionsPassed = $false
    )

    $raw = if ($null -eq $ExitCode) { 'null' } else { [string]$ExitCode }

    # 1) Never opened the port: startup failure, whatever the exit code says.
    if (-not $PortEverOpened) {
        return [pscustomobject]@{
            outcome        = 'startup-failure'
            isFailure      = $true
            raw_exit_code  = $raw
            explanation    = 'process never opened its port; exit code is not interpreted as success'
        }
    }

    # 2) We stopped it. Forced termination invalidates the exit code entirely.
    if ($StopMode -eq 'intentional-stop') {
        return [pscustomobject]@{
            outcome        = 'killed-intentional'
            isFailure      = -not $AssertionsPassed
            raw_exit_code  = $raw
            explanation    = 'terminated by the test harness after identity check; exit code is a kill artifact, not an app error'
        }
    }
    if ($StopMode -eq 'timeout-stop') {
        return [pscustomobject]@{
            outcome        = 'killed-timeout'
            isFailure      = $true
            raw_exit_code  = $raw
            explanation    = 'exceeded the test budget and was terminated; treated as failure'
        }
    }

    # 3) Exited by itself after serving: use the exit code and the assertions.
    if ($null -eq $ExitCode) {
        return [pscustomobject]@{
            outcome       = 'unknown'
            isFailure     = $true
            raw_exit_code = $raw
            explanation   = 'process exited on its own but no exit code is available'
        }
    }
    if ($ExitCode -eq 0) {
        return [pscustomobject]@{
            outcome       = 'clean-shutdown'
            isFailure     = -not $AssertionsPassed
            raw_exit_code = $raw
            explanation   = 'exited with 0; result depends on assertions'
        }
    }
    return [pscustomobject]@{
        outcome       = 'app-error'
        isFailure     = $true
        raw_exit_code = $raw
        explanation   = 'process opened its port then exited non-zero; original code preserved'
    }
}

# Convenience: render a one-line report line that always keeps the raw code.
function Format-Outcome($Classified) {
    return ('outcome=' + $Classified.outcome +
            ' failure=' + $Classified.isFailure +
            ' raw_exit_code=' + $Classified.raw_exit_code +
            ' (' + $Classified.explanation + ')')
}
