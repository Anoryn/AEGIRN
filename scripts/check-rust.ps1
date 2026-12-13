#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Package = 'usp-app'
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Push-Location (Join-Path $RepoRoot 'backend')
try {
    & cargo check --locked --package $Package
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}
finally {
    Pop-Location
}
