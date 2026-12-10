# Creates the USP data directory and applies the minimum required ACL.
# Usage (elevated PowerShell):
#   .\set-data-dir-acl.ps1 [-Root 'C:\ProgramData\Unified Security Platform']
# Grants: SYSTEM full, Administrators full, Users read/execute (no write).
param(
    [string]$Root = 'C:\ProgramData\Unified Security Platform'
)

$ErrorActionPreference = 'Stop'

$system = '*S-1-5-18'
$admins = '*S-1-5-32-544'
$users  = '*S-1-5-32-545'

Write-Host "root: $Root"
New-Item -ItemType Directory -Force $Root | Out-Null

# Remove inherited ACEs so ProgramData defaults cannot grant users write access.
icacls $Root /inheritance:r | Out-Null
icacls $Root /grant:r "${system}:(OI)(CI)F" "${admins}:(OI)(CI)F" "${users}:(OI)(CI)RX" | Out-Null

foreach ($sub in @('var', 'var\wal', 'var\log')) {
    New-Item -ItemType Directory -Force (Join-Path $Root $sub) | Out-Null
}

Write-Host 'effective ACL:'
icacls $Root
Write-Host 'dump:'
icacls $Root /T | Out-String | Write-Host
