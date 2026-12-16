# Creates the AEGIRN data directory and applies the minimum required ACL.
# Usage (elevated PowerShell):
#   .\set-data-dir-acl.ps1 [-Root 'C:\ProgramData\AEGIRN Security']
# Grants: SYSTEM full, Administrators full, Users traverse-only on root (no inheritance, no write).
param(
    [string]$Root = 'C:\ProgramData\AEGIRN Security'
)

$ErrorActionPreference = 'Stop'

$system = '*S-1-5-18'
$admins = '*S-1-5-32-544'
$users  = '*S-1-5-32-545'

Write-Host "root: $Root"
New-Item -ItemType Directory -Force $Root | Out-Null

# Remove inherited ACEs so ProgramData defaults cannot grant users write access.
icacls $Root /inheritance:r | Out-Null
icacls $Root /grant:r "${system}:(OI)(CI)F" "${admins}:(OI)(CI)F" "${users}:(RX)" | Out-Null

foreach ($sub in @('var', 'var\wal', 'var\log')) {
    New-Item -ItemType Directory -Force (Join-Path $Root $sub) | Out-Null
}

Write-Host 'effective ACL:'
icacls $Root
Write-Host 'dump:'
icacls $Root /T | Out-String | Write-Host
