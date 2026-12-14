<#
.SYNOPSIS
    Rename the AEGIRN MySQL schema (default: usp -> aegirn) with no data loss.

.DESCRIPTION
    MySQL has no RENAME DATABASE. This script uses a single atomic RENAME TABLE
    statement, which is a metadata-only operation: all 12 tables move instantly
    and the _sqlx_migrations rows (and their checksums) move with them.

    The script also optionally renames the database user (usp_app -> aegirn_app;
    password hash is preserved by MySQL), updates AEGIRN_DATABASE_URL, and
    verifies the result with the application account.

    Requires MySQL administrator credentials. The application account only has
    privileges on the old schema and cannot perform the rename itself.

.EXAMPLE
    .\rename-database.ps1 -AdminUser root
    .\rename-database.ps1 -AdminUser root -NewDb aegirn_security -DropOldDb

.NOTES
    Stop the backend service / desktop app before running so no connection
    holds a metadata lock on the tables being renamed.
#>
param(
    [string]$AdminUser = 'root',
    [string]$NewDb = 'aegirn',
    [string]$NewUser = 'aegirn_app',
    [switch]$KeepOldUser,
    [switch]$DropOldDb,
    [switch]$NoEnvUpdate
)

$ErrorActionPreference = 'Stop'

$MySqlBin = 'C:\Program Files\MySQL\MySQL Server 8.4\bin'
$MySql = Join-Path $MySqlBin 'mysql.exe'
if (!(Test-Path -LiteralPath $MySql)) {
    $found = Get-Command mysql -ErrorAction SilentlyContinue
    if ($found) { $MySql = $found.Source } else { throw 'mysql.exe not found; set the MySqlBin path.' }
}

# --- Read current connection details from the environment -------------------
$rawUrl = [Environment]::GetEnvironmentVariable('AEGIRN_DATABASE_URL', 'User')
if (!$rawUrl) { $rawUrl = [Environment]::GetEnvironmentVariable('AEGIRN_DATABASE_URL', 'Machine') }
if (!$rawUrl) { throw 'AEGIRN_DATABASE_URL is not set.' }

$uri = [Uri]$rawUrl
$oldUser = [Uri]::UnescapeDataString($uri.UserInfo.Split(':')[0])
$oldPass = [Uri]::UnescapeDataString($uri.UserInfo.Substring($uri.UserInfo.IndexOf(':') + 1))
$oldDb = $uri.AbsolutePath.TrimStart('/')
$dbHost = $uri.Host
$dbPort = $uri.Port
$urlQuery = $uri.Query
$targetUser = if ($KeepOldUser) { $oldUser } else { $NewUser }

Write-Host "Current : $oldUser@${dbHost}:$dbPort/$oldDb"
Write-Host "Target  : $targetUser@${dbHost}:$dbPort/$NewDb"
if ($oldDb -eq $NewDb) { throw 'NewDb equals the current database name; nothing to do.' }

$secure = Read-Host "MySQL password for admin user '$AdminUser'" -AsSecureString
$AdminPassword = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))

function Invoke-MySql {
    param([string]$Sql, [string]$AsUser = $AdminUser, [string]$Password = $AdminPassword)
    $env:MYSQL_PWD = $Password
    try {
        $out = & $MySql -h $dbHost -P $dbPort -u $AsUser --default-character-set=utf8mb4 -N -e $Sql 2>&1
        if ($LASTEXITCODE -ne 0) { throw "mysql failed: $out" }
        return $out
    }
    finally { Remove-Item Env:\MYSQL_PWD -ErrorAction SilentlyContinue }
}

function Quote-Id([string]$name) { return '`' + $name.Replace('`', '``') + '`' }

# --- Preflight ---------------------------------------------------------------
Write-Host "`n[1/6] Preflight checks"
$existsOld = Invoke-MySql "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='$oldDb';"
$existsNew = Invoke-MySql "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='$NewDb';"
if ([int]$existsOld -ne 1) { throw "Source schema '$oldDb' does not exist." }
if ([int]$existsNew -ne 0) { throw "Target schema '$NewDb' already exists; aborting to avoid data loss." }

$tablesRaw = Invoke-MySql "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA='$oldDb' ORDER BY TABLE_NAME;"
$tables = @($tablesRaw | Where-Object { $_ -and $_.ToString().Trim() } | ForEach-Object { $_.ToString().Trim() })
if ($tables.Count -eq 0) { throw "No tables found in '$oldDb'." }
$connections = Invoke-MySql "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE DB='$oldDb';"
if ([int]$connections -gt 0) {
    Write-Warning "$connections active connection(s) on '$oldDb'. Stop the backend/app, then retry."
    throw 'Active connections detected; aborting.'
}

# Migration files must stay byte-identical; SQLx validates checksums at startup.
Write-Host "  Tables to move: $($tables.Count)"
Write-Host "  Active connections: $connections"

# --- Execute -----------------------------------------------------------------
Write-Host "`n[2/6] Create target schema"
Invoke-MySql ("CREATE DATABASE {0} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;" -f (Quote-Id $NewDb)) | Out-Null

Write-Host "[3/6] Rename all tables atomically"
$parts = foreach ($t in $tables) {
    '{0}.{1} TO {2}.{1}' -f (Quote-Id $oldDb), (Quote-Id $t), (Quote-Id $NewDb)
}
$renameSql = 'RENAME TABLE ' + ($parts -join ', ') + ';'
Invoke-MySql $renameSql | Out-Null

Write-Host "[4/6] Align database user and grants"
if (!$KeepOldUser -and $targetUser -ne $oldUser) {
    Invoke-MySql ("RENAME USER '{0}'@'{1}' TO '{2}'@'{1}';" -f $oldUser, '127.0.0.1', $targetUser) | Out-Null
}
Invoke-MySql ("GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, INDEX, ALTER ON {0}.* TO '{1}'@'127.0.0.1';" -f (Quote-Id $NewDb), $targetUser) | Out-Null
Invoke-MySql 'FLUSH PRIVILEGES;' | Out-Null

Write-Host "[5/6] Update AEGIRN_DATABASE_URL"
$encUser = [Uri]::EscapeDataString($targetUser)
$encPass = [Uri]::EscapeDataString($oldPass)
$newUrl = '{0}://{1}:{2}@{3}:{4}/{5}{6}' -f $uri.Scheme, $encUser, $encPass, $dbHost, $dbPort, $NewDb, $urlQuery
if (!$NoEnvUpdate) {
    $scope = 'Machine'
    try { [Environment]::SetEnvironmentVariable('AEGIRN_DATABASE_URL', $newUrl, $scope) }
    catch { $scope = 'User'; [Environment]::SetEnvironmentVariable('AEGIRN_DATABASE_URL', $newUrl, $scope) }
    Write-Host "  URL updated at $scope scope (value hidden)."
} else {
    Write-Host "  Env update skipped (-NoEnvUpdate). Set it manually to: $($newUrl -replace ':[^@]+@', ':****@')"
}

Write-Host "[6/6] Verify with the application account"
$dbQ = Quote-Id $NewDb
$verifySql = "SELECT COUNT(*) FROM $dbQ.security_event;"
$verify = Invoke-MySql -Sql $verifySql -AsUser $targetUser -Password $oldPass
Write-Host "  security_event rows: $verify"
$migrSql = "SELECT GROUP_CONCAT(CONCAT(version, ':', success) ORDER BY version) FROM $dbQ._sqlx_migrations;"
$migrations = Invoke-MySql -Sql $migrSql -AsUser $targetUser -Password $oldPass
Write-Host "  migrations: $migrations"

if ($DropOldDb) {
    Write-Host "`nDropping old empty schema '$oldDb' (-DropOldDb specified)"
    Invoke-MySql ("DROP DATABASE {0};" -f (Quote-Id $oldDb)) | Out-Null
} else {
    Write-Host "`nOld schema '$oldDb' kept (empty). Drop it manually after verification if desired."
}
Write-Host "`nDONE. Restart the backend/desktop app so the new URL takes effect."
