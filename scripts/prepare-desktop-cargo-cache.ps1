#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$RepoRoot
)

$ErrorActionPreference = 'Stop'

# NOTE: do not use $PSScriptRoot inside a param() default value.
# Windows PowerShell 5.1 evaluates $PSScriptRoot to an empty string there when
# the script file uses LF line endings, which this repository enforces through
# `.gitattributes` (* text=auto eol=lf). Join-Path then throws and the launcher
# aborts before Tauri ever starts. Resolve the default in the script body instead.
if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = Join-Path $PSScriptRoot '..'
}

$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
$RepoName = Split-Path -Leaf $RepoRoot
$hasher = [Security.Cryptography.SHA256]::Create()
try {
    $repoHashBytes = $hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($RepoRoot.ToLowerInvariant()))
}
finally {
    $hasher.Dispose()
}
$RepoHash = [BitConverter]::ToString($repoHashBytes).Replace('-', '').Substring(0, 12).ToLowerInvariant()
$CacheRoot = Join-Path (Split-Path -Parent $RepoRoot) "$RepoName-cargo-cache-$RepoHash"
$CachedTarget = Join-Path $CacheRoot 'src-tauri-target'
$OwnerFile = Join-Path $CacheRoot '.aegirn-cargo-cache-owner'
$TargetPath = Join-Path $RepoRoot 'src-tauri\target'
$OwnerText = "$RepoRoot`n$CachedTarget"

if ([IO.Path]::GetPathRoot($RepoRoot) -ne [IO.Path]::GetPathRoot($CacheRoot)) {
    throw 'The external cache must be on the same volume to preserve the existing build files.'
}

$RemovedStaleJunction = $false

if (Test-Path -LiteralPath $TargetPath) {
    $targetItem = Get-Item -LiteralPath $TargetPath -Force
    if ($targetItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        $ownerValid = (Test-Path -LiteralPath $OwnerFile) -and
            ([IO.File]::ReadAllText($OwnerFile) -ceq $OwnerText) -and
            (Test-Path -LiteralPath $CachedTarget)
        if ($ownerValid) {
            Write-Output "Desktop Cargo cache already uses $CachedTarget"
            exit 0
        }

        # Stale or dangling junction: the link does not match this repository's
        # expected cache. Remove ONLY the reparse point itself -- a non-recursive
        # delete on a junction deletes the link, never the contents it pointed to
        # (equivalent to `cmd /c rmdir`). Then fall through and recreate the
        # junction against the expected cache path.
        Write-Output ("Stale src-tauri/target junction detected (points to: {0})." -f $targetItem.Target)
        Write-Output 'Removing the junction link only; its contents are never touched.'
        [IO.Directory]::Delete($TargetPath, $false)
        if (Test-Path -LiteralPath $TargetPath) {
            throw 'Failed to remove the stale src-tauri/target junction. No further changes were made.'
        }
        $RemovedStaleJunction = $true
    }

    # Re-check: a stale junction was just removed, so src-tauri/target no longer
    # exists and the "real directory" relocation below must be skipped.
    if (Test-Path -LiteralPath $TargetPath) {
        if (!(Test-Path -LiteralPath (Join-Path $TargetPath 'debug')) -and
            !(Test-Path -LiteralPath (Join-Path $TargetPath 'release')) -and
            !(Test-Path -LiteralPath (Join-Path $TargetPath '.rustc_info.json'))) {
            throw 'src-tauri/target does not look like a Cargo target directory. No changes were made.'
        }

        if (Test-Path -LiteralPath $CacheRoot) {
            throw 'The external cache path already exists without an ownership record. No files were changed.'
        }

        $busyProcesses = Get-Process cargo, rustc, aegirn-desktop -ErrorAction SilentlyContinue
        if ($busyProcesses) {
            throw 'A Cargo, Rust compiler, or desktop process is running. Close it and retry cache preparation.'
        }

        $driveLetter = [IO.Path]::GetPathRoot($RepoRoot).TrimEnd('\').TrimEnd(':')
        $volume = Get-Volume -DriveLetter $driveLetter
        if (!$volume -or $volume.FileSystem -ne 'NTFS') {
            throw 'The project volume is not confirmed as NTFS. The cache has not been moved.'
        }

        New-Item -ItemType Directory -Path $CacheRoot | Out-Null
        try {
            Move-Item -LiteralPath $TargetPath -Destination $CachedTarget
            [IO.File]::WriteAllText($OwnerFile, $OwnerText, [Text.UTF8Encoding]::new($false))
            New-Item -ItemType Junction -Path $TargetPath -Target $CachedTarget | Out-Null
        }
        catch {
            if (!(Test-Path -LiteralPath $TargetPath) -and (Test-Path -LiteralPath $CachedTarget)) {
                Move-Item -LiteralPath $CachedTarget -Destination $TargetPath
            }
            if (Test-Path -LiteralPath $OwnerFile) {
                Remove-Item -LiteralPath $OwnerFile
            }
            if (Test-Path -LiteralPath $CacheRoot) {
                $cacheChildren = Get-ChildItem -LiteralPath $CacheRoot -Force
                if ($cacheChildren.Count -eq 0) {
                    Remove-Item -LiteralPath $CacheRoot
                }
            }
            throw
        }

        if (!(Test-Path -LiteralPath (Join-Path $TargetPath 'debug'))) {
            throw 'The relocated target is not reachable through src-tauri/target.'
        }
    }
}
if (!(Test-Path -LiteralPath $TargetPath)) {
    if (Test-Path -LiteralPath $CachedTarget) {
        if (!$RemovedStaleJunction) {
            throw 'A cache directory already exists without src-tauri/target. No files were changed.'
        }
        # Stale-junction recovery: the expected cache directory survived on disk
        # (e.g. only the ownership record was lost). Reuse it as-is and recreate
        # the junction plus the ownership record.
        [IO.File]::WriteAllText($OwnerFile, $OwnerText, [Text.UTF8Encoding]::new($false))
        New-Item -ItemType Junction -Path $TargetPath -Target $CachedTarget | Out-Null
        Write-Output "Recreated src-tauri/target junction -> $CachedTarget"
    }
    elseif (Test-Path -LiteralPath $CacheRoot) {
        throw 'A cache directory already exists without src-tauri/target. No files were changed.'
    }
    else {
        New-Item -ItemType Directory -Path $CacheRoot | Out-Null
        try {
            New-Item -ItemType Directory -Path $CachedTarget | Out-Null
            [IO.File]::WriteAllText($OwnerFile, $OwnerText, [Text.UTF8Encoding]::new($false))
            New-Item -ItemType Junction -Path $TargetPath -Target $CachedTarget | Out-Null
        }
        catch {
            if (Test-Path -LiteralPath $OwnerFile) {
                Remove-Item -LiteralPath $OwnerFile
            }
            if ((Test-Path -LiteralPath $CachedTarget) -and
                (Get-ChildItem -LiteralPath $CachedTarget -Force).Count -eq 0) {
                Remove-Item -LiteralPath $CachedTarget
            }
            if ((Test-Path -LiteralPath $CacheRoot) -and
                (Get-ChildItem -LiteralPath $CacheRoot -Force).Count -eq 0) {
                Remove-Item -LiteralPath $CacheRoot
            }
            throw
        }
    }
}

Write-Output "Desktop Cargo cache ready at $CachedTarget"
