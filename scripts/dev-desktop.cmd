@echo off
REM USP desktop console launcher (development mode)
REM Use a same-volume Cargo cache outside the repository while preserving Cargo's target path.
cd /d "%~dp0.."
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\prepare-desktop-cargo-cache.ps1"
if errorlevel 1 exit /b 1
call frontend\node_modules\.bin\tauri.cmd dev
