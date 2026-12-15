@echo off
REM ============================================================================
REM AEGIRN frontend dev process (normal user rights, no elevation)
REM
REM Started by dev-desktop.cmd through explorer.exe, so this runs at the
REM interactive user's medium integrity level and never inherits the admin
REM UAC token. The backend is the Windows service AegirnService; the frontend
REM only connects to 127.0.0.1:8787.
REM
REM Equivalent to running `npm run tauri dev` at the repo root: the Tauri CLI
REM needs the repo root as working directory to find src-tauri/tauri.conf.json.
REM ============================================================================
setlocal
cd /d "%~dp0.."

echo [aegirn-ui] working directory: %CD%
echo [aegirn-ui] starting Tauri dev (unelevated)...
call frontend\node_modules\.bin\tauri.cmd dev
set "EXIT_CODE=%errorlevel%"

echo.
if not "%EXIT_CODE%"=="0" (
    echo [aegirn-ui] tauri dev exited with code %EXIT_CODE%.
) else (
    echo [aegirn-ui] tauri dev exited.
)
echo The backend service keeps running. Stop it with: sc stop AegirnService
pause
endlocal & exit /b %EXIT_CODE%
