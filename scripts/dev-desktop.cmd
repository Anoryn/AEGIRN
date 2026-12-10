@echo off
REM USP desktop console launcher (development mode)
REM Must be run from any location; this script cd's to project root.
cd /d "D:\Unified Security Platform"
call frontend\node_modules\.bin\tauri.cmd dev
