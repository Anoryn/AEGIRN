@echo off
REM ============================================================================
REM AEGIRN 前端开发进程（普通用户权限，禁用提权）
REM
REM 由 dev-desktop.cmd 通过 explorer.exe 启动，因此运行在交互式用户的中等
REM 完整性级别：不继承管理员的 UAC 提权令牌。后端是 Windows 服务
REM AegirnService，前端只连接 127.0.0.1:8787。
REM
REM 等价于在仓库根目录执行 `npm run tauri dev`：Tauri CLI 需要以仓库根为
REM 工作目录才能找到 src-tauri/tauri.conf.json。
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
