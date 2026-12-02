@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%AmneziaFix.ps1" %*
if errorlevel 1 (
    echo.
    echo [ERROR] AmneziaFix exited with an error.
    pause
)
