@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion

echo Stopping Ngrok Proxy...

:: Read port from config.json
for /f "usebackq delims=" %%i in (`powershell -Command "(Get-Content config.json -Encoding UTF8 | ConvertFrom-Json).port"`) do set "CFG_PORT=%%i"

:: Kill by PID file first (fast path for normal stop)
if exist pid_server.pid (
    set /p SPID=<pid_server.pid
    taskkill /PID !SPID! /F >nul 2>&1
    if !errorlevel! equ 0 (echo   Server PID !SPID! stopped) else (echo   Server PID !SPID! already gone)
)

:: Kill all ngrok processes (all belong to this project)
taskkill /IM ngrok.exe /F >nul 2>&1
echo   ngrok cleaned

:: Fallback: kill anything still listening on our port (catches orphans)
for /f "tokens=5" %%a in ('netstat -ano 2^>nul ^| find ":%CFG_PORT%" ^| find "LISTENING"') do (
    taskkill /PID %%a /F >nul 2>&1
    echo   Orphan PID %%a on port %CFG_PORT% killed
)

del pid_server.pid 2>nul
del pid_ngrok.pid 2>nul
echo Done
