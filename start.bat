@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion

set "NGROK=%LOCALAPPDATA%\Microsoft\WinGet\Packages\Ngrok.Ngrok_Microsoft.Winget.Source_8wekyb3d8bbwe\ngrok.exe"
set PYTHONIOENCODING=utf-8

:: Read port from config.json
for /f "usebackq delims=" %%i in (`powershell -Command "(Get-Content config.json -Encoding UTF8 | ConvertFrom-Json).port"`) do set "CFG_PORT=%%i"

:: Check if already running
netstat -ano 2>nul | find ":%CFG_PORT%" | find "LISTENING" >nul
if !errorlevel! equ 0 (
    echo [SKIP] Port %CFG_PORT% already in use — already running
    timeout /t 3 /nobreak >nul
    exit /b 0
)

echo Launching Ngrok Proxy...

:: Auto-detect HTTPS from config.json
for /f "usebackq delims=" %%i in (`powershell -Command "(Get-Content config.json -Encoding UTF8 | ConvertFrom-Json).use_https"`) do set "USE_HTTPS=%%i"
if /i "%USE_HTTPS%"=="True" (
    set "NGROK_UPSTREAM=https://localhost:%CFG_PORT%"
) else (
    set "NGROK_UPSTREAM=%CFG_PORT%"
)

powershell -Command "$p=Start-Process python -ArgumentList 'server.py' -WindowStyle Hidden -PassThru; $p.Id | Out-File -Encoding ascii pid_server.pid"
if errorlevel 1 (
    echo ERROR: server failed
    pause
    exit /b 1
)

ping -n 3 127.0.0.1 >nul

powershell -Command "$p=Start-Process '%NGROK%' -ArgumentList 'http','%NGROK_UPSTREAM%' -WindowStyle Hidden -PassThru; $p.Id | Out-File -Encoding ascii pid_ngrok.pid"
if errorlevel 1 (
    echo ERROR: ngrok failed
    pause
    exit /b 1
)

echo Done - closing in 10s
powershell -NoProfile -Command "try { $r=Invoke-RestMethod http://localhost:4040/api/tunnels; Write-Host 'Ngrok URL:' $r.tunnels[0].public_url } catch { Write-Host 'Ngrok URL: (waiting) http://127.0.0.1:4040' }"
ping -n 11 127.0.0.1 >nul
exit
