@echo off
title CAPE Server
cd /d "%~dp0"

echo.
echo   ============================================
echo     CAPE - Cache Access Profiling Explorer
echo   ============================================
echo.
echo   [1/2] Starting local server (about 5s)...

start /b "" "C:\Users\zly\AppData\Local\Python\pythoncore-3.14-64\python.exe" -m uvicorn app:app --host 127.0.0.1 --port 8000 >nul 2>&1

:wait
timeout /t 2 /nobreak >nul
curl -s -o nul http://127.0.0.1:8000/api/health
if errorlevel 1 goto wait

echo   [2/2] Server ready, opening browser...
start http://127.0.0.1:8000/
echo.
echo   Browser opened. Keep this window open = server running.
echo   Close this window = server stopped.
echo.
pause
