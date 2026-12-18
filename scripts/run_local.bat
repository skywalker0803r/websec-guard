@echo off
setlocal
title WebSec Guard Launcher
cd /d "%~dp0\.."

echo [1/5] Checking Python...
set "PYTHON_CMD="
where py >nul 2>nul
if not errorlevel 1 (
    for %%V in (3.11 3.12 3.13 3.14) do (
        if not defined PYTHON_CMD (
            py -%%V -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
            if not errorlevel 1 set "PYTHON_CMD=py -%%V"
        )
    )
)
if not defined PYTHON_CMD (
    where python >nul 2>nul
    if not errorlevel 1 (
        python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
        if not errorlevel 1 set "PYTHON_CMD=python"
    )
)
if not defined PYTHON_CMD (
    echo Python 3.11+ was not found. Attempting to install Python with winget...
    where winget >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] winget is unavailable. Install Python 3.11+ manually, then run start.bat again.
        pause
        exit /b 1
    )
    winget install --id Python.Python.3.11 -e --source winget --accept-package-agreements --accept-source-agreements
    if errorlevel 1 (
        echo [ERROR] Automatic Python installation failed.
        pause
        exit /b 1
    )
    set "PYTHON_CMD="
    if exist "%LocalAppData%\Programs\Python\Python311\python.exe" set PYTHON_CMD="%LocalAppData%\Programs\Python\Python311\python.exe"
    if not defined PYTHON_CMD if exist "%ProgramFiles%\Python311\python.exe" set PYTHON_CMD="%ProgramFiles%\Python311\python.exe"
    if not defined PYTHON_CMD (
        where python >nul 2>nul
        if not errorlevel 1 python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
        if not errorlevel 1 set "PYTHON_CMD=python"
    )
)
if not defined PYTHON_CMD (
    echo [ERROR] Python 3.11+ was installed or detected but could not be started.
    echo Close this window, reopen Windows, and run start.bat again.
    pause
    exit /b 1
)

echo [2/5] Preparing virtual environment...
if not exist ".venv\Scripts\python.exe" (
    %PYTHON_CMD% -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create .venv.
        pause
        exit /b 1
    )
)
if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] .venv was created without a usable Python executable.
    pause
    exit /b 1
)

echo [3/5] Installing dependencies (first run may take a few minutes)...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Dependency installation failed. Check internet access and the messages above.
    pause
    exit /b 1
)

if not exist ".env" (
    copy /y ".env.example" ".env" >nul
)
echo Generating API key when needed...
".venv\Scripts\python.exe" -c "import json,re,secrets; from pathlib import Path; p=Path('.env'); text=p.read_text(); m=re.search(r'(?m)^API_KEY=(.*)$', text); key=m.group(1).strip() if m else ''; text=text if m else 'API_KEY='+chr(10)+text; key=key if key and key!='change-this-api-key' else secrets.token_urlsafe(48); text=re.sub(r'(?m)^API_KEY=.*$', 'API_KEY='+key, text); p.write_text(text); Path('docs/runtime-config.js').write_text('window.WEBSEC_GUARD_CONFIG = ' + json.dumps({'apiUrl':'http://127.0.0.1:8000','apiKey':key}) + ';')"
if errorlevel 1 (
    echo [ERROR] Failed to prepare API key configuration.
    pause
    exit /b 1
)

echo [4/5] Starting API, worker, and dashboard...
start "WebSec-API" cmd /k ""%CD%\.venv\Scripts\python.exe" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"
start "WebSec-Worker" cmd /k ""%CD%\.venv\Scripts\huey_consumer.exe" backend.worker.huey -k thread -w 2"
start "WebSec-Dashboard" cmd /k ""%CD%\.venv\Scripts\python.exe" -m http.server 8080 --directory docs"

echo [5/5] Waiting for services...
powershell -NoProfile -Command "Start-Sleep -Seconds 4"
start "" "http://127.0.0.1:8080/"

echo.
echo WebSec Guard launched.
echo API: http://127.0.0.1:8000
echo Dashboard: http://127.0.0.1:8080
echo Close the three service windows to stop the application.
pause
exit /b 0
