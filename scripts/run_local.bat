@echo off
setlocal
title WebSec Guard Launcher
cd /d "%~dp0\.."
set "DASH_PORT=8090"

echo [1/5] Checking Python...
set "PYTHON_CMD="
where py >nul 2>nul
if errorlevel 1 goto :check_python_path
for %%V in (3.12 3.13 3.11 3.14) do call :try_python "py -%%V"
:check_python_path
if not defined PYTHON_CMD call :try_python "python"
if not defined PYTHON_CMD (
    echo Python 3.11+ was not found. Attempting to install Python with winget...
    where winget >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] winget is unavailable. Install Python 3.12 manually, then run start.bat again.
        pause
        exit /b 1
    )
    winget install --id Python.Python.3.12 -e --source winget --accept-package-agreements --accept-source-agreements
    if exist "%LocalAppData%\Programs\Python\Python312\python.exe" call :try_python "%LocalAppData%\Programs\Python\Python312\python.exe"
    if not defined PYTHON_CMD call :try_python "py -3.12"
    if not defined PYTHON_CMD call :try_python "python"
)
if not defined PYTHON_CMD (
    echo [ERROR] Python 3.11+ could not be started.
    echo Close this window, reopen it, and run start.bat again.
    pause
    exit /b 1
)
echo Using Python: %PYTHON_CMD%

echo [2/5] Preparing virtual environment...
if exist ".venv" if not exist ".venv\Scripts\python.exe" (
    echo Removing incomplete .venv...
    rmdir /s /q ".venv"
)
if not exist ".venv\Scripts\python.exe" (
    %PYTHON_CMD% -m venv .venv
)
".venv\Scripts\python.exe" -c "import sys" >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Failed to create a usable .venv with %PYTHON_CMD%.
    echo Delete the .venv folder and run start.bat again.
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
".venv\Scripts\python.exe" -c "import json,re,secrets; from pathlib import Path; p=Path('.env'); text=p.read_text(); m=re.search(r'(?m)^API_KEY=(.*)$', text); key=m.group(1).strip() if m else ''; text=text if m else 'API_KEY='+chr(10)+text; key=key if key and key!='change-this-api-key' else secrets.token_urlsafe(48); text=re.sub(r'(?m)^API_KEY=.*$', 'API_KEY='+key, text); text=re.sub(r'(?m)^CORS_ORIGINS=.*$', 'CORS_ORIGINS=http://127.0.0.1:%DASH_PORT%,http://localhost:%DASH_PORT%', text); text=text if re.search(r'(?m)^CORS_ORIGINS=', text) else text.rstrip(chr(10))+chr(10)+'CORS_ORIGINS=http://127.0.0.1:%DASH_PORT%,http://localhost:%DASH_PORT%'+chr(10); p.write_text(text); Path('docs/runtime-config.js').write_text('window.WEBSEC_GUARD_CONFIG = ' + json.dumps({'apiUrl':'http://127.0.0.1:8000','apiKey':key}) + ';')"
if errorlevel 1 (
    echo [ERROR] Failed to prepare API key configuration.
    pause
    exit /b 1
)

echo [4/5] Starting API, worker, and dashboard...
start "WebSec-API" cmd /k ""%CD%\.venv\Scripts\python.exe" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"
start "WebSec-Worker" cmd /k ""%CD%\.venv\Scripts\huey_consumer.exe" backend.worker.huey -k thread -w 2"
start "WebSec-Dashboard" cmd /k ""%CD%\.venv\Scripts\python.exe" -m http.server %DASH_PORT% --directory docs"

echo [5/5] Waiting for services...
powershell -NoProfile -Command "Start-Sleep -Seconds 4"
start "" "http://127.0.0.1:%DASH_PORT%/"

echo.
echo WebSec Guard launched.
echo API: http://127.0.0.1:8000
echo Dashboard: http://127.0.0.1:%DASH_PORT%
echo Close the three service windows to stop the application.
pause
exit /b 0

:try_python
if defined PYTHON_CMD exit /b 0
set "_PYOK="
for /f "delims=" %%R in ('%~1 -c "import sys; print('PYOK' if sys.version_info >= (3, 11) else 'OLD')" 2^>nul') do (
    if "%%R"=="PYOK" set "_PYOK=1"
)
if defined _PYOK set "PYTHON_CMD=%~1"
set "_PYOK="
exit /b 0
