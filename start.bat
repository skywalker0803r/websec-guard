@echo off
setlocal
cd /d "%~dp0"
call "%~dp0scripts\run_local.bat"
exit /b %errorlevel%
