@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\activate.bat" (
  echo The project is not set up yet. Double-click 1_setup_and_test.bat first.
  pause
  exit /b 1
)
call ".venv\Scripts\activate.bat"
if not exist "evidence" mkdir evidence
title Secure Lab Access - CLIENT
echo Type: login demo_researcher   (or your admin name), then help for all commands.
echo.
python client.py
pause
