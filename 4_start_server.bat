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
title Secure Lab Access - SERVER - close this window to stop it
echo Starting the server on port 8443. Leave this window open.
echo To stop it, press Ctrl+C or close the window.
echo.
python server.py
pause
