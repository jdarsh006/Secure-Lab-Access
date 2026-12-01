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
title Secure Lab Access - 2 create the first Admin
echo Create the first Admin account.
echo Choose a username, then a password of at least 12 characters
echo that does not contain the username. The password stays hidden while you type.
echo.
python server.py --init-admin
echo.
echo Next: double-click 3_load_demo_data.bat
pause
