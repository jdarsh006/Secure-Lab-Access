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
title Secure Lab Access - 3 load demo data
python scripts\seed_demo.py
echo.
echo Write the demo passwords above somewhere private. Keep them out of screenshots.
echo Next: double-click 4_start_server.bat and leave that window open.
pause
