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
title Secure Lab Access - 8 verify the audit log
python audit.py verify > evidence\audit_verify.txt
type evidence\audit_verify.txt
python audit.py tail -n 40 > evidence\audit_tail.txt
echo.
echo Saved evidence\audit_verify.txt and evidence\audit_tail.txt
pause
