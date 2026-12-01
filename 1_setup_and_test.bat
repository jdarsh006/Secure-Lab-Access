@echo off
setlocal
cd /d "%~dp0"
title Secure Lab Access - 1 setup and tests
echo ============================================================
echo  Secure Lab Access - setup and automated tests
echo  Folder: %CD%
echo ============================================================
echo.
if not exist "server.py" (
  echo ERROR: this file must be in the folder that contains server.py
  goto :end
)
set "PY=python"
python --version >nul 2>&1
if errorlevel 1 set "PY=py -3"
%PY% --version >nul 2>&1
if errorlevel 1 (
  echo ERROR: Python was not found. Install Python 3.11 or newer from python.org
  echo and tick "Add python.exe to PATH" in the installer, then run this again.
  goto :end
)
if exist ".venv\Scripts\python.exe" (
  echo [1/5] Virtual environment already exists.
) else (
  echo [1/5] Creating the virtual environment...
  %PY% -m venv .venv
  if errorlevel 1 goto :fail
)
call ".venv\Scripts\activate.bat"
echo [2/5] Installing packages. The first time this takes a minute or two...
python -m pip install --upgrade pip --quiet --disable-pip-version-check
python -m pip install -r requirements.txt --quiet --disable-pip-version-check
if errorlevel 1 goto :fail
if exist ".env" (
  echo [3/5] .env already exists, kept unchanged.
) else (
  echo [3/5] Creating .env with fresh secret keys...
  python scripts\generate_secrets.py --output .env
  if errorlevel 1 goto :fail
)
if exist "certs\server.crt" (
  echo [4/5] Certificates already exist, kept unchanged.
) else (
  echo [4/5] Creating the lab CA and the server certificate...
  python scripts\generate_certs.py
  if errorlevel 1 goto :fail
)
if not exist "evidence" mkdir evidence
echo [5/5] Running the automated test suite...
python --version > evidence\environment.txt
python -c "import platform, ssl; print(platform.platform()); print(ssl.OPENSSL_VERSION)" >> evidence\environment.txt
python -m pip freeze >> evidence\environment.txt
python -m pytest -v tests > evidence\test_report.txt 2>&1
set "RC=%ERRORLEVEL%"
echo.
powershell -NoProfile -Command "Get-Content 'evidence\test_report.txt' -Tail 3"
echo.
if "%RC%"=="0" (
  echo SUCCESS: all tests passed. Saved to evidence\test_report.txt
  echo Next: double-click 2_create_admin.bat
) else (
  echo Some tests did not pass. See evidence\test_report.txt for the failing test.
)
goto :end
:fail
echo.
echo SETUP STOPPED: the step above failed. Read the message above, fix it, then run this file again.
:end
echo.
pause
