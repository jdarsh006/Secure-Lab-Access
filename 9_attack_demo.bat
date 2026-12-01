@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\activate.bat" (
  echo The project is not set up yet. Double-click 1_setup_and_test.bat first.
  pause
  exit /b 1
)
call ".venv\Scripts\activate.bat"
title Secure Lab Access - 9 attack demonstration
echo ============================================================
echo  Attack demonstration
echo  Each test starts its own private TLS server and attacks it:
echo    - tampered ciphertext and header bits
echo    - three attacks in a row on one session
echo    - a replayed request
echo    - a download corrupted in transit
echo    - a disabled account with a live session
echo    - a TLS 1.2-only client and a wrong server hostname
echo    - plaintext sent after login
echo    - admin log review that must show no secrets
echo  PASSED means the attack was stopped.
echo ============================================================
echo.
python -m pytest -v -p no:cacheprovider tests -k "tampered or security_failures or replay or corrupted_download or disabled_account or tls12 or wrong_hostname or plaintext or admin_reviews"
echo.
if exist "evidence\wire_report.txt" (
  echo ------------------------------------------------------------
  echo  Saved network capture report: evidence\wire_report.txt
  echo ------------------------------------------------------------
  type "evidence\wire_report.txt"
)
echo.
pause
