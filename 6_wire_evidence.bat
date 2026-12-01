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
title Secure Lab Access - 6 wire evidence
netstat -an | findstr /C:":8443" | findstr /C:"LISTENING" >nul
if errorlevel 1 (
  echo The server is not running. Starting it in a new window...
  start "SLA server" "%~dp04_start_server.bat"
  timeout /t 5 >nul
)
if exist "evidence\wire_capture.bin" del "evidence\wire_capture.bin"
echo Starting the recording relay...
start "SLA relay" /min cmd /c "call .venv\Scripts\activate.bat && python scripts\wire_tap.py relay --once --listen 8444 --forward 127.0.0.1:8443 --out evidence\wire_capture.bin"
timeout /t 3 >nul
echo.
echo A client window opens next, connected THROUGH the recording relay. In it:
echo   1. login demo_researcher   and type its password
echo   2. msg hello lab
echo   3. ls
echo   4. download plate-reader-run-01.csv check.csv
echo   5. quit
echo.
pause
start "SLA client via relay" /wait cmd /c "call .venv\Scripts\activate.bat && python client.py --port 8444"
timeout /t 3 >nul
echo.
echo Now type the values that must NOT be visible on the network.
echo They are only used to search the recording; the report masks them.
set "PW="
set "MSG="
set /p "PW=Password you logged in with: "
set /p "MSG=Text you sent with msg, for example hello lab: "
echo.
python scripts\wire_tap.py analyze evidence\wire_capture.bin --find "%PW%" --find "%MSG%" --find "absorbance_450nm" --report evidence\wire_report.txt
echo.
echo Saved evidence\wire_report.txt
pause
