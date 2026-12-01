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
title Secure Lab Access - 7b benchmark, 10 repeats
echo This repeats the benchmark with 10 runs per file size, for steadier statistics.
echo It takes about 10 minutes. Close the server window and other heavy programs first.
echo Results are saved as evidence\benchmark_r10_results.* - the 5-run files are kept.
echo.
pause
python benchmark.py --repeats 10 --out evidence\benchmark_r10_results.csv --chart evidence\benchmark_r10_results.png
echo.
echo Saved the 10-repeat benchmark files in the evidence folder.
pause
