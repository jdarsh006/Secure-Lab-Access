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
title Secure Lab Access - 7 benchmark
echo This measures files from 1 KiB to 64 MiB, 5 runs each. It takes a few minutes.
echo Close other heavy programs first for steadier numbers.
echo The server does not need to be running for this.
echo.
pause
python benchmark.py --out evidence\benchmark_results.csv --chart evidence\benchmark_results.png
echo.
echo Saved the benchmark files in the evidence folder.
pause
