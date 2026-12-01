@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Secure Lab Access - 11 update GitHub
if not exist ".venv\Scripts\activate.bat" (
  echo The project is not set up yet. Double-click 1_setup_and_test.bat first.
  pause
  exit /b 1
)
call ".venv\Scripts\activate.bat"
git --version >nul 2>&1
if errorlevel 1 (
  echo Git is not installed. Install "Git for Windows" from https://git-scm.com/download/win
  pause
  exit /b 1
)
if not exist ".git" (
  echo No release has been made yet. Double-click 10_make_release.bat first.
  pause
  exit /b 1
)
git remote get-url origin >nul 2>&1
if errorlevel 1 (
  echo This folder is not connected to GitHub yet. Run 10_make_release.bat and paste the address at step 6.
  pause
  exit /b 1
)

echo ============================================================
echo  Secure Lab Access - send the latest changes to GitHub
echo  Existing release tags are not changed.
echo ============================================================
echo.
echo [1/3] Checking for secrets and private files...
echo.
python scripts\release_check.py --report evidence\release_check.txt
if errorlevel 1 (
  echo.
  echo STOPPED: fix the problems listed above, then run this file again.
  pause
  exit /b 1
)
echo.
echo [2/3] Committing changed files...
git add -A
if errorlevel 1 goto :fail
git diff --cached --quiet
if not errorlevel 1 (
  echo No changes to send: GitHub already has the latest files.
  goto :done
)
echo Changed files:
git diff --cached --name-status
> ".git\UPDATE_MSG.txt" echo Update documents and evidence
>>".git\UPDATE_MSG.txt" echo.
>>".git\UPDATE_MSG.txt" echo Latest versions of the submission documents and evidence files.
>>".git\UPDATE_MSG.txt" echo Checked by scripts\release_check.py before committing.
>>".git\UPDATE_MSG.txt" echo.
>>".git\UPDATE_MSG.txt" echo Co-Authored-By: Claude Opus 5.5 ^<noreply@anthropic.com^>
>>".git\UPDATE_MSG.txt" echo Claude-Session: https://claude.ai/code/session_01R65gqtboEzvSsieijNs5RH
git commit -q -F ".git\UPDATE_MSG.txt"
if errorlevel 1 goto :fail
echo.
echo [3/3] Uploading to GitHub...
git push origin main
if errorlevel 1 (
  echo.
  echo The upload did not finish. Your changes are saved locally; check your sign-in and run this file again.
  goto :done
)
echo.
echo Done: GitHub now shows the latest files on the main branch.
goto :done

:fail
echo.
echo STOPPED: the step above failed. Read the message above, fix it, then run this file again.
pause
exit /b 1

:done
echo.
pause
