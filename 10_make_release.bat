@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Secure Lab Access - 10 make the release
rem The release tag. For a corrected re-release, change this to v1.1 and run again.
set "TAG=v1.0"

if not exist ".venv\Scripts\activate.bat" (
  echo The project is not set up yet. Double-click 1_setup_and_test.bat first.
  pause
  exit /b 1
)
call ".venv\Scripts\activate.bat"

git --version >nul 2>&1
if errorlevel 1 (
  echo Git is not installed. Install "Git for Windows" from https://git-scm.com/download/win
  echo with the default options, then double-click this file again.
  pause
  exit /b 1
)

echo ============================================================
echo  Secure Lab Access - make release %TAG%
echo  Folder: %CD%
echo ============================================================
echo.
if not exist ".git" (
  echo Creating the Git repository...
  git init -q
  git symbolic-ref HEAD refs/heads/main
)

echo [1/6] Checking for secrets and private files...
echo.
python scripts\release_check.py --report evidence\release_check.txt
if errorlevel 1 (
  echo.
  echo STOPPED: fix the problems listed above, then run this file again.
  pause
  exit /b 1
)
echo.

echo [2/6] Checking your Git name and email...
git config user.name >nul 2>&1
if not errorlevel 1 goto :have_identity
set "GITNAME="
set "GITMAIL="
set /p "GITNAME=Your name for the commit, for example Darshan J: "
set /p "GITMAIL=Your email for the commit: "
git config user.name "%GITNAME%"
git config user.email "%GITMAIL%"
:have_identity
echo.

echo [3/6] Committing the files...
git add -A
if errorlevel 1 goto :fail
git diff --cached --quiet
if not errorlevel 1 (
  echo No changes since the last commit.
  goto :tag
)
> ".git\RELEASE_MSG.txt" echo Secure Lab Access %TAG%: final submission for Project A
>>".git\RELEASE_MSG.txt" echo.
>>".git\RELEASE_MSG.txt" echo Code, tests, helper scripts, documents and evaluation evidence.
>>".git\RELEASE_MSG.txt" echo Secrets, certificates and runtime data are excluded by .gitignore
>>".git\RELEASE_MSG.txt" echo and were checked by scripts\release_check.py.
>>".git\RELEASE_MSG.txt" echo.
>>".git\RELEASE_MSG.txt" echo Co-Authored-By: Claude Opus 5.5 ^<noreply@anthropic.com^>
>>".git\RELEASE_MSG.txt" echo Claude-Session: https://claude.ai/code/session_01R65gqtboEzvSsieijNs5RH
git commit -q -F ".git\RELEASE_MSG.txt"
if errorlevel 1 goto :fail
git branch -M main

:tag
echo.
echo [4/6] Tagging %TAG%...
git rev-parse -q --verify "refs/tags/%TAG%" >nul
if not errorlevel 1 (
  echo Tag %TAG% already exists and is kept. For a new release, edit TAG at the top of this file.
) else (
  git tag -a %TAG% -m "Secure Lab Access %TAG%: final submission"
  if errorlevel 1 goto :fail
)

echo.
echo [5/6] Building the release zip from tag %TAG%...
if not exist "release" mkdir release
git archive --format=zip --prefix=secure-lab-access/ -o "release\secure-lab-access-%TAG%.zip" %TAG%
if errorlevel 1 goto :fail
echo Saved release\secure-lab-access-%TAG%.zip
echo.
echo Files in this release:
git ls-tree -r --name-only %TAG%

echo.
echo [6/6] Optional: upload to GitHub, GitLab or your university's Git server.
git remote get-url origin >nul 2>&1
if not errorlevel 1 goto :push
echo First create an EMPTY private repository on the website (no README, no licence),
echo copy its HTTPS address, and paste it below. Press Enter on its own to skip.
set "URL="
set /p "URL=Repository address: "
if "%URL%"=="" goto :done
git remote add origin "%URL%"
if errorlevel 1 goto :fail
:push
echo Uploading. A browser window may open so you can sign in...
git push -u origin main
if errorlevel 1 goto :pushfail
git push origin %TAG%
if errorlevel 1 goto :pushfail
echo Uploaded branch main and tag %TAG%.
goto :done

:pushfail
echo.
echo The upload did not finish. Your local release and zip are still complete.
echo Check the address and your sign-in, then run this file again to retry.
goto :done

:fail
echo.
echo RELEASE STOPPED: the step above failed. Read the message above, fix it, then run this file again.
pause
exit /b 1

:done
echo.
echo ============================================================
echo  Release %TAG% is ready:
echo    - Git repository in this folder, commit tagged %TAG%
echo    - release\secure-lab-access-%TAG%.zip  (submit this if asked for an export)
echo    - evidence\release_check.txt           (the secrets check result)
echo ============================================================
pause
