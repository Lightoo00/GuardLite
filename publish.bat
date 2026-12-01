@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "REPO_URL=https://github.com/Lightoo00/GuardLite.git"
set "BRANCH=main"

echo ======================================
echo       GuardLite GitHub Publisher
echo ======================================
echo.

where git >nul 2>&1
if errorlevel 1 (
    echo ERROR: Git is not installed or not in PATH.
    echo Install Git for Windows, then run publish.bat again.
    goto :fail
)

REM Set a usable commit identity only if Git has no identity configured.
git config user.name >nul 2>&1
if errorlevel 1 git config user.name "Lightoo00"
git config user.email >nul 2>&1
if errorlevel 1 git config user.email "Lightoo00@users.noreply.github.com"

REM Initialize local repository if this is a fresh project folder.
if not exist ".git" (
    echo Initializing local Git repository...
    git init || goto :fail
)

git branch -M "%BRANCH%" || goto :fail

REM Make sure origin points to the correct GitHub repository.
git remote get-url origin >nul 2>&1
if errorlevel 1 (
    git remote add origin "%REPO_URL%" || goto :fail
) else (
    git remote set-url origin "%REPO_URL%" || goto :fail
)

REM Save the current project files as a commit before synchronizing.
git add -A || goto :fail
git diff --cached --quiet
if errorlevel 1 (
    git commit -m "Update GuardLite" || goto :fail
) else (
    echo No new local changes to commit.
)

REM Fetch GitHub first. This prevents the common 'fetch first' rejection
REM when this folder was extracted without its original .git history.
echo.
echo Synchronizing with GitHub...
git fetch origin || goto :fail

git show-ref --verify --quiet "refs/remotes/origin/%BRANCH%"
if not errorlevel 1 (
    git merge "origin/%BRANCH%" --no-edit --allow-unrelated-histories -X ours
    if errorlevel 1 (
        echo.
        echo Merge needs attention. Your local project files have not been deleted.
        echo Send the error shown above for help resolving it safely.
        goto :fail
    )
) else (
    echo GitHub branch main does not exist yet; first push will create it.
)

echo.
echo Uploading project to GitHub...
git push -u origin "%BRANCH%" || goto :fail

echo.
echo SUCCESS: Project pushed to GitHub.
echo GitHub Actions will now attempt to build the APK.
echo Check: https://github.com/Lightoo00/GuardLite/actions
echo Releases: https://github.com/Lightoo00/GuardLite/releases
echo.
pause
exit /b 0

:fail
echo.
echo ERROR: Publishing did not complete.
echo No force-push was used; the existing GitHub history was not overwritten.
echo If a merge conflict appeared, send the full CMD output for repair.
echo.
pause
exit /b 1
