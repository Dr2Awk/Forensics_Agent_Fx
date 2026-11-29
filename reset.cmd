@echo off
rem Archive the previous run's results and reset the workspace (case, wp, handoff, tmp scratch, sessions). Evidence, tools and runtime caches are untouched.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\reset.ps1" %*
echo.
pause
