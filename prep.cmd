@echo off
rem Opening-bell preprocessing: drag the evidence folder onto this file, or run: prep.cmd <evidence dir> [--list hashes.txt]
chcp 65001 >nul
cd /d "%~dp0"
"%~dp0tools\dissect-env\Scripts\python.exe" "%~dp0tools\prep.py" %*
echo.
pause
