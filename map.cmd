@echo off
rem Refresh the case map: re-harvest GoldenEyes (ges) / MYOS results into case\ and rewrite case\MAP.md.
rem Read-only for evidence. Run it after GoldenEyes or MYOS finishes parsing new evidence.
cd /d "%~dp0"
set PYTHONUTF8=1
"C:\ProgramData\miniconda3\python.exe" tools\casemap.py %*
echo.
pause
