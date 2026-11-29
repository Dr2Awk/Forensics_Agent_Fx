@echo off
rem Forensics workspace launcher: checks Strata + MYOS, then starts pi here.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-pi.ps1" %*
