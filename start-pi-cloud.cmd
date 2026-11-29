@echo off
rem Cloud window launcher: organizer's cloud model (newapi relay) in this workspace, separate from start-pi.cmd.
rem   start-pi-cloud.cmd -Setup   (first time / new address or key)     start-pi-cloud.cmd -Test   (test only)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-pi-cloud.ps1" %*
