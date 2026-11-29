@echo off
REM ASCII launcher for fix-vm-lock.ps1  (clean stale VMware .lck locks)
REM Usage: fix-vm-lock.cmd                 -> clean default VM (Kali Linux)
REM        fix-vm-lock.cmd -DryRun         -> show what would be removed
REM        fix-vm-lock.cmd -Vmx "D:\path\vm.vmx"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0fix-vm-lock.ps1" %*
if errorlevel 1 pause
