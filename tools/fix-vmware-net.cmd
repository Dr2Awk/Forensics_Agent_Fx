@echo off
REM ASCII launcher for fix-vmware-net.ps1  (VMware Workstation NAT repair)
REM Usage: fix-vmware-net.cmd            -> repair (auto-elevates)
REM        fix-vmware-net.cmd /status    -> self-test only
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0fix-vmware-net.ps1" %*
if errorlevel 1 pause
