@echo off
setlocal
cd /d "%~dp0"
"%~dp0TunnelGuard.exe" --network-status
pause
