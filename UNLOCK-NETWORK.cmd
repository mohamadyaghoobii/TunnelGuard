@echo off
setlocal
cd /d "%~dp0"
echo Run as administrator. This removes only TunnelGuard filters.
echo Close Claude before unlocking; OpenVPN protection is independent.
"%~dp0TunnelGuard.exe" --network-unlock
pause
