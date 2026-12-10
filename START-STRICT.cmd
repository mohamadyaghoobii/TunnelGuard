@echo off
setlocal
cd /d "%~dp0"
echo TunnelGuard - SYSTEM-WIDE NETWORK LOCK BETA
echo Run this file as administrator. Close Claude before testing.
echo You need the actual OpenVPN server IPv4 from its connection log.
echo Keep UNLOCK-NETWORK.cmd available offline.
"%~dp0TunnelGuard.exe" --network-lock
pause
