@echo off
setlocal
cd /d "%~dp0"
"%~dp0.venv\Scripts\agentguard-core.exe" threat-update
pause
