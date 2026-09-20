@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Install Node.js 22 or newer, then run this setup again.
  pause
  exit /b 1
)
node src/configure-ai.js
pause
