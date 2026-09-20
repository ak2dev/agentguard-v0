@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0src\windows-launcher.ps1" -Action Restart -OpenBrowser
if errorlevel 1 pause
