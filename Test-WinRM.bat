@echo off
rem Net-monit V12.7 - WinRM diagnosis. Usage: Test-WinRM.bat server-name-or-ip
if "%~1"=="" (echo Usage: Test-WinRM.bat SERVER-NAME-OR-IP & pause & exit /b 1)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Test-WinRM.ps1" -Server "%~1"
