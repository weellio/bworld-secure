@echo off
title Bworld Secure code scan
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Scan-Code.ps1" %*
echo.
pause
