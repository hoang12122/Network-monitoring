@echo off
rem A command window with administrator rights, which packet capture needs.
set "SELF=%~f0"
net session >nul 2>&1 && goto admin
powershell -NoProfile -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
exit /b
:admin
title Eye Horus (Administrator)
cd /d "%~dp0"
bin\eye_horus.exe --field check
cmd /k
