@echo off
rem Eye Horus with administrator rights, which packet capture needs.
rem eye-horus-admin.cmd --prompt   a command window with these rights, for bin\eye_horus.exe
set "SELF=%~f0"
set "MODE=%~1"
if "%MODE%"=="" set "MODE=--gui"
net session >nul 2>&1 && goto admin
powershell -NoProfile -Command "Start-Process -FilePath $env:SELF -ArgumentList $env:MODE -Verb RunAs"
exit /b
:admin
title Eye Horus (Administrator)
cd /d "%~dp0"
if "%MODE%"=="--prompt" goto prompt
bin\eye_horus.exe --gui --data-dir "%~dp0data"
if errorlevel 1 pause
exit /b
:prompt
bin\eye_horus.exe --field check
cmd /k
