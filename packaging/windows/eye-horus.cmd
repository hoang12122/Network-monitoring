@echo off
rem Opens the dashboard; the data stays in the data folder next to this file.
title Eye Horus
"%~dp0bin\eye_horus.exe" --dashboard --data-dir "%~dp0data" %*
if errorlevel 1 pause
