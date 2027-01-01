@echo off
rem Opens Eye Horus in a window of its own; the data stays in the data folder next to this file.
rem eye-horus.cmd --browser    the same interface in the usual browser
rem eye-horus.cmd --terminal   the interface inside this command window
title Eye Horus
if "%~1"=="--terminal" (
  "%~dp0bin\eye_horus.exe" --dashboard --data-dir "%~dp0data"
) else (
  "%~dp0bin\eye_horus.exe" --gui --data-dir "%~dp0data" %*
)
if errorlevel 1 pause
