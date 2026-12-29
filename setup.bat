@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 (
  echo Install Python 3.12 from https://www.python.org/downloads/windows/ first.
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  py -3.12 -m venv .venv
  if errorlevel 1 goto fail
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto fail
".venv\Scripts\python.exe" -m teledrive.setup
if errorlevel 1 goto fail
pause
exit /b 0
:fail
echo Setup did not complete. Review the message above.
pause
exit /b 1
