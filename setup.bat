@echo off
setlocal
set "NoDefaultCurrentDirectoryInExePath=1"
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
".venv\Scripts\python.exe" -m pip --isolated install --disable-pip-version-check --no-input --index-url https://pypi.org/simple --require-hashes --no-deps --only-binary=:all: -r requirements-build.txt
if errorlevel 1 goto fail
".venv\Scripts\python.exe" -m pip --isolated install --disable-pip-version-check --no-input --index-url https://pypi.org/simple --require-hashes --no-deps --no-build-isolation -r requirements.txt
if errorlevel 1 goto fail
".venv\Scripts\python.exe" -m pip check
if errorlevel 1 goto fail
if /I "%~1"=="--dependencies-only" (
  echo Verified dependency installation complete.
  exit /b 0
)
".venv\Scripts\python.exe" -m teledrive.setup
if errorlevel 1 goto fail
pause
exit /b 0
:fail
echo Setup did not complete. Review the message above.
pause
exit /b 1
