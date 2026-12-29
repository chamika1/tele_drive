@echo off
setlocal
set "NoDefaultCurrentDirectoryInExePath=1"
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Create the application environment with setup.bat first.
  pause
  exit /b 1
)
if not exist ".audit-venv\Scripts\python.exe" (
  echo Create a separate scanner environment following SECURITY.md.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m pip check
if errorlevel 1 goto fail
".venv\Scripts\python.exe" -m unittest discover -s tests -v
if errorlevel 1 goto fail
".audit-venv\Scripts\python.exe" -m pip_audit --strict --path ".venv\Lib\site-packages"
if errorlevel 1 goto fail
".audit-venv\Scripts\python.exe" -m bandit -r teledrive -ll
if errorlevel 1 goto fail
echo Automated checks passed. Review low severity findings with the full Bandit scan in SECURITY.md.
pause
exit /b 0
:fail
echo A check failed. Review the output before trusting this build.
pause
exit /b 1
