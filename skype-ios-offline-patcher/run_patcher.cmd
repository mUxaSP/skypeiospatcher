@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

set "PY=py"
where py >nul 2>nul
if errorlevel 1 set "PY=python"
where %PY% >nul 2>nul
if errorlevel 1 (
  echo.
  echo Python 3.8+ not found. Install it from https://www.python.org/downloads/
  echo During setup, tick "Add Python to PATH".
  echo.
  pause
  exit /b 1
)

rem No argument: interactive prompt inside the script.
rem Dropped file: patch it and put the result next to the original.
if "%~1"=="" (
  %PY% "%~dp0skype_patch.py"
) else (
  %PY% "%~dp0skype_patch.py" -i "%~1" -o "%~dpn1-OFFLINE.ipa"
)

echo.
pause
endlocal
