@echo off
setlocal
if not exist "%~dp0tools\DCSettings.exe" (
  echo Missing tools\DCSettings.exe
  pause
  exit /b 1
)
start "" "%~dp0tools\DCSettings.exe" --youtube
