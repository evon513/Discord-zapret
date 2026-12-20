@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
set "dcCheck="
if /i "%~1"=="check" set "dcCheck=1"
if not defined dcCheck if not "%~1"=="" (
    echo Usage: ChatGPT-Happ.cmd [check]
    exit /b 2
)
rem Do not launch the desktop app elevated. Do not write system proxy settings.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command ^
  "$ErrorActionPreference='Stop';" ^
  "if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and !$env:dcCheck) { exit 10 };" ^
  "$pkg=Get-AppxPackage -Name OpenAI.Codex | Select-Object -First 1; if (!$pkg) {exit 11};" ^
  "$exe=Join-Path $pkg.InstallLocation 'app\ChatGPT.exe'; if (!(Test-Path -LiteralPath $exe -PathType Leaf)) {exit 11};" ^
  "$listener=Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 10809 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1; if (!$listener) {exit 12};" ^
  "$owner=Get-Process -Id $listener.OwningProcess -ErrorAction SilentlyContinue; if (!$owner -or $owner.Path -ne (Join-Path $env:ProgramFiles 'FlyFrogLLC\Happ\core\xray.exe')) {exit 12};" ^
  "$proxy='http://127.0.0.1:10809';" ^
  "if ($env:dcCheck) { Write-Output 'OK: ChatGPT.exe and Happ HTTP proxy on 127.0.0.1:10809'; exit 0 };" ^
  "if (Get-Process -Name ChatGPT -ErrorAction SilentlyContinue) {exit 13};" ^
  "$env:HTTPS_PROXY=$proxy; $env:HTTP_PROXY=$proxy; $env:NO_PROXY='localhost,127.0.0.1,::1';" ^
  "Start-Process -FilePath $exe -WorkingDirectory (Split-Path -Parent $exe) -ArgumentList ('--proxy-server='+$proxy); exit 0"
set "rc=%errorlevel%"
if "%rc%"=="0" exit /b 0
if "%rc%"=="10" echo Запусти ChatGPT-Happ.cmd обычным двойным щелчком без прав администратора.
if "%rc%"=="11" echo Не найдено приложение ChatGPT в пакете OpenAI.Codex.
if "%rc%"=="12" echo Включи подключение Happ. Нужен локальный HTTP-прокси Happ на 127.0.0.1:10809.
if "%rc%"=="13" echo ChatGPT уже запущен. Сохрани работу, полностью выйди из приложения и повтори запуск.
if "%rc%"=="1" echo Не удалось проверить или запустить ChatGPT.
if not defined dcCheck pause
exit /b %rc%
