@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem Let DC restore the selected server in the user session.
if "%~1"=="" if exist "%~dp0tools\DCSettings.exe" (
    start "" "%~dp0tools\DCSettings.exe" --start
    exit /b 0
)
set "managed="
if /i "%~1"=="managed" set "managed=1"
set "mode="
if /i "%~1"=="check" set "mode=--dry-run"
if not defined managed if not defined mode if /i not "%~1"=="filter" if not "%~1"=="" (
    echo Usage: Discord.cmd [check]
    exit /b 2
)
if not defined mode (
    chcp 65001 >nul
    title Zapret - Selective mode
)
pushd "%~dp0tools\runtime\zapret" || (
    echo Missing folder: "%~dp0tools\runtime\zapret"
    if not defined managed if not defined mode pause
    exit /b 1
)
for %%F in (winws.exe WinDivert.dll WinDivert64.sys cygwin1.dll quic_initial_dbankcloud_ru.bin quic_initial_www_google_com.bin tls_clienthello_4pda_to.bin tls_clienthello_www_google_com.bin) do if not exist "%%F" (
    echo Missing file: %%F
    goto failed
)

rem Hostname suffixes include their subdomains. Keep unrelated Google sites out.
set "discord=discord.com,discord.gg,discord.media,discordapp.com,discordapp.net,discordcdn.com,discord.co,discord.app,discord-activities.com,discordactivities.com,discordsays.com,discord-attachments-uploads-prd.storage.googleapis.com"
set "youtube=youtube.com,youtu.be,youtube-nocookie.com,googlevideo.com,ytimg.com,yt3.ggpht.com,yt4.ggpht.com,yt3.googleusercontent.com"
set "youtube=%youtube%,youtubei.googleapis.com,youtube.googleapis.com,youtubeembeddedplayer.googleapis.com,jnn-pa.googleapis.com,wide-youtube.l.google.com,youtube-ui.l.google.com,yt-video-upload.l.google.com,ytimg.l.google.com"
set "telegram=telegram.org,t.me,telegram.me,telegram.dog,tdesktop.com,telegra.ph,telesco.pe,telegram-cdn.org,cdn-telegram.org"

rem Keep the learned domains off the OneDrive desktop. Winws creates auto.txt.
set "stateDir=%LOCALAPPDATA%\DC-Zapret"
if not defined LOCALAPPDATA goto failed
for %%F in (bypass.txt direct.txt telegram-ips.txt) do if not exist "%~dp0%%F" (
    echo Missing file: "%~dp0%%F"
    goto failed
)
rem Never allow an empty IP list to widen the native Telegram rule.
"%SystemRoot%\System32\findstr.exe" /x /l /c:"149.154.160.0/20" "%~dp0telegram-ips.txt" >nul || (
    if defined managed exit /b 24
    echo Invalid Telegram address list.
    goto failed
)
if not exist "%stateDir%\" mkdir "%stateDir%"
if not exist "%stateDir%\" if defined managed exit /b 23
if not exist "%stateDir%\" goto failed

rem Named sites stay enabled even when the optional host lists are empty.
rem Exclusions take precedence over manual and learned web domains.
set "direct=--hostlist-exclude="%~dp0direct.txt""
set "autoHosts=--hostlist="%~dp0bypass.txt" --hostlist-auto="%stateDir%\auto.txt" --hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --hostlist-auto-retrans-threshold=3"

rem The settings panel uses a presence-only flag, never commands from settings files.
set "learn=1"
if exist "%stateDir%\manual-only.flag" (
    set "learn=0"
    set "autoHosts=--hostlist="%~dp0bypass.txt""
)
rem Alternate web strategy only for YouTube and Telegram, based on the bundled ALT2.
set "webProfile=standard"
set "ytSplit=--dpi-desync=multisplit --dpi-desync-split-seqovl=681 --dpi-desync-split-pos=1 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin"
set "tgSplit=--dpi-desync=multisplit --dpi-desync-split-seqovl=568 --dpi-desync-split-pos=1 --dpi-desync-split-seqovl-pattern=tls_clienthello_4pda_to.bin"
if exist "%stateDir%\video-alt.flag" (
    set "webProfile=ALT2"
    set "ytSplit=--dpi-desync=multisplit --dpi-desync-split-seqovl=652 --dpi-desync-split-pos=2 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin"
    set "tgSplit=--dpi-desync=multisplit --dpi-desync-split-seqovl=652 --dpi-desync-split-pos=2 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin"
)
rem A running winws reserves its literal port string even during dry runs.
rem Validate the same ports in a different order without opening a second filter.
set "tcpPorts=80,443,2053,2083,2087,2096,5222,8443"
if defined mode (
    set "tcpPorts=443,80,2053,2083,2087,2096,5222,8443"
    goto run
)
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1 || (
    if defined managed exit /b 21
    echo Нажми правой кнопкой на Discord.cmd и выбери «Запуск от имени администратора».
    goto failed
)
"%SystemRoot%\System32\tasklist.exe" /nh | "%SystemRoot%\System32\findstr.exe" /i /b /l /c:"winws.exe " /c:"winws2.exe " >nul && (
    if defined managed exit /b 22
    echo Уже запущен другой экземпляр Zapret. Останови его перед запуском.
    goto failed
)
echo Выборочный режим Zapret
echo Discord — Zapret. Профиль обычных веб-запросов — %webProfile%
echo Для отдельного окна YouTube с прокси запусти YouTube.cmd.
echo Выбор сервера и управление подключением — в DC.exe.
if "%learn%"=="1" echo Автоопределение включено. Новые сайты проверяются при повторных сбоях.
if "%learn%"=="0" echo Автоопределение выключено. Работают только встроенные и ручные правила.
echo Исключения Zapret — direct.txt. Дополнительные домены — bypass.txt.
if "%learn%"=="1" echo Автоматический список — "%stateDir%\auto.txt"
echo Оставь окно открытым. Для остановки нажми Ctrl+C.
echo.

:run
rem Native Telegram: only the first data packet of non-web TCP on Telegram networks.
rem No generic UDP, STUN or game filters.
rem Place the YouTube TCP profile before the general auto-hostlist profile.
".\winws.exe" %mode% --comment=DC-Selective-v1 --wf-filter-lan=1 --wf-tcp=%tcpPorts% --wf-udp=443,19294-19344,50000-50100 ^
--filter-tcp=80,443,5222 --filter-l7=unknown --ipset="%~dp0telegram-ips.txt" --dpi-desync=multisplit --dpi-desync-split-pos=1 --dpi-desync-any-protocol=1 --dpi-desync-cutoff=d2 --new ^
--filter-udp=19294-19344,50000-50100 --filter-l7=discord --dpi-desync=fake --dpi-desync-fake-discord=quic_initial_dbankcloud_ru.bin --dpi-desync-repeats=6 --new ^
--filter-tcp=2053,2083,2087,2096,8443 --filter-l7=tls --hostlist-domains=discord.media %direct% --dpi-desync=multisplit --dpi-desync-split-seqovl=681 --dpi-desync-split-pos=1 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin --new ^
--filter-tcp=443 --filter-l7=tls --hostlist-domains=%youtube% %direct% --ip-id=zero %ytSplit% --new ^
--filter-tcp=443 --filter-l7=tls --hostlist-domains=%telegram% %direct% %tgSplit% --new ^
--filter-tcp=80,443 --filter-l7=http,tls --hostlist-domains=%discord%,%telegram%,%youtube% %direct% %autoHosts% --dpi-desync-skip-nosni=1 --dpi-desync=multisplit --dpi-desync-split-seqovl=568 --dpi-desync-split-pos=1 --dpi-desync-split-seqovl-pattern=tls_clienthello_4pda_to.bin --new ^
--filter-udp=443 --filter-l7=quic --hostlist-domains=%discord%,%youtube%,%telegram% %direct% %autoHosts% --dpi-desync-skip-nosni=1 --dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-fake-quic=quic_initial_www_google_com.bin
rem Closing the managed process from Settings returns -1. Do not pause its console.
if not defined mode if "%errorlevel%"=="-1" goto stopped
if defined managed if not "%errorlevel%"=="0" exit /b 25
if not "%errorlevel%"=="0" goto failed
if defined mode (
    if "%learn%"=="1" if not exist "%stateDir%\auto.txt" (
        echo Winws did not initialize the auto host list.
        goto failed
    )
    echo OK: selective profiles and exclusions. Auto=%learn% Web=%webProfile%
)
:stopped
popd
exit /b 0

:failed
popd
if not defined managed if not defined mode pause
exit /b 1
