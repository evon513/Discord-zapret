@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "fx=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319"
"%fx%\csc.exe" /nologo /target:winexe /codepage:65001 /platform:x64 /optimize+ /out:DCSettings.exe /resource:Settings.xaml,DC.Settings.xaml /r:"%fx%\WPF\PresentationFramework.dll" /r:"%fx%\WPF\PresentationCore.dll" /r:"%fx%\WPF\WindowsBase.dll" /r:System.Xaml.dll /r:System.Management.dll /r:Microsoft.CSharp.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll /r:System.Security.dll /win32icon:dc.ico Settings.cs GameCheck.cs Happ.cs Feeds.cs Tunnel.cs Panel.cs Tests.cs
if errorlevel 1 goto done
"%fx%\csc.exe" /nologo /target:winexe /codepage:65001 /platform:x64 /optimize+ /win32icon:dc.ico /out:..\DC.exe /r:System.Windows.Forms.dll entry\Launcher.cs
:done
set "rc=%errorlevel%"
popd
exit /b %rc%
