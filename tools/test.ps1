$ErrorActionPreference='Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
[void](New-Item -ItemType Directory -Force -Path work)
$fx="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319"
$src=@('/nologo','/codepage:65001','/platform:x64','/resource:tools\Settings.xaml,DC.Settings.xaml',"/r:$fx\WPF\PresentationFramework.dll","/r:$fx\WPF\PresentationCore.dll","/r:$fx\WPF\WindowsBase.dll",'/r:System.Xaml.dll','/r:System.Management.dll','/r:Microsoft.CSharp.dll','/r:System.Windows.Forms.dll','/r:System.Drawing.dll','/r:System.Web.Extensions.dll','/r:System.Security.dll')
$src+='tools\Settings.cs'
$src+=@(Get-ChildItem .\tools -Filter '*.cs' | Where-Object Name -ne 'Settings.cs' | ForEach-Object {$_.FullName})
& "$fx\csc.exe" /target:exe /define:TEST /out:work\UITest.exe @src
if ($LASTEXITCODE -ne 0){throw 'Compilation failed'}
.\work\UITest.exe --servers
if ($LASTEXITCODE -ne 0){throw 'Server tests failed'}
.\work\UITest.exe
if ($LASTEXITCODE -ne 0){throw 'UI tests failed'}
} finally {Pop-Location}
