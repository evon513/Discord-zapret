using System;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.ComponentModel;
using System.Windows;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Threading;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;

sealed partial class DCSettings {
    static readonly string Exe = Assembly.GetExecutingAssembly().Location;
    static readonly string Root = Directory.GetParent(Path.GetDirectoryName(Exe)).FullName;
    static readonly string Launcher = Path.Combine(Root, "Discord.cmd");
#if TEST
    // The test runner can only match its own test binary, never the running filter.
    static readonly string Winws = Exe;
#else
    static readonly string Winws = Path.Combine(Root, @"tools\runtime\zapret\winws.exe");
#endif
    static readonly string ZapStageDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"DC-Zapret\zapret");
    static readonly string ZapStageWinws = Path.Combine(ZapStageDir, "winws.exe");
    static readonly string ZapStageDriver = Path.Combine(ZapStageDir, "WinDivert64.sys");
    static readonly string LocalZapDriver = Path.Combine(Root, @"tools\runtime\zapret\WinDivert64.sys");
    static readonly string StateDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"DC-Zapret");
    static readonly string Flag = Path.Combine(StateDir,"manual-only.flag");
    static readonly string Alternate = Path.Combine(StateDir,"video-alt.flag");
    static readonly string Learned = Path.Combine(StateDir,"auto.txt");
#if TEST
    static readonly string StartupDir = Path.Combine(Root,"work","link-test");
#else
    static readonly string StartupDir = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
#endif
    const string ShortcutName = "DC Zapret.lnk";
    const string Marker = "--comment=DC-Selective-v1";
    const string StartupArg = "--startup";
    const int YouTubeIndex=0,DiscordIndex=1,TgWebIndex=2,TgSocksIndex=3,TgRouteIndex=4,ChatGptIndex=5,GameIndex=6,EacIndex=7,AgIndex=8;
    const string EacBackup="https://download-alt.easyanticheat.net/";
    static readonly string[] Names = {
        "YouTube",
        "Discord",
        "Telegram Web · сайт",
        "Telegram · локальный SOCKS5",
        "Telegram Desktop · маршрут",
        "ChatGPT",
        "Dead by Daylight",
        "Easy Anti-Cheat",
        "Antigravity · API"
    };
    static readonly string[] Addresses = {
        "https://www.youtube.com/generate_204",
        "https://discord.com/api/v10/gateway",
        "https://web.telegram.org/",
        "",
        "",
        "https://chatgpt.com/",
        "https://steam.live.bhvrdbd.com/",
        "https://download.eac-cdn.com/",
        "https://daily-cloudcode-pa.googleapis.com/"
    };
    Window window;
    DispatcherTimer timer = new DispatcherTimer();
    TextBlock[] responses = new TextBlock[Names.Length];
    bool busy, pending;
    string lastNetwork;
    int networkVersion;
    int previous = -1;
    WinDivertState previousDriver = (WinDivertState)(-1);
    bool eacWinDivert;
    string eacWinHttp;
    T Get<T>(string name) where T:class { return (T)window.FindName(name); }
    static Brush Paint(string value) { return (Brush)new BrushConverter().ConvertFromString(value); }
    static void Error(string s) { MessageBox.Show(s, "DC", MessageBoxButton.OK, MessageBoxImage.Warning); }

    // Only the project shortcut is managed, in the current user's Startup folder.
    static bool Shortcut(string directory, bool? desired) {
        if (String.IsNullOrEmpty(directory)) throw new IOException("Папка автозагрузки недоступна.");
        string path=Path.Combine(directory,ShortcutName);
        if (!File.Exists(path) && desired!=true) return false;
        if (desired==true) Directory.CreateDirectory(directory);
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic link=null;
        try {
            link=shell.CreateShortcut(path);
            if (File.Exists(path)) {
                if(!String.Equals((string)link.TargetPath,Exe,StringComparison.OrdinalIgnoreCase) || (string)link.Arguments!=StartupArg)
                    throw new IOException("Ярлык «DC Zapret» уже используется другим файлом в автозагрузке.");
                if(desired==false) File.Delete(path);
            } else if (desired==true) {
                link.TargetPath=Exe;
                link.WorkingDirectory=Root;
                link.Arguments=StartupArg;
                link.Description="Запуск выборочного режима Zapret для проекта DC";
                link.Save();
            }
            if (desired.HasValue && File.Exists(path)!=desired.Value) throw new IOException("Не удалось изменить ярлык.");
            return File.Exists(path);
        } finally {
            if(link!=null) Marshal.FinalReleaseComObject(link);
            Marshal.FinalReleaseComObject(shell);
        }
    }
    static void SetFlag(string flag, bool present) {
        Directory.CreateDirectory(Path.GetDirectoryName(flag));
        if(!present) File.Delete(flag);
        else if(!File.Exists(flag)) using(File.Open(flag,FileMode.CreateNew,FileAccess.Write)) {}
        if(File.Exists(flag)!=present) throw new IOException("Не удалось сохранить режим.");
    }
    static int ProcessCount() {
        int count=0;
        foreach(string name in new[]{"winws","winws2"})
            foreach(Process p in Process.GetProcessesByName(name)) { using(p) { count++; } }
        return count;
    }
    enum WinDivertState { None, OwnRunning, ForeignRunning }
    [StructLayout(LayoutKind.Sequential)]
    struct SERVICE_STATUS {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct WINHTTP_PROXY_INFO {
        public uint dwAccessType;
        public IntPtr lpszProxy;
        public IntPtr lpszProxyBypass;
    }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr OpenSCManager(string machineName, string databaseName, uint desiredAccess);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr OpenService(IntPtr scManager, string serviceName, uint desiredAccess);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool QueryServiceStatus(IntPtr service, out SERVICE_STATUS status);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool ControlService(IntPtr service, uint control, out SERVICE_STATUS status);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("winhttp.dll", SetLastError=true)]
    static extern bool WinHttpGetDefaultProxyConfiguration(ref WINHTTP_PROXY_INFO proxyInfo);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr GlobalFree(IntPtr hMem);

    static string NormalizeWinDivertPath(string raw) {
        if(String.IsNullOrWhiteSpace(raw)) return "";
        string s=raw.Trim().Trim('"').Trim();
        if(s.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase) || s.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
            s=s.Substring(4);
        string winDir=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if(s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            s=Path.Combine(winDir, s.Substring(12));
        else if(s.StartsWith(@"SystemRoot\", StringComparison.OrdinalIgnoreCase))
            s=Path.Combine(winDir, s.Substring(11));
        s=Environment.ExpandEnvironmentVariables(s).Replace('/', '\\');
        try { return Path.GetFullPath(s); }
        catch { return s; }
    }
    static bool SameWinDivertPath(string a, string b) {
        string na=NormalizeWinDivertPath(a), nb=NormalizeWinDivertPath(b);
        return !String.IsNullOrEmpty(na) && String.Equals(na, nb, StringComparison.OrdinalIgnoreCase);
    }
    static bool IsOwnWinDivertPath(string imagePath) {
        return SameWinDivertPath(imagePath, ZapStageDriver) || SameWinDivertPath(imagePath, LocalZapDriver);
    }
    static string ReadWinDivertImagePath() {
        try {
            using(var key=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\WinDivert")) {
                return key==null ? null : key.GetValue("ImagePath", null, Microsoft.Win32.RegistryValueOptions.None) as string;
            }
        } catch { return null; }
    }
    static string WinDivertConflict(string imagePath) {
        if(String.IsNullOrWhiteSpace(imagePath) || IsOwnWinDivertPath(imagePath)) return null;
        return "Обнаружен чужой драйвер WinDivert ("+NormalizeWinDivertPath(imagePath)+"). Закрой сторонний Zapret или фильтр и перезагрузи Windows.";
    }
    static string WinDivertConflict() {
#if TEST
        return null;
#else
        return WinDivertConflict(ReadWinDivertImagePath());
#endif
    }
    static WinDivertState ClassifyWinDivert(int serviceState, string imagePath) {
        if(serviceState<=1) return WinDivertState.None;
        return IsOwnWinDivertPath(imagePath) ? WinDivertState.OwnRunning : WinDivertState.ForeignRunning;
    }
    static int QueryWinDivertServiceState() {
        IntPtr scm=OpenSCManager(null, null, 0x0001);
        if(scm==IntPtr.Zero) return 0;
        try {
            IntPtr svc=OpenService(scm, "WinDivert", 0x0004);
            if(svc==IntPtr.Zero) return 0;
            try {
                SERVICE_STATUS status;
                return QueryServiceStatus(svc, out status) ? (int)status.dwCurrentState : 0;
            } finally { CloseServiceHandle(svc); }
        } finally { CloseServiceHandle(scm); }
    }
    static WinDivertState CurrentWinDivertState() {
#if TEST
        return WinDivertState.None;
#else
        int state=QueryWinDivertServiceState();
        if(state<=1) return WinDivertState.None;
        return ClassifyWinDivert(state, ReadWinDivertImagePath());
#endif
    }
    static int UnloadOwnWinDivert() {
        int initial=QueryWinDivertServiceState();
        if(initial<=1) return 0;
        if(!IsOwnWinDivertPath(ReadWinDivertImagePath())) return 8;
        IntPtr scm=OpenSCManager(null, null, 0x0001);
        if(scm==IntPtr.Zero) return Marshal.GetLastWin32Error()==5 ? 2 : 7;
        try {
            IntPtr svc=OpenService(scm, "WinDivert", 0x0024);
            if(svc==IntPtr.Zero) {
                int err=Marshal.GetLastWin32Error();
                if(err==1060) return 0;
                return err==5 ? 2 : 7;
            }
            try {
                if(!IsOwnWinDivertPath(ReadWinDivertImagePath())) return 8;
                SERVICE_STATUS status;
                for(int i=0; i<50; i++) {
                    if(!QueryServiceStatus(svc, out status)) {
                        int qerr=Marshal.GetLastWin32Error();
                        return qerr==1060 ? 0 : 7;
                    }
                    if(status.dwCurrentState==1) return 0;
                    if(status.dwCurrentState==4 && (i==0 || i==5 || i==15)) {
                        if(!ControlService(svc, 1, out status)) {
                            int cerr=Marshal.GetLastWin32Error();
                            if(cerr==1062 || cerr==1060) return 0;
                            if(cerr==5) return 2;
                        }
                        if(status.dwCurrentState==1) return 0;
                    }
                    System.Threading.Thread.Sleep(100);
                }
                return QueryServiceStatus(svc, out status) && status.dwCurrentState==1 ? 0 : 7;
            } finally { CloseServiceHandle(svc); }
        } finally { CloseServiceHandle(scm); }
    }
    static string ReadWinHttpProxy() {
#if TEST
        return null;
#else
        var info=new WINHTTP_PROXY_INFO();
        try {
            if(!WinHttpGetDefaultProxyConfiguration(ref info)) return null;
            if(info.dwAccessType==3 && info.lpszProxy!=IntPtr.Zero) {
                string value=Marshal.PtrToStringUni(info.lpszProxy);
                return String.IsNullOrWhiteSpace(value) ? null : value.Trim();
            }
            return null;
        } catch { return null; }
        finally {
            if(info.lpszProxy!=IntPtr.Zero) GlobalFree(info.lpszProxy);
            if(info.lpszProxyBypass!=IntPtr.Zero) GlobalFree(info.lpszProxyBypass);
        }
#endif
    }
    static string WinHttpProxyWarning(string proxyValue) {
        if(String.IsNullOrWhiteSpace(proxyValue)) return null;
        string v=proxyValue.Trim();
        if(String.Equals(v, "direct", StringComparison.OrdinalIgnoreCase) ||
           String.Equals(v, "none", StringComparison.OrdinalIgnoreCase)) return null;
        return "Задан системный WinHTTP-прокси ("+v+"). Служба EasyAntiCheat_EOS (LocalSystem) использует его и может терять связь. Сбрось от администратора: netsh winhttp reset proxy";
    }
    static bool Own(string file, string cmd) {
        return (SamePath(file, Winws) || SamePath(file, ZapStageWinws)) &&
            cmd!=null && cmd.Contains(" "+Marker+" ") && !cmd.Contains("--dry-run") &&
            cmd.IndexOf(Path.Combine(Root,"telegram-ips.txt"),StringComparison.OrdinalIgnoreCase)>=0;
    }
    // Handle is the WMI key. Without it Get() cannot refresh the selected instance.
    const string ProcessQuery="SELECT Handle,ProcessId,ExecutablePath,CommandLine FROM Win32_Process WHERE ";
#if TEST
    static int StopOwned(int testChild) {
        string query=ProcessQuery+"ProcessId="+testChild;
#else
    static int StopOwned() {
        if(!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) return 2;
        string query=ProcessQuery+"Name='winws.exe'";
#endif
        bool stoppedAny=false;
        using(var self=Process.GetCurrentProcess())
        using(var search=new ManagementObjectSearcher(query))
        using(var found=search.Get()) {
            foreach(ManagementObject item in found) {
                using(item) {
                    if(!Own(item["ExecutablePath"] as string,item["CommandLine"] as string)) continue;
                    int pid=Convert.ToInt32(item["ProcessId"]);
                    Process candidate;
                    try {candidate=Process.GetProcessById(pid);}
                    catch(ArgumentException) {continue;}
                    using(var p=candidate) {
                        // Keep the process handle open while checking the identity a second time.
                        var handle=p.Handle;
                        if(p.HasExited || p.SessionId!=self.SessionId) continue;
                        try {item.Get();}
                        catch(ManagementException e) {
                            if(e.ErrorCode==ManagementStatus.NotFound) continue;
                            throw;
                        }
                        if(p.HasExited || Convert.ToInt32(item["ProcessId"])!=pid ||
                           !Own(item["ExecutablePath"] as string,item["CommandLine"] as string)) continue;
                        p.Kill();
                        if(!p.WaitForExit(5000)) return 5;
                        stoppedAny=true;
                    }
                }
            }
        }
#if TEST
        return stoppedAny ? 0 : 4;
#else
        if(stoppedAny) {
            if(ProcessCount()==0) return UnloadOwnWinDivert();
            return 0;
        }
        if(ProcessCount()==0) {
            var wd=CurrentWinDivertState();
            if(wd==WinDivertState.OwnRunning) return UnloadOwnWinDivert();
            if(wd==WinDivertState.ForeignRunning) return 8;
        }
        return 4;
#endif
    }
    static string StopMessage(int code) {
        switch(code) {
            case 0: return "Zapret остановлен, собственный драйвер WinDivert выгружен.";
            case 2: return "Windows отказала в доступе. Для остановки нужны права администратора.";
            case 4: return ProcessCount()==0 ? "Zapret уже остановлен." : "Экземпляр этого проекта не найден. Другие процессы не тронуты.";
            case 5: return "Завершение заняло больше 5 секунд. Проверь индикатор состояния.";
            case 6: return "Не удалось повторно проверить процесс через WMI. Останови его через Ctrl+C в окне Discord.cmd.";
            case 7: return "Zapret остановлен, но собственный драйвер WinDivert остался в памяти. Закрой другие фильтры или перезагрузи Windows перед игрой с EAC.";
            case 8: return "Активен чужой драйвер WinDivert — DC не останавливает его. Закрой сторонний Zapret и перезагрузи Windows.";
            default: return "Не удалось остановить Zapret (код "+code+"). Нажми Ctrl+C в окне Discord.cmd.";
        }
    }
    static void CheckZapFiles(string root){
        foreach(var name in new[]{"Discord.cmd","telegram-ips.txt","direct.txt","bypass.txt"})
            if(!File.Exists(Path.Combine(root,name)))throw new LocalError("Нет "+name+". Распакуй ZIP целиком.");
        foreach(var name in new[]{"winws.exe","WinDivert.dll","WinDivert64.sys","cygwin1.dll","quic_initial_dbankcloud_ru.bin","quic_initial_www_google_com.bin","tls_clienthello_4pda_to.bin","tls_clienthello_www_google_com.bin"}){
            var file=new FileInfo(Path.Combine(root,@"tools\runtime\zapret",name));
            if(!file.Exists||file.Length==0)throw new LocalError("Отсутствует или пуст "+name+". Проверь распаковку и журнал защиты Windows.");
        }
    }
    static string ZapFailure(int code){
        switch(code){
            case 1:return "Командный файл Zapret прервался. Распакуй комплект в короткий локальный путь и проверь Discord.cmd check.";
            case 29:return "Не удалось запустить Discord.cmd из папки DC. Проверь доступ к папке.";
            case 21:return "Zapret не получил права администратора. Подтверди запрос Windows.";
            case 22:return "Уже запущен другой экземпляр Zapret.";
            case 23:return "Не удалось создать папку DC-Zapret в профиле Windows.";
            case 24:return "Повреждён telegram-ips.txt. Распакуй ZIP целиком.";
            case 25:return "winws не запустился. Проверь журнал защиты Windows и доступность драйвера WinDivert.";
            case 26:return "Драйвер WinDivert указывает на другой Zapret или фильтр. Закрой его и перезагрузи Windows.";
            case 27:return "Не найдена папка или файл Zapret в tools\\runtime\\zapret. Распакуй ZIP целиком и проверь журнал защиты Windows.";
            case 28:return "Не удалось открыть рабочую папку ProgramData\\DC-Zapret\\zapret.";
            default:return "Zapret завершился с кодом "+code+". Проверь распаковку и запусти Discord.cmd check.";
        }
    }
    static string LaunchArgs(bool stop) {
        return stop ? "--stop" : "--zap-start";
    }
    static Process Launch(bool stop) {
        if(!stop)CheckZapFiles(Root);
        if(!stop && (!File.Exists(Launcher) || !File.Exists(Winws)))
            throw new FileNotFoundException(@"Проверь наличие Discord.cmd и папки tools\runtime\zapret.");
        var start=new ProcessStartInfo(Exe, LaunchArgs(stop)) {
            WorkingDirectory=Root,UseShellExecute=true,Verb="runas",
            WindowStyle=stop ? ProcessWindowStyle.Normal : ProcessWindowStyle.Minimized
        };
        return Process.Start(start);
    }
    void Notice(string text) { Get<TextBlock>("Notice").Text=text; }
    static string ProcessKey(string name) {
        var procs=Process.GetProcessesByName(name);
        try { return String.Join(",",procs.Select(p=>p.Id).OrderBy(n=>n)); }
        finally { foreach(var proc in procs) proc.Dispose(); }
    }
    sealed class RouteStatus {
        public string Label, Details;
        public bool Ready;
    }
    RouteStatus TelegramAppRoute(bool happTun,bool live=true) {
        if(live&&IsUp("dc-tun")) return new RouteStatus{
            Ready=true,Label="TUN DC  ·  Telegram.exe",
            Details="Telegram.exe идёт через адаптер dc-tun → 127.0.0.1:17808.\nОбычный браузер и остальные приложения работают напрямую.\nДоставка сообщений и звонков проверяется в самом клиенте."
        };
        if(live&&IsUp("dc-tun-v4")) return new RouteStatus{
            Ready=true,Label="TUN IPv4  ·  IPv6 напрямую",
            Details="IPv4-трафик Telegram.exe идёт через dc-tun-v4 → 127.0.0.1:17808.\nIPv6 может идти напрямую.\nДоставка сообщений проверяется в Telegram Desktop."
        };
        if(active!=null&&tunnel==null) return new RouteStatus{
            Ready=false,Label="Только прокси  ·  нужен SOCKS5",
            Details="TUN выключен. HTTP 200 от Telegram Web не подключает Telegram Desktop.\nНажми «Подключить Telegram» и подтверди SOCKS5 127.0.0.1:17808 в клиенте.\nПосле отключения DC выключи прокси в настройках Telegram."
        };
        if(happTun) return new RouteStatus{
            Ready=SplitSelected(),Label=SplitSelected()?"Через Happ (выборочно)":"Через Happ (проверь список)",
            Details="Активен туннель Happ. Маршрут Telegram.exe задаётся в настройках Happ."
        };
        bool zap=ProcessCount()>0;
        return new RouteStatus{
            Ready=false,Label=zap?"Напрямую  ·  Zapret":"Напрямую",
            Details="Туннель DC выключен. Telegram Desktop идёт напрямую"+(zap?" (с фильтром Zapret)":"")+".\nЕсли ранее включал SOCKS5 127.0.0.1:17808 в Telegram — выключи его в настройках клиента."
        };
    }
    void RefreshTunFailureUi() {
        var box=Get<TextBlock>("TunDiagInfo");
        if(box==null) return;
        if(lastTunFailure==null) {
            box.Visibility=Visibility.Collapsed;
            box.Text="";
            box.ToolTip=null;
        } else {
            box.Visibility=Visibility.Visible;
            box.Text="Последний сбой TUN: "+lastTunFailure.ShortSummary()+(lastTunFailure.ProxyFallback?"  ·  Режим: Только прокси":"")+"  (нажми, чтобы скопировать)";
            box.ToolTip=lastTunFailure.FullSummary();
        }
    }
    void CopyTunFailure() {
        if(lastTunFailure==null) return;
        try {
            string text=lastTunFailure.FullSummary();
            if(text.Contains("://")) return;
            Clipboard.SetText(text);
            Notice("Код и этап последнего сбоя TUN скопированы. Ссылка подписки не включена.");
        } catch { Notice("Не удалось скопировать диагностику TUN."); }
    }
    void RefreshNetwork() {
        string state="Статус подключения неизвестен", links="";
        bool tunnelUp=false;
        try {
            var up=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==OperationalStatus.Up).ToArray();
            links=String.Join(",",up.Select(n=>n.Id).OrderBy(id=>id));
            tunnelUp=up.Any(n=>String.Equals(n.Name,"happ-tun",StringComparison.OrdinalIgnoreCase));
            state=up.Any(n=>n.Name=="dc-tun-v4")?"TUN DC · только IPv4":
                  up.Any(n=>n.Name=="dc-tun")?"Туннель DC включён":
                  active!=null&&tunnel==null?"Только прокси DC (127.0.0.1:17808 / 17809)":
                  tunnelUp ? "Туннель Happ включён" : "Туннель выключен";
        } catch(NetworkInformationException) {}
        RefreshHapp(tunnelUp);RefreshServers(tunnelUp);RefreshTunFailureUi();
        var winws=ProcessKey("winws")+" "+ProcessKey("winws2");
        var driver=CurrentWinDivertState();
        string key=links+"|"+state+"|"+ProcessKey("xray")+"|"+ProcessKey("sing-box")+"|"+winws+"|"+driver+"|"+LocalListener()+"|"+LocalPort+"|"+(active!=null&&tunnel==null)+"|"+RouteDiscord;
        if(key==lastNetwork) return;
        string zapText=winws.Trim().Length>0 ? "Zapret работает" :
            driver==WinDivertState.OwnRunning ? "Драйвер WinDivert активен" :
            driver==WinDivertState.ForeignRunning ? "Чужой WinDivert" : "Zapret выключен";
        Get<TextBlock>("RouteInfo").Text=state+"   ·   "+zapText;
        if(lastNetwork!=null) {
            foreach(var t in responses) {t.Text="—";t.Foreground=Paint("#ABB7C9");t.ToolTip=null;}
            Get<TextBlock>("TestInfo").Text="Подключение изменилось. Нажми «Проверить» для нового замера.";
        }
        lastNetwork=key;
        networkVersion++;
    }
    void Refresh() {
        int count=ProcessCount();
        var driver=CurrentWinDivertState();
        RefreshNetwork();
        if(previous!=count || previousDriver!=driver) {
            bool active=count>0;
            bool ownDriver=!active && driver==WinDivertState.OwnRunning;
            bool foreignDriver=!active && driver==WinDivertState.ForeignRunning;
            Get<TextBlock>("State").Text=active ? "Работает" : ownDriver ? "Драйвер активен" : foreignDriver ? "Чужой WinDivert" : "Выключен";
            Get<System.Windows.Shapes.Ellipse>("StateDot").Fill=Paint(active ? "#55E2BD" : (ownDriver||foreignDriver) ? "#FFC18E" : "#99A6BA");
            Get<Button>("Run").Content=active ? "Остановить" : ownDriver ? "Выгрузить" : "Запустить";
            Get<Button>("Run").Background=Paint(active ? "#FFC0B4" : ownDriver ? "#FFC18E" : "#E4CE3B");
            if(!active) pending=false;
            previous=count;
            previousDriver=driver;
        }
        Get<TextBlock>("RunInfo").Text= pending ? "Останови и запусти Zapret, чтобы применить режим." :
            count>0 ? "Остановка Zapret выгрузит собственный драйвер WinDivert и не отключит сервер." :
            driver==WinDivertState.OwnRunning ? "Собственный драйвер WinDivert ещё активен в ядре (мешает EAC 20006). Нажми «Выгрузить»." :
            driver==WinDivertState.ForeignRunning ? "Активен чужой драйвер WinDivert. Закрой сторонний Zapret и перезагрузи Windows." :
                      "Для игр с Easy Anti-Cheat останови Zapret или включи «Discord через сервер DC» в Маршрутах.";
        Get<Button>("Learned").IsEnabled=File.Exists(Learned);
    }
    async void OnRun(object sender,RoutedEventArgs args) {
        if(busy||changing) return;
        busy=true;UpdateButtons();
        Get<Button>("Run").IsEnabled=false;
        try {
            int runningCount=ProcessCount();
            var driver=CurrentWinDivertState();
            bool stop=runningCount>0 || driver==WinDivertState.OwnRunning;
            if(!stop) {
                if(driver==WinDivertState.ForeignRunning) { Notice(StopMessage(8)); return; }
                string conflict=WinDivertConflict();
                if(conflict!=null) { Notice(conflict); return; }
            }
            Notice(stop ? (runningCount>0 ? "Останавливаю Zapret и выгружаю WinDivert…" : "Выгружаю собственный драйвер WinDivert…") : "Запускаю Zapret…");
            using(Process proc=Launch(stop)) {
                if(stop) {
                    int result=await Task.Run(delegate {proc.WaitForExit();return proc.ExitCode;});
                    Notice(StopMessage(result));
                } else {
                    for(int i=0;i<30 && !proc.HasExited && ProcessCount()==0;i++) await Task.Delay(200);
                    await Task.Delay(650);
                    Notice(ProcessCount()>0 ? "Zapret работает." : proc.HasExited?ZapFailure(proc.ExitCode):"Windows ещё запускает Zapret. Проверь статус через несколько секунд.");
                }
            }
        } catch(Win32Exception e) {
            Notice(e.NativeErrorCode==1223 ? "Запрос прав отменён." : e.Message);
        } catch(Exception e) { Notice(e.Message); }
        finally { busy=false;Get<Button>("Run").IsEnabled=true;Refresh(); }
    }
    static string ProbeOnce(int i,string proxy=null,System.Threading.CancellationToken token=default(System.Threading.CancellationToken)) {
        token.ThrowIfCancellationRequested();
        if(i==EacIndex){
            var main=ProbeUrl(Addresses[i],null,token);
            if(main.StartsWith("200 "))return main;
            var backup=ProbeUrl(EacBackup,null,token);
            return backup.StartsWith("200 ")?backup+" (резерв)":main+" / "+backup;
        }
        return ProbeUrl(Addresses[i],proxy,token);
    }
    static string ProbeUrl(string url,string proxy,System.Threading.CancellationToken token){
        var clock=Stopwatch.StartNew();
        var req=(HttpWebRequest)WebRequest.Create(url);
        req.Proxy=proxy==null ? null : new WebProxy(proxy);
        req.Method="GET";
        req.AllowAutoRedirect=false;
        req.UserAgent="DC-Settings/1.0";
        req.Timeout=7500;
        req.ReadWriteTimeout=7500;
        req.KeepAlive=false;
        using(token.Register(req.Abort))
        try {
            using(var response=(HttpWebResponse)req.GetResponse()) {
                if((url==Addresses[EacIndex]||url==EacBackup)&&response.StatusCode==HttpStatusCode.OK){
                    using(var body=new StreamReader(response.GetResponseStream())){
                        var chars=new char[64];
                        if(new string(chars,0,body.ReadBlock(chars,0,chars.Length)).Trim()!="200 - HTTP OK")return "Другой ответ";
                    }
                }
                return (int)response.StatusCode+"  ·  "+clock.ElapsedMilliseconds+" мс";
            }
        } catch(WebException e) {
            using(var response=e.Response as HttpWebResponse) {
                if(response!=null&&url==Addresses[AgIndex]&&response.StatusCode==HttpStatusCode.NotFound)return "API отвечает · 404 · "+clock.ElapsedMilliseconds+" мс";
                if(response!=null) return "HTTP "+(int)response.StatusCode;
            }
            if(e.Status==WebExceptionStatus.Timeout) {
                if(proxy!=null) return "Тайм-аут";
                try {
                    var dns=Dns.GetHostAddressesAsync(req.RequestUri.Host);
                    if(!dns.Wait(2200)) return "Тайм-аут DNS";
                    if(dns.Result.Length==0) return "Ошибка DNS";
                } catch(AggregateException) { return "Ошибка DNS"; }
                return "Тайм-аут";
            }
            if(e.Status==WebExceptionStatus.NameResolutionFailure) return "Ошибка DNS";
            if(e.Status==WebExceptionStatus.TrustFailure || e.Status==WebExceptionStatus.SecureChannelFailure) return "Ошибка TLS";
            return "Нет ответа";
        }
    }
    static bool Retryable(string result) {
        return result=="Тайм-аут" || result=="Ошибка DNS" || result=="Тайм-аут DNS" || result=="Нет ответа";
    }
    static string Advice(string[] results) {
        if(results.Any(s=>s.Contains("DNS"))) return "Сбой DNS. Не удалось получить адрес сайта. Смена профиля не исправит DNS.";
        if(results.Take(3).Any(Retryable) && results[3]=="HTTP 403") return "Повтори тест с профилем ALT2. ChatGPT вернул отказ 403 отдельно от Zapret.";
        if(results[3]=="HTTP 403") return "ChatGPT отклонил запрос. Профиль Zapret не меняет IP и исключает ChatGPT.";
        if(Retryable(results[0]) || Retryable(results[2])) return "При повторных тайм-аутах смени профиль YouTube и Telegram и перезапусти Zapret.";
        if(results.All(s=>s.StartsWith("2"))) return "Сайты ответили. HTTP 200 Telegram Web не проверяет доставку в клиенте; пинг матча измеряется в игре.";
        return "Показаны ответы сайтов. Подробности — при наведении на результат.";
    }
    async Task ProbeOne(int index,int version,string proxy) {
        if(index==GameIndex){
            var sample=await CheckGame(proxy);
            if(version!=networkVersion)return;
            gameProblem=!sample.AllReached;
            responses[index].Text=sample.Label;
            responses[index].ToolTip=sample.Details;
            responses[index].Foreground=Paint(sample.AllReached?"#55E2BD":"#FFC18E");
            return;
        }
        if(index==TgSocksIndex){
            var socks=await Task.Run(()=>ProbeDcSocks5(true,System.Threading.CancellationToken.None));
            if(version!=networkVersion)return;
            responses[index].Text=socks.Label;
            responses[index].ToolTip=socks.Details;
            responses[index].Foreground=Paint(socks.UpstreamOk?"#55E2BD":"#FFC18E");
            return;
        }
        if(index==TgRouteIndex){
            var route=TelegramAppRoute(IsUp("happ-tun"));
            if(version!=networkVersion)return;
            responses[index].Text=route.Label;
            responses[index].ToolTip=route.Details;
            responses[index].Foreground=Paint(route.Ready?"#55E2BD":"#FFC18E");
            return;
        }
        string result;
        string first=null;
        try {
            result=await Task.Run(()=>ProbeOnce(index,proxy));
            if(version!=networkVersion) return;
            if(index!=EacIndex&&Retryable(result)) {
                first=result;
                responses[index].Text="Повтор…";
                await Task.Delay(600);
                if(version!=networkVersion) return;
                result=await Task.Run(()=>ProbeOnce(index,proxy));
            }
        } catch {result="Ошибка";}
        if(version!=networkVersion) return;
        string display=result;

        string extra=index==TgWebIndex?"\nТолько сайт Telegram Web. HTTP 200 не подтверждает доставку сообщений в Telegram Desktop.":"";
        bool warn=false;
        if(index==AgIndex)extra="\nОтвет 404 на корневой адрес подтверждает связь с API. Доступ к модели и аккаунту не проверяется. В режиме Proxy настрой HTTP 127.0.0.1:17809 в клиенте.";
        if(index==EacIndex) {
            var wd=CurrentWinDivertState();
            bool wdActive=ProcessCount()>0 || wd!=WinDivertState.None;
            string winHttpWarn=WinHttpProxyWarning(ReadWinHttpProxy());
            eacWinDivert=wdActive;
            eacWinHttp=winHttpWarn;
            if(wdActive) {
                warn=true;
                display+="  ·  WinDivert активен";
                extra+=wd==WinDivertState.ForeignRunning
                    ?"\nВнимание: активен чужой драйвер WinDivert — возможна ошибка EAC 20006 (StartService failed: 0). Закрой сторонний Zapret и перезагрузи Windows."
                    :"\nВнимание: активен WinDivert (Zapret) — возможна ошибка EAC 20006 (StartService failed: 0). Останови Zapret (выгрузи драйвер) или включи «Discord через сервер DC».";
            }
            if(winHttpWarn!=null) {
                warn=true;
                display+="  ·  WinHTTP-прокси!";
                extra+="\nВнимание: "+winHttpWarn;
            }
        }
        responses[index].Text=display;
        responses[index].ToolTip=(proxy==null?"Системный маршрут":proxy==PanelProxy?"Прокси DC (HTTP 17809)":"Прокси Happ")+"\n"+Addresses[index]+(index==EacIndex?"\n"+EacBackup:"")+"\n"+(first==null ? "Ответ: "+result : "Первая попытка: "+first+"\nПовтор: "+result)+extra;
        responses[index].Foreground=Paint(!warn && (result.StartsWith(index==EacIndex?"200 ":"2")||index==AgIndex&&result.StartsWith("API отвечает")) ? "#55E2BD" : "#FFC18E");
    }
    async void OnTest(object sender, RoutedEventArgs args) {
        var button=Get<Button>("Test");
        button.IsEnabled=false;button.Content="Проверяю…";
        try {
            RefreshNetwork();
            int version=networkVersion;
            string proxy=await Task.Run(()=>VerifiedProxy());
            if(version!=networkVersion) return;
            bool discordViaProxy=RouteDiscord && proxy!=null;
            eacWinDivert=false;eacWinHttp=null;
            Get<TextBlock>("RouteInfo").Text=active!=null&&tunnel==null
                ?"Только прокси (HTTP 17809 / SOCKS5 17808). Telegram Web проверяет сайт; SOCKS5 и маршрут клиента показаны отдельно."
                :proxy!=null?(discordViaProxy
                    ?"Discord и сайты — через прокси; EAC — напрямую. Для Telegram разделены сайт, SOCKS5 и маршрут приложения."
                    :"Discord и EAC — напрямую. Сайты — через прокси. Для Telegram разделены сайт, SOCKS5 и маршрут приложения.")
                :"Все проверки через системный маршрут. Локальный прокси DC/Happ не активен.";
            foreach(var t in responses) {t.Text="Запрос…";t.Foreground=Paint("#ABB7C9");t.ToolTip=null;}
            Get<TextBlock>("TestInfo").Text="При тайм-ауте запрос повторится один раз.";
            await Task.WhenAll(Enumerable.Range(0,responses.Length).Select(i=>ProbeOne(i,version,
                i==EacIndex ? null : (i==DiscordIndex && !RouteDiscord ? null : proxy))));
            RefreshNetwork();
            if(version==networkVersion) {
                var results=responses.Select(t=>t.Text).ToArray();
                var web=new[]{results[YouTubeIndex],results[DiscordIndex],results[TgWebIndex],results[ChatGptIndex]};
                string hint=Advice(web);
                var proxied=discordViaProxy?new[]{YouTubeIndex,DiscordIndex,TgWebIndex,ChatGptIndex}:new[]{YouTubeIndex,TgWebIndex,ChatGptIndex};
                if(active!=null&&tunnel==null) {
                    string failNote=lastTunFailure!=null?" ("+lastTunFailure.CompactLabel()+")":"";
                    hint=results[TgSocksIndex].StartsWith("Работает")
                        ?"TUN выключен"+failNote+". SOCKS5 127.0.0.1:17808 отвечает — подтверди его в Telegram Desktop. HTTP 200 сайта не проверяет доставку."
                        :"TUN выключен"+failNote+". Проверь статус локального SOCKS5 127.0.0.1:17808 и настройки Telegram Desktop.";
                } else if(proxy!=null && proxied.Any(i=>!results[i].StartsWith("2"))) {
                    hint="Проверь сервер. Веб-тест не проверяет доставку сообщений и звонки в приложениях.";
                } else if(results[TgWebIndex].StartsWith("2") && active!=null && !results[TgSocksIndex].StartsWith("Работает")) {
                    hint="Сайт Telegram Web ответил, но локальный SOCKS5 127.0.0.1:17808 не прошёл проверку. Наведи на строку SOCKS5.";
                } else if(eacWinHttp!=null) {
                    hint="Задан системный WinHTTP-прокси — служба EasyAntiCheat_EOS (LocalSystem) может терять связь. Выполни от администратора: netsh winhttp reset proxy";
                } else if(eacWinDivert) {
                    hint="Активен драйвер WinDivert — возможна ошибка EAC 20006. Перед игрой останови Zapret (выгрузи драйвер) или включи «Discord через сервер DC».";
                } else if(web.All(s=>s.StartsWith("2"))&&gameProblem) {
                    hint="Не все проверки Dead by Daylight прошли. Наведи курсор на результат для подробностей.";
                } else if(!results[EacIndex].StartsWith("200 ")) {
                    hint="Проверь доступ к серверам Easy Anti-Cheat. Подробности при наведении.";
                }
                Get<TextBlock>("TestInfo").Text=DateTime.Now.ToString("HH:mm:ss")+"   ·   "+hint;
            }
        } catch(Exception e) {Get<TextBlock>("TestInfo").Text=e.Message;}
        finally {button.Content="Проверить";button.IsEnabled=true;}
    }
    void BindFile(string control, string file) {
        Get<Button>(control).Click+=delegate {
            try {
                if(!File.Exists(file)) throw new IOException("Файл не найден.");
                Process.Start(Path.Combine(Environment.SystemDirectory,"notepad.exe"),"\""+file+"\"");
                Notice("После сохранения списка Zapret перечитает его автоматически.");
            } catch(Exception ex) {Notice(ex.Message);}
        };
    }
    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr handle,int attribute,ref int value,int size);
    void LoadWindow() {
        using(Stream stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("DC.Settings.xaml")) {
            window=(Window)XamlReader.Load(stream);
        }
        window.Height=Math.Min(window.Height,SystemParameters.WorkArea.Height-30);
        window.SourceInitialized+=delegate{
            try{
                var handle=new System.Windows.Interop.WindowInteropHelper(window).Handle;
                int dark=1,color=0x13100E;
                DwmSetWindowAttribute(handle,20,ref dark,4);
                DwmSetWindowAttribute(handle,35,ref color,4);
            }catch{}
        };
        window.Width=Math.Min(window.Width,SystemParameters.WorkArea.Width-30);
        var startup=Get<CheckBox>("Startup");var learn=Get<CheckBox>("Learn");
        try {startup.IsChecked=Shortcut(StartupDir,null);} catch(Exception e) {startup.IsEnabled=false;Notice(e.Message);}
        learn.IsChecked=!File.Exists(Flag);
        startup.Click+=delegate {
            bool enable=startup.IsChecked==true;
            try {
                Shortcut(StartupDir,enable);
                Notice(enable ? "Автозапуск включён для твоей учётной записи." : "Автозапуск выключен. Текущий сеанс не изменён.");
            } catch(Exception e) {startup.IsChecked=!enable;Error(e.Message);}
        };
        learn.Click+=delegate {
            bool enable=learn.IsChecked==true;
            try {
                SetFlag(Flag,!enable);
                pending=ProcessCount()>0;
                Refresh();
                Notice(enable ? "Автоопределение включено." : "При следующем запуске автосписок не используется. Данные сохранены.");
            } catch(Exception e) {learn.IsChecked=!enable;Error(e.Message);}
        };
        var alt=Get<CheckBox>("Alternate");
        alt.IsChecked=File.Exists(Alternate);
        alt.Click+=delegate {
            bool enable=alt.IsChecked==true;
            try {
                SetFlag(Alternate,enable);
                pending=ProcessCount()>0;
                Refresh();
                Notice((enable ? "ALT2" : "Обычный профиль")+" будет применён при следующем запуске Zapret.");
            } catch(Exception e) {alt.IsChecked=!enable;Error(e.Message);}
        };
        BindHapp();
        BindFile("Bypass",Path.Combine(Root,"bypass.txt"));
        BindFile("Direct",Path.Combine(Root,"direct.txt"));
        BindFile("Learned",Learned);
        Get<Button>("Run").Click+=OnRun;
        Get<Button>("Test").Click+=OnTest;
        Get<Button>("Folder").Click+=delegate {
            try {Process.Start(new ProcessStartInfo(Root){UseShellExecute=true});} catch(Exception e){Notice(e.Message);}
        };
        Get<TextBlock>("TunDiagInfo").MouseLeftButtonUp+=delegate { CopyTunFailure(); };
        for(int i=0;i<responses.Length;i++) {
            var tile=new Border {CornerRadius=new CornerRadius(10),Background=Paint("#10141B"),Margin=new Thickness(0,2,0,2),Padding=new Thickness(15,4,15,4)};
            var panel=new DockPanel();
            responses[i]=new TextBlock {Text="—",FontSize=13,VerticalAlignment=VerticalAlignment.Center,Foreground=Paint("#ABB7C9")};
            DockPanel.SetDock(responses[i],Dock.Right);panel.Children.Add(responses[i]);
            var label=new StackPanel();
            label.Children.Add(new TextBlock {Text=Names[i],FontSize=13.5,FontWeight=FontWeights.SemiBold});
            string sub=i==GameIndex?"Steam  ·  TLS до сервиса игры":
                i==TgWebIndex?"web.telegram.org  ·  сайт (не проверяет доставку в клиенте)":
                i==TgSocksIndex?"127.0.0.1:17808  ·  loopback-прокси DC":
                i==TgRouteIndex?"Telegram.exe  ·  маршрут приложения":
                new Uri(Addresses[i]).Host;
            label.Children.Add(new TextBlock {Text=sub,FontSize=11,Margin=new Thickness(0,1,0,0),Foreground=Paint("#9DA9BA")});
            panel.Children.Add(label);tile.Child=panel;
            Get<UniformGrid>("Services").Children.Add(tile);
        }
        BindServers();
        Refresh();
        timer.Interval=TimeSpan.FromSeconds(2);
        timer.Tick+=delegate {if(!busy&&!changing) Refresh();};
        window.Closed+=delegate {timer.Stop();};
    }
#if TEST
    void Preview(string file,int width=940,int height=666) {
        var panel=(FrameworkElement)window.Content;
        Size size=new Size(width,height);
        panel.Measure(size); panel.Arrange(new Rect(size)); panel.UpdateLayout();
        var image=new RenderTargetBitmap(width,height,96,96,PixelFormats.Pbgra32);
        var drawing=new DrawingVisual();
        using(var dc=drawing.RenderOpen())dc.DrawRectangle(window.Background,null,new Rect(size));
        image.Render(drawing);image.Render(panel);
        var enc=new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(image));
        using(var f=File.Create(file))enc.Save(f);
    }
    static void SelfTest() {
        string test=Path.Combine(Root,"work","link-test");
        Directory.CreateDirectory(test);
        if(Shortcut(test,null)) throw new Exception("Test initial state");
        Shortcut(test,true);
        if(!Shortcut(test,null)) throw new Exception("Test shortcut");
        Shortcut(test,false);
        string flag=Path.Combine(test,"manual-only.flag");
        SetFlag(flag,true);SetFlag(flag,false);
        if(Retryable("HTTP 403") || !Retryable("Тайм-аут DNS")) throw new Exception("Retry classification");
        if(!Advice(new[]{"Тайм-аут","200","Тайм-аут","HTTP 403"}).Contains("403")) throw new Exception("Advice");
        if(!ZapFailure(26).Contains("WinDivert") || LaunchArgs(false)!="--zap-start") throw new Exception("Zapret launch/diagnostics");
        string sample="winws.exe "+Marker+" --ipset=\""+Path.Combine(Root,"telegram-ips.txt")+"\"";
        if(!Own(Winws,sample) || Own(Winws,"winws.exe") || Own("different.exe",sample) || Own(Winws,sample+" --dry-run")) throw new Exception("Process selector");
        using(var child=Process.Start(new ProcessStartInfo(Exe,"--fixture "+Marker+" --ipset=\""+Path.Combine(Root,"telegram-ips.txt")+"\""){UseShellExecute=false,CreateNoWindow=true})) {
            int rc=StopOwned(child.Id);
            if(rc!=0 || !child.WaitForExit(1500) || child.ExitCode==0) throw new Exception("Stop fixture: "+rc);
            Console.WriteLine("OK: refreshed WMI instance and stopped the matched test process");
        }
        using(var child=Process.Start(new ProcessStartInfo(Exe,"--fixture --dry-run "+Marker+" --ipset=\""+Path.Combine(Root,"telegram-ips.txt")+"\""){UseShellExecute=false,CreateNoWindow=true})) {
            if(StopOwned(child.Id)!=4 || child.HasExited) throw new Exception("Stopped a dry run");
            if(!child.WaitForExit(4000) || child.ExitCode!=0) throw new Exception("Dry run did not finish normally");
            Console.WriteLine("OK: dry run left untouched");
        }
        var ui=new DCSettings(); ui.LoadWindow();
        ui.responses[0].Text="Тайм-аут";
        ui.lastNetwork="changed"; ui.RefreshNetwork();
        if(ui.responses.Any(t=>t.Text!="—")) throw new Exception("Stale diagnostics");
        ui.Preview(Path.Combine(Root,"work","empty.png"));
        ui.Preview(Path.Combine(Root,"work","compact.png"),764,538);
        ui.StoreFeed(new Feed{Source="https://test.example.org/test",Label="test.example.org",Nodes=new System.Collections.Generic.List<Node>(),PlainLink=true});
        ui.Preview(Path.Combine(Root,"work","limited.png"));
        ui.Get<Button>("ShowLink").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        if(ui.Get<TextBox>("InputLink").Text!=ui.feed.Source)throw new Exception("Show URL");
        ui.Preview(Path.Combine(Root,"work","link.png"),764,538);
        var feed=Fetch(String.Join("\r\n",Fixtures()));
        feed.Label="Подписка для теста";
        feed.Source="https://test.example.org/test";
        ui.StoreFeed(feed);
        ui.Remember(feed.Nodes[1].Key);
        ui.Get<TextBox>("Search").Text="Frank";
        if(ui.Selected!=ui.Preferred || ui.Get<ListBox>("NodeList").Items.Count!=1)throw new Exception("Search");
        ui.Get<TextBox>("Search").Clear();
        int workers=0,peak=0,finished=0;
        var frame=new DispatcherFrame();
        Task batch=null;
        Dispatcher.CurrentDispatcher.BeginInvoke(new Action(async ()=>{
            try{
                batch=ui.MeasureFeed(async (n,l,t)=>{
                    peak=Math.Max(peak,++workers);
                    await Task.Delay(25);
                    workers--;finished++;
                    return "204 · 145 мс";
                });
                await batch;
            }finally{frame.Continue=false;}
        }));
        Dispatcher.PushFrame(frame);
        if(peak!=6||finished!=feed.Nodes.Count||batch.IsFaulted)throw new Exception("Parallel check");
        Console.WriteLine("OK: parallel HTTPS scheduler, peak "+peak+", completed "+finished);
        ui.MeasureFeed((n,l,t)=>Task.FromResult(n==feed.Nodes[1]?"204 · 116 мс":"204 · 237 мс")).GetAwaiter().GetResult();
        ui.Get<Button>("SortDelay").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        if(ui.Get<ListBox>("NodeList").Items[0]!=feed.Nodes[1]||ui.Selected!=ui.Preferred)throw new Exception("Sort");
        ui.Get<Button>("SortDelay").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        ui.MeasureFeed((n,l,t)=>{ui.sweep.Cancel();return Task.FromResult("204 · 1 мс");}).GetAwaiter().GetResult();
        if(feed.Nodes.Any(n=>DelayOf(n)<100)||ui.changing)throw new Exception("Cancel");
        feed.Nodes.ForEach(n=>{n.LastProbe=null;n.ServiceMs=-1;n.CoreMs=-1;n.DnsMs=-1;n.TcpMs=-1;});
        feed.Nodes[0].DnsMs=12;feed.Nodes[0].TcpMs=42;feed.Nodes[0].CoreMs=180;feed.Nodes[0].ServiceMs=98;feed.Nodes[0].ProbeTarget="YouTube";
        feed.Nodes[0].Tcp="TCP 42 мс";feed.Nodes[0].LastProbe="98 мс";feed.Nodes[0].UpdateProbeHint();
        feed.Nodes[1].DnsMs=16;feed.Nodes[1].TcpMs=51;feed.Nodes[1].CoreMs=190;feed.Nodes[1].ServiceMs=116;feed.Nodes[1].ProbeTarget="YouTube";
        feed.Nodes[1].Tcp="TCP 51 мс";feed.Nodes[1].LastProbe="116 мс";feed.Nodes[1].UpdateProbeHint();
        feed.Nodes[2].LastProbe="Ошибка";feed.Nodes[2].UpdateProbeHint();
        feed.Nodes[5].DnsMs=18;feed.Nodes[5].Tcp="UDP";feed.Nodes[5].UpdateProbeHint();
        ui.changing=true;ui.sweep=new System.Threading.CancellationTokenSource();ui.UpdateButtons();
        // Verify selection remains usable during mass sweep
        ui.Get<ListBox>("NodeList").SelectedItem=feed.Nodes[0];
        if(ui.Selected!=feed.Nodes[0]||!ui.Get<ListBox>("NodeList").IsHitTestVisible)throw new Exception("Selection during sweep");
        ui.Get<ListBox>("NodeList").SelectedItem=feed.Nodes[1];
        ui.Preview(Path.Combine(Root,"work","ping.png"),764,538);
        // Verify dark background of NodeList in rendered ping.png (no white/light-gray disabled flash)
        using(var bmp=new System.Drawing.Bitmap(Path.Combine(Root,"work","ping.png"))){
            var c=bmp.GetPixel(460,410);
            if(c.R>65||c.G>75||c.B>85)throw new Exception("NodeList background not dark: "+c);
        }
        // Verify TUN failure code+stage persist in UI even after switching to proxy-only and after Notice() changes
        ui.sweep.Dispose();ui.sweep=null;ui.changing=false;
        ui.active=feed.Nodes[0];ui.tunnel=null;
        ui.RecordTunFailure(Failure(8,"dc-tun"),Failure(7,"dc-tun-v4"),true);
        ui.ApplyServerState(false);
        ui.Notice("Другое уведомление");
        if(ui.lastTunFailure==null)throw new Exception("TUN failure lost");
        if(ui.Get<TextBlock>("EngineHint").Visibility!=Visibility.Visible||!ui.Get<TextBlock>("EngineHint").Text.Contains("TUN 8"))
            throw new Exception("TUN failure not shown on main card: "+ui.Get<TextBlock>("EngineHint").Text);
        if(ui.Get<TextBlock>("TunDiagInfo").Visibility!=Visibility.Visible||!ui.Get<TextBlock>("TunDiagInfo").Text.Contains("TUN 8")||!ui.Get<TextBlock>("TunDiagInfo").Text.Contains("TUN 7"))
            throw new Exception("TUN failure not shown on diagnostics tab");
        // Verify Telegram Desktop route is clearly separated from Web 200 in proxy-only mode
        var tgRoute=ui.TelegramAppRoute(false,false);
        if(tgRoute.Ready||!tgRoute.Label.Contains("SOCKS5"))throw new Exception("Telegram route proxy-only: "+tgRoute.Label);
        // Verify OpenTelegramProxy does NOT swallow dead-proxy error into manual setup instructions
        string tgDead=ui.OpenTelegramProxy(u=>true);
        if(!tgDead.Contains("недоступен"))throw new Exception("Dead proxy swallowed: "+tgDead);
        // Verify disconnect reminders for proxy-only mode
        if(!ui.DisconnectPrompt(true,true).Contains("127.0.0.1:17808")||!ui.DisconnectNotice(true).Contains("127.0.0.1:17808"))
            throw new Exception("Missing Telegram SOCKS5 disconnect reminder");
        ui.Preview(Path.Combine(Root,"work","telegram.png"),764,538);
        ui.ShowTab(false,true);
        ui.responses[TgWebIndex].Text="200  ·  142 мс";ui.responses[TgWebIndex].Foreground=Paint("#55E2BD");
        ui.responses[TgSocksIndex].Text="Работает  ·  89 мс";ui.responses[TgSocksIndex].Foreground=Paint("#55E2BD");
        ui.responses[TgRouteIndex].Text=tgRoute.Label;ui.responses[TgRouteIndex].Foreground=Paint("#FFC18E");
        ui.Preview(Path.Combine(Root,"work","diagnostics.png"));
        ui.ShowTab(true);
        ui.active=null;ui.lastTunFailure=null;ui.RefreshTunFailureUi();ui.Refresh();
        if(ui.Get<TextBlock>("TunDiagInfo").Visibility!=Visibility.Collapsed)throw new Exception("TunDiagInfo did not clear");
        if(ui.Get<Canvas>("SnowLayer").Children.Count<20||ui.Get<Canvas>("CardSnow").Children.Count<15)throw new Exception("Snowfall missing");
        if(FormatUptime(TimeSpan.FromSeconds(20))!="00:20"||FormatUptime(TimeSpan.FromSeconds(3665))!="1:01:05")throw new Exception("Uptime format");
        ui.ApplySnowState(false);
        if(ui.Get<Canvas>("SnowLayer").Visibility!=Visibility.Collapsed)throw new Exception("Snow toggle off");
        ui.ApplySnowState(true);
        ui.connectedSince=DateTime.UtcNow.AddSeconds(-20);
        ui.ApplyServerState(true);
        ui.Notice("Ctrl+N   Добавить подписку       Ctrl+F   Найти сервер");
        ui.Preview(Path.Combine(Root,"work","settings.png"));
        ui.Preview(Path.Combine(Root,"work","small-list.png"),764,538);
        var renewed=Fetch(String.Join("\r\n",Fixtures()));
        renewed.Source=feed.Source;
        ui.StoreFeed(renewed);
        if(ui.db.Feeds.Count!=1 || ui.Preferred==null || ui.Preferred.Name!="Frankfurt"||ui.Preferred.LastProbe!="116 мс"||ui.Preferred.CoreMs!=190)throw new Exception("Renewal");
        ui.ShowTab(false);
        ui.Preview(Path.Combine(Root,"work","network.png"));
        Console.WriteLine("OK: TUN failure persistence, Telegram split status, dark list, and UI tabs");
        File.Delete(StoreFile);
        ui.ShowTab(true);
        ui.ShowImport(true);
        if(ui.Get<Grid>("ServerList").Visibility!=Visibility.Collapsed)throw new Exception("Import layout");
        ui.ShowImport(false);
        if(ui.Get<Grid>("ServerList").Visibility!=Visibility.Visible||ui.Selected==null)throw new Exception("List restoration");
        Console.WriteLine("OK: feed selection, renewal, filter, import, all three tabs");
        ui.window.Close();
    }
#endif
    [STAThread] static int Main(string[] args) {
        try {
            ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
            ServicePointManager.DefaultConnectionLimit=32;
            int minW,minIO;
            System.Threading.ThreadPool.GetMinThreads(out minW,out minIO);
            if(minW<16)System.Threading.ThreadPool.SetMinThreads(16,minIO);
            EnsureStdinNoBom();
#if TEST
            if(args.Length==1 && args[0]=="--servers") {CheckServers();return 0;}
            if(args.Length==2 && args[0]=="--check-dns"){CheckDns();ProbeBackup(args[1]);return 0;}
            if(args.Length>0 && args[0]=="--fixture") {System.Threading.Thread.Sleep(1800);return 0;}
            if(args.Length==1 && args[0]=="--probe") {
                var proxy=VerifiedProxy();
                Console.WriteLine("Proxy: "+proxy+" Split selection: "+SplitSelected());
                if(proxy!=null) Console.WriteLine("YouTube: "+VideoInfo(proxy).Arguments);
                var helper=new DCSettings();
                foreach(string result in Enumerable.Range(0,Names.Length).AsParallel().AsOrdered().Select(i=>Names[i]+" "+(
                    i==GameIndex?CheckGame(proxy).GetAwaiter().GetResult().Label:
                    i==TgSocksIndex?ProbeDcSocks5(true,System.Threading.CancellationToken.None).Label:
                    i==TgRouteIndex?helper.TelegramAppRoute(IsUp("happ-tun")).Label:
                    ProbeOnce(i,i==EacIndex?null:(i==DiscordIndex&&!RouteDiscord?null:proxy)))))Console.WriteLine(result);
                return 0;
            }
            SelfTest();
            Console.WriteLine("OK");
            return 0;
#else
            if(args.Length==3 && (args[0]=="--tun"||args[0]=="--tun4"||args[0]=="--tun-discord"||args[0]=="--tun4-discord")){
                bool compat=args[0]=="--tun4"||args[0]=="--tun4-discord";
                bool withDiscord=args[0]=="--tun-discord"||args[0]=="--tun4-discord";
                try{return RunTunnel(args[1],args[2],compat,withDiscord);}catch{return 18;}
            }
            if(args.Length==1 && args[0]=="--zap-start"){
                if(!Elevated)return 21;
                try{
                    CheckZapFiles(Root);
                    var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"cmd.exe"),@"/d /s /v:off /c .\Discord.cmd managed"){
                        WorkingDirectory=Root,UseShellExecute=false,CreateNoWindow=true};
                    using(var zap=Process.Start(info)){zap.WaitForExit();return zap.ExitCode;}
                }catch{return 29;}
            }
            if(args.Length==1 && args[0]=="--stop")return StopOwned();
            if(args.Length>1 || (args.Length==1 && !new[]{"--start","--youtube",StartupArg}.Contains(args[0])))return 1;
            return RunPanel(args.Length==0?"":args[0]);
#endif
        } catch(Exception e) {
#if TEST
            Console.WriteLine(e);
#else
            if(args.Length>0 && args[0]=="--stop") {
                var native=e as Win32Exception;
                if(e is UnauthorizedAccessException || (native!=null && native.NativeErrorCode==5)) return 2;
                if(e is ManagementException || e is InvalidOperationException) return 6;
                return 3;
            }
            if(!(e is Win32Exception && ((Win32Exception)e).NativeErrorCode==1223))Error(e.Message);
#endif
            return 1;
        }
    }
}
