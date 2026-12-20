using System;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Management;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;

sealed partial class DCSettings {
    const string HappPrefs=@"HKEY_CURRENT_USER\Software\Happ\OrganizationDefaults\Preferences\";
    static readonly string HappPathFile=Path.Combine(StateDir,"happ-path.txt");
    static string chosenHapp;
    static bool ValidHapp(string file){
        return !String.IsNullOrEmpty(file)&&Path.IsPathRooted(file)&&
            String.Equals(Path.GetFileName(file),"Happ.exe",StringComparison.OrdinalIgnoreCase)&&File.Exists(file);
    }
    static string RunningHapp(){
        string found=null;
        foreach(var p in Process.GetProcessesByName("Happ"))using(p){
            try{
                if(p.SessionId!=Process.GetCurrentProcess().SessionId)continue;
                string path=p.MainModule.FileName;
                if(ValidHapp(path))found=path;
            }catch{}
        }
        return found;
    }
    static string HappApp {
        get{
            if(ValidHapp(chosenHapp))return chosenHapp;
            try{if(File.Exists(HappPathFile)){
                string path=File.ReadAllText(HappPathFile).Trim();
                if(ValidHapp(path))return chosenHapp=path;
            }}catch{}
            var running=RunningHapp();
            if(running!=null)return running;
            foreach(string parent in new[]{Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Programs")})
                foreach(string part in new[]{@"FlyFrogLLC\Happ\Happ.exe",@"Happ\Happ.exe"}){
                    var file=Path.Combine(parent,part);
                    if(ValidHapp(file))return file;
                }
            return "";
        }
    }
    static string HappFolder {get{return Path.GetDirectoryName(HappApp)??"";}}
    void ShowHappPath(){
        var label=Get<TextBlock>("HappPath");
        var path=HappApp;
        label.Text=path==""?"Запусти Happ или укажи путь к Happ.exe":path;
        label.ToolTip=label.Text;
    }
    bool ChooseHapp(bool detect){
        try{
            string path=detect?RunningHapp():null;
            if(detect&&path==null){Notice("Запусти Happ и повтори поиск или выбери Happ.exe вручную.");return false;}
            if(!detect){
                var picker=new OpenFileDialog{Title="Выбери Happ.exe",Filter="Happ (Happ.exe)|Happ.exe",CheckFileExists=true};
                if(picker.ShowDialog(window)!=true)return false;
                path=picker.FileName;
            }
            if(!ValidHapp(path)){Notice("Выбери файл Happ.exe.");return false;}
            if(detect&&!Confirm("Использовать запущенный Happ?\n"+path))return false;
            Directory.CreateDirectory(StateDir);
            File.WriteAllText(HappPathFile,path);
            chosenHapp=path;ShowHappPath();Notice("Путь к Happ сохранён. Нажми кнопку подключения.");
            return true;
        }catch{Notice("Не удалось сохранить путь к Happ. Проверь доступ к папке DC-Zapret.");return false;}
    }

    static string HappCore {get{var dir=HappFolder;return dir==""?"":Path.Combine(dir,@"core\xray.exe");}}
    static readonly string Joined=Path.Combine(StateDir,"with-happ.flag");
    static readonly string EdgeDir=Path.Combine(StateDir,"YouTube-Edge");
    static bool Linked {get {return File.Exists(Joined);}}
    static bool Elevated {get {return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);}}
    static int LocalPort {
        get {
            int port;
            object value=Registry.GetValue(HappPrefs+"allowConnectionFromLAN","HTTPPort",10809);
            return Int32.TryParse(Convert.ToString(value),out port) && port>0 && port<=65535 ? port : 10809;
        }
    }
    static bool LocalListener() {
        try {
            int port=LocalPort;
            return IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
                .Any(ep=>ep.Address.Equals(IPAddress.Loopback) && ep.Port==port);
        } catch(NetworkInformationException) { return false; }
    }
    // Verify that the loopback HTTP proxy belongs to this installation of Happ.
    static string VerifiedProxy() {
        var local=OwnProxy();if(local!=null)return local; if(!LocalListener()) return null;
        int port=LocalPort;
        string q="SELECT OwningProcess FROM MSFT_NetTCPConnection WHERE LocalAddress='127.0.0.1' AND LocalPort="+port+" AND State=2";
        using(var search=new ManagementObjectSearcher(@"root\StandardCimv2",q))
        using(var rows=search.Get()) {
            foreach(ManagementObject row in rows) {
                using(row) using(var process=Process.GetProcessById(Convert.ToInt32(row["OwningProcess"]))) {
                    if(String.Equals(process.MainModule.FileName,HappCore,StringComparison.OrdinalIgnoreCase))
                        return "http://127.0.0.1:"+port;
                }
            }
        }
        throw new InvalidOperationException("Порт "+port+" не принадлежит Happ. Проверь локальный HTTP-прокси.");
    }
    static bool SplitSelected() {
        string key=HappPrefs+@"TunnelSettings\PerAppProxy";
        return "2"==Convert.ToString(Registry.GetValue(key,"mode",0)) &&
            String.Equals("true",Convert.ToString(Registry.GetValue(key,"enabled","false")),StringComparison.OrdinalIgnoreCase);
    }
    static void OpenHapp(bool connect) {
        if(!File.Exists(HappApp)) throw new FileNotFoundException("Укажи путь к Happ.exe в настройках DC.");
        if(Elevated) throw new InvalidOperationException("Открой Settings.cmd обычным двойным щелчком для запуска Happ.");
        var info=new ProcessStartInfo(HappApp,connect ? "happ://connect" : "") {
            UseShellExecute=false,WorkingDirectory=HappFolder
        };
        using(Process.Start(info)) {}
    }
    static string ConnectHapp() {
        string proxy=VerifiedProxy();
        if(proxy!=null) return proxy;
        OpenHapp(true);
        for(int i=0;i<50;i++) {
            Thread.Sleep(400);
            proxy=VerifiedProxy();
            if(proxy!=null) return proxy;
        }
        throw new InvalidOperationException("Happ не открыл HTTP-прокси. Проверь сервер и подключение в Happ.");
    }
    static string EdgeApp() {
        foreach(var folder in new[]{Environment.SpecialFolder.ProgramFilesX86,Environment.SpecialFolder.ProgramFiles}) {
            string path=Path.Combine(Environment.GetFolderPath(folder),@"Microsoft\Edge\Application\msedge.exe");
            if(File.Exists(path)) return path;
        }
        throw new FileNotFoundException("Для отдельного окна YouTube нужен Microsoft Edge.");
    }
    static ProcessStartInfo VideoInfo(string proxy,bool privateWindow=false) {
        if(String.IsNullOrEmpty(proxy)) throw new InvalidOperationException("Локальный прокси Happ недоступен.");
        string folder=(privateWindow?Path.Combine(StateDir,"Private-Edge"):EdgeDir)+(proxy==PanelProxy?"-DC":"");
        string destination=privateWindow?"--inprivate --new-window https://www.pornhub.com/":"--app=https://www.youtube.com/";
        return new ProcessStartInfo(EdgeApp(),
            "--user-data-dir=\""+folder+"\" --proxy-server=\""+proxy+"\" --no-first-run --no-default-browser-check --disable-quic "+destination) {UseShellExecute=false};
    }
    static void OpenYouTube(bool privateWindow=false) {
        if(Elevated) throw new InvalidOperationException("Запусти YouTube.cmd без прав администратора.");
        var info=VideoInfo(ConnectHapp(),privateWindow);

        using(Process.Start(info)) {}
    }
    static void StartPair() {
        string error=null;
        if(Linked) {
            try {ConnectHapp();}
            catch(Exception e) {error=e.Message;}
        }
        if(ProcessCount()==0) using(Launch(false)) {}
        if(error!=null) Error(error);
    }
    void RefreshHapp(bool tunnel) {
        if(active!=null||db!=null&&Preferred!=null){
            Get<Button>("HappOpen").Content="Вернуться к Happ";
            Get<TextBlock>("HappStatus").Text="При восстановлении DC подключит последний выбранный сервер.";
            return;
        }
        bool ready=LocalListener() && ProcessKey("xray")!="";
        Get<Button>("HappOpen").Content=ready ? "Открыть Happ" : "Подключить Happ";
        Get<TextBlock>("HappStatus").Text=!ready ? "Добавь сервер на вкладке «Подключение» или подключи Happ." :
           !tunnel ? "Прокси доступен. Для приложений включи TUN в Happ." :
           SplitSelected() ? "TUN включён. В Happ выбран режим отдельных приложений." :
           "Проверь выбор приложений в Happ. Туннель может быть общим.";
    }
    void BindHapp() {
        ShowHappPath();
        Get<Button>("HappFind").Click+=delegate{ChooseHapp(true);};
        Get<Button>("HappBrowse").Click+=delegate{ChooseHapp(false);};
        var toggle=Get<CheckBox>("LinkHapp");
        toggle.IsChecked=Linked;
        toggle.Click+=delegate {
            bool enabled=toggle.IsChecked==true;
            try {
                SetFlag(Joined,enabled);
                Notice(enabled ? "При входе DC восстановит последний сервер или Happ." : "Совместный запуск выключен. Текущее подключение сохранено.");
            } catch(Exception e) {toggle.IsChecked=!enabled;Error(e.Message);}
        };
        Get<Button>("HappOpen").Click+=delegate {Media(false);};
    }
}
