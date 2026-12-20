using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Text;
using System.Management;
using System.Windows;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using J=System.Collections.Generic.Dictionary<string,object>;

sealed partial class DCSettings {
    const int HttpDC=17809, SocksDC=17808;
    const string PanelProxy="http://127.0.0.1:17809";
    static readonly string Runtime=Path.Combine(Root,@"tools\runtime");
    static readonly string XrayDC=Path.Combine(Runtime,@"core\xray.exe");
    static readonly string SingDC=Path.Combine(Runtime,@"tun\sing-box.exe");
    Process core, tunnel;
    Node active;
    // Keep only child processes started here in a private Windows job. A crash
    // of the UI or the elevated helper must not leave a proxy or a route behind.
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateJobObject(IntPtr attributes,string name);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool SetInformationJobObject(SafeFileHandle job,int infoClass,IntPtr data,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool AssignProcessToJobObject(SafeFileHandle job,IntPtr process);
    static readonly Lazy<SafeFileHandle> Children=new Lazy<SafeFileHandle>(delegate{
        var job=CreateJobObject(IntPtr.Zero,null);
        if(job.IsInvalid)throw new Win32Exception();
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION, x64 only, LimitFlags at offset 16.
        var limits=new byte[144];
        Buffer.BlockCopy(BitConverter.GetBytes(0x2000),0,limits,16,4);
        var pin=GCHandle.Alloc(limits,GCHandleType.Pinned);
        try{
            if(!SetInformationJobObject(job,9,pin.AddrOfPinnedObject(),(uint)limits.Length)){
                job.Dispose();throw new Win32Exception();
            }
        }finally{pin.Free();}
        return job;
    });
    static void CheckEngine(string file){
        if(!File.Exists(file))throw new LocalError("Не найден сетевой компонент. Сохрани папку tools рядом с приложением.");
        string expected=file==SingDC?"F1E6453B62482A95C9461D2C84D8E1A95567609F739ADF6A1227A9B96C578747":"15C2D007954AC53BA69B80EC91242786B3C0B71D52649165B4CA1D5CC96EF8F1";
        using(var input=File.OpenRead(file))using(var sha=SHA256.Create()){
            if(BitConverter.ToString(sha.ComputeHash(input)).Replace("-","")!=expected)
                throw new LocalError("Изменился файл сетевого компонента. Запуск отменён.");
        }
    }
    static string EngineConfig(Node node,int port) {
        var ob=Serializer().DeserializeObject(node.Config);
        if(node.Sing) return Json(new{
            log=new{disabled=true},
            inbounds=new[]{new{type="mixed",listen="127.0.0.1",listen_port=port,tag="http-in"},
                           new{type="socks",listen="127.0.0.1",listen_port=port-1,tag="socks-in"}},
            outbounds=new[]{ob}
        });
        return Json(new{
            log=new{loglevel="none"},
            inbounds=new object[]{new{listen="127.0.0.1",port=port,protocol="http",tag="http-in",settings=new{}},
                new{listen="127.0.0.1",port=port-1,protocol="socks",tag="socks-in",settings=new{auth="noauth",udp=true}}},
            outbounds=new[]{ob}
        });
    }
    static bool DcUp(){return IsUp("dc-tun")||IsUp("dc-tun-v4");}
    static string TunConfig(bool compat=false) {
        return Json(new{
            log=new{level="warn"},
            dns=new{servers=new object[]{
                new{type="local",tag="system"},
                new{type="https",tag="remote",server="1.1.1.1",tls=new{enabled=true,server_name="cloudflare-dns.com"},detour="proxy"}},
                rules=new[]{new{domain_suffix=new[]{"openai.com","chatgpt.com","oaistatic.com","oaiusercontent.com","telegram.org","t.me"},server="remote"}},
                final="system",strategy="prefer_ipv4"},
            inbounds=new[]{new{type="tun",tag="dc-tun",interface_name=compat?"dc-tun-v4":"dc-tun",address=compat?new[]{"172.29.236.1/30"}:new[]{"172.27.248.1/30","fdcb:8b0d:22ca::1/126"},
                mtu=compat?1280:1400,auto_route=true,strict_route=true,stack=compat?"system":"mixed"}},
            outbounds=new object[]{new{type="direct",tag="direct"},new{type="socks",tag="proxy",server="127.0.0.1",server_port=SocksDC,version="5"}},
            route=new{auto_detect_interface=true,default_domain_resolver="system",final="direct",rules=new object[]{
                new{port=53,action="hijack-dns"},
                new{ip_is_private=true,outbound="direct"},
                new{process_name=new[]{"ChatGPT.exe","codex.exe","Telegram.exe","DeadByDaylight.exe",
                    "DeadByDaylight-Win64-Shipping.exe","DeadByDaylight-EGS-Shipping.exe","DeadByDaylight-WinGDK-Shipping.exe"},outbound="proxy"}
            }}
        });
    }
    static Process RunEngine(string file,string cfg,bool check,Action<string> report=null){
        CheckEngine(file);
        string args=file==XrayDC?(check?"run -test -config stdin:":"run -config stdin:"):(check?"check -c stdin":"run -c stdin");
        var si=new ProcessStartInfo(file,args){WorkingDirectory=Path.GetDirectoryName(file),CreateNoWindow=true,
            UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
        // No subscription secrets in command lines, log files or temporary JSON.
        var p=new Process{StartInfo=si};
        p.OutputDataReceived+=(s,e)=>{if(report!=null&&e.Data!=null)report(e.Data);};
        p.ErrorDataReceived+=(s,e)=>{if(report!=null&&e.Data!=null)report(e.Data);};
        p.Start();
        try{
            if(!AssignProcessToJobObject(Children.Value,p.Handle))throw new Win32Exception();
            p.BeginOutputReadLine();p.BeginErrorReadLine();
            byte[] data=Encoding.UTF8.GetBytes(cfg);
            try {p.StandardInput.BaseStream.Write(data,0,data.Length);p.StandardInput.BaseStream.Flush();}
            finally { Array.Clear(data,0,data.Length);p.StandardInput.Close(); }
            return p;
        }catch { EndOwned(p);throw new LocalError("Ядро не приняло конфигурацию сервера."); }
    }
    static void EndOwned(Process child){
        if(child==null)return;
        try {if(!child.HasExited){child.Kill();child.WaitForExit(3500);}}
        catch(InvalidOperationException){}finally{child.Dispose();}
    }
    static bool IsUp(string name){
        return NetworkInterface.GetAllNetworkInterfaces().Any(n=>n.Name.Equals(name,StringComparison.OrdinalIgnoreCase)&&n.OperationalStatus==OperationalStatus.Up);
    }
    static bool HasListener(int port){
        return IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(a=>a.Port==port);
    }
    static int PortOwner(int port){
        using(var search=new ManagementObjectSearcher(@"root\StandardCimv2","SELECT OwningProcess FROM MSFT_NetTCPConnection WHERE LocalAddress='127.0.0.1' AND State=2 AND LocalPort="+port))
        using(var rows=search.Get())foreach(ManagementObject row in rows)using(row)return Convert.ToInt32(row["OwningProcess"]);
        return 0;
    }
    static string OwnProxy(){
        if(!HasListener(HttpDC))return null;
        int pid=PortOwner(HttpDC);
        if(pid==0)return null;
        using(var p=Process.GetProcessById(pid)){
            string file=p.MainModule.FileName;
            if(!IsEnginePath(file))return null;
            return PanelProxy;
        }
    }
    static bool IsEnginePath(string path){
        return String.Equals(path,XrayDC,StringComparison.OrdinalIgnoreCase)||String.Equals(path,SingDC,StringComparison.OrdinalIgnoreCase);
    }
    static void CheckConfig(string file,string json){
        using(var p=RunEngine(file,json,true)){
            if(!p.WaitForExit(12000)){p.Kill();throw new LocalError("Ядро не завершило проверку.");}
            if(p.ExitCode!=0)throw new LocalError("Параметры этого узла не поддерживаются установленным ядром.");
        }
    }
    static Process StartNode(Node node,int port){
        if(HasListener(port)||HasListener(port-1))throw new LocalError("Нужный локальный порт занят. Закрой другой экземпляр клиента.");
        string file=node.Sing?SingDC:XrayDC;
        var proc=RunEngine(file,EngineConfig(node,port),false);
        try{
            for(int i=0;i<80;i++){
                if(proc.HasExited)break;
                if(HasListener(port)&&HasListener(port-1)&&PortOwner(port)==proc.Id&&PortOwner(port-1)==proc.Id)return proc;
                Thread.Sleep(100);
            }
            throw new LocalError("Сервер не запустился. Проверь протокол, порт и параметры подписки.");
        }catch{EndOwned(proc);throw;}
    }
    static string TestNode(Node node,int lane=0,CancellationToken token=default(CancellationToken)){
        string file=node.Sing?SingDC:XrayDC;
        int port=18931+lane*30,limit=port+30;
        while(port<limit && (HasListener(port)||HasListener(port-1)))port+=2;
        if(port>=limit)throw new LocalError("Нет свободной пары локальных портов для проверки.");
        token.ThrowIfCancellationRequested();
        CheckConfig(file,EngineConfig(node,port));
        token.ThrowIfCancellationRequested();
        var test=StartNode(node,port);
        try{
            var proxy="http://127.0.0.1:"+port;
            var res=ProbeOnce(0,proxy,token);
            if(!res.StartsWith("2"))res=ProbeOnce(1,proxy,token);
            if(!res.StartsWith("2"))throw new LocalError("Сервер не прошёл проверку HTTPS. Выбери другой узел. Текущий маршрут сохранён.");
            return res;
        }finally{EndOwned(test);}
    }
    // The elevated helper has a fixed TUN configuration. It never loads a subscription.
    class TunError:LocalError {public TunError(string msg):base(msg){}}
    static int Reason(string line){
        string s=line.ToLowerInvariant();
        if(s.Contains("access is denied")||s.Contains("permission denied"))return 5;
        if(s.Contains("already exists"))return 6;
        if(s.Contains("ipv6"))return 7;
        if(s.Contains("wintun")||s.Contains("create adapter"))return 8;
        if(s.Contains("route"))return 9;
        return 4;
    }
    static TunError Failure(int code){
        string[] msg={"Помощник остановлен","Ошибка запуска","Нет прав администратора","Не удалось проверить процесс DC или порт","Ядро sing-box остановлено","Windows отказала в доступе","Адаптер или адрес занят","Ошибка настройки IPv6","Ошибка создания адаптера Wintun","Ошибка маршрутизации Windows","Другой туннель активен","Проверь файлы sing-box в tools"};
        return new TunError("TUN "+code+". "+msg[code>=0&&code<msg.Length?code:1]+".");
    }
    static int RunTunnel(string ownerText,string proxyText,bool compat){
        int ownerPid,proxyPid;
        if(!Elevated || !Int32.TryParse(ownerText,out ownerPid)||!Int32.TryParse(proxyText,out proxyPid))return 2;
        using(var owner=Process.GetProcessById(ownerPid))
        using(var upstream=Process.GetProcessById(proxyPid))
        using(var me=Process.GetCurrentProcess()){
            if(owner.SessionId!=me.SessionId||upstream.SessionId!=me.SessionId||
               !String.Equals(owner.MainModule.FileName,Exe,StringComparison.OrdinalIgnoreCase)||
               !IsEnginePath(upstream.MainModule.FileName)||PortOwner(SocksDC)!=upstream.Id)return 3;
            if(DcUp())return 10;
            // The UI obtains elevation before requesting that Happ disconnect.
            for(int i=0;IsUp("happ-tun");i++){
                if(i==100||owner.HasExited||upstream.HasExited)return 3;
                Thread.Sleep(150);
            }
            if(owner.HasExited||upstream.HasExited)return 3;
            if(DcUp())return 10;
            int reason=4;
            Process process;
            try{process=RunEngine(SingDC,TunConfig(compat),false,line=>{
                int code=Reason(line);
                if(code!=4)Interlocked.Exchange(ref reason,code);
            });}catch{return 11;}
            try{
                while(!process.WaitForExit(350)){
                    if(owner.HasExited||upstream.HasExited||IsUp("happ-tun"))return 0;
                }
                process.WaitForExit();return reason;
            }finally{EndOwned(process);}
        }
    }
    void DropDC(){
        var child=core;core=null;active=null;
        EndOwned(child);
        var helper=tunnel;tunnel=null;
        if(helper!=null){try{helper.WaitForExit(5500);}finally{helper.Dispose();}}
    }
    void StartDC(Node node,bool replaceHapp=false,bool compat=false){
        if((!replaceHapp&&IsUp("happ-tun"))||DcUp())throw new LocalError("Другой туннель ещё работает. Отключи его перед подключением.");
        try{
            core=StartNode(node,HttpDC);
            using(var owner=Process.GetCurrentProcess()){
                var info=new ProcessStartInfo(Exe,(compat?"--tun4 ":"--tun ")+owner.Id+" "+core.Id){UseShellExecute=true,Verb="runas",WorkingDirectory=Root};
                var launch=Task.Run(()=>Process.Start(info));
                if(Task.WhenAny(launch,Task.Delay(30000)).GetAwaiter().GetResult()!=launch){
                    launch.ContinueWith(t=>{if(t.IsFaulted)GC.KeepAlive(t.Exception);else if(t.Result!=null)t.Result.Dispose();});
                    throw new LocalError("Windows не ответила за 30 с. Отклони старый запрос и повтори запуск.");
                }
                tunnel=launch.GetAwaiter().GetResult();
            }
            if(tunnel==null)throw Failure(1);
            if(tunnel.HasExited)throw Failure(tunnel.ExitCode);
            window.Dispatcher.BeginInvoke(new Action(()=>{if(changing)Notice("Запускаю адаптер TUN…");}));
            if(replaceHapp)StopHapp();
            for(int i=0;i<95;i++){
                Thread.Sleep(150);
                if(core.HasExited||tunnel.HasExited)break;
                if(IsUp(compat?"dc-tun-v4":"dc-tun")){Thread.Sleep(400);if(!tunnel.HasExited){active=node;return;}}
            }
            if(core.HasExited)throw new LocalError("Локальный прокси завершил работу при запуске TUN.");
            if(tunnel.HasExited)throw Failure(tunnel.ExitCode);
            throw new TunError("TUN не появился за 15 секунд. Проверь другие VPN.");
        }catch{DropDC();throw;}
    }
    static void StopHapp(){
        if(!IsUp("happ-tun")&&!LocalListener())return;
        if(!File.Exists(HappApp)||Elevated)throw new LocalError("Отключи Happ перед переключением.");
        using(Process.Start(new ProcessStartInfo(HappApp,"happ://disconnect"){UseShellExecute=false,WorkingDirectory=HappFolder})){}
        for(int i=0;i<65;i++){Thread.Sleep(150);if(!IsUp("happ-tun")&&!LocalListener())return;}
        throw new LocalError("Happ ещё работает. Отключи его вручную и повтори попытку.");
    }
    void SwitchNode(Node target,bool replaceHapp,bool compat=false){
        CheckConfig(SingDC,TunConfig(compat));
        Node old=active;
        DropDC();
        try{StartDC(target,replaceHapp,compat);}
        catch{
            try{
                if(old!=null)StartDC(old);
                else if(replaceHapp&&!IsUp("happ-tun")&&!LocalListener())ConnectHapp();
            }catch{}
            throw;
        }
    }
}
