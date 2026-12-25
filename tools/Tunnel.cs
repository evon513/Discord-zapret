using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Net.NetworkInformation;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Text;
using System.Collections.Generic;
using System.Reflection;
using System.Windows;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using J=System.Collections.Generic.Dictionary<string,object>;

sealed partial class DCSettings {
    const int HttpDC=17809, SocksDC=17808;
    const string PanelProxy="http://127.0.0.1:17809";
    const string TelegramSocksHost="api.telegram.org";
    static readonly string Runtime=Path.Combine(Root,@"tools\runtime");
    static readonly string XrayDC=Path.Combine(Runtime,@"core\xray.exe");
    static readonly string SingDC=Path.Combine(Runtime,@"tun\sing-box.exe");
    static readonly string DiscordViaServer=Path.Combine(StateDir,"discord-via-server.flag");
    static bool RouteDiscord { get { return File.Exists(DiscordViaServer); } }
    static readonly int LoopbackIpv4=BitConverter.ToInt32(IPAddress.Loopback.GetAddressBytes(),0);
    Process core, tunnel;
    Node active;
    bool activeDiscord;
    TunFailure lastTunFailure;
    bool telegramProxyOffered;
    // Keep only child processes started here in a private Windows job. A crash
    // of the UI or the elevated helper must not leave a proxy or a route behind.
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateJobObject(IntPtr attributes,string name);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool SetInformationJobObject(SafeFileHandle job,int infoClass,IntPtr data,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool AssignProcessToJobObject(SafeFileHandle job,IntPtr process);
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(IntPtr pTcpTable,ref int dwOutBufLen,bool sort,int ipVersion,int tblClass,uint reserved);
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
    // .NET Framework 4.8 Process.StandardInput uses Console.InputEncoding with AutoFlush=true.
    // Under CP 65001 (UTF-8 console or Windows Beta UTF-8), Console.InputEncoding emits a 3-byte
    // UTF-8 BOM that makes xray and sing-box reject JSON from stdin.
    static void EnsureStdinNoBom(){
        try{
            if(Console.InputEncoding.GetPreamble().Length==0)return;
            Console.InputEncoding=new UTF8Encoding(false);
        }catch(IOException){
            try{
                var field=typeof(Console).GetField("_inputEncoding",BindingFlags.NonPublic|BindingFlags.Static);
                if(field!=null)field.SetValue(null,new UTF8Encoding(false));
            }catch{}
        }catch{}
    }
    static string ExpectedHash(string file){
        return SamePath(file,SingDC)
            ?"F1E6453B62482A95C9461D2C84D8E1A95567609F739ADF6A1227A9B96C578747"
            :"15C2D007954AC53BA69B80EC91242786B3C0B71D52649165B4CA1D5CC96EF8F1";
    }
    static void VerifyStreamHash(string file,Stream input){
        using(var sha=SHA256.Create()){
            if(BitConverter.ToString(sha.ComputeHash(input)).Replace("-","")!=ExpectedHash(file))
                throw new LocalError("Изменился файл сетевого компонента. Запуск отменён.");
        }
    }
    static void CheckEngine(string file){
        if(!File.Exists(file))throw new LocalError("Не найден сетевой компонент. Сохрани папку tools рядом с приложением.");
        using(var input=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.Read))
            VerifyStreamHash(file,input);
    }
    sealed class VerifiedEngines:IDisposable {
        readonly Dictionary<string,FileStream> locks=new Dictionary<string,FileStream>(StringComparer.OrdinalIgnoreCase);
        public static VerifiedEngines Open(bool needXray,bool needSing){
            var hold=new VerifiedEngines();
            try{
                if(needXray)hold.Add(XrayDC);
                if(needSing)hold.Add(SingDC);
                return hold;
            }catch{hold.Dispose();throw;}
        }
        void Add(string file){
            if(!File.Exists(file))throw new LocalError("Не найден сетевой компонент. Сохрани папку tools рядом с приложением.");
            var fs=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.Read);
            try{VerifyStreamHash(file,fs);locks[Path.GetFullPath(file)]=fs;}
            catch{fs.Dispose();throw;}
        }
        public bool Covers(string file){return locks.ContainsKey(Path.GetFullPath(file));}
        public void Dispose(){
            foreach(var fs in locks.Values)try{fs.Dispose();}catch{}
            locks.Clear();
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
    static string TunArg(bool compat,bool includeDiscord){
        if(compat)return includeDiscord?"--tun4-discord":"--tun4";
        return includeDiscord?"--tun-discord":"--tun";
    }
    static bool UsableDirectDns(IPAddress ip){
        if(ip==null||ip.AddressFamily!=AddressFamily.InterNetwork)return false;
        byte[] b=ip.GetAddressBytes();
        if(b[0]==0||b[0]==127||b[0]>=224)return false;
        if(b[0]==169&&b[1]==254)return false;
        if(b[0]==172&&(b[1]==19||b[1]==27||b[1]==29))return false;
        return true;
    }
    static bool IsVirtualAdapter(NetworkInterface nic){
        if(nic==null)return true;
        if(nic.NetworkInterfaceType==NetworkInterfaceType.Loopback||nic.NetworkInterfaceType==NetworkInterfaceType.Tunnel)return true;
        string text=((nic.Name??"")+" "+(nic.Description??"")).ToLowerInvariant();
        foreach(string marker in new[]{"dc-tun","happ","wintun","-tun","tun-","utun","sing-box","tunnel","wireguard","openvpn","tap-","radmin","hamachi","zerotier","tailscale","hyper-v","vethernet","vmware","virtualbox","vbox","virtual","pseudo","loopback","bluetooth","npcap","vpn"})
            if(text.Contains(marker))return true;
        return false;
    }
    static string DirectDnsServer(){
#if TEST
        return "8.8.8.8";
#else
        try{
            string privateFallback=null;
            var candidates=NetworkInterface.GetAllNetworkInterfaces()
                .Where(n=>n.OperationalStatus==OperationalStatus.Up&&!IsVirtualAdapter(n))
                .OrderByDescending(n=>{
                    try{
                        return n.GetIPProperties().GatewayAddresses.Any(g=>g.Address.AddressFamily==AddressFamily.InterNetwork&&!g.Address.Equals(IPAddress.Any))?1:0;
                    }catch{return 0;}
                });
            foreach(var nic in candidates){
                IPInterfaceProperties props;
                try{props=nic.GetIPProperties();}catch{continue;}
                if(!props.GatewayAddresses.Any(g=>g.Address.AddressFamily==AddressFamily.InterNetwork&&!g.Address.Equals(IPAddress.Any)))continue;
                foreach(var dns in props.DnsAddresses){
                    if(!UsableDirectDns(dns))continue;
                    if(PublicAddress(dns))return dns.ToString();
                    if(privateFallback==null)privateFallback=dns.ToString();
                }
            }
            if(privateFallback!=null)return privateFallback;
        }catch{}
        return "8.8.8.8";
#endif
    }
    static string TunConfig(bool compat=false,bool includeDiscord=false) {
        string directDns=DirectDnsServer();
        var gameDomains=new[]{"bhvrdbd.com","deadbydaylight.com","eac-cdn.com","easyanticheat.net","eac-prod.on.epicgames.com","api.epicgames.dev","epicgames.dev","ol.epicgames.com"};
        var steamCdn=new[]{"steamcontent.com","steamstatic.com"};
        var discordDomains=new[]{"discord.com","discord.gg","discord.media","discordapp.com","discordapp.net","discordcdn.com","discord.co","discord.app","discord-activities.com","discordactivities.com","discordsays.com"};
        var appList=new List<string>{
            "ChatGPT.exe","codex.exe","Telegram.exe","Antigravity.exe",
            "DeadByDaylight.exe","DeadByDaylight-Win64-Shipping.exe","DeadByDaylight-EGS-Shipping.exe","DeadByDaylight-WinGDK-Shipping.exe",
            "EasyAntiCheat_EOS.exe","EasyAntiCheat.exe","EasyAntiCheat_Launcher.exe",
            "start_protected_game.exe","steam.exe","steamwebhelper.exe","GameOverlayUI.exe"
        };
        if(includeDiscord)appList.AddRange(new[]{"Discord.exe","DiscordPTB.exe","DiscordCanary.exe"});
        var apps=appList.ToArray();
        var dnsDomainList=new List<string>{"openai.com","chatgpt.com","oaistatic.com","oaiusercontent.com","telegram.org","t.me","antigravity.google","daily-cloudcode-pa.googleapis.com","cloudcode-pa.googleapis.com","jetski-webchannel.googleapis.com"};
        dnsDomainList.AddRange(gameDomains);
        if(includeDiscord)dnsDomainList.AddRange(discordDomains);
        var dnsDomains=dnsDomainList.ToArray();
        return Json(new{
            log=new{level="warn"},
            dns=new{servers=new object[]{
                new{type="udp",tag="system",server=directDns},
                new{type="https",tag="remote",server="1.1.1.1",tls=new{enabled=true,server_name="cloudflare-dns.com"},detour="proxy"}},
                rules=new object[]{
                    new{domain_suffix=steamCdn,server="system"},
                    new{domain_suffix=dnsDomains,server="remote"},
                    new{process_name=apps,server="remote"}
                },
                final="system",strategy="prefer_ipv4"},
            inbounds=new[]{new{type="tun",tag="dc-tun",interface_name=compat?"dc-tun-v4":"dc-tun",address=compat?new[]{"172.29.236.1/30"}:new[]{"172.27.248.1/30","fdcb:8b0d:22ca::1/126"},
                mtu=compat?1280:1400,auto_route=true,strict_route=false,stack=compat?"system":"mixed"}},
            outbounds=new object[]{new{type="direct",tag="direct"},new{type="socks",tag="proxy",server="127.0.0.1",server_port=SocksDC,version="5"}},
            route=new{auto_detect_interface=true,default_domain_resolver="system",final="direct",rules=new object[]{
                new{action="sniff"},
                new{protocol="dns",action="hijack-dns"},
                new{port=53,action="hijack-dns"},
                new{ip_is_private=true,outbound="direct"},
                new{domain_suffix=steamCdn,outbound="direct"},
                new{domain_suffix=gameDomains,outbound="proxy"},
                new{domain=new[]{"daily-cloudcode-pa.googleapis.com","cloudcode-pa.googleapis.com","jetski-webchannel.googleapis.com"},outbound="proxy"},
                new{process_path_regex=new[]{@"(?i)[\\/]antigravity[\\/].*[\\/]language_server(_windows_x64)?\.exe$"},outbound="proxy"},
                new{process_name=apps,outbound="proxy"}
            }}
        });
    }
    static Process RunEngine(string file,string cfg,bool check,Action<string> report=null,VerifiedEngines verified=null){
        if(verified==null||!verified.Covers(file))CheckEngine(file);
        EnsureStdinNoBom();
        string args=SamePath(file,XrayDC)?(check?"run -test -config stdin:":"run -config stdin:"):(check?"check -c stdin":"run -c stdin");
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
        try {
            if(!child.HasExited){
                try{child.Kill();}catch(Win32Exception){}
                child.WaitForExit(3500);
            }
        }catch(InvalidOperationException){}
        catch(Win32Exception){}
        finally{child.Dispose();}
    }
    static bool SamePath(string a,string b){
        if(String.IsNullOrEmpty(a)||String.IsNullOrEmpty(b))return false;
        try{return String.Equals(Path.GetFullPath(a),Path.GetFullPath(b),StringComparison.OrdinalIgnoreCase);}
        catch{return String.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
    }
    static string AdapterStatus(string name){
        try{
            var nic=NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n=>n.Name.Equals(name,StringComparison.OrdinalIgnoreCase));
            return nic==null?null:nic.OperationalStatus.ToString();
        }catch(NetworkInformationException){return null;}
    }
    static bool IsUp(string name){
        try{
            return NetworkInterface.GetAllNetworkInterfaces().Any(n=>n.Name.Equals(name,StringComparison.OrdinalIgnoreCase)&&n.OperationalStatus==OperationalStatus.Up);
        }catch(NetworkInformationException){return false;}
    }
    static bool HasListener(int port){
        try{
            return IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(a=>a.Port==port);
        }catch(NetworkInformationException){return false;}
    }
    static bool IsLoopbackOnlyListener(int port){
        try{
            var eps=IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Where(a=>a.Port==port).ToArray();
            return eps.Length>0 && eps.All(a=>IPAddress.IsLoopback(a.Address));
        }catch(NetworkInformationException){return false;}
    }
    // Native iphlpapi lookup for 127.0.0.1 TCP LISTEN owner PID (sub-millisecond, no WMI dependency).
    static int PortOwner(int port){
        int size=0;
        for(int attempt=0;attempt<3;attempt++){
            uint rc=GetExtendedTcpTable(IntPtr.Zero,ref size,false,2,3,0);
            if((rc!=122&&rc!=0)||size<4)return 0;
            IntPtr buf=Marshal.AllocHGlobal(size);
            try{
                rc=GetExtendedTcpTable(buf,ref size,false,2,3,0);
                if(rc==122)continue;
                if(rc!=0)return 0;
                int count=Marshal.ReadInt32(buf);
                IntPtr row=IntPtr.Add(buf,4);
                for(int i=0;i<count;i++){
                    int state=Marshal.ReadInt32(row,0);
                    int localAddr=Marshal.ReadInt32(row,4);
                    int rawPort=Marshal.ReadInt32(row,8);
                    int localPort=((rawPort&0xFF)<<8)|((rawPort>>8)&0xFF);
                    int pid=Marshal.ReadInt32(row,20);
                    if(state==2&&localAddr==LoopbackIpv4&&localPort==port)return pid;
                    row=IntPtr.Add(row,24);
                }
                return 0;
            }finally{Marshal.FreeHGlobal(buf);}
        }
        return 0;
    }
    static string ProcessPathSafe(int pid){
        if(pid<=0)return null;
        try{
            using(var p=Process.GetProcessById(pid))return p.MainModule.FileName;
        }catch(ArgumentException){return null;}
        catch(Win32Exception){return null;}
        catch(InvalidOperationException){return null;}
    }
    static string OwnProxy(){
        if(!HasListener(HttpDC))return null;
        int pid=PortOwner(HttpDC);
        if(pid==0)return null;
        string file=ProcessPathSafe(pid);
        return IsEnginePath(file)?PanelProxy:null;
    }
    static bool IsEnginePath(string path){
        return SamePath(path,XrayDC)||SamePath(path,SingDC);
    }
    static void CheckConfig(string file,string json,CancellationToken token=default(CancellationToken)){
        token.ThrowIfCancellationRequested();
        var p=RunEngine(file,json,true);
        try{
            for(int i=0;i<120;i++){
                if(p.WaitForExit(100))break;
                if(token.IsCancellationRequested){EndOwned(p);p=null;token.ThrowIfCancellationRequested();}
            }
            if(p!=null&&!p.HasExited){EndOwned(p);p=null;throw new LocalError("Ядро не завершило проверку.");}
            if(p!=null&&p.ExitCode!=0)throw new LocalError("Параметры этого узла не поддерживаются установленным ядром.");
        }finally{EndOwned(p);}
    }
    static Process StartNode(Node node,int port,CancellationToken token=default(CancellationToken),VerifiedEngines verified=null){
        token.ThrowIfCancellationRequested();
        if(HasListener(port)||HasListener(port-1))throw new LocalError("Нужный локальный порт занят. Закрой другой экземпляр клиента.");
        string file=node.Sing?SingDC:XrayDC;
        var proc=RunEngine(file,EngineConfig(node,port),false,null,verified);
        try{
            for(int i=0;i<320;i++){
                if(token.IsCancellationRequested)token.ThrowIfCancellationRequested();
                if(proc.HasExited)break;
                if(PortOwner(port)==proc.Id&&PortOwner(port-1)==proc.Id)return proc;
                Thread.Sleep(25);
            }
            if(proc.HasExited&&proc.ExitCode!=0)throw new LocalError("Параметры этого узла не поддерживаются установленным ядром.");
            throw new LocalError("Сервер не запустился. Проверь протокол, порт и параметры подписки.");
        }catch{EndOwned(proc);throw;}
    }
    sealed class ProbeMetrics {
        public long CoreMs, ServiceMs;
        public string Status, Target, ResultText;
    }
    static long ParseMs(string text){
        if(String.IsNullOrEmpty(text))return -1;
        var tail=text.Split('·').Last().Trim().Split(' ')[0];
        long ms;
        return Int64.TryParse(tail,out ms)?ms:-1;
    }
    static ProbeMetrics TestNodeDetailed(Node node,int lane=0,CancellationToken token=default(CancellationToken),VerifiedEngines verified=null){
        int port=18931+lane*30,limit=port+30;
        while(port<limit && (HasListener(port)||HasListener(port-1)))port+=2;
        if(port>=limit)throw new LocalError("Нет свободной пары локальных портов для проверки.");
        token.ThrowIfCancellationRequested();
        var coreWatch=Stopwatch.StartNew();
        var test=StartNode(node,port,token,verified);
        coreWatch.Stop();
        try{
            var proxy="http://127.0.0.1:"+port;
            string target="YouTube";
            var res=ProbeOnce(0,proxy,token);
            if(!res.StartsWith("2")){target="Discord";res=ProbeOnce(1,proxy,token);}
            if(!res.StartsWith("2"))throw new LocalError("Сервер не прошёл проверку HTTPS. Выбери другой узел. Текущий маршрут сохранён.");
            long serviceMs=ParseMs(res);
            var metrics=new ProbeMetrics{
                CoreMs=coreWatch.ElapsedMilliseconds,
                ServiceMs=serviceMs,
                Status=res.Split('·')[0].Trim(),
                Target=target,
                ResultText=res
            };
            node.CoreMs=metrics.CoreMs;
            node.ServiceMs=metrics.ServiceMs;
            node.ProbeTarget=metrics.Target;
            node.UpdateProbeHint();
            return metrics;
        }finally{EndOwned(test);}
    }
    static string TestNode(Node node,int lane=0,CancellationToken token=default(CancellationToken)){
        return TestNodeDetailed(node,lane,token,null).ResultText;
    }
    sealed class SocksReport {
        public bool Listening, OwnedByDc, HandshakeOk, UpstreamOk;
        public int OwnerPid;
        public long HandshakeMs, ConnectMs;
        public string Label, Details;
    }
    static bool ReadExact(Stream stream,byte[] buf,int count){
        int got=0;
        while(got<count){
            int n=stream.Read(buf,got,count-got);
            if(n<=0)return false;
            got+=n;
        }
        return true;
    }
    static SocksReport ProbeSocks5(int port,string targetHost,int targetPort,bool useTls,bool requireDcOwner,CancellationToken token){
        var report=new SocksReport();
        if(!HasListener(port)){
            report.Label="Не запущен";
            report.Details="Локальный SOCKS5 127.0.0.1:"+port+" не слушает. Подключи сервер DC.";
            return report;
        }
        report.Listening=true;
        int pid=PortOwner(port);
        report.OwnerPid=pid;
        if(pid<=0){
            report.Label="Порт занят";
            report.Details="Порт "+port+" слушает не на 127.0.0.1 или недоступен для проверки владельца.";
            return report;
        }
        if(requireDcOwner){
            string path=ProcessPathSafe(pid);
            report.OwnedByDc=IsEnginePath(path);
            if(!report.OwnedByDc){
                report.Label="Занят другим процессом";
                report.Details="Порт 127.0.0.1:"+port+" занят другим процессом (PID "+pid+"). Закрой сторонний прокси.";
                return report;
            }
        }else report.OwnedByDc=true;
        try{
            using(var client=new TcpClient(AddressFamily.InterNetwork))
            using(token.Register(delegate{try{client.Close();}catch{}})){
                var hsWatch=Stopwatch.StartNew();
                var conn=client.ConnectAsync(IPAddress.Loopback,port);
                if(!conn.Wait(2500,token)){
                    report.Label="Тайм-аут SOCKS5";
                    report.Details="Локальный порт 127.0.0.1:"+port+" не принял соединение за 2,5 с.";
                    return report;
                }
                var stream=client.GetStream();
                stream.ReadTimeout=2500;stream.WriteTimeout=2500;
                byte[] greet={5,1,0};
                stream.Write(greet,0,greet.Length);
                byte[] reply=new byte[2];
                if(!ReadExact(stream,reply,2)||reply[0]!=5||reply[1]!=0){
                    report.Label="Ошибка SOCKS5";
                    report.Details="127.0.0.1:"+port+" не подтвердил SOCKS5 без авторизации.";
                    return report;
                }
                hsWatch.Stop();
                report.HandshakeOk=true;
                report.HandshakeMs=hsWatch.ElapsedMilliseconds;
                if(String.IsNullOrEmpty(targetHost)||targetPort<=0){
                    report.UpstreamOk=true;
                    report.Label="Готов  ·  "+report.HandshakeMs+" мс";
                    report.Details="127.0.0.1:"+port+" (loopback, DC)\nРукопожатие SOCKS5: "+report.HandshakeMs+" мс.";
                    return report;
                }
                var upWatch=Stopwatch.StartNew();
                stream.ReadTimeout=6500;stream.WriteTimeout=6500;
                IPAddress literalIp;
                byte[] req;
                if(IPAddress.TryParse(targetHost,out literalIp)){
                    byte[] addr=literalIp.GetAddressBytes();
                    byte atyp=addr.Length==4?(byte)1:(byte)4;
                    req=new byte[4+addr.Length+2];
                    req[0]=5;req[1]=1;req[2]=0;req[3]=atyp;
                    Buffer.BlockCopy(addr,0,req,4,addr.Length);
                    req[4+addr.Length]=(byte)(targetPort>>8);
                    req[5+addr.Length]=(byte)(targetPort&0xFF);
                }else{
                    byte[] hostBytes=Encoding.ASCII.GetBytes(targetHost);
                    if(hostBytes.Length>255)throw new ArgumentException();
                    req=new byte[5+hostBytes.Length+2];
                    req[0]=5;req[1]=1;req[2]=0;req[3]=3;req[4]=(byte)hostBytes.Length;
                    Buffer.BlockCopy(hostBytes,0,req,5,hostBytes.Length);
                    req[5+hostBytes.Length]=(byte)(targetPort>>8);
                    req[6+hostBytes.Length]=(byte)(targetPort&0xFF);
                }
                stream.Write(req,0,req.Length);
                byte[] hdr=new byte[4];
                if(!ReadExact(stream,hdr,4)||hdr[0]!=5){
                    report.Label="Локально ОК, узел не ответил";
                    report.Details="127.0.0.1:"+port+" (loopback, DC)\nРукопожатие SOCKS5: "+report.HandshakeMs+" мс\nТуннель до "+targetHost+":"+targetPort+" разорван до ответа.";
                    return report;
                }
                if(hdr[1]!=0){
                    report.Label="Локально ОК, отказ узла (код "+hdr[1]+")";
                    report.Details="127.0.0.1:"+port+" (loopback, DC)\nРукопожатие SOCKS5: "+report.HandshakeMs+" мс\nПодключение к "+targetHost+":"+targetPort+" отклонено (SOCKS5 REP="+hdr[1]+").";
                    return report;
                }
                int skip=hdr[3]==1?6:hdr[3]==4?18:0;
                if(hdr[3]==3){
                    byte[] len=new byte[1];
                    if(ReadExact(stream,len,1))skip=len[0]+2;
                }
                if(skip>0){byte[] tail=new byte[skip];ReadExact(stream,tail,skip);}
                // Xray replies REP=0 optimistically before dialing upstream; verify real end-to-end response.
                if(useTls){
                    using(var tls=new SslStream(stream,true)){
                        tls.AuthenticateAsClient(targetHost);
                    }
                }else{
                    stream.WriteByte((byte)'P');
                    if(stream.ReadByte()<0){
                        report.Label="Локально ОК, узел не ответил";
                        report.Details="127.0.0.1:"+port+" (loopback, DC)\nРукопожатие SOCKS5: "+report.HandshakeMs+" мс\nУзел закрыл туннель до "+targetHost+":"+targetPort+".";
                        return report;
                    }
                }
                upWatch.Stop();
                report.UpstreamOk=true;
                report.ConnectMs=upWatch.ElapsedMilliseconds;
                report.Label="Работает  ·  "+report.ConnectMs+" мс";
                report.Details="127.0.0.1:"+port+" (loopback, DC)\nРукопожатие SOCKS5: "+report.HandshakeMs+" мс\n"+(useTls?"TLS через SOCKS5 до ":"TCP через SOCKS5 до ")+targetHost+":"+targetPort+": "+report.ConnectMs+" мс\nЭто проверка прокси. Доставка сообщений проверяется в Telegram Desktop.";
                return report;
            }
        }catch(OperationCanceledException){throw;}
        catch{
            report.Label=report.HandshakeOk?"Локально ОК, узел не ответил":"Нет ответа SOCKS5";
            report.Details="127.0.0.1:"+port+" (loopback, DC)\n"+(report.HandshakeOk
                ?"Рукопожатие SOCKS5: "+report.HandshakeMs+" мс\nПодключение через сервер к "+targetHost+":"+targetPort+" не завершилось."
                :"Не удалось выполнить рукопожатие SOCKS5 на 127.0.0.1:"+port+".");
            return report;
        }
    }
    static SocksReport ProbeDcSocks5(bool withTelegramTls,CancellationToken token){
        return ProbeSocks5(SocksDC,withTelegramTls?TelegramSocksHost:null,withTelegramTls?443:0,withTelegramTls,true,token);
    }
    // The elevated helper has a fixed TUN configuration. It never loads a subscription.
    class TunError:LocalError {
        public readonly int Code;
        public readonly string Stage, Profile;
        public TunError(int code,string stage,string profile,string msg):base(msg){
            Code=code;Stage=stage;Profile=profile;
        }
    }
    sealed class TunFailure {
        public string PrimaryCode, PrimaryStage, CompatCode, CompatStage, Message, Time;
        public bool ProxyFallback;
        public string CompactLabel(){
            string code=String.IsNullOrEmpty(CompatCode)?PrimaryCode:(PrimaryCode+" / "+CompatCode);
            string stage=String.IsNullOrEmpty(CompatStage)?PrimaryStage:CompatStage;
            return code+" · "+stage;
        }
        public string ShortSummary(){
            string s=PrimaryCode+" ("+PrimaryStage+")";
            if(!String.IsNullOrEmpty(CompatCode))s+=" · IPv4: "+CompatCode+" ("+CompatStage+")";
            return s;
        }
        public string FullSummary(){
            var lines=new List<string>();
            lines.Add("Последний сбой TUN ("+Time+"):");
            lines.Add("Основной dc-tun: "+PrimaryCode+" — "+PrimaryStage);
            if(!String.IsNullOrEmpty(CompatCode))lines.Add("Запасной dc-tun-v4: "+CompatCode+" — "+CompatStage);
            lines.Add(Message);
            if(ProxyFallback)lines.Add("Активен запасной режим: Только прокси (127.0.0.1:17808 / 17809).");
            lines.Add("Windows: "+Environment.OSVersion.Version);
            return String.Join("\n",lines);
        }
    }
    static int Reason(string line){
        if(String.IsNullOrEmpty(line))return 4;
        string s=line.ToLowerInvariant();
        if(s.Contains("access is denied")||s.Contains("permission denied")||s.Contains("отказано в доступе")||s.Contains("нет доступа"))return 5;
        if(s.Contains("already exists")||s.Contains("уже существует"))return 6;
        if(s.Contains("ipv6")||s.Contains("fdcb:")||s.Contains("element not found")||s.Contains("элемент не найден"))return 7;
        if(s.Contains("wintun")||s.Contains("create adapter")||s.Contains("opening adapter")||s.Contains("creating interface")||
           s.Contains("load library")||s.Contains("configure tun"))return 8;
        if(s.Contains("route")||s.Contains("fwpolicy")||s.Contains("firewall")||s.Contains("default interface")||s.Contains("брандмауэр"))return 9;
        return 4;
    }
    static int ClassifySingOutput(IEnumerable<string> lines){
        int firstAny=4, firstFatal=4;
        foreach(var line in lines){
            if(String.IsNullOrEmpty(line))continue;
            int code=Reason(line);
            if(code==4)continue;
            string low=line.ToLowerInvariant();
            bool fatal=low.Contains("fatal")||low.Contains("error");
            if(fatal&&firstFatal==4)firstFatal=code;
            if(firstAny==4)firstAny=code;
        }
        return firstFatal!=4?firstFatal:firstAny;
    }
    static string TunStage(int code){
        switch(code){
            case 0: return "работа адаптера";
            case 1: return "запуск помощника";
            case 2: return "запрос прав UAC";
            case 3: return "проверка процесса DC";
            case 4: return "запуск sing-box";
            case 5: return "права доступа sing-box";
            case 6: return "создание адаптера";
            case 7: return "настройка IPv6";
            case 8: return "создание адаптера Wintun";
            case 9: return "маршрутизация Windows";
            case 10: return "проверка конфликта TUN";
            case 11: return "проверка файлов sing-box";
            case 12: return "ожидание адаптера";
            case 13: return "поднятие адаптера";
            case 14: return "проверка порта 17808";
            case 15: return "проверка процесса DC";
            case 16: return "ожидание отключения Happ";
            case 17: return "передача конфигурации sing-box";
            case 18: return "помощник TUN";
            case 19: return "локальный прокси";
            case 20: return "запрос UAC";
            default: return "запуск TUN";
        }
    }
    static TunError Failure(int code,string profile="dc-tun",string extra=null){
        string[] msg={
            "Помощник остановлен",
            "Ошибка запуска помощника",
            "Нет прав администратора",
            "Не удалось проверить процесс DC или порт",
            "Ядро sing-box остановлено",
            "Windows отказала в доступе",
            "Адаптер или адрес занят",
            "Ошибка настройки IPv6",
            "Ошибка создания адаптера Wintun",
            "Ошибка маршрутизации Windows",
            "Другой туннель активен",
            "Проверь файлы sing-box в tools",
            "Адаптер TUN не появился за 15 секунд. Проверь другие VPN",
            "Адаптер TUN создан, но не перешёл в состояние Up за 15 секунд",
            "Порт SOCKS5 17808 не принадлежит процессу DC",
            "Не удалось подтвердить процесс DC или ядра прокси",
            "Туннель Happ не отключился за 15 секунд",
            "Ядро sing-box не приняло конфигурацию",
            "Непредвиденная ошибка помощника TUN",
            "Локальный прокси DC завершился при запуске TUN",
            "Windows не ответила на запрос UAC за 30 секунд"
        };
        string stage=TunStage(code);
        string text=msg[code>=0&&code<msg.Length?code:1];
        if(!String.IsNullOrEmpty(extra))text+=". "+extra;
        return new TunError(code,stage,profile,"TUN "+code+" ("+stage+"). "+text+".");
    }
    static int RunTunnel(string ownerText,string proxyText,bool compat,bool includeDiscord=false){
        int ownerPid,proxyPid;
        if(!Elevated || !Int32.TryParse(ownerText,out ownerPid)||!Int32.TryParse(proxyText,out proxyPid))return 2;
        Process owner,upstream;
        try{
            owner=Process.GetProcessById(ownerPid);
            upstream=Process.GetProcessById(proxyPid);
        }catch{return 15;}
        using(owner)using(upstream)using(var me=Process.GetCurrentProcess()){
            string ownerPath,mePath,upstreamPath;
            try{
                if(owner.SessionId!=me.SessionId||upstream.SessionId!=me.SessionId)return 15;
                ownerPath=owner.MainModule.FileName;
                mePath=me.MainModule.FileName;
                upstreamPath=upstream.MainModule.FileName;
            }catch{return 15;}
            if((!SamePath(ownerPath,Exe)&&!SamePath(ownerPath,mePath))||!IsEnginePath(upstreamPath))return 15;
            if(PortOwner(SocksDC)!=upstream.Id)return 14;
            if(DcUp())return 10;
            // The UI obtains elevation before requesting that Happ disconnect.
            for(int i=0;IsUp("happ-tun");i++){
                if(owner.HasExited||upstream.HasExited)return 15;
                if(i==100)return 16;
                Thread.Sleep(150);
            }
            if(owner.HasExited||upstream.HasExited)return 15;
            if(DcUp())return 10;
            try{CheckEngine(SingDC);}catch{return 11;}
            var lines=new List<string>();
            object gate=new object();
            Process process;
            try{process=RunEngine(SingDC,TunConfig(compat,includeDiscord),false,line=>{
                lock(gate){if(lines.Count<64)lines.Add(line);}
            });}catch{return 17;}
            try{
                while(!process.WaitForExit(350)){
                    if(owner.HasExited||upstream.HasExited||IsUp("happ-tun"))return 0;
                }
                process.WaitForExit();
                lock(gate)return ClassifySingOutput(lines);
            }finally{EndOwned(process);}
        }
    }
    void DropDC(){
        var child=core;core=null;active=null;activeDiscord=false;
        EndOwned(child);
        var helper=tunnel;tunnel=null;
        if(helper!=null){try{helper.WaitForExit(5500);}finally{helper.Dispose();}}
        for(int i=0;i<15&&DcUp();i++)Thread.Sleep(100);
    }
    void StartDC(Node node,bool replaceHapp=false,bool compat=false,bool? includeDiscord=null){
        string profile=compat?"dc-tun-v4":"dc-tun";
        bool withDiscord=includeDiscord.HasValue?includeDiscord.Value:RouteDiscord;
        if((!replaceHapp&&IsUp("happ-tun"))||DcUp())throw Failure(10,profile);
        try{
            core=StartNode(node,HttpDC);
            using(var owner=Process.GetCurrentProcess()){
                var info=new ProcessStartInfo(Exe,TunArg(compat,withDiscord)+" "+owner.Id+" "+core.Id){UseShellExecute=true,Verb="runas",WorkingDirectory=Root};
                var launch=Task.Run(()=>Process.Start(info));
                if(Task.WhenAny(launch,Task.Delay(30000)).GetAwaiter().GetResult()!=launch){
                    launch.ContinueWith(t=>{if(t.IsFaulted)GC.KeepAlive(t.Exception);else if(t.Result!=null)t.Result.Dispose();});
                    throw new LocalError("TUN 20 (запрос UAC). Windows не ответила за 30 с. Отклони старый запрос и повтори запуск.");
                }
                tunnel=launch.GetAwaiter().GetResult();
            }
            if(tunnel==null)throw Failure(1,profile);
            if(tunnel.HasExited)throw Failure(tunnel.ExitCode,profile);
            window.Dispatcher.BeginInvoke(new Action(()=>{if(changing)Notice("Запускаю адаптер "+profile+"…");}));
            if(replaceHapp)StopHapp();
            for(int i=0;i<95;i++){
                Thread.Sleep(150);
                if(core.HasExited||tunnel.HasExited)break;
                if(IsUp(profile)){Thread.Sleep(400);if(!tunnel.HasExited){active=node;activeDiscord=withDiscord;return;}}
            }
            if(core.HasExited)throw Failure(19,profile);
            if(tunnel.HasExited)throw Failure(tunnel.ExitCode,profile);
            string status=AdapterStatus(profile);
            if(status!=null)throw Failure(13,profile,"Статус адаптера: "+status);
            throw Failure(12,profile);
        }catch{DropDC();throw;}
    }
    static void StopHapp(){
        if(!IsUp("happ-tun")&&!LocalListener())return;
        if(!File.Exists(HappApp)||Elevated)throw new LocalError("Отключи Happ перед переключением.");
        using(Process.Start(new ProcessStartInfo(HappApp,"happ://disconnect"){UseShellExecute=false,WorkingDirectory=HappFolder})){}
        for(int i=0;i<65;i++){Thread.Sleep(150);if(!IsUp("happ-tun")&&!LocalListener())return;}
        throw new LocalError("Happ ещё работает. Отключи его вручную и повтори попытку.");
    }
    void SwitchNode(Node target,bool replaceHapp,bool compat=false,bool? includeDiscord=null){
        string profile=compat?"dc-tun-v4":"dc-tun";
        bool withDiscord=includeDiscord.HasValue?includeDiscord.Value:RouteDiscord;
        try{CheckConfig(SingDC,TunConfig(compat,withDiscord));}
        catch(LocalError e){throw new TunError(11,"проверка конфигурации",profile,"TUN 11 (проверка конфигурации). "+e.Message);}
        Node old=active;
        bool wasProxyOnly=old!=null&&tunnel==null;
        bool wasCompat=old!=null&&tunnel!=null&&IsUp("dc-tun-v4");
        bool wasDiscord=activeDiscord;
        DropDC();
        try{StartDC(target,replaceHapp,compat,withDiscord);}
        catch{
            try{
                if(wasProxyOnly){core=StartNode(old,HttpDC);active=old;}
                else if(old!=null)StartDC(old,false,wasCompat,wasDiscord);
                else if(replaceHapp&&!IsUp("happ-tun")&&!LocalListener())ConnectHapp();
            }catch{}
            throw;
        }
    }
}
