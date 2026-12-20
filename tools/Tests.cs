#if TEST
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using System.Linq;
using System.Diagnostics;
sealed partial class DCSettings {
    static string Enc(string s){return Convert.ToBase64String(Encoding.UTF8.GetBytes(s));}
    static string[] Fixtures(){
        const string uuid="3b0637e5-2d13-4879-872c-244738936c87";
        return new[]{
            "vless://"+uuid+"@test.example.org:443?security=tls&type=ws&path=%2Fws#Oslo",
            "vless://"+uuid+"@test.example.org:8443?security=reality&type=grpc&fp=chrome&sni=www.example.org&serviceName=test&pbk=R9NhAh3PGsZb1-DF0OQKWRA4CVmeMdyANxM6Z9T_e3w&sid=03ab#Frankfurt",
            "trojan://not-a-real-password@domain.example.com:443?type=tcp#Prague",
            "vmess://"+Enc(Json(new{add="gateway.example.com",port="443",net="ws",path="/",ps="Stockholm",id=uuid,scy="auto",tls="tls"})),
            "ss://"+Enc("aes-256-gcm:sample")+"@node.example.com:8888#Tokyo",
            "hy2://sample@node.example.com:443?sni=example.com#Helsinki",
            "tuic://"+uuid+":example@node.example.com:443?alpn=h3#Sydney",
            "vless://"+uuid+"@test.example.org:443?security=tls&type=xhttp&path=%2F#London"
        };
    }
    static void CheckDns(){
        const string host="test.example.org";
        var uri=new Uri("https://test.example.org:8443/path%2Fname?token=a%2Bb%3D&x=3");
        var good=IPAddress.Parse("93.184.216.34");
        Func<string,Task<IPAddress[]>> fail=h=>{throw new SocketException((int)SocketError.HostNotFound);};
        var address=ResolveFeedHost(uri.IdnHost,fail,h=>{
            if(h!=host)throw new Exception("URL must not be sent to DNS");
            return good;
        });
        var req=FeedRequest(uri,address);
        if(req.RequestUri.Host!=good.ToString()||req.RequestUri.PathAndQuery!=uri.PathAndQuery||
           req.Host!=uri.Authority||req.RequestUri.Port!=8443)throw new Exception("Fallback request authority");
        if(ResolveFeedHost(host,h=>Task.FromResult(new[]{good}),h=>{throw new Exception("Unexpected external DNS");})!=null)
            throw new Exception("System resolver preference");
        foreach(string value in new[]{"127.0.0.1","router.local","10.0.0.1",host}){
            try{
                ResolveFeedHost(value,h=>Task.FromResult(new[]{IPAddress.Loopback}),h=>{throw new Exception("Private target sent to external DNS");});
                throw new Exception("Private address accepted");
            }catch(LocalError){}
        }
        string fixture=Json(new{Status=0,Question=new[]{new{name=host+".",type=1}},Answer=new[]{new{type=1,data=good.ToString()}}});
        if(!good.Equals(ReadDnsReply(host,fixture))||ReadDnsReply("other.example.org",fixture)!=null||
            ReadDnsReply(host,fixture.Replace(good.ToString(),"169.254.169.254"))!=null)throw new Exception("DNS reply handling");
        Console.WriteLine("OK: system DNS, fallback, private ranges, hostname and escaped URL");
    }
    static void ProbeBackup(string hostname){
        if(Uri.CheckHostName(hostname)!=UriHostNameType.Dns)throw new Exception("Expected hostname only");
        var u=new Uri("https://"+hostname+"/");
        var ip=ResolveFeedHost(u.IdnHost,h=>{throw new SocketException((int)SocketError.HostNotFound);},BackupAddress);
        var r=FeedRequest(u,ip);
        r.Proxy=null;r.Method="HEAD";r.AllowAutoRedirect=false;r.Timeout=8000;
        HttpWebResponse response;
        try{response=(HttpWebResponse)r.GetResponse();}
        catch(WebException e){response=e.Response as HttpWebResponse;if(response==null)throw;}
        using(response)Console.WriteLine("OK: simulated Windows DNS failure -> DNS over HTTPS -> TLS to host root, HTTP "+(int)response.StatusCode);
    }
    static void CheckServers(){
        CheckDns();
        var inputs=Fixtures();
        const string url="https://test.example.org/dummy-link";
        CheckFeedRecovery(inputs,new Uri(url));
        foreach(string value in new[]{url,"["+url+"]("+url+")","happ://add/"+Uri.EscapeDataString(url),"test.example.org/dummy-link"}){
            if(NormalizeLink(value)!=url)throw new Exception("URL normalization");
        }
        var hdr=new WebHeaderCollection();
        hdr["x-hwid-not-supported"]="true";hdr["x-hwid-limit"]="true";
        if(!NeedsDevice(hdr,false))throw new Exception("HWID request");
        hdr.Remove("x-hwid-not-supported");hdr["x-hwid-max-devices-reached"]="true";
        try{NeedsDevice(hdr,true);throw new Exception("Limit not detected");}catch(DeviceLimit){}
        var device=SubscriptionDevice(new Uri(url));
        if(device.Length!=64||device!=SubscriptionDevice(new Uri(url+"/renew"))||device==SubscriptionDevice(new Uri("https://test.example.net")))throw new Exception("Device scope");
        var feed=Fetch(Enc(String.Join("\r\n",inputs)));
        if(feed.Nodes.Count!=inputs.Length)throw new Exception("Feed count: "+feed.Nodes.Count);
        foreach(var n in feed.Nodes){
            Console.WriteLine(n.Protocol+" "+n.Name);
            CheckConfig(n.Sing?SingDC:XrayDC,EngineConfig(n,18930));
        }
        var arr=feed.Nodes.Where(n=>!n.Sing).Select(n=>new{remarks=n.Name,inbounds=new[]{"unsafe"},outbounds=new[]{Serializer().DeserializeObject(n.Config)}}).ToArray();
        var copy=Fetch(Json(arr));
        if(copy.Nodes.Count!=arr.Length || copy.Nodes.Any(n=>n.Config.Contains("unsafe")))throw new Exception("JSON allowlist");
        foreach(var n in copy.Nodes)CheckConfig(XrayDC,EngineConfig(n,18930));
        Console.WriteLine("OK: JSON "+copy.Nodes.Count);
        if(Fetch(inputs[0]+"\nwrong://foo\n"+inputs[2]).Skipped!=1)throw new Exception("Invalid lines");
        foreach(string value in new[]{"https://127.0.0.1/test","http://example.org","happ://crypt6/000","<html>not a feed</html>","vless://example@127.0.0.1:99#local"}){
            try{Fetch(value);throw new Exception("Invalid input accepted");}catch(LocalError){}
        }
        var vault=new Vault();vault.Feeds.Add(feed);
        feed.Source=url;
        File.WriteAllBytes(StoreFile,System.Security.Cryptography.ProtectedData.Protect(Encoding.UTF8.GetBytes(Json(vault)),null,System.Security.Cryptography.DataProtectionScope.CurrentUser));
        if(ReadVault().Feeds[0].Source!=url)throw new Exception("Legacy vault");
        SaveVault(vault);
        if(File.ReadAllText(StoreFile).Contains(url))throw new Exception("Secure link");
        feed.PlainLink=true;
        SaveVault(vault);SaveVault(vault);
        if(!File.ReadAllText(StoreFile).Contains(url)||ReadVault().Feeds[0].Source!=url)throw new Exception("Visible link");
        if(Encoding.UTF8.GetString(File.ReadAllBytes(StoreFile)).Contains("not-a-real-password"))throw new Exception("Cleartext");
        if(ReadVault().Feeds[0].Nodes.Count!=inputs.Length)throw new Exception("Storage");
        File.Delete(StoreFile);
        Console.WriteLine("OK: DPAPI and invalid feeds");
        if(Reason("Access is denied.")!=5||Reason("Отказано в доступе.")!=5||
           Reason("already exists")!=6||Reason("Объект уже существует.")!=6||
           Reason("ipv6")!=7||Reason("Элемент не найден.")!=7||Reason("fdcb:8b0d:22ca::1")!=7||
           Reason("Wintun")!=8||Reason("Error opening adapter")!=8||Reason("configure tun interface")!=8||
           Reason("configure route")!=9||Reason("Failed to create FwPolicy Object")!=9)throw new Exception("TUN diagnostics");
        if(ClassifySingOutput(new[]{"FATAL[0000] create adapter: Отказано в доступе","WARN[0000] close route failed"})!=5)
            throw new Exception("TUN first fatal priority");
        for(int code=0;code<=20;code++){
            var err=Failure(code,"dc-tun");
            if(String.IsNullOrEmpty(err.Stage)||!err.Message.Contains("TUN "+code))throw new Exception("TUN code "+code);
        }
        var tf=new TunFailure{PrimaryCode="TUN 8",PrimaryStage="создание адаптера Wintun",CompatCode="TUN 7",CompatStage="настройка IPv6",Message="TUN 7",Time="12:00:00",ProxyFallback=true};
        if(!tf.FullSummary().Contains("TUN 8")||!tf.FullSummary().Contains("TUN 7")||tf.FullSummary().Contains("://"))throw new Exception("TUN failure summary");
        Console.WriteLine("OK: TUN failure codes, EN/RU classification, first-error priority");
        if(Console.InputEncoding.GetPreamble().Length!=0)throw new Exception("UTF-8 BOM preamble on stdin");
        CheckConfig(SingDC,TunConfig(true));CheckConfig(SingDC,TunConfig());Console.WriteLine("OK: selective TUN configuration");
        string tunCfg=TunConfig();
        string args=VideoInfo(PanelProxy,true).Arguments;
        if(!args.Contains("--inprivate")||!args.Contains("pornhub.com/")||!args.Contains(PanelProxy)||args.Contains(EdgeDir)||
            !tunCfg.Contains("DeadByDaylight-Win64-Shipping.exe")||!tunCfg.Contains("EasyAntiCheat_EOS.exe")||
            !tunCfg.Contains("eac-cdn.com")||!tunCfg.Contains("eac-prod.on.epicgames.com")||!tunCfg.Contains("api.epicgames.dev")||
            !tunCfg.Contains("\"action\":\"sniff\"")||tunCfg.Contains("msedge.exe"))throw new Exception("App selection");
        Console.WriteLine("OK: isolated Edge launch parameters and DBD/EAC selective rules");
        EchoProxy();
        TestSocks5Probe();
        TestSingleVsMassLatency();
        TestChain();
    }
    // Only loopback sockets. Neither the real Windows routes nor VPN settings are touched.
    static void TestChain(){
        const int server=18949,client=18951,front=18953;
        const string id="3b0637e5-2d13-4879-872c-244738936c87";
        const string loop="127.0.0.1";
        var target=new TcpListener(IPAddress.Loopback,0);target.Start();
        int dest=((IPEndPoint)target.LocalEndpoint).Port;
        var task=Task.Run(delegate{
            using(var peer=target.AcceptTcpClient())using(var stream=peer.GetStream()){
                stream.ReadTimeout=5000;
                var reader=new StreamReader(stream);
                while(!String.IsNullOrEmpty(reader.ReadLine())){}
                byte[] res=Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nCHAIN");
                stream.Write(res,0,res.Length);
            }
        });
        var vless=Json(new{log=new{loglevel="none"},inbounds=new[]{new{listen=loop,port=server,protocol="vless",
            settings=new{clients=new[]{new{id=id}},decryption="none"}}},
            outbounds=new[]{new{protocol="freedom",settings=new{redirect=loop+":"+dest}}}});
        var node=Fetch("vless://"+id+"@test.example.org:"+server+"?type=tcp&encryption=none#Local").Nodes.Single();
        node.Config=node.Config.Replace("test.example.org",loop);
        var frontProxy=new Node{Sing=true,Config=Json(new{type="socks",server=loop,server_port=client-1,version="5"})};
        Process endpoint=null,dc=null,bridge=null;
        try{
            if(HasListener(server))throw new Exception("Test port busy");
            endpoint=RunEngine(XrayDC,vless,false);
            dc=StartNode(node,client);
            bridge=StartNode(frontProxy,front);
            var req=(HttpWebRequest)WebRequest.Create("http://dc-fixture.invalid:8080/");
            req.Timeout=6000;req.ReadWriteTimeout=6000;
            req.Proxy=new WebProxy("http://127.0.0.1:"+front);
            using(var resp=req.GetResponse())using(var sr=new StreamReader(resp.GetResponseStream())){
                if(sr.ReadToEnd()!="CHAIN"||!task.Wait(2000))throw new Exception("Chain failed");
            }
        }finally{EndOwned(bridge);EndOwned(dc);EndOwned(endpoint);target.Stop();}
        if(HasListener(server)||HasListener(client)||HasListener(front))throw new Exception("Server cleanup");
        Console.WriteLine("OK: sing-box -> SOCKS -> imported VLESS -> local test server -> HTTP");
    }
    static void CheckFeedRecovery(string[] inputs,Uri uri){
        int calls=0;
        var good=IPAddress.Parse("93.184.216.34");
        Func<IPAddress,string,string> send=(ip,proxy)=>{
            calls++;
            if(proxy==PanelProxy)return "ok";
            if(calls==2&&(ip==null||!ip.Equals(good)))throw new Exception("Missing alternate IP");
            throw new WebException(uri.AbsoluteUri,new SocketException((int)SocketError.ConnectionReset),WebExceptionStatus.ReceiveFailure,null);
        };
        if(TryFeedRoutes(uri,null,send,h=>good,()=>PanelProxy)!="ok"||calls!=3)throw new Exception("Proxy fallback");
        calls=0;
        try{TryFeedRoutes(uri,null,send,h=>good,()=>null);throw new Exception("Expected network error");}
        catch(LocalError e){
            if(!e.Message.Contains("10054")||e.Message.Contains("dummy-link")||calls!=2)throw new Exception("Unsafe or incomplete message");
        }
        calls=0;
        try{
            TryFeedRoutes<string>(uri,null,(ip,proxy)=>{calls++;throw new WebException("TLS",null,WebExceptionStatus.TrustFailure,null);},h=>good,()=>PanelProxy);
            throw new Exception("Expected certificate failure");
        }catch(WebException e){if(calls!=1||e.Status!=WebExceptionStatus.TrustFailure)throw;}
        var path=Path.Combine(Root,"work","feed-"+Guid.NewGuid().ToString("N")+".txt");
        try{
            foreach(var text in new[]{String.Join("\n",inputs),Enc(String.Join("\r\n",inputs))}){
                File.WriteAllText(path,text,Encoding.UTF8);
                var list=ImportLocalFile(path);
                if(list.Nodes.Count!=inputs.Length||list.Source!="")throw new Exception("Offline import failed");
            }
            File.WriteAllText(path,uri.AbsoluteUri);
            try{ImportLocalFile(path);throw new Exception("An URL was treated as a local list");}catch(LocalError){}
        }finally{if(File.Exists(path))File.Delete(path);}
        Console.WriteLine("OK: transport retries, TLS failure stop, redacted error, offline lists");
    }
    static void EchoProxy(){
        var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
        int dest=((IPEndPoint)listener.LocalEndpoint).Port;
        var task=Task.Run(delegate{
            using(var peer=listener.AcceptTcpClient())using(var stream=peer.GetStream()){
                stream.ReadTimeout=4500;
                var reader=new StreamReader(stream);
                while(!String.IsNullOrEmpty(reader.ReadLine())){}
                byte[] res=Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                stream.Write(res,0,res.Length);
            }
        });
        var test=new Node{Config=Json(new{protocol="freedom",settings=new{redirect="127.0.0.1:"+dest}})};
        Process child=null;
        try{
            child=StartNode(test,18941);
            if(PortOwner(18941)!=child.Id||PortOwner(18940)!=child.Id)throw new Exception("Native PortOwner mismatch");
            if(!IsLoopbackOnlyListener(18941)||!IsLoopbackOnlyListener(18940))throw new Exception("Non-loopback listener");
            var req=(HttpWebRequest)WebRequest.Create("http://dc-fixture.invalid:8080/");
            req.Timeout=5000;
            req.Proxy=new WebProxy("http://127.0.0.1:18941");
            using(var resp=req.GetResponse())using(var sr=new StreamReader(resp.GetResponseStream())){
                if(sr.ReadToEnd()!="OK"||!task.Wait(2000))throw new Exception("Fixture");
            }
        }finally{EndOwned(child);listener.Stop();}
        if(HasListener(18941)||HasListener(18940)||PortOwner(18941)!=0||PortOwner(18940)!=0)throw new Exception("Child cleanup");
        using(var cts=new System.Threading.CancellationTokenSource()){
            cts.Cancel();
            bool canceled=false;
            try{StartNode(test,18941,cts.Token);}
            catch(OperationCanceledException){canceled=true;}
            if(!canceled||HasListener(18941)||HasListener(18940))throw new Exception("Cancel cleanup");
        }
        Console.WriteLine("OK: loopback-only proxy, native PortOwner, cancellation and shutdown");
    }
    static void TestSocks5Probe(){
        // 1. Closed port
        var probeFree=new TcpListener(IPAddress.Loopback,0);probeFree.Start();
        int freePort=((IPEndPoint)probeFree.LocalEndpoint).Port;
        probeFree.Stop();
        var closed=ProbeSocks5(freePort,null,0,false,true,System.Threading.CancellationToken.None);
        if(closed.Listening||closed.HandshakeOk||closed.Label!="Не запущен")throw new Exception("SOCKS5 closed check: "+closed.Label);
        // 2. Owned by non-DC process (test runner itself)
        var foreign=new TcpListener(IPAddress.Loopback,0);foreign.Start();
        try{
            int fPort=((IPEndPoint)foreign.LocalEndpoint).Port;
            var alien=ProbeSocks5(fPort,null,0,false,true,System.Threading.CancellationToken.None);
            if(!alien.Listening||alien.OwnedByDc||alien.Label!="Занят другим процессом")throw new Exception("SOCKS5 foreign owner: "+alien.Label);
        }finally{foreign.Stop();}
        // 3. Real xray SOCKS5 handshake + upstream echo OK
        var target=new TcpListener(IPAddress.Loopback,0);target.Start();
        int dest=((IPEndPoint)target.LocalEndpoint).Port;
        var acceptTask=Task.Run(delegate{
            using(var c=target.AcceptTcpClient())using(var s=c.GetStream()){
                s.ReadTimeout=3000;
                int b=s.ReadByte();
                if(b>=0)s.WriteByte((byte)b);
            }
        });
        var okNode=new Node{Config=Json(new{protocol="freedom",settings=new{redirect="127.0.0.1:"+dest}})};
        Process p1=null;
        try{
            p1=StartNode(okNode,18961);
            var ok=ProbeSocks5(18960,"127.0.0.1",dest,false,true,System.Threading.CancellationToken.None);
            if(!ok.Listening||!ok.OwnedByDc||!ok.HandshakeOk||!ok.UpstreamOk||!ok.Label.StartsWith("Работает"))
                throw new Exception("SOCKS5 OK check failed: "+ok.Label+" / "+ok.Details);
            acceptTask.Wait(2000);
        }finally{EndOwned(p1);target.Stop();}
        // 4. Real xray SOCKS5 handshake OK, upstream CONNECT refused (closed target port, defeats optimistic REP=0!)
        var deadNode=new Node{Config=Json(new{protocol="freedom",settings=new{}})};
        Process p2=null;
        try{
            p2=StartNode(deadNode,18963);
            var upFail=ProbeSocks5(18962,"127.0.0.1",freePort,false,true,System.Threading.CancellationToken.None);
            if(!upFail.Listening||!upFail.OwnedByDc||!upFail.HandshakeOk||upFail.UpstreamOk)
                throw new Exception("SOCKS5 upstream fail check: "+upFail.Label+" / "+upFail.Details);
        }finally{EndOwned(p2);}
        Console.WriteLine("OK: SOCKS5 loopback verification (closed, foreign owner, upstream OK, optimistic-REP fail)");
    }
    static void TestSingleVsMassLatency(){
        // Verify timing separation (DNS, TCP/UDP, Core, HTTPS) and single vs 6-lane load on identical loopback nodes.
        var tcpNode=new Node{Name="Oslo",Protocol="vless",Host="test.example.org",Port=443,Sing=false};
        tcpNode.DnsMs=15;tcpNode.TcpMs=42;tcpNode.CoreMs=180;tcpNode.ServiceMs=260;tcpNode.ProbeTarget="YouTube";tcpNode.UpdateProbeHint();
        if(!tcpNode.ProbeHint.Contains("DNS: 15")||!tcpNode.ProbeHint.Contains("TCP до узла: 42")||
           !tcpNode.ProbeHint.Contains("Запуск локального ядра: 180")||!tcpNode.ProbeHint.Contains("Ответ HTTPS (YouTube): 260")||
           !tcpNode.ProbeHint.Contains("не равен игровому пингу"))throw new Exception("TCP probe hint breakdown");
        var udpNode=new Node{Name="Helsinki",Protocol="hysteria2",Host="1.1.1.1",Port=443,Sing=true};
        ProbeTcp(udpNode,System.Threading.CancellationToken.None).GetAwaiter().GetResult();
        if(udpNode.Tcp!="UDP"||udpNode.TcpMs!=-1||udpNode.DnsMs!=0||!udpNode.ProbeHint.Contains("TCP не измеряется"))
            throw new Exception("UDP/TUIC/Hy2 TCP skip failed");
        var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
        int dest=((IPEndPoint)listener.LocalEndpoint).Port;
        bool running=true;
        var serverThread=new System.Threading.Thread((System.Threading.ThreadStart)delegate{
            while(running){
                try{
                    var peer=listener.AcceptTcpClient();
                    new System.Threading.Thread((System.Threading.ThreadStart)delegate{
                        using(peer)using(var stream=peer.GetStream()){
                            stream.ReadTimeout=4500;
                            var reader=new StreamReader(stream);
                            while(!String.IsNullOrEmpty(reader.ReadLine())){}
                            System.Threading.Thread.Sleep(35);
                            byte[] res=Encoding.ASCII.GetBytes("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                            stream.Write(res,0,res.Length);
                        }
                    }){IsBackground=true}.Start();
                }catch{break;}
            }
        }){IsBackground=true};
        serverThread.Start();
        var fixture=new Node{Config=Json(new{protocol="freedom",settings=new{redirect="127.0.0.1:"+dest}})};
        Func<int,VerifiedEngines,long[]> runLocal=(port,ver)=>{
            var swCore=Stopwatch.StartNew();
            var proc=StartNode(fixture,port,System.Threading.CancellationToken.None,ver);
            swCore.Stop();
            try{
                var swReq=Stopwatch.StartNew();
                var req=(HttpWebRequest)WebRequest.Create("http://dc-fixture.invalid:8080/");
                req.Proxy=new WebProxy("http://127.0.0.1:"+port);
                req.KeepAlive=false;req.Timeout=5000;
                using(var resp=(HttpWebResponse)req.GetResponse()){
                    if((int)resp.StatusCode!=204)throw new Exception("Expected 204");
                }
                swReq.Stop();
                return new[]{swCore.ElapsedMilliseconds,swReq.ElapsedMilliseconds};
            }finally{EndOwned(proc);}
        };
        try{
            using(var ver=VerifiedEngines.Open(true,false)){
                var single=runLocal(19101,ver);
                var tasks=Enumerable.Range(0,6).Select(i=>Task.Run(()=>runLocal(19111+i*10,ver))).ToArray();
                Task.WaitAll(tasks);
                long maxCore=tasks.Max(t=>t.Result[0]),maxReq=tasks.Max(t=>t.Result[1]);
                if(maxReq>800)throw new Exception("Mass x6 inflated request latency: "+maxReq+" ms (single "+single[1]+" ms)");
                Console.WriteLine("OK: single (core "+single[0]+" ms, req "+single[1]+" ms) vs mass x6 (maxCore "+maxCore+" ms, maxReq "+maxReq+" ms)");
            }
        }finally{running=false;listener.Stop();}
        for(int i=0;i<6;i++)if(HasListener(19111+i*10)||HasListener(19110+i*10))throw new Exception("Mass port cleanup");
    }
}
#endif
