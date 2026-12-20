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
        if(Reason("Access is denied.")!=5||Reason("configure route")!=9||Reason("Wintun")!=8)throw new Exception("TUN diagnostics");
        CheckConfig(SingDC,TunConfig(true));CheckConfig(SingDC,TunConfig());Console.WriteLine("OK: selective TUN configuration");
        string args=VideoInfo(PanelProxy,true).Arguments;
        if(!args.Contains("--inprivate")||!args.Contains("pornhub.com/")||!args.Contains(PanelProxy)||args.Contains(EdgeDir)||
            !TunConfig().Contains("DeadByDaylight-Win64-Shipping.exe")||TunConfig().Contains("msedge.exe"))throw new Exception("App selection");
        Console.WriteLine("OK: isolated Edge launch parameters and DBD rule");
        EchoProxy();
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
            var req=(HttpWebRequest)WebRequest.Create("http://dc-fixture.invalid:8080/");
            req.Timeout=5000;
            req.Proxy=new WebProxy("http://127.0.0.1:18941");
            using(var resp=req.GetResponse())using(var sr=new StreamReader(resp.GetResponseStream())){
                if(sr.ReadToEnd()!="OK"||!task.Wait(2000))throw new Exception("Fixture");
            }
        }finally{EndOwned(child);listener.Stop();}
        if(HasListener(18941)||HasListener(18940))throw new Exception("Child cleanup");
        Console.WriteLine("OK: local proxy round trip and shutdown");
    }
}
#endif
