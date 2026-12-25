using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Net;
using System.Text;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using J=System.Collections.Generic.Dictionary<string,object>;

sealed partial class DCSettings {
    public class Node : System.ComponentModel.INotifyPropertyChanged {
        string lastProbe,tcp,probeHint;
        [ScriptIgnore] public long DnsMs=-1;
        [ScriptIgnore] public long TcpMs=-1;
        [ScriptIgnore] public long CoreMs=-1;
        [ScriptIgnore] public long ServiceMs=-1;
        [ScriptIgnore] public string ProbeTarget;
        void Notify(string prop){
            var changed=PropertyChanged;
            if(changed!=null)changed(this,new System.ComponentModel.PropertyChangedEventArgs(prop));
        }
        [ScriptIgnore] public string Tcp {
            get{return tcp;}
            set{tcp=value;Notify("Tcp");}
        }
        public event System.ComponentModel.PropertyChangedEventHandler PropertyChanged;
        [ScriptIgnore] public string LastProbe {
            get{return lastProbe;}
            set{lastProbe=value;Notify("LastProbe");}
        }
        [ScriptIgnore] public string ProbeHint {
            get{return String.IsNullOrEmpty(probeHint)?"Нажми «Пинг» или «Пинг всех» для замера DNS, запуска ядра и ответа HTTPS.":probeHint;}
            set{probeHint=value;Notify("ProbeHint");}
        }
        public void UpdateProbeHint(){
            var lines=new List<string>();
            if(DnsMs==0)lines.Add("DNS: IP-адрес (0 мс)");
            else if(DnsMs>0)lines.Add("DNS: "+DnsMs+" мс");
            else if(tcp=="DNS —")lines.Add("DNS: ошибка или тайм-аут");
            if(Sing)lines.Add("Транспорт: UDP (TCP не измеряется)");
            else if(TcpMs>=0)lines.Add("TCP до узла: "+TcpMs+" мс");
            else if(tcp=="TCP —")lines.Add("TCP до узла: нет ответа");
            if(CoreMs>=0)lines.Add("Запуск локального ядра: "+CoreMs+" мс");
            if(ServiceMs>=0)lines.Add("Ответ HTTPS"+(String.IsNullOrEmpty(ProbeTarget)?"":" ("+ProbeTarget+")")+": "+ServiceMs+" мс");
            else if(lastProbe=="Ошибка")lines.Add("Ответ HTTPS: ошибка");
            if(lines.Count>0)lines.Add("HTTPS-замер не равен игровому пингу.");
            ProbeHint=lines.Count==0?null:String.Join("\n",lines);
        }
        public string Name {get;set;}
        public string Protocol {get;set;}
        public string Host {get;set;}
        public int Port {get;set;}
        public string Config {get;set;}
        public bool Sing {get;set;}
        public string Key {get;set;}
        [ScriptIgnore] public string Detail {get{return (Host.Contains(":")?"["+Host+"]":Host)+":"+Port;}}
        [ScriptIgnore] public string Kind {get{return Protocol.ToUpperInvariant();}}
    }
    public class Feed {
        public string Source {get;set;}
        public bool PlainLink {get;set;}
        public string Label {get;set;}
        public List<Node> Nodes {get;set;}
        public DateTime Updated {get;set;}
        public int Skipped {get;set;}
        public override string ToString(){return Label+"   ·   "+Nodes.Count;}
    }
    public class Vault {
        public List<Feed> Feeds {get;set;}
        public string Last {get;set;}
        public Vault(){ Feeds=new List<Feed>(); }
    }
    class LocalError:Exception {public LocalError(string msg):base(msg){}}
    class DeviceLimit:LocalError {
        public DeviceLimit():base("Лимит устройств исчерпан. Освободи одно место у провайдера и обнови подписку."){}
    }
    public class StoredVault {
        public string[] Links {get;set;}
        public string Protected {get;set;}
    }
    static JavaScriptSerializer Serializer(){return new JavaScriptSerializer{MaxJsonLength=16*1024*1024,RecursionLimit=48};}
    static string Json(object o){return Serializer().Serialize(o);}
    static J Map(params object[] entries){
        var m=new J(StringComparer.OrdinalIgnoreCase);
        for(int i=0;i<entries.Length;i+=2)m[(string)entries[i]]=entries[i+1];
        return m;
    }
    static object At(J m,string k){object o;return m!=null && m.TryGetValue(k,out o)?o:null;}
    static string S(J m,string key,string def=""){return Convert.ToString(At(m,key)??def);}
    static string Clean(string s,int max=80){
        string v=Regex.Replace(s??"","[\\p{Cc}\\u202A-\\u202E\\u2066-\\u2069]"," ").Trim();
        return v.Length>max?v.Substring(0,max):v;
    }
    static string B64(string s){
        s=Regex.Replace(s.Trim(),@"\s+","").Replace('-','+').Replace('_','/');
        return new UTF8Encoding(false,true).GetString(Convert.FromBase64String(s.PadRight((s.Length+3)/4*4,'=')));
    }
    static string Decode(string x){return Uri.UnescapeDataString(x);}
    static string StoreFile{
        get {
#if TEST
            return Path.Combine(Root,@"work\test-vault.dat");
#else
            return Path.Combine(StateDir,"subscriptions.dat");
#endif
        }
    }
    static void SaveVault(Vault db){
        Directory.CreateDirectory(Path.GetDirectoryName(StoreFile));
        // Only explicitly visible subscription URLs are outside the protected payload.
        // Server passwords, node configurations and previously protected URLs stay private.
        var links=db.Feeds.Select(f=>f.PlainLink?f.Source:null).ToArray();
        var safe=new Vault{Last=db.Last,Feeds=db.Feeds.Select(f=>new Feed{
            Source=f.PlainLink?null:f.Source,PlainLink=f.PlainLink,Nodes=f.Nodes,
            Label=f.Label,Updated=f.Updated,Skipped=f.Skipped}).ToList()};
        byte[] raw=Encoding.UTF8.GetBytes(Json(safe));
        string tmp=StoreFile+"."+Guid.NewGuid().ToString("N")+".tmp";
        try{
            if(raw.Length>14000000)throw new LocalError("Слишком много серверов для одного хранилища.");
            var file=new StoredVault{Links=links,Protected=Convert.ToBase64String(ProtectedData.Protect(raw,null,DataProtectionScope.CurrentUser))};
            File.WriteAllText(tmp,StorageJson().Serialize(file),new UTF8Encoding(false));
            if(File.Exists(StoreFile))File.Replace(tmp,StoreFile,null);else File.Move(tmp,StoreFile);
        }finally{Array.Clear(raw,0,raw.Length);if(File.Exists(tmp))File.Delete(tmp);}
    }
    static JavaScriptSerializer StorageJson(){return new JavaScriptSerializer{MaxJsonLength=32*1024*1024,RecursionLimit=8};}
    static Vault ReadVault(){
        if(!File.Exists(StoreFile))return new Vault();
        byte[] data=File.ReadAllBytes(StoreFile);
        StoredVault file=null;
        if(data.Length>0&&data[0]=='{'){
            file=StorageJson().Deserialize<StoredVault>(Encoding.UTF8.GetString(data));
            data=Convert.FromBase64String(file.Protected);
        }
        byte[] raw=ProtectedData.Unprotect(data,null,DataProtectionScope.CurrentUser);
        try{
            var db=Serializer().Deserialize<Vault>(Encoding.UTF8.GetString(raw));
            if(file!=null)for(int i=0;i<db.Feeds.Count;i++){
                if(db.Feeds[i].PlainLink)db.Feeds[i].Source=file.Links[i];
            }
            return db;
        }
        finally{Array.Clear(raw,0,raw.Length);}
    }
    static bool PublicAddress(IPAddress addr){
        if(addr.IsIPv4MappedToIPv6)addr=addr.MapToIPv4();
        if(IPAddress.IsLoopback(addr))return false;
        byte[] b=addr.GetAddressBytes();
        if(b.Length==16)return (b[0]&0xe0)==0x20;
        return !(b[0]==0 || b[0]==10 || b[0]==127 || b[0]>=224 ||
            b[0]==169 && b[1]==254 || b[0]==172 && b[1]>=16 && b[1]<32 ||
            b[0]==192 && b[1]==168 || b[0]==100 && b[1]>=64 && b[1]<=127);
    }
    static string Hostname(string value){
        value=value.Trim().Trim('[',']').TrimEnd('.');
        IPAddress addr;
        if(IPAddress.TryParse(value,out addr)){
            if(!PublicAddress(addr))throw new FormatException();
            return addr.ToString();
        }
        if(!value.Contains(".")||value.Length>253||Uri.CheckHostName(value)!=UriHostNameType.Dns||
            Regex.IsMatch(value,@"\.(localhost|lan|local|internal|home\.arpa)$",RegexOptions.IgnoreCase))throw new FormatException();
        return value;
    }
    // Stable per PC and subscription host. Never expose the Windows GUID to the server.
    static string SubscriptionDevice(Uri uri){
        var local=Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography","MachineGuid",null) as string;
        if(String.IsNullOrEmpty(local))throw new LocalError("Не удалось определить устройство Windows.");
        using(var sha=SHA256.Create()){
            var bytes=Encoding.UTF8.GetBytes("DC.Device.v1|"+uri.IdnHost.ToLowerInvariant()+"|"+local);
            return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
        }
    }
    static bool Flagged(WebHeaderCollection headers,string key){
        return String.Equals(headers[key],"true",StringComparison.OrdinalIgnoreCase)||headers[key]=="1";
    }
    static bool NeedsDevice(WebHeaderCollection headers,bool sent){
        if(Flagged(headers,"x-hwid-not-supported")){
            if(sent)throw new LocalError("Провайдер не принял идентификатор DC. Проверь поддержку клиента у провайдера.");
            return true;
        }
        if(Flagged(headers,"x-hwid-max-devices-reached")||Flagged(headers,"x-hwid-limit"))throw new DeviceLimit();
        return false;
    }
    // Resolve only the public host name, never the path, query, or device ID.
    static IPAddress ReadDnsReply(string host,string body){
        var root=Serializer().DeserializeObject(body) as J;
        var question=First(At(root,"Question"));
        if(S(root,"Status")!="0"||S(question,"type")!="1"||
           !String.Equals(S(question,"name").TrimEnd('.'),host,StringComparison.OrdinalIgnoreCase))return null;
        IPAddress first=null;
        foreach(var answer in Arr(At(root,"Answer")).OfType<J>()){
            if(S(answer,"type")!="1")continue;
            IPAddress ip;
            if(!IPAddress.TryParse(S(answer,"data"),out ip)||ip.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork||!PublicAddress(ip))return null;
            if(first==null)first=ip;
        }
        return first;
    }
    static IPAddress BackupAddress(string host){
        foreach(string endpoint in new[]{"https://1.1.1.1/dns-query","https://8.8.8.8/resolve"}){
            try{
                var lookup=(HttpWebRequest)WebRequest.Create(endpoint+"?type=A&name="+Uri.EscapeDataString(host));
                lookup.Accept="application/dns-json";lookup.AllowAutoRedirect=false;
                lookup.Proxy=null;lookup.Timeout=4500;lookup.ReadWriteTimeout=4500;
                using(var reply=(HttpWebResponse)lookup.GetResponse()){
                    if(reply.StatusCode!=HttpStatusCode.OK)continue;
                    using(var reader=new StreamReader(reply.GetResponseStream(),Encoding.UTF8)){
                        var buf=new char[65537];
                        int count=reader.ReadBlock(buf,0,buf.Length);
                        if(count==buf.Length)continue;
                        var ip=ReadDnsReply(host,new string(buf,0,count));
                        if(ip!=null)return ip;
                    }
                }
            }catch(WebException e){if(e.Response!=null)e.Response.Close();}
            catch(IOException){}catch(ArgumentException){}catch(InvalidOperationException){}
        }
        throw new LocalError("Не удалось определить адрес "+host+" через Windows и резервный DNS. Проверь написание домена или попробуй другую сеть.");
    }
    static IPAddress ResolveFeedHost(string host,Func<string,Task<IPAddress[]>> resolve,Func<string,IPAddress> backup){
        try{host=Hostname(host);}
        catch(FormatException){throw new LocalError("Нужен адрес публичного сервера подписки.");}
        IPAddress literal;
        if(IPAddress.TryParse(host,out literal))return null;
        IPAddress[] ips=null;
        try{
            var task=resolve(host);
            if(Task.WhenAny(task,Task.Delay(3500)).GetAwaiter().GetResult()==task)
                ips=task.GetAwaiter().GetResult();
            else ObserveFailure(task);
        }catch(System.Net.Sockets.SocketException){}
        if(ips!=null&&ips.Length>0){
            if(!ips.All(PublicAddress))throw new LocalError("Адрес подписки относится к локальной сети. Загрузка отменена.");
            return null;
        }
        var ip=backup(host);
        if(ip==null||!PublicAddress(ip))throw new LocalError("Резервный DNS не вернул публичный адрес.");
        return ip;
    }
    static HttpWebRequest FeedRequest(Uri u,IPAddress backup){
        if(backup==null)return (HttpWebRequest)WebRequest.Create(u);
        // The numeric connection target avoids a second failed resolver lookup.
        // HttpWebRequest.Host keeps TLS SNI and certificate validation on the original DNS name.
        var dst=new UriBuilder(u){Host=backup.ToString()};
        var request=(HttpWebRequest)WebRequest.Create(dst.Uri);
        request.Host=u.IdnHost+(u.IsDefaultPort?"":":"+u.Port);
        request.KeepAlive=false;request.ConnectionGroupName="DC-Feed-"+u.IdnHost;
        return request;
    }
    static string NetworkFailure(WebException ex){
        if(ex.Status==WebExceptionStatus.NameResolutionFailure)return "сбой DNS";
        if(ex.Status==WebExceptionStatus.Timeout)return "тайм-аут";
        if(ex.Status==WebExceptionStatus.TrustFailure)return "сертификат отклонён";
        if(ex.Status==WebExceptionStatus.SecureChannelFailure)return "ошибка TLS";
        for(Exception cause=ex;cause!=null;cause=cause.InnerException){
            var socket=cause as System.Net.Sockets.SocketException;
            if(socket==null)continue;
            string reason;
            switch(socket.SocketErrorCode){
                case System.Net.Sockets.SocketError.ConnectionReset: reason="соединение сброшено";break;
                case System.Net.Sockets.SocketError.ConnectionRefused: reason="отказ в соединении";break;
                case System.Net.Sockets.SocketError.TimedOut: reason="тайм-аут";break;
                case System.Net.Sockets.SocketError.NetworkUnreachable:
                case System.Net.Sockets.SocketError.HostUnreachable: reason="узел недоступен";break;
                default: reason="сбой сети";break;
            }
            return reason+" ("+socket.NativeErrorCode+")";
        }
        switch(ex.Status){
            case WebExceptionStatus.ConnectFailure:return "нет соединения с сервером";
            case WebExceptionStatus.ReceiveFailure:return "обрыв при получении данных";
            case WebExceptionStatus.SendFailure:return "обрыв при отправке запроса";
            case WebExceptionStatus.ConnectionClosed:return "сервер закрыл соединение";
            default:return "сбой сети ("+ex.Status+")";
        }
    }
    static HttpWebResponse SendFeedRequest(Uri u,IPAddress address,string proxy,bool sendDevice){
        var r=FeedRequest(u,address);
        r.Timeout=8500;r.ReadWriteTimeout=12000;r.AllowAutoRedirect=false;
        r.AutomaticDecompression=DecompressionMethods.GZip|DecompressionMethods.Deflate;
        r.UserAgent="DC/1.0.10 (Windows; Xray)";
        r.KeepAlive=false;
        r.Proxy=proxy==null?null:new WebProxy(proxy);
        if(sendDevice){
            r.Headers["x-hwid"]=SubscriptionDevice(u);
            r.Headers["x-device-os"]="Windows";
            r.Headers["x-device-model"]="DC Desktop";
        }
        try{return (HttpWebResponse)r.GetResponse();}
        catch(WebException ex){
            var response=ex.Response as HttpWebResponse;
            if(response==null)throw;
            return response;
        }
    }
    static T TryFeedRoutes<T>(Uri uri,IPAddress initial,Func<IPAddress,string,T> send,
                             Func<string,IPAddress> lookup,Func<string> activeProxy){
        var failures=new List<string>();
        IPAddress literal;
        for(int step=0;step<3;step++){
            string route="Напрямую",proxy=null;
            var ip=initial;
            if(step==1){
                if(initial!=null){
                    System.Threading.Thread.Sleep(450);
                }else{
                    if(IPAddress.TryParse(uri.IdnHost,out literal))continue;
                    try{ip=lookup(uri.IdnHost);}
                    catch(LocalError){failures.Add("Резервный DNS недоступен");continue;}
                }
                if(ip==null||!PublicAddress(ip))continue;
                route=initial!=null?"Повтор":"Через IPv4";
            }else if(step==2){
                try{proxy=activeProxy();}catch{continue;}
                if(String.IsNullOrEmpty(proxy))continue;
                ip=null;
                route=proxy==PanelProxy?"DC":"Happ";
            }
            try{return send(ip,proxy);}
            catch(WebException ex){
                if(ex.Response!=null||ex.Status==WebExceptionStatus.TrustFailure||
                   ex.Status==WebExceptionStatus.SecureChannelFailure||ex.Status==WebExceptionStatus.ProtocolError)throw;
                failures.Add(route+" — "+NetworkFailure(ex));
            }
        }
        throw new LocalError(String.Join(". ",failures)+". Попробуй другую сеть или импорт из файла.");
    }
    static string Download(string url,out string label){
        var u=new Uri(url);
        bool sendDevice=false;
        label=u.IdnHost;
        for(int i=0;i<=4;i++){
            if(u.Scheme!="https"||u.UserInfo.Length!=0||u.AbsoluteUri.Length>16384)throw new LocalError("Нужна HTTPS-ссылка без логина в адресе.");
            var backup=ResolveFeedHost(u.IdnHost,Dns.GetHostAddressesAsync,BackupAddress);
            var reply=TryFeedRoutes(u,backup,(ip,proxy)=>SendFeedRequest(u,ip,proxy,sendDevice),BackupAddress,VerifiedProxy);
            using(var response=reply){
                int code=(int)response.StatusCode;
                if(code>=300 && code<400){
                    string destination=response.Headers["Location"];
                    if(String.IsNullOrEmpty(destination))throw new LocalError("Провайдер не указал адрес перенаправления.");
                    u=new Uri(u,destination);sendDevice=false;continue;
                }
                if(NeedsDevice(response.Headers,sendDevice)){sendDevice=true;i--;continue;}
                if(code!=200)throw new LocalError("Провайдер вернул HTTP "+code+". Проверь адрес и срок действия подписки.");
                string name=response.Headers["profile-title"];
                if(!String.IsNullOrEmpty(name)){
                    try{if(name.StartsWith("base64:",StringComparison.OrdinalIgnoreCase))name=B64(name.Substring(7));
                        if(!name.Contains("://"))label=Clean(name,45);}catch{}
                }
                using(var stream=response.GetResponseStream()) using(var result=new MemoryStream()){
                    byte[] buf=new byte[16384];int n;
                    while((n=stream.Read(buf,0,buf.Length))>0){
                        if(result.Length+n>4194304)throw new LocalError("Ответ подписки больше 4 МБ.");
                        result.Write(buf,0,n);
                    }
                    return Encoding.UTF8.GetString(result.ToArray());
                }
            }
        }
        throw new LocalError("Слишком много перенаправлений в подписке.");
    }
    static int ValidPort(object val){int p=Convert.ToInt32(val);if(p<1||p>65535)throw new FormatException();return p;}
    static string SafeTitle(string name,string host){
        string title=Clean(name);
        return title.Length==0 || title.Contains("://")?host:title;
    }
    static Node MakeNode(string name,string proto,string host,int port,J config,bool sing=false){
        host=Hostname(host);
        return new Node{Key=Guid.NewGuid().ToString("N"),Host=host,Port=ValidPort(port),Name=SafeTitle(name,host),
            Protocol=proto,Config=Json(config),Sing=sing};
    }
    static string PathOnly(string p){ if(p.Contains("://"))throw new FormatException();return p==""?"/":p; }
    static J Transport(J q,string address){
        string net=S(q,"type","tcp").ToLowerInvariant(),sec=S(q,"security","none").ToLowerInvariant();
        if(net==""||net=="raw")net="tcp";
        if(net=="splithttp")net="xhttp";
        if(sec=="")sec="none";
        if(!new[]{"tcp","ws","grpc","xhttp","httpupgrade"}.Contains(net) || !new[]{"none","tls","reality"}.Contains(sec))throw new FormatException();
        var st=Map("network",net,"security",sec);
        string sni=S(q,"sni"); if(sni=="")sni=S(q,"serverName");if(sni=="")sni=address;
        if(sec=="tls"||sec=="reality"){
            var tls=Map("serverName",sni);
            if(S(q,"fp")!="")tls["fingerprint"]=S(q,"fp");
            if(sec=="reality"){
                if(!tls.ContainsKey("fingerprint"))tls["fingerprint"]="chrome";
                if(S(q,"pbk")=="")throw new FormatException();
                tls["publicKey"]=S(q,"pbk");tls["shortId"]=S(q,"sid");
                if(S(q,"spx")!="")tls["spiderX"]=S(q,"spx");
            } else if(S(q,"alpn")!="") tls["alpn"]=S(q,"alpn").Split(',');
            st[sec+"Settings"]=tls;
        }
        string host=S(q,"host"),path=S(q,"path");
        if(net=="ws"||net=="httpupgrade"||net=="xhttp"){
            var opt=Map("path",PathOnly(path));
            if(host!="")opt["host"]=host;
            if(net=="xhttp"&& S(q,"mode")!="")opt["mode"]=S(q,"mode");
            st[net+"Settings"]=opt;
        }
        if(net=="grpc")st["grpcSettings"]=Map("serviceName",S(q,"serviceName",path),"authority",S(q,"authority"),"multiMode",S(q,"mode")=="multi");
        if(net=="tcp" && S(q,"headerType")=="http"){
            var request=Map("path",new[]{PathOnly(path)});
            if(host!="")request["headers"]=Map("Host",new[]{host});
            st["tcpSettings"]=Map("header",Map("type","http","request",request));
        }
        return st;
    }
    static Node FromFields(string name,string proto,string host,int port,string id,J q){
        host=Hostname(host);
        if(String.IsNullOrWhiteSpace(id))throw new FormatException();
        var server=Map("address",host,"port",port);
        if(proto=="hy2")proto="hysteria2";
        if(proto=="hysteria2"||proto=="tuic"){
            var tls=Map("enabled",true,"server_name",S(q,"sni",host));
            if(S(q,"alpn")!="")tls["alpn"]=S(q,"alpn").Split(',');
            var ob=Map("type",proto,"tag","upstream","server",host,"server_port",port,"tls",tls);
            if(proto=="tuic"){
                var p=id.Split(new[]{':'},2);ob["uuid"]=p[0];ob["password"]=p[1];ob["congestion_control"]=S(q,"congestion_control","cubic");
            }else{
                ob["password"]=id;
                if(S(q,"obfs")!="")ob["obfs"]=Map("type",S(q,"obfs"),"password",S(q,"obfs-password"));
            }
            return MakeNode(name,proto,host,port,ob,true);
        }
        string field="servers";
        if(proto=="vless"||proto=="vmess"){
            field="vnext";
            var user=Map("id",id);
            if(proto=="vless"){
                user["encryption"]=S(q,"encryption","none");
                if(S(q,"flow")!="")user["flow"]=S(q,"flow");
            }else{
                user["security"]=S(q,"scy","auto");user["alterId"]=Convert.ToInt32(S(q,"aid","0"));
            }
            server["users"]=new[]{user};
        }else if(proto=="trojan"){
            server["password"]=id;if(!q.ContainsKey("security"))q["security"]="tls";
        }else if(proto=="ss"||proto=="shadowsocks"){
            proto="shadowsocks";
            if(S(q,"plugin")!="")throw new FormatException();
            var parts=id.Split(new[]{':'},2);server["method"]=parts[0];server["password"]=parts[1];
        }else throw new FormatException();
        return MakeNode(name,proto,host,port,Map("tag","upstream","protocol",proto,"settings",Map(field,new[]{server}),"streamSettings",Transport(q,host)));
    }
    static Node ParseLink(string line){
        string scheme=line.Substring(0,line.IndexOf("://",StringComparison.Ordinal)).ToLowerInvariant();
        var raw=line.Substring(scheme.Length+3);
        if(scheme=="vmess"){
            var v=(J)Serializer().DeserializeObject(B64(raw.Split('#')[0]));
            v["type"]=S(v,"net","tcp");v["security"]=S(v,"tls","none");
            return FromFields(S(v,"ps"),scheme,S(v,"add"),ValidPort(At(v,"port")),S(v,"id"),v);
        }
        if(scheme=="ss" && !raw.Split('#')[0].Contains("@")){
            var split=raw.Split(new[]{'#'},2);line="ss://"+B64(split[0])+(split.Length==2?"#"+split[1]:"");
        }
        var uri=new Uri(line);
        var query=new J(StringComparer.OrdinalIgnoreCase);
        foreach(var part in uri.Query.TrimStart('?').Split('&')){
            string[] kv=part.Split(new[]{'='},2);
            if(kv.Length==2)query[Decode(kv[0])]=Decode(kv[1]);
        }
        string auth=Decode(uri.UserInfo);
        if(scheme=="ss"&&!auth.Contains(":"))auth=B64(auth);
        return FromFields(Decode(uri.Fragment.TrimStart('#')),scheme,uri.IdnHost,ValidPort(uri.Port<0?443:uri.Port),auth,query);
    }
    static object[] Arr(object v){return v as object[]??(v is J?new[]{v}:new object[0]);}
    static J First(object v){return Arr(v).OfType<J>().FirstOrDefault();}
    static string Scalar(object o){return Convert.ToString((o as object[])==null?o:Arr(o).FirstOrDefault());}
    static void CopyFields(J to,J from,params string[] keys){
        foreach(var k in keys){
            var pair=k.Split(':');var val=At(from,pair[0]);
            if(val!=null && Scalar(val)!="")to[pair.Last()]=Scalar(val);
        }
    }
    // Only reconstruct supported client fields. A feed cannot supply listeners,
    // paths to keys or plugins, local services, log files, DNS or routing rules.
    static void ParseJson(J root,Feed feed){
        if(root==null)throw new FormatException();
        foreach(string key in new[]{"configs","nodes","servers","proxies"}) {
            if(At(root,key) is object[]){foreach(object child in Arr(At(root,key)))ParseItem(child,feed);return;}
        }
        var entries=Arr(At(root,"outbounds"));
        if(entries.Length==0)entries=new object[]{root};
        int before=feed.Nodes.Count;
        foreach(J ob in entries.OfType<J>()){
            string protocol=S(ob,"protocol",S(ob,"type")).ToLowerInvariant();
            if(new[]{"direct","freedom","blackhole","dns","block","selector","urltest","loopback"}.Contains(protocol))continue;
            try {
                string name=S(root,"remarks",S(root,"name",S(ob,"tag")));
                var opts=At(ob,"settings") as J??ob;
                var servers=Arr(At(opts,"vnext"));
                if(servers.Length==0)servers=Arr(At(opts,"servers"));
                if(servers.Length==0)servers=new object[]{opts};
                foreach(J server in servers.OfType<J>()){
                    string host=S(server,"address",S(server,"server"));
                    int port=ValidPort(At(server,"port")??At(server,"server_port"));
                    J user=First(At(server,"users"))??server;
                    J stream=At(ob,"streamSettings") as J??new J();
                    var t=At(ob,"transport") as J;
                    string net=S(stream,"network",S(t,"type","tcp"));
                    var tls=At(ob,"tls") as J;
                    string sec=S(stream,"security",S(tls,"enabled")=="True"?"tls":"none");
                    var reality=At(tls,"reality") as J;
                    if(S(reality,"enabled")=="True")sec="reality";
                    J tc=At(stream,sec+"Settings") as J??tls;
                    J q=Map("type",net,"security",sec);
                    CopyFields(q,user,"flow","encryption","security:scy","alterId:aid","congestion_control");
                    CopyFields(q,tc,"serverName:sni","server_name:sni","fingerprint:fp","publicKey:pbk","password:pbk","shortId:sid","spiderX:spx");
                    CopyFields(q,reality,"public_key:pbk","short_id:sid");CopyFields(q,At(tls,"utls") as J,"fingerprint:fp");
                    var alpn=At(tc,"alpn") as object[];if(alpn!=null)q["alpn"]=String.Join(",",alpn);
                    J par=At(stream,net+"Settings") as J??t;
                    CopyFields(q,par,"path","mode","authority","serviceName","service_name:serviceName","host");
                    if(S(par,"multiMode")=="True")q["mode"]="multi";
                    CopyFields(q,At(par,"headers") as J,"Host:host","host");
                    CopyFields(q,At(ob,"obfs") as J,"type:obfs","password:obfs-password");
                    string id=S(user,"id",S(user,"uuid",S(user,"password")));
                    if(protocol=="shadowsocks"||protocol=="ss")id=S(user,"method")+":"+S(user,"password");
                    if(protocol=="tuic")id+=":"+S(user,"password");
                    feed.Nodes.Add(FromFields(name,protocol,host,port,id,q));
                }
            }catch{feed.Skipped++;}
        }
        if(before==feed.Nodes.Count && entries.Length==0)feed.Skipped++;
    }
    static void ParseItem(object item,Feed feed){
        if(feed.Nodes.Count>=1000)throw new LocalError("Слишком много серверов. Максимум 1000 в одной подписке.");
        try {
            if(item is string)feed.Nodes.Add(ParseLink((string)item));
            else ParseJson(item as J,feed);
        }catch(LocalError){throw;}catch{feed.Skipped++;}
    }
    static Feed ParseFeed(string text,string label,string source){
        var feed=new Feed{Label=label,Source=source,Nodes=new List<Node>(),Updated=DateTime.Now};
        text=text.Trim().TrimStart('\uFEFF').Trim();
        if(text.Length==0)throw new LocalError("Список пуст. Проверь подписку у провайдера.");
        if(text.StartsWith("<"))throw new LocalError("Получена веб-страница. Скопируй ссылку для VPN-клиента из кабинета провайдера.");
        if(!text.StartsWith("{")&&!text.StartsWith("[")&&!text.Contains("://")){
            try{text=B64(text).Trim().TrimStart('\uFEFF').Trim();}
            catch{throw new LocalError(String.IsNullOrEmpty(source)?
                "Нужна полная ссылка вида https://домен/код. Одного кода недостаточно.":
                "Провайдер вернул неизвестный формат. Выбери формат V2Ray, Base64 или JSON Xray.");}
        }
        if(text.StartsWith("{")||text.StartsWith("[")){
            foreach(var item in Arr(Serializer().DeserializeObject(text)))ParseItem(item,feed);
        }else {
            foreach(var line in text.Split(new[]{'\n','\r'},StringSplitOptions.RemoveEmptyEntries)){
                string l=line.Trim();if(l.Length==0||l.StartsWith("#"))continue;
                ParseItem(l,feed);
            }
        }
        if(feed.Nodes.Count==0)throw new LocalError("Поддерживаемых серверов нет. Нужна обычная ссылка подписки, список узлов или JSON Xray.");
        if(feed.Nodes.Count>1000)throw new LocalError("Слишком много серверов в подписке.");
        if(feed.Label=="")feed.Label=feed.Nodes.Count==1?feed.Nodes[0].Name:"Список из буфера";
        return feed;
    }
    static string NormalizeLink(string value){
        var text=(value??"").Trim().Trim('\uFEFF','\u200B','\u2060','\u200E','\u200F').Trim();
        var md=Regex.Match(text,@"^\[[^\]\r\n]*\]\((https?://[^\s]+)\)$",RegexOptions.IgnoreCase);
        if(md.Success)text=md.Groups[1].Value;
        if(text.StartsWith("<https://",StringComparison.OrdinalIgnoreCase)&&text.EndsWith(">"))text=text.Substring(1,text.Length-2);
        foreach(string prefix in new[]{"happ://add/","hiddify://import/","v2rayng://install-config?url="}){
            if(!text.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))continue;
            text=text.Substring(prefix.Length);break;
        }
        if(text.StartsWith("https%3A%2F%2F",StringComparison.OrdinalIgnoreCase))text=Decode(text);
        if(Regex.IsMatch(text,@"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}(:\d+)?/[^\s]+$"))text="https://"+text;
        if(text.StartsWith("https://",StringComparison.OrdinalIgnoreCase)&&Regex.IsMatch(text,@"\s"))
            throw new LocalError("В адресе есть пробелы или несколько ссылок. Вставь одну подписку.");
        return text;
    }
    static Feed ImportLocalFile(string path){
        try{
            using(var file=File.OpenRead(path)){
                if(file.Length>4194304)throw new LocalError("Список больше 4 МБ. Выбери файл меньшего размера.");
                using(var reader=new StreamReader(file,new UTF8Encoding(false,true),true)){
                    var data=reader.ReadToEnd().Trim();
                    if(data.StartsWith("https://",StringComparison.OrdinalIgnoreCase)||data.StartsWith("happ://",StringComparison.OrdinalIgnoreCase))
                        throw new LocalError("Файл содержит ссылку. Для офлайн-импорта нужен сам список серверов.");
                    return ParseFeed(data,"Из файла",String.Empty);
                }
            }
        }catch(LocalError){throw;}
        catch{throw new LocalError("Не удалось прочитать файл. Выбери текстовый список серверов, Base64 или JSON Xray.");}
    }
    static Feed Fetch(string value){
        try {
            string text=NormalizeLink(value),label="",source="";
            if(text.StartsWith("happ://",StringComparison.OrdinalIgnoreCase)) throw new LocalError("Закрытая ссылка Happ. Воспользуйся режимом Happ или запроси у провайдера обычную HTTPS-подписку.");
            if(text.StartsWith("http://",StringComparison.OrdinalIgnoreCase))throw new LocalError("Для безопасной загрузки нужна ссылка HTTPS.");
            if(text.StartsWith("https://",StringComparison.OrdinalIgnoreCase)){
                source=text;
                try{text=Download(source,out label);}
                catch(DeviceLimit){return new Feed{Label=new Uri(source).IdnHost,Source=source,Nodes=new List<Node>(),PlainLink=true};}
            }
            var result=ParseFeed(text,label,source);
            result.PlainLink=source.Length>0;
            return result;
        }catch(LocalError){throw;}
        catch(WebException e){
            using(var res=e.Response as HttpWebResponse){
                if(res!=null)throw new LocalError("Провайдер вернул HTTP "+(int)res.StatusCode+". Проверь подписку и доступ с этого устройства.");
            }
            if(e.Status==WebExceptionStatus.TrustFailure||e.Status==WebExceptionStatus.SecureChannelFailure)
                throw new LocalError("Не удалось подтвердить защищённое соединение с провайдером. Проверь домен и время Windows.");
            throw new LocalError("Загрузка подписки — "+NetworkFailure(e)+". Попробуй другую сеть.");
        }
        catch(IOException){throw new LocalError("Передача списка прервалась. Повтори загрузку или выбери файл.");}
        catch(UriFormatException){throw new LocalError("Адрес неполный или некорректный. Скопируй ссылку целиком.");}
        catch{throw new LocalError("Не удалось прочитать список. Проверь формат подписки у провайдера.");}
    }
}
