using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.ComponentModel;
using Forms=System.Windows.Forms;

sealed partial class DCSettings {
    static readonly string NoZap=Path.Combine(StateDir,"no-zap-with-server.flag");
    static readonly string NoSnow=Path.Combine(StateDir,"no-snow.flag");
    sealed class SnowFlake {
        public UIElement Visual;
        public double X, Y, Speed, Drift, Phase, Step;
    }
    Vault db;
    Feed feed;
    CancellationTokenSource sweep;
    bool byDelay;
    bool changing,locked,quitting;
    bool snowEnabled;
    DateTime? connectedSince;
    System.Windows.Threading.DispatcherTimer snowTimer;
    List<SnowFlake> bgFlakes, cardFlakes;
    int timerTick;
    Forms.NotifyIcon tray;
    Node Selected {get {return Get<ListBox>("NodeList").SelectedItem as Node;}}
    Node Preferred {get {return db.Feeds.SelectMany(f=>f.Nodes).FirstOrDefault(n=>n.Key==db.Last);}}
    bool Confirm(string msg){
        return MessageBox.Show(window,msg,"DC",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes;
    }
    void ShowTab(bool servers,bool tests=false){
        Get<Grid>("ServersPage").Visibility=servers?Visibility.Visible:Visibility.Collapsed;
        Get<ScrollViewer>("NetworkPage").Visibility=servers||tests?Visibility.Collapsed:Visibility.Visible;
        Get<ScrollViewer>("TestsPage").Visibility=tests?Visibility.Visible:Visibility.Collapsed;
        foreach(var name in new[]{"TabServers","TabSettings","TabTests"}){
            var tab=Get<Button>(name);
            bool selected=name==(servers?"TabServers":tests?"TabTests":"TabSettings");
            tab.Background=Paint(selected?"#2C2816":"Transparent");
            tab.Foreground=Paint(selected?"#F3DF66":"#AEB6C4");
        }
    }
    bool hasConnection;
    void UpdateButtons(){
        bool free=!busy&&!changing;
        Node node=Selected;
        Get<Button>("DcMode").Content=active!=null?(tunnel==null?"Proxy ⇄":"TUN ⇄"):proxyMode?"Proxy ⇄":"TUN ⇄";
        Get<Button>("DcMode").IsEnabled=free&&active==null;
        Get<Button>("Switch").IsEnabled=free&&node!=null&&node!=active;
        Get<Button>("Switch").Content=node==active&&active!=null?"Подключено":active==null?"Подключить":"Переключить";
        Get<Button>("TestNode").IsEnabled=free&&node!=null;
        Get<Button>("ProbeAll").IsEnabled=sweep!=null?!sweep.IsCancellationRequested:free&&feed!=null&&feed.Nodes.Count>0;
        Get<Button>("ProbeAll").Content=sweep==null?"Пинг всех":sweep.IsCancellationRequested?"Отмена…":"Отменить";
        Get<Button>("SortDelay").IsEnabled=free;
        Get<Button>("Renew").IsEnabled=free&&feed!=null&&!String.IsNullOrEmpty(feed.Source);
        Get<Button>("RetryFeed").IsEnabled=Get<Button>("Renew").IsEnabled;
        Get<Button>("ShowLink").IsEnabled=Get<Button>("Renew").IsEnabled;
        Get<CheckBox>("SecureLink").IsEnabled=free&&!locked;
        Get<Button>("RemoveFeed").IsEnabled=free&&feed!=null;
        Get<Button>("Provider").IsEnabled=free&&db.Feeds.Count>0;
        Get<Button>("Import").IsEnabled=free&&!locked;
        Get<Button>("LoadFile").IsEnabled=free&&!locked;
        Get<Button>("Paste").IsEnabled=free&&!locked;
        Get<TextBox>("InputLink").IsEnabled=free&&!locked;
        foreach(string name in new[]{"QuickZap","Run","ShortVideo","PrivateVideo","HappOpen","HappFind","HappBrowse","ExpandImport","CollapseImport"})Get<Button>(name).IsEnabled=free;
        Get<ProgressBar>("Progress").Visibility=free?Visibility.Collapsed:Visibility.Visible;
        var power=Get<Button>("Disconnect");
        power.IsEnabled=free&&(hasConnection||!locked);
        bool limit=feed!=null&&feed.Nodes.Count==0;
        string action=hasConnection?"Отключить":node!=null?"Подключить":limit?"Загрузить серверы":"Добавить сервер";
        power.ToolTip=action;
        System.Windows.Automation.AutomationProperties.SetName(power,action);
        if(!hasConnection){
            var hint=Get<TextBlock>("EngineHint");
            if(lastTunFailure!=null){
                hint.Text=lastTunFailure.CompactLabel();
                hint.Foreground=Paint("#FFC18E");
                hint.ToolTip=lastTunFailure.FullSummary()+"\nНажми, чтобы скопировать код сбоя.";
                hint.Cursor=Cursors.Hand;
            }else{
                hint.Text=node!=null?node.Name:limit?"Ожидание серверов":"Добавь сервер для подключения";
                hint.Foreground=Paint("#B4C3CF");
                hint.ToolTip=null;
                hint.Cursor=null;
            }
        }
        var list=Get<ListBox>("NodeList");
        list.IsHitTestVisible=!changing||sweep!=null;
        list.Focusable=!changing;
        Get<Button>("TelegramProxy").IsEnabled=free&&active!=null&&tunnel==null;
        Get<TextBox>("Search").IsEnabled=!changing;
    }
    void RefreshServers(bool happ){
        if(db==null||changing)return;
        if(active!=null && (core==null||core.HasExited||(tunnel!=null&&tunnel.HasExited))){
            bool wasProxyOnly=tunnel==null;
            DropDC();
            telegramProxyOffered=false;
            ShowPanel();
            Notice(wasProxyOnly
                ?"Локальный прокси DC остановлен. Если в Telegram включён SOCKS5 127.0.0.1:17808, переподключи DC или выключи прокси в Telegram."
                :"Туннель DC остановлен. Проверь подключение и выбери сервер ещё раз.");
        }
        ApplyServerState(happ);
    }
    static string FormatUptime(TimeSpan span){
        if(span.Ticks<0)span=TimeSpan.Zero;
        int totalHours=(int)span.TotalHours;
        if(totalHours>0)return totalHours+":"+span.Minutes.ToString("00")+":"+span.Seconds.ToString("00");
        return span.Minutes.ToString("00")+":"+span.Seconds.ToString("00");
    }
    static System.Windows.Media.Brush PowerGoldBrush(){
        var b=new System.Windows.Media.RadialGradientBrush{
            GradientOrigin=new Point(0.42,0.36),Center=new Point(0.5,0.5),RadiusX=0.65,RadiusY=0.65
        };
        b.GradientStops.Add(new System.Windows.Media.GradientStop((System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString("#F3E166"),0));
        b.GradientStops.Add(new System.Windows.Media.GradientStop((System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString("#D7BE2A"),0.72));
        b.GradientStops.Add(new System.Windows.Media.GradientStop((System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString("#BFA61D"),1));
        b.Freeze();
        return b;
    }
    static readonly System.Windows.Media.Brush PowerGold=PowerGoldBrush();
    void UpdateUptimeDisplay(){
        var clock=Get<TextBlock>("ConnectTimer");
        if(clock==null)return;
        bool show=hasConnection&&!(active!=null&&tunnel==null)&&connectedSince.HasValue;
        clock.Visibility=show?Visibility.Visible:Visibility.Collapsed;
        if(show)clock.Text=FormatUptime(DateTime.UtcNow-connectedSince.Value);
    }
    void ApplyServerState(bool happ){
        bool proxyOnly=active!=null&&tunnel==null;
        Get<Button>("TelegramProxy").Visibility=proxyOnly?Visibility.Visible:Visibility.Collapsed;
        var hint=Get<TextBlock>("EngineHint");
        hint.Visibility=Visibility.Visible;
        var state=Get<TextBlock>("EngineState");
        bool wasConnected=hasConnection;
        hasConnection=active!=null||happ||LocalListener();
        if(hasConnection&&!wasConnected&&!connectedSince.HasValue)connectedSince=DateTime.UtcNow;
        if(!hasConnection)connectedSince=null;
        state.Text=proxyOnly?"Только прокси":active!=null&&IsUp("dc-tun-v4")?"TUN IPv4":active!=null||happ?"Подключено":hasConnection?"Прокси включён":"Отключено";
        var power=Get<Button>("Disconnect");
        power.Background=hasConnection?PowerGold:Paint("#2A2F38");
        power.Foreground=Paint(hasConnection?"#FFFFFF":"#DCE7F4");
        UpdateUptimeDisplay();
        if(hasConnection){
            if(proxyOnly){
                hint.Text=lastTunFailure!=null?(lastTunFailure.CompactLabel()+"  ·  :17808"):"SOCKS5  ·  127.0.0.1:17808";
                hint.Foreground=Paint(lastTunFailure!=null?"#FFC18E":"#B4BCC8");
                hint.ToolTip=lastTunFailure!=null?(lastTunFailure.FullSummary()+"\nНажми, чтобы скопировать код сбоя."):"HTTP 127.0.0.1:17809  ·  SOCKS5 127.0.0.1:17808";
                hint.Cursor=lastTunFailure!=null?Cursors.Hand:null;
            }else{
                hint.Text=active!=null?"DC   ·   "+active.Name+(activeDiscord?"  ·  Discord":""):"Через Happ";
                hint.Foreground=Paint("#B4BCC8");
                hint.ToolTip=null;
                hint.Cursor=null;
            }
        }
        Get<System.Windows.Controls.Canvas>("Waves").Opacity=hasConnection?1:.35;
        Get<Button>("QuickZap").Content=ProcessCount()>0?"Остановить":CurrentWinDivertState()==WinDivertState.OwnRunning?"Выгрузить":"Запустить";
        UpdateButtons();
    }
    static int DelayOf(Node n){
        int ms;
        return Int32.TryParse((n.LastProbe??"").Split(' ')[0],out ms)?ms:Int32.MaxValue;
    }
    static async Task ProbeTcp(Node node,CancellationToken token){
        long prevDns=node.DnsMs,prevTcp=node.TcpMs;
        string prevLabel=node.Tcp;
        try{
            System.Net.IPAddress ip;
            if(System.Net.IPAddress.TryParse(node.Host,out ip)){
                if(!PublicAddress(ip))throw new FormatException();
                node.DnsMs=0;
            }else{
                var dnsWatch=System.Diagnostics.Stopwatch.StartNew();
                var dnsTimeout=Task.Delay(3200,token);
                var dns=System.Net.Dns.GetHostAddressesAsync(node.Host);
                if(await Task.WhenAny(dns,dnsTimeout)!=dns){ObserveFailure(dns);throw new TimeoutException();}
                var resolved=(await dns).Where(PublicAddress).OrderBy(a=>a.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork?0:1).First();
                dnsWatch.Stop();
                if(token.IsCancellationRequested){node.DnsMs=prevDns;node.TcpMs=prevTcp;node.Tcp=prevLabel;node.UpdateProbeHint();return;}
                node.DnsMs=dnsWatch.ElapsedMilliseconds;
                ip=resolved;
            }
            if(node.Sing){
                node.TcpMs=-1;
                node.Tcp="UDP";
                node.UpdateProbeHint();
                return;
            }
            token.ThrowIfCancellationRequested();
            using(var client=new System.Net.Sockets.TcpClient(ip.AddressFamily)){
                var tcpTimeout=Task.Delay(3200,token);
                var timer=System.Diagnostics.Stopwatch.StartNew();
                var connect=client.ConnectAsync(ip,node.Port);
                if(await Task.WhenAny(connect,tcpTimeout)!=connect){ObserveFailure(connect);throw new TimeoutException();}
                await connect;
                timer.Stop();
                if(!token.IsCancellationRequested){
                    node.TcpMs=timer.ElapsedMilliseconds;
                    node.Tcp="TCP "+node.TcpMs+" мс";
                    node.UpdateProbeHint();
                }
            }
        }catch{
            if(token.IsCancellationRequested){
                node.DnsMs=prevDns;node.TcpMs=prevTcp;node.Tcp=prevLabel;node.UpdateProbeHint();
            }else{
                node.TcpMs=-1;
                if(node.DnsMs<0)node.Tcp=node.Sing?"UDP":"DNS —";
                else node.Tcp=node.Sing?"UDP":"TCP —";
                node.UpdateProbeHint();
            }
        }
    }
    async Task MeasureFeed(Func<Node,int,CancellationToken,Task<string>> probe,bool tcp=false){
        if(changing||busy||locked||feed==null||feed.Nodes.Count==0)return;
        var pending=new Queue<Node>(feed.Nodes);
        int total=pending.Count,done=0,ok=0;
        sweep=new CancellationTokenSource();
        var token=sweep.Token;
        changing=true;
        UpdateButtons();
        Notice("Проверяю HTTPS через все серверы подписки…");
        Func<int,Task> run=async lane=>{
            while(pending.Count>0&&!token.IsCancellationRequested){
                var node=pending.Dequeue();
                var previous=node.LastProbe;
                long prevCore=node.CoreMs,prevService=node.ServiceMs;
                string prevTarget=node.ProbeTarget,prevHint=node.ProbeHint;
                node.LastProbe="Проверка…";
                string result;
                bool failed=false;
                try{result=(await probe(node,lane,token)).Split('·').Last().Trim();}
                catch{result="Ошибка";failed=true;}
                if(token.IsCancellationRequested){
                    node.LastProbe=previous;node.CoreMs=prevCore;node.ServiceMs=prevService;
                    node.ProbeTarget=prevTarget;node.ProbeHint=prevHint;
                    return;
                }
                node.LastProbe=result;
                if(failed){node.ServiceMs=-1;node.UpdateProbeHint();}
                else{
                    long ms=ParseMs(result);
                    if(node.ServiceMs<0&&ms>=0)node.ServiceMs=ms;
                    node.UpdateProbeHint();
                }
                if(DelayOf(node)!=Int32.MaxValue)ok++;
                Notice("Проверено "+(++done)+" из "+total+"  ·  Ответили "+ok);
            }
        };
        try{
            if(tcp){
                Notice("Измеряю DNS и TCP до серверов…");
                for(int pos=0;pos<total&&!token.IsCancellationRequested;pos+=32)
                    await Task.WhenAll(feed.Nodes.Skip(pos).Take(32).Select(n=>ProbeTcp(n,token)));
                if(!token.IsCancellationRequested)Notice("Проверяю HTTPS через серверы…");
            }
            if(!token.IsCancellationRequested)
                await Task.WhenAll(Enumerable.Range(0,Math.Min(6,total)).Select(run));
            if(byDelay)FilterNodes(Selected==null?null:Selected.Key);
            Notice((token.IsCancellationRequested?"Остановлено. ":"")+"Проверено "+done+" из "+total+"  ·  Ответили "+ok+". Подключение сохранено.");
        }finally{sweep.Dispose();sweep=null;changing=false;Refresh();}
    }
    void FilterNodes(string key){
        string query=Get<TextBox>("Search").Text.Trim();
        Get<TextBlock>("SearchHint").Visibility=query==""?Visibility.Visible:Visibility.Collapsed;
        var nodes=(feed==null?new List<Node>():feed.Nodes).Where(n=>(n.Name+" "+n.Protocol+" "+n.Detail).IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0).ToArray();
        var list=Get<ListBox>("NodeList");
        if(byDelay)nodes=nodes.OrderBy(DelayOf).ToArray();
        list.ItemsSource=nodes;
        list.SelectedItem=nodes.FirstOrDefault(n=>n.Key==key)??nodes.FirstOrDefault();
        if(list.SelectedItem!=null)list.ScrollIntoView(list.SelectedItem);
        Get<TextBlock>("NodeCount").Text=nodes.Length+" из "+(feed==null?0:feed.Nodes.Count);
        bool limited=feed!=null&&feed.Nodes.Count==0;
        Get<StackPanel>("Limited").Visibility=limited?Visibility.Visible:Visibility.Collapsed;
        Get<StackPanel>("ListActions").Visibility=limited?Visibility.Collapsed:Visibility.Visible;
        Get<Border>("FilterBar").Visibility=limited?Visibility.Collapsed:Visibility.Visible;
        list.Visibility=limited?Visibility.Collapsed:Visibility.Visible;
        Get<StackPanel>("Empty").Visibility=!limited&&nodes.Length==0?Visibility.Visible:Visibility.Collapsed;
        Get<TextBlock>("EmptyName").Text=locked?"Хранилище недоступно":feed==null?"Здесь появятся серверы":"Совпадений нет";
        Get<TextBlock>("EmptyHint").Text=locked?"Проверь профиль Windows. Файл подписок сохранён.":feed==null?"Вставь ссылку от провайдера и нажми «Добавить».":"Измени запрос или выбери другую подписку.";
        UpdateButtons();
    }
    void Pick(Feed f,string key){
        feed=f;
        ShowImport(f==null);
        Get<Button>("Provider").Content=f==null?"Нет подписок":Clean(f.Label,17)+"    ▾";
        Get<Button>("Provider").ToolTip=f==null?"Выбрать подписку":f.Label;
        Get<TextBlock>("FeedHint").Text=f==null?"Можно добавить несколько подписок.":
            (String.IsNullOrEmpty(f.Source)?"Локальный список":"Подписка")+"   ·   "+f.Updated.ToLocalTime().ToString("dd.MM.yyyy HH:mm")+
            (f.Skipped>0?"   ·   Пропущено записей — "+f.Skipped:"");
        Get<TextBox>("Search").Clear();
        FilterNodes(key);
    }
    void ShowImport(bool expand){
        if(!expand)Get<TextBox>("InputLink").Clear();
        Get<TextBlock>("ImportHint").Text="Вставь ссылку на подписку или отдельный сервер";
        Get<Border>("AddCard").Visibility=expand?Visibility.Visible:Visibility.Collapsed;
        Get<Grid>("ServerList").Visibility=expand?Visibility.Collapsed:Visibility.Visible;
        Get<TextBlock>("ImportTitle").Text=locked?"Хранилище недоступно":feed==null?"Добавить серверы":"Новая подписка";
        if(locked)Get<TextBlock>("ImportHint").Text="Проверь профиль Windows. Файл подписок сохранён.";
        Get<Button>("ExpandImport").Visibility=expand?Visibility.Collapsed:Visibility.Visible;
        Get<Button>("CollapseImport").Visibility=feed==null?Visibility.Collapsed:Visibility.Visible;
    }
    void ChooseFeed(){
        var anchor=Get<Button>("Provider");
        var menu=new ContextMenu{PlacementTarget=anchor,Placement=PlacementMode.Bottom,MinWidth=anchor.ActualWidth,
            Background=Paint("#202731"),Foreground=Paint("#E4ECF6"),BorderBrush=Paint("#384353"),Padding=new Thickness(5)};
        menu.ItemContainerStyle=(Style)window.FindResource("FeedChoice");
        foreach(var f in db.Feeds){
            var item=new MenuItem{Header=Clean(f.Label,36)+"   ·   "+f.Nodes.Count,IsChecked=f==feed};
            item.Click+=delegate {Pick(f,db.Last);};
            menu.Items.Add(item);
        }
        menu.IsOpen=true;
    }
    void Commit(Vault next){
        if(locked)throw new LocalError("Хранилище недоступно. Файл подписок сохранён.");
        try{SaveVault(next);db=next;}
        catch{throw new LocalError("Не удалось записать подписки в профиль Windows. Проверь доступ к папке DC-Zapret.");}
    }
    void Remember(string key){
        if(db.Last!=key)Commit(new Vault{Feeds=db.Feeds,Last=key});
    }
    void StoreFeed(Feed next){
        var updated=new Vault{Feeds=db.Feeds.ToList(),Last=db.Last};
        Feed old=String.IsNullOrEmpty(next.Source)?null:db.Feeds.FirstOrDefault(f=>f.Source==next.Source);
        string selected=Selected==null?db.Last:Selected.Key;
        if(old!=null&&old.Nodes.Count>0&&next.Nodes.Count==0)throw new DeviceLimit();
        if(old==null)updated.Feeds.Add(next);
        else{
            var remaining=old.Nodes.ToList();
            foreach(var n in next.Nodes){
                var match=remaining.FirstOrDefault(x=>x.Config==n.Config&&x.Name==n.Name)??
                    remaining.FirstOrDefault(x=>x.Name==n.Name&&x.Protocol==n.Protocol&&x.Host==n.Host&&x.Port==n.Port);
                if(match!=null){
                    n.Key=match.Key;
                    if(n.Config==match.Config){
                        n.LastProbe=match.LastProbe;n.Tcp=match.Tcp;
                        n.DnsMs=match.DnsMs;n.TcpMs=match.TcpMs;n.CoreMs=match.CoreMs;n.ServiceMs=match.ServiceMs;
                        n.ProbeTarget=match.ProbeTarget;n.ProbeHint=match.ProbeHint;
                    }
                    remaining.Remove(match);
                }
            }
            if(remaining.Any(n=>n.Key==db.Last))updated.Last=null;
            updated.Feeds[updated.Feeds.IndexOf(old)]=next;
        }
        Commit(updated);
        Pick(next,selected);
    }
    static string SafeMessage(Exception e){
        var native=e as Win32Exception;
        if(native!=null&&native.NativeErrorCode==1223)return "Запрос прав отменён.";
        return e is LocalError?e.Message:"Не удалось выполнить операцию. Проверь подключение и наличие файлов в tools.";
    }
    void ImportStatus(string message,bool error){
        var status=Get<TextBlock>("ImportStatus");
        status.Text=message;
        status.Foreground=Paint(error?"#FFB49D":"#9DA9BA");
    }
    async void ImportFeed(bool update,string localFile=null){
        if(locked||changing||busy)return;
        var input=Get<TextBox>("InputLink");
        string link=update?feed.Source:input.Text;
        bool plain=update?feed.PlainLink:Get<CheckBox>("SecureLink").IsChecked!=true;
        if(localFile==null&&String.IsNullOrWhiteSpace(link)){ImportStatus("Вставь ссылку на подписку или данные сервера.",true);input.Focus();return;}
        if(!update)ImportStatus(localFile==null?"Проверяю ссылку…":"Читаю файл…",false);
        changing=true;UpdateButtons();Notice("Читаю список серверов…");
        try{
            var next=await Task.Run(()=>localFile==null?Fetch(link):ImportLocalFile(localFile));
            next.PlainLink=plain&&!String.IsNullOrEmpty(next.Source);
            StoreFeed(next);
            if(!update)input.Clear();
            if(next.Nodes.Count==0){Notice("Провайдер не выдал серверы. Ссылка сохранена для повторной загрузки.");return;}
            Notice((update?"Подписка обновлена. Серверов — ":"Загружено серверов — ")+next.Nodes.Count+". "+(active==null?"Выбери сервер и нажми «Подключить».":"Для применения новых параметров нажми «Переключить»."));
        }catch(Exception e){
            if(update)Notice(SafeMessage(e));
            else{
                ImportStatus(SafeMessage(e),true);
                Notice("Нажми на сообщение об ошибке, чтобы скопировать его без ссылки.");
            }
        }
        finally{changing=false;Refresh();}
    }
    void RemoveFeed(){
        if(changing||feed==null)return;
        if(active!=null&&feed.Nodes.Any(n=>n.Key==active.Key)){Notice("Сначала отключи сервер этой подписки.");return;}
        if(!Confirm("Удалить выбранный список из DC? Подписка у провайдера сохранится."))return;
        try{
            var updated=new Vault{Feeds=db.Feeds.Where(f=>f!=feed).ToList(),Last=db.Last};
            if(feed.Nodes.Any(n=>n.Key==db.Last))updated.Last=null;
            Commit(updated);
            Pick(db.Feeds.FirstOrDefault(f=>f.Nodes.Contains(Preferred))??db.Feeds.FirstOrDefault(),db.Last);
            Notice("Список удалён из DC.");
        }catch(Exception e){Notice(SafeMessage(e));}
    }
    void RecordTunFailure(TunError primary,TunError compat,bool proxyFallback){
        if(primary==null)return;
        var last=compat??primary;
        lastTunFailure=new TunFailure{
            PrimaryCode="TUN "+primary.Code,
            PrimaryStage=primary.Stage,
            CompatCode=compat==null?null:"TUN "+compat.Code,
            CompatStage=compat==null?null:compat.Stage,
            Message=last.Message,
            Time=DateTime.Now.ToString("HH:mm:ss"),
            ProxyFallback=proxyFallback
        };
        RefreshTunFailureUi();
    }
    void RecordStageFailure(string code,string stage,string message){
        lastTunFailure=new TunFailure{
            PrimaryCode=code,PrimaryStage=stage,Message=message,
            Time=DateTime.Now.ToString("HH:mm:ss"),ProxyFallback=false
        };
        RefreshTunFailureUi();
    }
    static string FormatProbeSummary(Node target,ProbeMetrics metrics){
        string dns=target.DnsMs==0?"DNS 0 мс":target.DnsMs>0?"DNS "+target.DnsMs+" мс":"DNS —";
        string net=target.Sing?"UDP":target.TcpMs>=0?"TCP "+target.TcpMs+" мс":"TCP —";
        return "Ответ через "+Clean(target.Name,28)+": HTTPS "+metrics.ServiceMs+" мс ("+dns+", "+net+", ядро "+metrics.CoreMs+" мс). Не заменяет пинг игры.";
    }
    async Task<bool> UseNode(Node target,bool testOnly){
        if(target==null||changing||busy)return false;
        if(target==active&&!testOnly)return true;
        changing=true;UpdateButtons();
        Notice("Измеряю DNS, ядро и HTTPS через "+Clean(target.Name,32)+"…");
        bool connected=false;
        target.LastProbe="Проверка…";
        try{
            await ProbeTcp(target,CancellationToken.None);
            var metrics=await Task.Run(()=>TestNodeDetailed(target,0,CancellationToken.None,null));
            target.LastProbe=metrics.ServiceMs>=0?(metrics.ServiceMs+" мс"):metrics.ResultText.Split('·').Last().Trim();
            if(testOnly){Notice(FormatProbeSummary(target,metrics));return true;}
            if(proxyMode || (active!=null&&tunnel==null)){
                Node prior=active;
                if(prior!=null)await Task.Run(()=>DropDC());
                try{core=await Task.Run(()=>StartNode(target,HttpDC));active=target;}
                catch{if(prior!=null){core=StartNode(prior,HttpDC);active=prior;}throw;}
                connected=true;telegramProxyOffered=false;
                if(proxyMode)Remember(target.Key);
                Notice("Proxy · HTTP 127.0.0.1:17809 · SOCKS5 127.0.0.1:17808. Настрой приложение вручную.");
                return true;
            }
            bool replaceHapp=IsUp("happ-tun")||LocalListener();
            string appSummary=RouteDiscord?"Telegram, Discord, ChatGPT, Codex, Antigravity, Steam и Dead by Daylight":"Telegram, ChatGPT, Codex, Antigravity, Steam и Dead by Daylight";
            if(replaceHapp&&!Confirm("Сервер ответил. Отключить Happ и включить DC для "+appSummary+"? Связь кратковременно прервётся. Windows запросит права администратора.")){
                Notice("Сервер проверен. Текущее подключение сохранено.");return false;
            }
            Notice("Подключаю сервер. Подтверди запрос Windows…");
            TunError primaryErr=null,compatErr=null;
            try{await Task.Run(()=>SwitchNode(target,replaceHapp));}
            catch(TunError error){primaryErr=error;RecordTunFailure(primaryErr,null,false);}
            if(primaryErr!=null&&primaryErr.Code!=10&&active==null&&!replaceHapp&&Confirm(primaryErr.Message+"\n\nПопробовать запасной TUN? Будет создан отдельный адаптер с меньшим MTU. Через него пойдёт только IPv4, IPv6 может идти напрямую. Windows снова запросит права.")){
                Notice("Запускаю запасной TUN IPv4…");
                try{await Task.Run(()=>SwitchNode(target,false,true));primaryErr=null;compatErr=null;}
                catch(TunError retry){compatErr=retry;RecordTunFailure(primaryErr,compatErr,false);}
            }
            if(primaryErr!=null){
                var lastErr=compatErr??primaryErr;
                if(active!=null||replaceHapp||!Confirm(lastErr.Message+"\n\nЗапустить только локальный прокси? Отдельные окна браузера DC будут работать через сервер. Игра и Telegram Desktop автоматически не переключатся (для Telegram потребуется SOCKS5 127.0.0.1:17808)."))throw lastErr;
                core=await Task.Run(()=>StartNode(target,HttpDC));
                active=target;
                telegramProxyOffered=false;
                RecordTunFailure(primaryErr,compatErr,true);
                Notice(lastTunFailure.ShortSummary()+" · Только прокси (127.0.0.1:17808 / 17809). Нажми «Подключить Telegram» и подтверди в клиенте.");
                return true;
            }
            connected=true;
            lastTunFailure=null;
            telegramProxyOffered=false;
            RefreshTunFailureUi();
            Remember(target.Key);
            bool zapRunning=ProcessCount()>0;
            var wdState=CurrentWinDivertState();
            if(RouteDiscord){
                if(zapRunning||wdState!=WinDivertState.None){
                    Notice("Подключено (Discord через сервер DC). Для игр с EAC останови Zapret и выгрузи WinDivert.");
                }else{
                    Notice(IsUp("dc-tun-v4")?"Запасной TUN подключён (Discord через сервер DC). IPv6 может идти напрямую.":"Подключено (Discord через сервер DC). При закрытии окна DC останется в трее.");
                }
            }else{
                Notice(IsUp("dc-tun-v4")?"Запасной TUN подключён. IPv6 может идти напрямую.":"Подключено. При закрытии окна DC останется в трее.");
                if(!File.Exists(NoZap)&&!zapRunning){
                    string conflict=WinDivertConflict();
                    if(conflict!=null){
                        Notice("Сервер подключён, но Zapret не запущен: "+conflict);
                    }else{
                        try{using(Launch(false)){}}
                        catch{Notice("Сервер подключён. Для запуска Zapret нажми «Запустить» рядом с его названием.");}
                    }
                }
            }
            return true;
        }catch(Win32Exception e){
            if(target.LastProbe=="Проверка…"){target.LastProbe="Ошибка";target.ServiceMs=-1;target.UpdateProbeHint();}
            if(!testOnly&&!connected&&e.NativeErrorCode==1223)RecordStageFailure("UAC 1223","запрос UAC","Запрос прав администратора отменён.");
            Notice((connected?"Сервер подключён. ":"")+SafeMessage(e));return connected;
        }catch(Exception e){
            if(target.LastProbe=="Проверка…"){target.LastProbe="Ошибка";target.ServiceMs=-1;target.UpdateProbeHint();}
            if(!testOnly&&!connected&&e is LocalError&&e.Message.StartsWith("TUN 20"))RecordStageFailure("TUN 20","запрос UAC",e.Message);
            Notice((connected?"Сервер подключён. ":"")+SafeMessage(e));return connected;
        }
        finally{changing=false;Refresh();}
    }
    string DisconnectPrompt(bool dc,bool wasProxyOnly){
        if(dc&&wasProxyOnly)return "Отключить локальный прокси DC? После отключения выключи SOCKS5 127.0.0.1:17808 в настройках Telegram Desktop. Zapret продолжит работу, если он запущен.";
        return "Отключить "+(dc?"сервер DC":"Happ")+"? Zapret продолжит работу, если он запущен.";
    }
    string DisconnectNotice(bool wasProxyOnly){
        if(wasProxyOnly||telegramProxyOffered)return "Прокси DC отключён. Выключи SOCKS5 127.0.0.1:17808 в Telegram Desktop, иначе клиент останется без сети.";
        return "Соединение отключено. Параметры автозапуска сохранены.";
    }
    async void Disconnect(){
        if(changing||busy)return;
        bool dc=active!=null;
        bool wasProxyOnly=dc&&tunnel==null;
        if(!Confirm(DisconnectPrompt(dc,wasProxyOnly)))return;
        changing=true;UpdateButtons();
        try{
            if(dc)await Task.Run(()=>DropDC());else await Task.Run(()=>StopHapp());
            Notice(DisconnectNotice(wasProxyOnly));
            telegramProxyOffered=false;
        }catch(Exception e){Notice(SafeMessage(e));}
        finally{changing=false;Refresh();}
    }
    async void Media(bool video,bool privateWindow=false){
        if(changing||busy)return;
        if(video&&active==null&&Preferred!=null&&!LocalListener()){
            ShowTab(true);Pick(db.Feeds.First(f=>f.Nodes.Contains(Preferred)),db.Last);
            if(!await UseNode(Preferred,false))return;
        }
        if(!video){
            if(!File.Exists(HappApp)&&!ChooseHapp(false))return;
            ShowHappPath();
        }
        if(!video&&(active!=null||Preferred!=null)){

            if(!Confirm("Выбрать Happ вместо сервера DC и использовать его при восстановлении подключения?"))return;
        }
        changing=true;UpdateButtons();
        Notice(video?"Открываю отдельное окно Edge…":"Проверяю Happ…");
        try{
            if(video)await Task.Run(()=>OpenYouTube(privateWindow));
            else{
                Node previousNode=active;
                bool wasProxyOnly=previousNode!=null&&tunnel==null;
                bool wasCompat=previousNode!=null&&tunnel!=null&&IsUp("dc-tun-v4");
                bool wasDiscord=activeDiscord;
                if(active!=null)await Task.Run(()=>DropDC());
                try{
                    await Task.Run(delegate {if(VerifiedProxy()!=null)OpenHapp(false);else ConnectHapp();});
                }catch{
                    if(previousNode!=null&&!IsUp("happ-tun"))try{if(wasProxyOnly){core=StartNode(previousNode,HttpDC);active=previousNode;}else StartDC(previousNode,false,wasCompat,wasDiscord);}catch{}
                    throw;
                }
                Remember(null);
                if(wasProxyOnly||telegramProxyOffered){
                    telegramProxyOffered=false;
                    Notice("Выбран Happ. Выключи SOCKS5 127.0.0.1:17808 в настройках Telegram Desktop.");
                    return;
                }
            }
            Notice(video?"Вкладки отдельного окна используют прокси. Обычный профиль Edge сохранён.":"Выбран Happ. Проверь подключение в его окне.");
        }catch(Exception e){Notice(e is InvalidOperationException||e is FileNotFoundException?e.Message:SafeMessage(e));}
        finally{changing=false;Refresh();}
    }
    string OpenTelegramProxy(Func<string,bool> opener=null){
        var child=core;
        if(child==null||child.HasExited||PortOwner(SocksDC)!=child.Id)
            return "Локальный SOCKS5 127.0.0.1:17808 недоступен. Переподключи сервер DC.";
        var socks=ProbeDcSocks5(false,CancellationToken.None);
        if(!socks.HandshakeOk)
            return "Локальный SOCKS5 127.0.0.1:17808 не ответил ("+socks.Label+"). Переподключи сервер DC.";
        string uri="tg://socks?server=127.0.0.1&port="+SocksDC;
        bool opened=false;
        try{
            if(opener!=null)opened=opener(uri);
            else{
                using(System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(uri){UseShellExecute=true})){}
                opened=true;
            }
        }catch{opened=false;}
        telegramProxyOffered=true;
        if(opened)return "Подтверди SOCKS5 127.0.0.1:17808 в Telegram Desktop. После отключения DC выключи прокси в Telegram.";
        return "Ссылку tg:// не удалось открыть. В Telegram вручную выбери SOCKS5, адрес 127.0.0.1, порт 17808, без логина и пароля.";
    }
    static System.Windows.Media.Geometry BuildSnowStar(double r){
        var geo=new System.Windows.Media.StreamGeometry();
        using(var g=geo.Open()){
            for(int k=0;k<3;k++){
                double a=k*Math.PI/3.0;
                double dx=Math.Cos(a)*r,dy=Math.Sin(a)*r;
                g.BeginFigure(new Point(r-dx,r-dy),false,false);
                g.LineTo(new Point(r+dx,r+dy),true,false);
            }
        }
        geo.Freeze();
        return geo;
    }
    static List<SnowFlake> PopulateSnow(Canvas canvas,int count,double w,double h,Random rng){
        var list=new List<SnowFlake>(count);
        var white=Paint("#F2F7FF");
        var warm=Paint("#FFF6D6");
        var star6=BuildSnowStar(4.2);
        var star4=BuildSnowStar(2.9);
        for(int i=0;i<count;i++){
            bool crystal=(i%3==0);
            UIElement visual;
            double size;
            if(crystal){
                bool big=(i%6==0);
                size=big?8.4:5.8;
                visual=new System.Windows.Shapes.Path{
                    Data=big?star6:star4,
                    Stroke=big?white:warm,
                    StrokeThickness=big?1.15:0.9,
                    StrokeStartLineCap=System.Windows.Media.PenLineCap.Round,
                    StrokeEndLineCap=System.Windows.Media.PenLineCap.Round,
                    Opacity=0.32+rng.NextDouble()*0.52,
                    IsHitTestVisible=false
                };
            }else{
                size=2.0+rng.NextDouble()*3.6;
                visual=new System.Windows.Shapes.Ellipse{
                    Width=size,Height=size,
                    Fill=(i%5==0)?warm:white,
                    Opacity=0.22+rng.NextDouble()*0.56,
                    IsHitTestVisible=false
                };
            }
            double x=rng.NextDouble()*w;
            double y=rng.NextDouble()*h;
            Canvas.SetLeft(visual,x);
            Canvas.SetTop(visual,y);
            canvas.Children.Add(visual);
            list.Add(new SnowFlake{
                Visual=visual,X=x,Y=y,
                Speed=0.45+rng.NextDouble()*1.05,
                Drift=0.25+rng.NextDouble()*0.55,
                Phase=rng.NextDouble()*Math.PI*2.0,
                Step=0.025+rng.NextDouble()*0.035
            });
        }
        return list;
    }
    static void StepSnow(List<SnowFlake> flakes,Canvas canvas,double defW,double defH){
        if(flakes==null||canvas==null)return;
        double w=canvas.ActualWidth>40?canvas.ActualWidth:defW;
        double h=canvas.ActualHeight>40?canvas.ActualHeight:defH;
        for(int i=0;i<flakes.Count;i++){
            var f=flakes[i];
            f.Y+=f.Speed;
            f.Phase+=f.Step;
            f.X+=Math.Sin(f.Phase)*f.Drift;
            if(f.Y>h+10){f.Y=-10;f.X=((f.X%w)+w)%w;}
            if(f.X<-12)f.X=w+8;
            else if(f.X>w+12)f.X=-8;
            Canvas.SetLeft(f.Visual,f.X);
            Canvas.SetTop(f.Visual,f.Y);
        }
    }
    void ApplySnowState(bool enabled){
        snowEnabled=enabled;
        var vis=enabled?Visibility.Visible:Visibility.Collapsed;
        var bg=Get<Canvas>("SnowLayer");if(bg!=null)bg.Visibility=vis;
        var card=Get<Canvas>("CardSnow");if(card!=null)card.Visibility=vis;
    }
    void DrawHoneycomb(Canvas canvas){
        const double r=25.0;
        double dx=r*1.5,dy=r*Math.Sqrt(3.0);
        var fill=Paint("#E6CF42");
        var stroke=Paint("#F2DE63");
        for(int col=-1;col<10;col++){
            for(int row=-1;row<8;row++){
                double cx=col*dx+14;
                double cy=row*dy+((col&1)!=0?dy*0.5:0)+10;
                double dist=Math.Sqrt((cx-150)*(cx-150)+(cy-116)*(cy-116));
                double glow=Math.Max(0.0,1.0-dist/195.0);
                if(glow<=0.02)continue;
                var hex=new System.Windows.Media.StreamGeometry();
                using(var g=hex.Open()){
                    for(int v=0;v<6;v++){
                        double a=v*Math.PI/3.0;
                        var pt=new Point(cx+Math.Cos(a)*(r-2.2),cy+Math.Sin(a)*(r-2.2));
                        if(v==0)g.BeginFigure(pt,true,true);else g.LineTo(pt,true,false);
                    }
                }
                hex.Freeze();
                canvas.Children.Add(new System.Windows.Shapes.Path{
                    Data=hex,Fill=fill,Stroke=stroke,StrokeThickness=0.7,
                    Opacity=0.02+glow*glow*0.11,IsHitTestVisible=false
                });
            }
        }
    }
    void InitSnow(){
        var rng=new Random(2026);
        bgFlakes=PopulateSnow(Get<Canvas>("SnowLayer"),38,960,710,rng);
        cardFlakes=PopulateSnow(Get<Canvas>("CardSnow"),26,310,330,rng);
        bool on=!File.Exists(NoSnow);
        ApplySnowState(on);
        var snowToggle=Get<CheckBox>("SnowToggle");
        if(snowToggle!=null){
            snowToggle.IsChecked=on;
            snowToggle.Click+=delegate{
                bool yes=snowToggle.IsChecked==true;
                try{SetFlag(NoSnow,!yes);ApplySnowState(yes);Notice(yes?"Новогодний снег включён.":"Снегопад выключен.");}
                catch{snowToggle.IsChecked=!yes;Notice("Не удалось сохранить настройку.");}
            };
        }
        snowTimer=new System.Windows.Threading.DispatcherTimer{Interval=TimeSpan.FromMilliseconds(40)};
        snowTimer.Tick+=delegate{
            if(window.IsVisible&&window.WindowState!=WindowState.Minimized){
                if(snowEnabled){
                    StepSnow(bgFlakes,Get<Canvas>("SnowLayer"),960,710);
                    StepSnow(cardFlakes,Get<Canvas>("CardSnow"),310,330);
                }
                if((++timerTick)%25==0)UpdateUptimeDisplay();
            }
        };
        snowTimer.Start();
        window.Closed+=delegate{if(snowTimer!=null)snowTimer.Stop();};
    }
    static readonly string ProxyFlag=Path.Combine(StateDir,"proxy-only.flag");
    bool proxyMode;
    void BindServers(){
        proxyMode=File.Exists(ProxyFlag);
        var mode=Get<Button>("DcMode");
        mode.Click+=delegate{
            if(active!=null||busy||changing)return;
            try{SetFlag(ProxyFlag,!proxyMode);proxyMode=!proxyMode;UpdateButtons();
                Notice(proxyMode?"Proxy · HTTP 127.0.0.1:17809 и SOCKS5 127.0.0.1:17808. Приложения настраиваются отдельно.":"TUN · выбранные приложения пойдут через сервер DC.");
            }catch{Notice("Не удалось сохранить режим.");}
        };
        DrawHoneycomb(Get<Canvas>("Waves"));
        InitSnow();
        try{db=ReadVault();}
        catch{db=new Vault();locked=true;Notice("Не удалось открыть хранилище подписок. Запись отключена.");}
        Get<Button>("TabServers").Click+=delegate {ShowTab(true);};
        Get<Button>("TabSettings").Click+=delegate {ShowTab(false);};
        Get<Button>("TabTests").Click+=delegate {ShowTab(false,true);};
        Get<Button>("QuickZap").Click+=OnRun;
        Get<Button>("ShortVideo").Click+=delegate {Media(true);};
        Get<Button>("PrivateVideo").Click+=delegate {Media(true,true);};
        Get<Button>("Switch").Click+=async delegate {await UseNode(Selected,false);};
        Get<Button>("TestNode").Click+=async delegate {await UseNode(Selected,true);};
        Get<Button>("TelegramProxy").Click+=async delegate{
            if(changing||busy||active==null||tunnel!=null)return;
            string msg=await Task.Run(()=>OpenTelegramProxy());
            Notice(msg);
        };
        Get<TextBlock>("EngineHint").MouseLeftButtonUp+=delegate{
            if(lastTunFailure!=null)CopyTunFailure();
        };
        Get<Button>("ProbeAll").Click+=async delegate {
            if(sweep!=null){sweep.Cancel();UpdateButtons();return;}
            if(changing||busy||locked||feed==null||feed.Nodes.Count==0)return;
            VerifiedEngines verified=null;
            try{
                bool needXray=feed.Nodes.Any(n=>!n.Sing);
                bool needSing=feed.Nodes.Any(n=>n.Sing);
                verified=await Task.Run(()=>VerifiedEngines.Open(needXray,needSing));
                await MeasureFeed((node,lane,token)=>Task.Run(()=>TestNodeDetailed(node,lane,token,verified).ResultText,token),true);
            }catch(Exception e){Notice(SafeMessage(e));}
            finally{if(verified!=null)verified.Dispose();}
        };
        Get<Button>("SortDelay").Click+=delegate{
            byDelay=!byDelay;
            Get<Button>("SortDelay").Content=byDelay?"По списку":"По пингу ↑";
            FilterNodes(Selected==null?null:Selected.Key);
        };
        Get<Button>("Disconnect").Click+=async delegate {
            if(hasConnection)Disconnect();
            else if(Selected!=null)await UseNode(Selected,false);
            else if(feed!=null&&feed.Nodes.Count==0)ImportFeed(true);
            else if(feed!=null){Get<TextBox>("Search").Clear();Get<TextBox>("Search").Focus();}
            else Get<TextBox>("InputLink").Focus();
        };
        Get<Button>("Provider").Click+=delegate {ChooseFeed();};
        Get<Button>("ExpandImport").Click+=delegate {ShowImport(true);Get<TextBox>("InputLink").Focus();};
        Get<Button>("CollapseImport").Click+=delegate {if(!changing)ShowImport(false);};
        Get<Button>("Renew").Click+=delegate {ImportFeed(true);};
        Get<Button>("RetryFeed").Click+=delegate {ImportFeed(true);};
        Get<Button>("RemoveFeed").Click+=delegate {RemoveFeed();};
        Get<Button>("Import").Click+=delegate {ImportFeed(false);};
        Get<Button>("LoadFile").Click+=delegate {
            if(changing||busy||locked)return;
            var picker=new Microsoft.Win32.OpenFileDialog{
                Title="Выбери список серверов",Filter="Подписки и конфигурации|*.txt;*.json;*.conf;*.b64;*.base64|Все файлы|*.*",CheckFileExists=true};
            if(picker.ShowDialog(window)==true)ImportFeed(false,picker.FileName);
        };
        Get<TextBlock>("ImportStatus").MouseLeftButtonUp+=delegate {
            try{
                var message=Get<TextBlock>("ImportStatus").Text;
                if(message.Contains("://"))return;
                Clipboard.SetText(message);
                Notice("Сообщение скопировано. Ссылка не включена.");
            }catch{Notice("Не удалось скопировать сообщение.");}
        };
        var input=Get<TextBox>("InputLink");
        Get<Button>("ShowLink").Click+=delegate{
            ShowImport(true);
            input.Text=feed.Source;
            Get<CheckBox>("SecureLink").IsChecked=!feed.PlainLink;
            input.CaretIndex=0;input.Focus();input.ScrollToHome();
            Get<TextBlock>("ImportTitle").Text="Ссылка подписки";
            Get<TextBlock>("ImportHint").Text="Повторное добавление того же адреса обновит список.";
        };
        input.TextChanged+=delegate {
            Get<TextBlock>("LinkHint").Visibility=input.Text.Length==0?Visibility.Visible:Visibility.Collapsed;
            ImportStatus("Ссылка видна целиком. Не публикуй её.",false);
        };
        input.ToolTip="HTTPS, Base64, JSON Xray, VLESS, VMess, Trojan, Shadowsocks, Hysteria 2 и TUIC";
        window.PreviewKeyDown+=async delegate(object sender,KeyEventArgs e){
            if(changing||busy)return;
            if(Keyboard.Modifiers==ModifierKeys.Control&&(e.Key==Key.F||e.Key==Key.N)){
                e.Handled=true;ShowTab(true);
                if(e.Key==Key.N||feed==null){ShowImport(true);input.Focus();}
                else{ShowImport(false);Get<TextBox>("Search").Focus();Get<TextBox>("Search").SelectAll();}
            }else if(Get<Grid>("ServersPage").IsVisible){
                if(e.Key==Key.F5&&!e.IsRepeat&&Get<Grid>("ServerList").IsVisible&&Get<Button>("Renew").IsEnabled){e.Handled=true;ImportFeed(true);return;}
                if(e.Key==Key.Escape&&feed!=null){ShowImport(false);Get<TextBox>("Search").Clear();e.Handled=true;}
                else if(e.Key==Key.Enter&&(Get<TextBox>("Search").IsFocused||Get<ListBox>("NodeList").IsKeyboardFocusWithin)){
                    e.Handled=true;await UseNode(Selected,false);
                }
            }
        };
        input.PreviewKeyDown+=delegate(object sender,KeyEventArgs e){if(e.Key==Key.Enter && Keyboard.Modifiers!=ModifierKeys.Shift){ImportFeed(false);e.Handled=true;}};
        Get<Button>("Paste").Click+=delegate {
            try{
                string pasted=Clipboard.GetText().Trim();
                if(pasted.Length==0){ImportStatus("В буфере обмена нет текста.",true);return;}
                input.Text=pasted;input.CaretIndex=0;input.Focus();input.ScrollToHome();
                Notice("Нажми «Добавить» или Enter для импорта.");
            }
            catch{Notice("Не удалось прочитать буфер. Вставь ссылку через Ctrl+V.");}
        };
        var list=Get<ListBox>("NodeList");
        list.SelectionChanged+=delegate {UpdateButtons();};
        list.MouseDoubleClick+=async delegate(object sender,MouseButtonEventArgs e){
            var source=e.OriginalSource as DependencyObject;
            if(source!=null&&ItemsControl.ContainerFromElement(list,source) is ListBoxItem)await UseNode(Selected,false);
        };
        Get<TextBox>("Search").TextChanged+=delegate {FilterNodes(Selected==null?db.Last:Selected.Key);};
        var toggle=Get<CheckBox>("WithZap");toggle.IsChecked=!File.Exists(NoZap);
        toggle.Click+=delegate {
            bool yes=toggle.IsChecked==true;
            try{SetFlag(NoZap,!yes);Notice("Настройка применится при следующем подключении.");}
            catch{toggle.IsChecked=!yes;Notice("Не удалось сохранить настройку.");}
        };
        var discordServer=Get<CheckBox>("DiscordServer");
        if(discordServer!=null){
            discordServer.IsChecked=RouteDiscord;
            discordServer.Click+=delegate {
                bool yes=discordServer.IsChecked==true;
                try{
                    SetFlag(DiscordViaServer,yes);
                    Refresh();
                    Notice(yes
                        ?(active!=null
                            ?"Режим «Discord через сервер DC» включён. Переподключи сервер и останови Zapret для игр с EAC."
                            :"Discord пойдёт через сервер DC без Zapret и WinDivert.")
                        :(active!=null
                            ?"Discord вернётся на прямой маршрут / Zapret после переподключения сервера."
                            :"Режим «Discord через сервер DC» выключен."));
                }catch{discordServer.IsChecked=!yes;Notice("Не удалось сохранить настройку.");}
            };
        }
        ShowTab(true);
        var preferred=Preferred;
        Pick(db.Feeds.FirstOrDefault(f=>f.Nodes.Contains(preferred))??db.Feeds.FirstOrDefault(),db.Last);
    }
    void ShowPanel(){
        window.Show();
        if(window.WindowState==WindowState.Minimized)window.WindowState=WindowState.Normal;
        window.Activate();
    }
    void SetupTray(){
        tray=new Forms.NotifyIcon{Text="DC • Подключения",Icon=System.Drawing.Icon.ExtractAssociatedIcon(Exe)};
        var menu=new Forms.ContextMenuStrip();
        menu.Items.Add("Открыть DC",null,delegate {ShowPanel();});
        menu.Items.Add("Выйти и отключить DC",null,delegate {if(!changing&&!busy){quitting=true;window.Close();}else ShowPanel();});
        tray.ContextMenuStrip=menu;
        tray.DoubleClick+=delegate {ShowPanel();};
        tray.Visible=true;
        window.Closing+=delegate(object s,CancelEventArgs e){
            if(changing||busy){e.Cancel=true;Notice("Дождись завершения текущей операции.");}
            else if(!quitting&&active!=null){e.Cancel=true;window.Hide();}
        };
        window.Closed+=delegate {tray.Visible=false;tray.Dispose();menu.Dispose();DropDC();};
    }
    async void Restore(string command){
        if(command=="--youtube"){Media(true);return;}
        if(command!="--start"&&command!=StartupArg)return;
        if(changing||busy)return;
        if(command=="--start"&&active!=null){
            if(ProcessCount()==0 && !RouteDiscord)OnRun(null,null);
        }else if(Linked&&Preferred!=null){
            if(await UseNode(Preferred,false)&&command==StartupArg)window.Hide();
        }else if(active==null&&!locked){
            changing=true;UpdateButtons();
            try{await Task.Run(()=>StartPair());}
            catch(Exception e){Notice(SafeMessage(e));}
            finally{changing=false;Refresh();}
        }else if(ProcessCount()==0 && !RouteDiscord)OnRun(null,null);
    }
    static int RunPanel(string command){
        bool first;
        const string prefix=@"Local\DC.Selective.";
        using(var mutex=new Mutex(true,prefix+"Panel",out first))
        using(var show=new EventWaitHandle(false,EventResetMode.AutoReset,prefix+"Show"))
        using(var video=new EventWaitHandle(false,EventResetMode.AutoReset,prefix+"Video"))
        using(var start=new EventWaitHandle(false,EventResetMode.AutoReset,prefix+"Start")){
            if(!first){
                if(command=="--youtube")video.Set();
                else if(command=="--start"||command==StartupArg)start.Set();
                else show.Set();
                return 0;
            }
            if(command!=""&&!File.Exists(StoreFile)){
                if(command=="--youtube")OpenYouTube();else StartPair();
                return 0;
            }
            var app=new Application();
            var ui=new DCSettings();ui.LoadWindow();ui.SetupTray();
            ui.timer.Tick+=delegate {
                if(show.WaitOne(0))ui.ShowPanel();
                if(video.WaitOne(0))ui.Media(true);
                if(start.WaitOne(0))ui.Restore("--start");
            };
            ui.window.Loaded+=delegate {ui.Restore(command);};
            ui.timer.Start();
            return app.Run(ui.window);
        }
    }
}
