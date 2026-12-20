using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading.Tasks;

sealed partial class DCSettings {
    bool gameProblem;
    static readonly string GameHost=new Uri(Addresses[GameIndex]).Host;
    sealed class GameReport {
        public string Label, Details;
        public bool AllReached;
    }

    // Measure only a certificate-verified TLS handshake. No game requests or login.
    static async Task<string> GameHandshake(TcpClient client,string proxy){
        var clock=Stopwatch.StartNew();
        if(proxy==null){
            await client.ConnectAsync(GameHost,443).ConfigureAwait(false);
        }else{
            var uri=new Uri(proxy);
            if(uri.Scheme!="http"||uri.Host!="127.0.0.1")return "Ошибка прокси";
            await client.ConnectAsync(IPAddress.Loopback,uri.Port).ConfigureAwait(false);
            var stream=client.GetStream();
            string authority=GameHost+":443";
            byte[] request=Encoding.ASCII.GetBytes("CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\n\r\n");
            await stream.WriteAsync(request,0,request.Length).ConfigureAwait(false);
            var buf=new byte[8192];
            int used=0;
            while(true){
                if(used==buf.Length)return "Ошибка прокси";
                int count=await stream.ReadAsync(buf,used,buf.Length-used).ConfigureAwait(false);
                if(count==0)return "Нет ответа";
                used+=count;
                var header=Encoding.ASCII.GetString(buf,0,used);
                if(!header.Contains("\r\n\r\n"))continue;
                var status=header.Split('\r')[0].Split(' ');
                if(status.Length<2||status[1]!="200")return "Ошибка прокси";
                break;
            }
        }
        using(var tls=new SslStream(client.GetStream(),false)){
            await tls.AuthenticateAsClientAsync(GameHost).ConfigureAwait(false);
            return clock.ElapsedMilliseconds+" мс";
        }
    }
    static async Task<string> GameRoute(string proxy){
        try{
            using(var client=new TcpClient()){
                var attempt=GameHandshake(client,proxy);
                if(await Task.WhenAny(attempt,Task.Delay(7500)).ConfigureAwait(false)!=attempt){
                    client.Close();
                    ObserveFailure(attempt);
                    return "Тайм-аут";
                }
                return await attempt.ConfigureAwait(false);
            }
        }catch(AuthenticationException){return "Ошибка TLS";}
        catch(SocketException e){return e.SocketErrorCode==SocketError.HostNotFound?"Ошибка DNS":"Нет ответа";}
        catch(IOException){return "Нет ответа";}
        catch(Exception){return "Ошибка";}
    }
    static void ObserveFailure(Task pending){
        pending.ContinueWith(t=>{var observed=t.Exception;},TaskContinuationOptions.OnlyOnFaulted);
    }
    static async Task<string> GameSample(string proxy){
        string value=await GameRoute(proxy).ConfigureAwait(false);
        if(!Retryable(value))return value;
        await Task.Delay(600).ConfigureAwait(false);
        return await GameRoute(proxy).ConfigureAwait(false);
    }
    static async Task<GameReport> CheckGame(string proxy){
        var direct=GameSample(null);
        var via=proxy==null?null:GameSample(proxy);
        string first=await direct.ConfigureAwait(false);
        string second=via==null?null:await via.ConfigureAwait(false);
        string label="Напрямую  "+first;
        if(second!=null)label+="     ·     "+(proxy==PanelProxy?"DC":"Happ")+"  "+second;
        return new GameReport{
            Label=label,AllReached=first.EndsWith(" мс")&&(second==null||second.EndsWith(" мс")),
            Details=GameHost+":443\n"+label+"\nВремя до завершения TLS для версии Steam. Вход и игровой трафик UDP не проверяются."
        };
    }
}
