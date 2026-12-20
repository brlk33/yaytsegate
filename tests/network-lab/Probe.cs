// Disposable VM only. One fixed lab destination per address family. No proxy or public IP service.
using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

class Probe {
    static string app;
    static void Loop(Action action) {
        new Thread(() => {
            while (true) {
                try { action(); } catch (Exception) {}
                Thread.Sleep(100);
            }
        }) { IsBackground = true }.Start();
    }
    static byte[] Packet(string value) { return Encoding.ASCII.GetBytes(value); }
    static void Tcp(IPAddress address, bool keep) {
        TcpClient client = null;
        Loop(() => {
            try {
                if (client == null) {
                    client = new TcpClient(address.AddressFamily);
                    client.SendTimeout = client.ReceiveTimeout = 400;
                    if (!client.ConnectAsync(address,18080).Wait(400)) throw new TimeoutException();
                }
                var stream = client.GetStream();
                var body = Packet("Y" + app + (keep ? "P" : "N"));
                stream.Write(body,0,body.Length);
                for (int i=0;i<3;i++) if (stream.ReadByte()!=body[i]) throw new Exception();
                if (!keep) { client.Close(); client=null; }
            } catch {
                if (client != null) client.Close();
                client=null;
            }
        });
    }
    static void Udp(IPAddress address, bool dns) {
        Loop(() => {
            using (var socket = new UdpClient(address.AddressFamily)) {
                var data = Packet("Y" + app);
                if (dns) {
                    var label = app + "r-" + DateTime.UtcNow.Ticks;
                    var q = Packet((char)label.Length + label + "\u0002yg\u0004test\0\0\u0001\0\u0001");
                    data = new byte[12+q.Length];
                    data[0]=71; data[1]=19; data[2]=1; data[5]=1;
                    Array.Copy(q,0,data,12,q.Length);
                }
                socket.Send(data,data.Length,new IPEndPoint(address,dns ? 53 : 18081));
            }
        });
    }
    static int Main(string[] args) {
        if (Environment.GetEnvironmentVariable("YG_ISOLATED_LAB") != "1" ||
            args.Length != 1 || (args[0] != "A" && args[0] != "B")) return 2;
        app=args[0];
        foreach (var ip in new[]{"198.18.0.2","2001:db8:1::2"}) {
            var address = IPAddress.Parse(ip);
            Tcp(address,true); Tcp(address,false);
            Udp(address,false); Udp(address,true);
        }
        Loop(() => Dns.GetHostAddresses(app + "o-" + DateTime.UtcNow.Ticks + ".yg.test."));
        Thread.Sleep(TimeSpan.FromMinutes(15));
        return 0;
    }
}
