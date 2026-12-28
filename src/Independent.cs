using System;
using System.Diagnostics;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.Serialization;

namespace KillSwitch
{
    // Store an exact server endpoint and an adapter GUID. Never serialize a transient index.
    [DataContract]
    internal sealed class DirectLink
    {
        [DataMember(IsRequired=true)] public string Server;
        [DataMember(IsRequired=true)] public string NetworkId;
        [DataMember(IsRequired=true)] public string NetworkName;

        public void Validate(Profile p)
        {
            NetworkId = Guid.Parse(NetworkId).ToString("D");
            var e = Endpoint.Parse(Server);
            if (NetworkId == p.Zyxel.AdapterId || NetworkId == p.TunnelId || String.IsNullOrWhiteSpace(NetworkName)
                || e.V6 || e.Prefix != 32 || e.Protocol != 6 || e.Port == 0 || e.Address[0] == 0 ||
                e.Address[0] == 127 || e.Address[0] >= 224 || p.Zyxel.Contains(new IPAddress(e.Address)))
                throw new FormatException("Для независимого Zyxel нужен отдельный внешний IPv4-адрес и TCP-порт сервера.");
            Server = e.ToString();
        }

        public Tunnel Uplink()
        {
            var link = Tunnel.List(false, true).SingleOrDefault(t => t.Id == NetworkId);
            if (link == null)
                throw new InvalidOperationException("Не найден сетевой адаптер Zyxel для прямой связи. Обновите сети.");
            return link;
        }

        public override string ToString() { return NetworkName + " → " + Server; }

        public static DirectLink Detect()
        {
            Tunnel via;
            var link = Detect(out via);
            if (via != null)
                throw new InvalidOperationException("Zyxel подключён через " + via.Name +
                    ". Для этого подключения используйте --zyxel. Для --independent нужен прямой маршрут через Ethernet или Wi-Fi.");
            return link;
        }

        // Only the GUI can opt into nested mode. Never generate a direct permit for a VPN.
        internal static DirectLink Detect(out Tunnel via)
        {
            via = null;
            // Read only the established IPv4 connection of the local SecuExtender client.
            var clients = Process.GetProcessesByName("SecuExtender");
            int pid;
            try
            {
                if (clients.Length != 1)
                    throw new InvalidOperationException("Подключите один клиент ZyWALL SecuExtender.");
                pid = clients[0].Id;
            }
            finally { foreach (var client in clients) client.Dispose(); }
            string query = "SELECT LocalAddress,RemoteAddress,RemotePort FROM MSFT_NetTCPConnection " +
                "WHERE State=5 AND OwningProcess=" + pid;
            using (var search = new ManagementObjectSearcher(@"root\StandardCimv2", query))
            using (var rows = search.Get())
            {
                var connections = rows.Cast<ManagementBaseObject>()
                    .Select(r => new { Remote = IPAddress.Parse((string)r["RemoteAddress"]),
                        Local = IPAddress.Parse((string)r["LocalAddress"]), Port = Convert.ToInt32(r["RemotePort"]) })
                    .Where(x => !IPAddress.IsLoopback(x.Remote) && x.Remote.GetAddressBytes().Length == 4)
                    .Distinct().ToArray();
                if (connections.Length == 0) throw new InvalidOperationException("Zyxel не подключён.");
                if (connections.Length != 1)
                    throw new InvalidOperationException("Не удалось однозначно определить TCP-соединение Zyxel. Сначала подключите Zyxel.");
                var c = connections[0];
                var matches = NetworkInterface.GetAllNetworkInterfaces().Where(n =>
                    n.OperationalStatus == OperationalStatus.Up &&
                    n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(c.Local))).ToArray();
                if (matches.Length != 1)
                    throw new InvalidOperationException("Не удалось однозначно определить интерфейс текущего соединения Zyxel.");
                var nic = matches[0];
                string id = Guid.Parse(nic.Id).ToString("D");
                if (!Routes.UsesInterface(c.Remote, nic.GetIPProperties().GetIPv4Properties().Index))
                    throw new InvalidOperationException("Маршрут к " + c.Remote + " изменился после подключения Zyxel через " +
                        nic.Name + ". Переподключите Zyxel и повторите проверку.");
                var uplink = Tunnel.List(false, true).SingleOrDefault(t => t.Id == id);
                if (uplink == null)
                {
                    via = Tunnel.List().SingleOrDefault(t => t.Id == id && t.Up && !t.IsTail && !t.IsZyxel);
                    if (via == null)
                        throw new InvalidOperationException("Для соединения Zyxel с " + c.Remote +
                            " не удалось определить подходящий VPN или прямое подключение через " + nic.Name + ".");
                    return null;
                }
                return new DirectLink { NetworkId = id, NetworkName = nic.Name, Server = c.Remote + " tcp " + c.Port };
            }
        }

        public string Status()
        {
            try
            {
                var actual = Detect();
                if (actual.NetworkId == NetworkId && actual.Server == Server) return "Zyxel напрямую • " + actual;
                return "Соединение изменилось. Загрузите сети заново.";
            }
            catch (Exception ex) { return ex.Message; }
        }
    }
}
