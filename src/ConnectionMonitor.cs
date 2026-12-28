using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;

namespace KillSwitch
{
    // Informational only. No probe result is consumed by Profile, Rule or Engine.
    internal enum LinkKind { Connected, Disconnected, Pending, Unconfirmed, Unknown, Missing, Interface }

    internal sealed class LinkStatus
    {
        internal readonly LinkKind Kind;
        internal readonly string Label, Detail;
        internal LinkStatus(LinkKind kind, string label, string detail)
        {
            Kind = kind; Label = label; Detail = detail;
        }

        internal static LinkStatus Connected(string detail)
        {
            return new LinkStatus(LinkKind.Connected, "VPN подключён", detail);
        }

        internal static LinkStatus Off(string detail)
        {
            return new LinkStatus(LinkKind.Disconnected, "VPN отключён", detail);
        }

        internal static LinkStatus Unknown(string detail)
        {
            return new LinkStatus(LinkKind.Unknown, "Нет данных", detail);
        }

        internal static LinkStatus Basic(Tunnel t)
        {
            if (t == null) return new LinkStatus(LinkKind.Missing, "Нет адаптера", "Сейчас Windows не видит этот интерфейс.");
            if (!ConnectionMonitor.Recognized(t))
                return new LinkStatus(LinkKind.Interface, t.Up ? "Адаптер активен" : "Адаптер отключён",
                    "Доступно только состояние интерфейса Windows. Наличие VPN не проверяется.");
            return !t.Up ? Off("Сетевой адаптер отключён.") :
                new LinkStatus(LinkKind.Pending, "Проверка…", "Проверка локальных данных VPN.");
        }
    }

    internal sealed class ConnectionMonitor
    {
        [DataContract]
        sealed class TailState
        {
            [DataMember] public string BackendState = null;
            [DataMember] public string[] TailscaleIPs = null;
            [DataMember] public TailSelf Self = null;
        }

        [DataContract]
        sealed class TailSelf
        {
            [DataMember] public bool? Online = null;
        }

        internal static bool Recognized(Tunnel t)
        {
            return t.IsTail || t.IsZyxel || String.Equals(t.Name, "AmneziaVPN", StringComparison.OrdinalIgnoreCase);
        }

        // Driver hints are display-only. An active interface does not prove a VPN session.
        internal static string Subtitle(Tunnel t)
        {
            if (t == null) return "";
            if (Recognized(t)) return t.Up ? "Адаптер активен" : "Адаптер отключён";
            string host = ContainerPolicy.Label(t);
            if (host != "") return host;
            var description = t.Description ?? "";
            const RegexOptions options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            if (Regex.IsMatch(description, @"\bAmneziaWG\b", options)) return "AmneziaWG";
            if (Regex.IsMatch(description, @"\bWireGuard\b", options)) return "WireGuard";
            if (Regex.IsMatch(description, @"\bOpenVPN\b|\bovpn[- ]dco\b", options)) return "OpenVPN";
            if (Regex.IsMatch(description, @"\bWintun\b", options)) return "Wintun";
            if (Regex.IsMatch(description, @"\bTAP[- ](?:Windows|Win32|Adapter)\b", options)) return "TAP";
            if (Regex.IsMatch(description, @"\bSoftEther\b", options)) return "SoftEther";
            if (Regex.IsMatch(description, @"\b(?:AnyConnect|Cisco Secure Client)\b", options)) return "Cisco VPN";
            if (Regex.IsMatch(description, @"\b(?:Fortinet SSL VPN|FortiClient)\b", options)) return "Fortinet VPN";
            if (Regex.IsMatch(description, @"\bGlobalProtect\b", options)) return "GlobalProtect";
            return "";
        }

        internal static LinkStatus TailStatus(string json, IPAddress[] local)
        {
            TailState status;
            if (String.IsNullOrWhiteSpace(json)) return LinkStatus.Unknown("Нет ответа от Tailscale.");
            try
            {
                using (var text = new MemoryStream(Encoding.UTF8.GetBytes(json)))
                    status = (TailState)new DataContractJsonSerializer(typeof(TailState)).ReadObject(text);
            }
            catch (SerializationException) { return LinkStatus.Unknown("Не удалось прочитать ответ Tailscale."); }
            if (status == null) return LinkStatus.Unknown("Нет ответа от Tailscale.");
            switch (status.BackendState)
            {
                case "Running":
                    if (status.Self != null && status.Self.Online == false)
                        return LinkStatus.Unknown("Tailscale запущен, но клиент сообщает, что устройство не в сети.");
                    if (status.TailscaleIPs == null || !status.TailscaleIPs.Any(value => {
                        IPAddress ip;
                        return IPAddress.TryParse(value, out ip) && (TailRdp.IsNode(ip) || TailRdp.IsNode6(ip)) && local.Contains(ip);
                    })) return LinkStatus.Unknown("Адрес клиента не совпадает с адресом адаптера Tailscale.");
                    return LinkStatus.Connected("Служба Tailscale сообщает Running. Адрес проверен на этом адаптере.");
                case "NoState":
                case "Stopped":
                    return LinkStatus.Off("Нет активного сеанса Tailscale (" + status.BackendState + ").");
                case "NeedsLogin":
                    return new LinkStatus(LinkKind.Disconnected, "Нужен вход", "Войдите в Tailscale.");
                case "NeedsMachineAuth":
                    return new LinkStatus(LinkKind.Pending, "Ждёт одобрения", "Устройство ожидает подтверждения в Tailscale.");
                case "Starting":
                    return new LinkStatus(LinkKind.Pending, "Подключение…", "Tailscale запускает подключение.");
                default: return LinkStatus.Unknown("Tailscale не сообщил знакомое состояние.");
            }
        }

        // Run the installed CLI by its absolute path, without shell, peer list or elevation.
        static LinkStatus Tailscale(IPAddress[] local)
        {
            var exe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "Tailscale", "tailscale.exe");
            if (!File.Exists(exe)) return LinkStatus.Unknown("Не найден клиент Tailscale в Program Files.");
            var info = new ProcessStartInfo(exe, "status --json --peers=false") {
                WorkingDirectory = Path.GetDirectoryName(exe),
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8
            };
            using (var process = Process.Start(info))
            {
                var read = process.StandardOutput.ReadToEndAsync();
                process.BeginErrorReadLine();
                if (!process.WaitForExit(3000))
                {
                    try { if (!process.HasExited) process.Kill(); } catch (InvalidOperationException) { }
                    return LinkStatus.Unknown("Клиент Tailscale не ответил за три секунды.");
                }
                if (process.ExitCode != 0 || !read.Wait(500))
                    return LinkStatus.Unknown("Не удалось запросить состояние службы Tailscale.");
                return TailStatus(read.Result, local);
            }
        }

        internal static LinkStatus ZyxelStatus(bool hasIP, bool hasRoute, bool established)
        {
            if (!established) return LinkStatus.Off("У SecuExtender нет установленного TCP-соединения с сервером.");
            if (!hasIP || !hasRoute) return new LinkStatus(LinkKind.Unconfirmed, "Нет маршрута",
                "Есть соединение SecuExtender, но для туннеля пока нет IPv4-адреса или маршрута.");
            return LinkStatus.Connected("Есть TCP-соединение SecuExtender, адрес и маршрут через TAP.");
        }

        static bool SecuExtenderConnected()
        {
            var clients = Process.GetProcessesByName("SecuExtender");
            try
            {
                if (clients.Length == 0) return false;
                if (clients.Length != 1) throw new InvalidOperationException("Несколько экземпляров SecuExtender.");
                string query = "SELECT RemoteAddress FROM MSFT_NetTCPConnection WHERE State=5 AND OwningProcess=" + clients[0].Id;
                using (var lookup = new ManagementObjectSearcher(@"root\StandardCimv2", query))
                {
                    lookup.Options.Timeout = TimeSpan.FromSeconds(3);
                    using (var rows = lookup.Get())
                        return rows.Cast<ManagementBaseObject>().Any(r => !IPAddress.IsLoopback(IPAddress.Parse((string)r["RemoteAddress"])));
                }
            }
            finally { foreach (var client in clients) client.Dispose(); }
        }

        // With AmneziaWG a running service alone cannot prove a live peer.
        // Observe receive counters passively; idle time does not imply a disconnect.
        string lastId;
        long lastRx;
        readonly Stopwatch received = new Stopwatch();
        readonly Stopwatch sampleAge = new Stopwatch();

        internal LinkStatus AmneziaStatus(string id, bool running, bool configured, long rx)
        {
            if (!running || !configured || lastId != id || rx < lastRx || sampleAge.Elapsed >= TimeSpan.FromSeconds(60))
            {
                received.Reset();
                lastId = null;
            }
            if (!running) return LinkStatus.Off("Служба туннеля AmneziaWG остановлена.");
            if (!configured) return new LinkStatus(LinkKind.Pending, "Подключение…",
                "Служба AmneziaWG запущена, ожидается адрес или маршрут туннеля.");
            if (lastId == id && rx > lastRx) received.Restart();
            lastId = id;
            lastRx = rx;
            sampleAge.Restart();
            if (received.IsRunning && received.Elapsed < TimeSpan.FromSeconds(60))
                return LinkStatus.Connected("Служба AmneziaWG работает. За последнюю минуту туннель принимал данные.");
            return new LinkStatus(LinkKind.Unconfirmed, "Туннель активен",
                "Служба AmneziaWG, адрес и маршрут активны. Недавний приём данных пока не подтверждён.");
        }

        static bool IPv4(IPAddress ip)
        {
            if (ip.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any)) return false;
            var b = ip.GetAddressBytes();
            return b[0] != 169 || b[1] != 254;
        }

        LinkStatus Inspect(Tunnel device, NetworkInterface[] list)
        {
            if (!device.Up || !Recognized(device)) return LinkStatus.Basic(device);
            var nic = list.Single(n => String.Equals(n.Id.Trim('{', '}'), device.Id, StringComparison.OrdinalIgnoreCase));
            var ips = nic.GetIPProperties().UnicastAddresses.Select(a => a.Address).ToArray();
            if (device.IsTail) return Tailscale(ips);
            var routes = Routes.Read().Where(r => r.Luid == device.Luid).ToArray();
            if (device.IsZyxel)
                return ZyxelStatus(ips.Any(IPv4), routes.Any(r => r.Managed), SecuExtenderConnected());
            using (var service = new ServiceController("AmneziaWGTunnel$" + device.Name))
            {
                var status = service.Status;
                if (status != ServiceControllerStatus.Running && status != ServiceControllerStatus.Stopped)
                {
                    lastId = null;
                    return new LinkStatus(LinkKind.Pending, "Переход…", "Состояние службы AmneziaWG меняется.");
                }
                return AmneziaStatus(device.Id, status == ServiceControllerStatus.Running,
                    ips.Any(IPv4) && routes.Any(r => r.Family == 2 && r.Protocol != 2),
                    nic.GetIPStatistics().BytesReceived);
            }
        }

        internal Dictionary<string,LinkStatus> Read(Tunnel[] devices)
        {
            var result = new Dictionary<string,LinkStatus>();
            var list = NetworkInterface.GetAllNetworkInterfaces();
            if (!devices.Any(d => d.Id == lastId && d.Up)) lastId = null;
            bool multipleZyxel = devices.Count(d => d.Up && d.IsZyxel) > 1;
            foreach (var t in devices)
            {
                try
                {
                    result[t.Id] = multipleZyxel && t.Up && t.IsZyxel
                        ? LinkStatus.Unknown("Несколько активных адаптеров Zyxel. Не удалось определить, какой используется.")
                        : Inspect(t, list);
                }
                catch (Exception)
                {
                    if (t.Id == lastId) lastId = null;
                    result[t.Id] = LinkStatus.Unknown("Не удалось подтвердить состояние клиента. Вспомогательные данные недоступны.");
                }
            }
            return result;
        }
    }
}
