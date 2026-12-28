using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;

namespace KillSwitch
{
    // The service carries encrypted packets. The inner RDP policy is independent.
    internal static class TailDirect
    {
        internal static readonly string Service = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Tailscale\tailscaled.exe");

        internal static void Validate(Profile p)
        {
            if (p.TailUplink == null) return;
            var id = Guid.Parse(p.TailUplink);
            p.TailUplink = id.ToString("D");
            if (p.Rdp == null) throw new FormatException("Для прямой связи выберите Tailscale в режиме «Только RDP».");
            if (id == Guid.Empty || p.TailUplink == p.Rdp.AdapterId || p.TailUplink == p.TunnelId ||
                (p.Zyxel != null && p.TailUplink == p.Zyxel.AdapterId) ||
                (p.Grants ?? new AdapterGrant[0]).Any(g => g.Id == p.TailUplink))
                throw new FormatException("Оставьте физический адаптер Tailscale без галочки в общем списке адаптеров.");
        }

        internal static Tunnel Select(string value = null)
        {
            var hardware = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var query = new ManagementObjectSearcher(@"root\StandardCimv2",
                "SELECT InterfaceGuid FROM MSFT_NetAdapter WHERE HardwareInterface=TRUE AND Virtual=FALSE"))
            using (var rows = query.Get())
                foreach (ManagementBaseObject row in rows)
                    hardware.Add(Guid.Parse((string)row["InterfaceGuid"]).ToString("D"));
            var available = Tunnel.List(false, true).Where(t => hardware.Contains(t.Id) && t.Up && t.Luid != 0 &&
                (value == null || t.Id == value || t.Name.Equals(value, StringComparison.OrdinalIgnoreCase))).ToArray();
            if (available.Length != 1)
                throw new InvalidOperationException(value == null ?
                    "Нужен один активный Ethernet или Wi-Fi со шлюзом IPv4. Для выбора укажите --tailscale-direct и имя адаптера в wks." :
                    "Не найден выбранный физический адаптер Tailscale со шлюзом IPv4. Проверьте подключение и выберите его заново.");
            return available[0];
        }

        internal static void Append(List<Rule> rules, Profile profile)
        {
            if (!File.Exists(Service))
                throw new InvalidOperationException("Не найдена служба Tailscale по пути " + Service);
            BuildFilters(rules, profile, Select(profile.TailUplink));
        }

        static void AddServicePort(List<Rule> rules, Layer layer, Tunnel nic, int protocol,
            int local, int remote, Endpoint address, string label)
        {
            string name = "tailscaled.exe / " + nic.Name + " " + label;
            if (layer.IsAle)
                rules.Add(new Rule(layer, "Deny other apps / " + name) { Block = true, Priority = 4,
                    Luid = nic.Luid, Protocol = protocol, LocalPort = local, RemotePort = remote, Remote = address });
            rules.Add(new Rule(layer, name) { App = layer.IsAle ? Service : null, Priority = 5,
                Luid = nic.Luid, Protocol = protocol, LocalPort = local, RemotePort = remote, Remote = address });
        }

        // TRANSPORT has no AppId. Every transport permit is paired with a default
        // deny and a more specific AppId permit at BOTH ALE authorization layers.
        // Lower weights than Docker's process guard and Zyxel's destination guard.
        internal static void BuildFilters(List<Rule> rules, Profile p, Tunnel nic)
        {
            if (nic.Id != p.TailUplink || nic.Luid == 0 || p.Rdp == null)
                throw new ArgumentException("Проверьте физический адаптер для Tailscale.");
            foreach (var layer in new[] { Layer.Connect[0], Layer.Accept4, Layer.All[0], Layer.All[1] })
            {
                AddServicePort(rules, layer, nic, 6, 0, 443, null, "TCP remote 443");
                AddServicePort(rules, layer, nic, 17, 41641, 0, null, "UDP local 41641");
                if (!layer.IsAle) continue;
                // Preserve only explicit exceptions that intersect the two guards.
                var exceptions = p.Allow.Select(Endpoint.Parse).Where(x => !x.V6).ToList();
                var gateway = p.Zyxel == null ? null : p.Zyxel.Direct;
                if (gateway != null && gateway.NetworkId == nic.Id) exceptions.Add(Endpoint.Parse(gateway.Server));
                foreach (var e in exceptions)
                {
                    if (e.Protocol == 0 || (e.Protocol == 6 && e.Port == 443))
                        rules.Add(new Rule(layer, "Explicit TCP 443 / " + e) { Priority = 6, Luid = nic.Luid,
                            Remote = e, Protocol = 6, RemotePort = 443 });
                    if (e.Protocol == 0 || e.Protocol == 17)
                        rules.Add(new Rule(layer, "Explicit UDP 41641 / " + e) { Priority = 6, Luid = nic.Luid,
                            Remote = e, Protocol = 17, LocalPort = 41641, RemotePort = e.Port });
                }
            }
        }

        // Report the addresses of actual established TCP sockets, never infer UDP
        // routing from them. No network traffic is generated by this observation.
        internal static string RoutingStatus()
        {
            try
            {
                const string path = @"SYSTEM\CurrentControlSet\Services\WksTailRoute";
                using (var service = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(path))
                {
                    if (service == null) return "Маршрут выбирает Windows. Отдельная служба WksTailRoute не установлена.";
                    using (var controller = new System.ServiceProcess.ServiceController("WksTailRoute"))
                        if (controller.Status != System.ServiceProcess.ServiceControllerStatus.Running)
                            return "Служба маршрутизации WksTailRoute остановлена.";
                    using (var runtime = service.OpenSubKey("Runtime"))
                    {
                        string status = runtime == null ? "" : runtime.GetValue("Status") as string ?? "";
                        if (status == "Active") return "Маршрутизация активна. Обычный IPv4-трафик идёт через AmneziaVPN с учётом исключений.";
                        if (status.StartsWith("Waiting") || status == "" || status == "Restored" || status == "Stopped")
                            return "Служба ждёт подключения AmneziaVPN, Tailscale и действующего профиля Kill Switch.";
                        return "Проверьте WksTailRoute. " + status;
                    }
                }
            }
            catch (Exception) { return "Не удалось проверить службу маршрутизации WksTailRoute."; }
        }

        internal static string TcpPath()
        {
            try
            {
                var pids = new List<int>();
                foreach (var process in Process.GetProcessesByName("tailscaled"))
                    using (process) pids.Add(process.Id);
                var sources = new HashSet<string>();
                if (pids.Count != 0)
                using (var query = new ManagementObjectSearcher(@"root\StandardCimv2",
                    "SELECT LocalAddress FROM MSFT_NetTCPConnection WHERE State=5 AND RemotePort=443 AND (" +
                    String.Join(" OR ", pids.Select(id => "OwningProcess=" + id)) + ")"))
                using (var rows = query.Get())
                    foreach (ManagementBaseObject row in rows) sources.Add((string)row["LocalAddress"]);
                var names = NetworkInterface.GetAllNetworkInterfaces().Where(n =>
                    n.GetIPProperties().UnicastAddresses.Any(a => !IPAddress.IsLoopback(a.Address) &&
                    sources.Contains(a.Address.ToString()))).Select(n => n.Name).ToArray();
                return names.Length == 0 ? "Нет активных TCP-соединений службы на порту 443." :
                    "Соединения службы по TCP 443 сейчас через " + String.Join(", ", names) + ".";
            }
            catch (Exception) { return "Не удалось определить путь TCP-соединений Tailscale."; }
        }
    }
}
