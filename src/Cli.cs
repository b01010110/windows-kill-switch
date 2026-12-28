using System;
using System.IO;
using System.Linq;
using System.Text;

namespace KillSwitch
{
    internal static class Cli
    {
        const string Usage = @"Windows Kill Switch  •  x64
  wks status
  wks adapters
  wks preview  [параметры]
  wks verify   [параметры]          Проверить в WFP и отменить транзакцию
  wks enable   [параметры] --yes    Заменить весь набор правил
  wks disable                        Удалить постоянную блокировку
  wks export   profile.json

Параметры
  --allow ""203.0.113.10 udp 51820""    IP или CIDR, дополнительно tcp/udp и порт
  --allow 2001:db8::1                 Можно повторять
  --vpn AmneziaVPN                    Выбрать один основной туннель (совместимость)
  --trust ""VPN 1""                     Весь IPv4 и IPv6 через адаптер, можно повторять
  --on ""VPN 2"" ""10.0.0.0/8 tcp 443""   Ограниченное разрешение, можно повторять
  --on ""VPN 2"" ""local tcp 3389""       Пример локального порта
  --zyxel                             Загрузить частные сети подключённого Zyxel
  --independent                       Загрузить сети и прямое подключение Zyxel
  --tailscale-rdp                     RDP на этот ПК со всех устройств Tailscale
  --tailscale-direct Ethernet         Прямой IPv4 службы, нужен --tailscale-rdp
  --tailscale-vpn                     Отменить прямой выход службы в профиле
  --dhcp                              Разрешить DHCPv4 и DHCPv6
  --ndp                               Разрешить ICMPv6 типов 133–136
  --containers                        Docker Desktop и пересылка WSL 2 через один VPN
  --file profile.json                 Использовать профиль как основу

Без параметров enable --yes блокирует IP-трафик компьютера, кроме loopback.
Для работы с WFP запустите терминал от имени администратора.";

        internal static Profile Parse(string[] args)
        {
            var profile = new Profile();
            if (args.Length > 1 && args[0] == "--file")
            {
                profile = Profile.Load(args[1]);
                args = args.Skip(2).ToArray();
            }
            for (int i = 0; i < args.Length; i++)
            {
                string key = args[i];
                if (key == "--dhcp") profile.Dhcp = true;
                else if (key == "--containers") profile.Containers = true;
                else if (key == "--tailscale-direct" && i + 1 < args.Length) profile.TailUplink = TailDirect.Select(args[++i]).Id;
                else if (key == "--tailscale-vpn") profile.TailUplink = null;
                else if (key == "--tailscale-rdp")
                {
                    // Accept explicit legacy peers without widening their scope.
                    string peer = i + 1 < args.Length && !args[i+1].StartsWith("--") ? args[++i] : null;
                    profile.Rdp = TailRdp.Capture(peer);
                }
                else if (key == "--zyxel" || key == "--independent")
                {
                    profile.Zyxel = CorporateNetwork.Capture(key == "--independent");
                }
                else if (key == "--ndp") profile.NeighborDiscovery = true;
                else if (key == "--allow" && i + 1 < args.Length)
                    profile.Allow = profile.Allow.Concat(new[] { args[++i] }).ToArray();
                else if ((key == "--trust" && i + 1 < args.Length) || (key == "--on" && i + 2 < args.Length))
                {
                    var device = AdapterGrant.Select(args[++i]);
                    bool full = key == "--trust";
                    var entries = profile.Grants ?? new AdapterGrant[0];
                    var g = entries.SingleOrDefault(v => v.Id == device.Id);
                    if (g == null)
                    {
                        g = new AdapterGrant { Id = device.Id, Name = device.Name, Full = full };
                        profile.Grants = entries.Concat(new[] { g }).ToArray();
                    }
                    else if (g.Full != full) throw new ArgumentException("Нельзя совмещать --trust и --on для одного адаптера.");
                    if (!full) g.Limits = g.Limits.Concat(new[] { args[++i] }).ToArray();
                    if (full && device.DirectRisk)
                        Console.Error.WriteLine("Внимание! Полный доступ через " + device.Name + " может разрешить интернет в обход VPN.");
                }
                else if (key == "--vpn" && i + 1 < args.Length)
                {
                    string name = args[++i];
                    var adapter = Tunnel.List().SingleOrDefault(a => name.Equals(a.Name, StringComparison.OrdinalIgnoreCase));
                    if (adapter == null) throw new ArgumentException("Не найден VPN-адаптер «" + name + "».");
                    profile.TunnelId = adapter.Id;
                    profile.TunnelName = adapter.Name;
                }
                else throw new ArgumentException("Проверьте параметр «" + key + "». См. wks help.");
            }
            profile.Validate();
            return profile;
        }

        public static int Main(string[] args)
        {
            Console.OutputEncoding = new UTF8Encoding(false);
            try
            {
                string cmd = args.Length == 0 ? "help" : args[0];
                if (cmd == "help" || cmd == "--help") { Console.WriteLine(Usage); return 0; }
                if (cmd == "adapters" && args.Length == 1)
                {
                    var devices = Tunnel.All().ToArray();
                    var status = new ConnectionMonitor().Read(devices);
                    foreach (var t in devices)
                    {
                        var subtitle = ConnectionMonitor.Subtitle(t);
                        Console.WriteLine("{0}  {1}  {2}  [{3}{4}]", t.Name, t.Id, t.Description, status[t.Id].Label,
                            subtitle.Length == 0 ? "" : " · " + subtitle);
                    }
                    return 0;
                }
                if (cmd == "preview" || cmd == "enable" || cmd == "verify")
                {
                    if (cmd == "enable" && args.Last() != "--yes")
                        throw new ArgumentException("Для постоянной блокировки добавьте --yes в конце команды.");
                    var p = Parse(args.Skip(1).Take(args.Length - (cmd == "enable" ? 2 : 1)).ToArray());
                    if (cmd == "preview")
                    {
                        foreach (var r in Rule.Build(p, p.Resolve(), false))
                            Console.WriteLine("{0,-8} {1}{2}", r.Block ? "BLOCK" : "ALLOW", r.Name,
                                r.Luid == 0 || r.Scoped || r.Priority != 0 || r.Layer.IsAle || r.Layer.IsForward ? "" : r.Tailscale ? " Tailscale" : " " + (r.Corporate ? (r.RemotePort > 0 ?
                                    p.Zyxel.Direct.NetworkName : p.Zyxel.Adapter().Name) : p.TunnelName));
                        return 0;
                    }
                    using (var e = new Engine()) e.Apply(p, cmd == "verify");
                    if (cmd == "verify") { Console.WriteLine("WFP приняла фильтры. Транзакция отменена."); return 0; }
                }
                else if (cmd == "disable" && args.Length == 1)
                {
                    using (var e = new Engine()) e.Remove();
                }
                else if (!(cmd == "status" && args.Length == 1 || cmd == "export" && args.Length == 2))
                    throw new ArgumentException(Usage);

                using (var e = new Engine())
                {
                    var state = e.Read();
                    Console.WriteLine(state.Caption + " • " + state.Count + " фильтров");
                    if (state.Warning != "") Console.Error.WriteLine(state.Warning);
                    if (state.Profile != null && state.Profile.TailUplink != null) Console.WriteLine(TailDirect.TcpPath());
                    if (cmd == "export")
                    {
                        if (state.Profile == null) throw new InvalidOperationException("Нет активного профиля.");
                        using (var file = new FileStream(args[1], FileMode.CreateNew))
                        {
                            var data = state.Profile.Encode();
                            file.Write(data, 0, data.Length);
                        }
                    }
                    else if (state.Profile != null) Console.WriteLine(Encoding.UTF8.GetString(state.Profile.Encode()));
                    return state.Warning != "" || (cmd == "enable" && !state.Installed) || (cmd == "disable" && state.Installed) ? 2 : 0;
                }
            }
            catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 1; }
        }
    }
}
