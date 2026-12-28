using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Text.RegularExpressions;

namespace KillSwitch
{
    [DataContract]
    internal sealed class Profile
    {
        [DataMember(IsRequired=true)] public string[] Allow = new string[0];
        [DataMember(IsRequired=true)] public bool Dhcp = false;
        [DataMember(IsRequired=true)] public bool NeighborDiscovery = false;
        [DataMember(EmitDefaultValue=false)] public bool Containers = false;
        [DataMember(EmitDefaultValue=false)] public string TailUplink;
        [DataMember(IsRequired=true)] public string TunnelId = "";
        [DataMember] public string TunnelName = "";
        [DataMember(EmitDefaultValue=false)] public CorporateNetwork Zyxel = null;
        [DataMember(EmitDefaultValue=false)] public TailRdp Rdp = null;
        [DataMember(EmitDefaultValue=false)] public AdapterGrant[] Grants = null;

        public byte[] Encode()
        {
            using (var s = new MemoryStream())
            {
                new DataContractJsonSerializer(typeof(Profile)).WriteObject(s, this);
                return s.ToArray();
            }
        }

        public static Profile Decode(byte[] bytes)
        {
            if (bytes.Length > 65536) throw new FormatException("Профиль больше 64 КБ.");
            using (var s = new MemoryStream(bytes))
            {
                var result = (Profile)new DataContractJsonSerializer(typeof(Profile)).ReadObject(s);
                if (result == null) throw new FormatException("Пустой профиль.");
                result.Validate();
                return result;
            }
        }

        public static Profile Load(string path)
        {
            if (new FileInfo(path).Length > 65536) throw new FormatException("Профиль больше 64 КБ.");
            return Decode(Encoding.UTF8.GetBytes(File.ReadAllText(path)));
        }

        public void Validate()
        {
            if (Allow == null || Allow.Length > 256 || TunnelId == null)
                throw new FormatException("Проверьте профиль. Допустимо до 256 исключений.");
            Allow = Allow.Select(x => Endpoint.Parse(x).ToString()).Distinct().ToArray();
            if (TunnelId != "") TunnelId = Guid.Parse(TunnelId).ToString("D");
            if (TunnelId == "") TunnelName = "";
            if (Zyxel != null) Zyxel.Validate(this);
            if (Rdp != null) Rdp.Validate(this);
            AdapterGrant.Validate(this);
            TailDirect.Validate(this);
        }

        public ulong Resolve(bool offlineAllowed = false)
        {
            Validate();
            if (TunnelId == "") return 0;
            var tunnel = Tunnel.List().SingleOrDefault(x => x.Id == TunnelId);
            if (tunnel == null && offlineAllowed && Zyxel != null && Zyxel.Direct != null) return 0;
            if (tunnel == null)
                throw new InvalidOperationException("VPN-адаптер не найден. Подключите VPN и заново выберите адаптер.");
            TunnelName = tunnel.Name;
            return tunnel.Luid;
        }
    }

    internal sealed class Tunnel
    {
        public string Id, Name, TailIP, TailIP6;
        public string Description;
        public string GuestSubnet;
        public bool Up, IsZyxel, IsTail, DirectRisk;
        public ulong Luid;
        public override string ToString() { return Name; }

        [DllImport("iphlpapi.dll")]
        static extern uint ConvertInterfaceGuidToLuid(ref Guid guid, out ulong luid);

        public static IEnumerable<Tunnel> All()
        {
            return List(false, false, false, true);
        }

        public static IEnumerable<Tunnel> List(bool zyxel = false, bool uplink = false, bool tailscale = false, bool all = false)
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                // IANA propVirtual (WireGuard), tunnel and point-to-point only.
                int type = (int)nic.NetworkInterfaceType;
                if (type == (int)NetworkInterfaceType.Loopback) continue;
                if (tailscale && !TailRdp.IsAdapter(nic)) continue;
                if (!all && (uplink ? ((type != 6 && type != 71) || CorporateNetwork.IsAdapter(type, nic.Description) ||
                    !nic.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily ==
                        System.Net.Sockets.AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any))) :
                    zyxel ? !CorporateNetwork.IsAdapter(type, nic.Description) :
                    (type != 53 && type != 131 && type != 23))) continue;
                Guid id;
                ulong luid;
                if (Guid.TryParse(nic.Id, out id) && ConvertInterfaceGuidToLuid(ref id, out luid) == 0 && luid != 0)
                {
                    string ip = null, ip6 = null;
                    if (tailscale && nic.OperationalStatus == OperationalStatus.Up)
                    {
                        var ips = nic.GetIPProperties().UnicastAddresses.Select(a => a.Address)
                            .Where(TailRdp.IsNode).ToArray();
                        if (ips.Length == 1) ip = ips[0].ToString();
                        var ipv6 = nic.GetIPProperties().UnicastAddresses.Select(a => a.Address)
                            .Where(TailRdp.IsNode6).ToArray();
                        if (ipv6.Length == 1) ip6 = ipv6[0].ToString();
                    }
                    var device = new Tunnel { Name = nic.Name, Id = id.ToString("D"), Luid = luid, TailIP = ip, TailIP6 = ip6,
                        Description = nic.Description, Up = nic.OperationalStatus == OperationalStatus.Up,
                        IsTail = TailRdp.IsAdapter(nic), IsZyxel = CorporateNetwork.IsAdapter(type, nic.Description),
                        DirectRisk = type != 53 && type != 131 && type != 23 };
                    if (all && ContainerPolicy.Guest(device))
                    {
                        try
                        {
                            device.GuestSubnet = nic.GetIPProperties().UnicastAddresses.Select(ContainerPolicy.Subnet)
                                .FirstOrDefault(s => s != null && !s.StartsWith("169.254.", StringComparison.Ordinal));
                        }
                        catch (NetworkInformationException) { /* Detection is informational. */ }
                    }
                    yield return device;
                }
            }
        }
    }

    internal sealed class Endpoint
    {
        public byte[] Address;
        public int Prefix, Protocol, Port;
        public bool V6 { get { return Address.Length == 16; } }

        internal static bool ReadPort(string protocol, string port, out int proto, out int number)
        {
            string name = protocol.ToLowerInvariant();
            proto = name == "udp" ? 17 : name == "tcp" ? 6 : 0;
            number = 0;
            return proto != 0 && Regex.IsMatch(port, "^[1-9][0-9]{0,4}$") &&
                Int32.TryParse(port, out number) && number <= 65535;
        }

        public static Endpoint Parse(string line)
        {
            var bad = new FormatException("Неверное исключение «" + line + "». Пример — 203.0.113.10 udp 51820");
            if (String.IsNullOrWhiteSpace(line) || line.Length > 100) throw bad;
            var parts = Regex.Split(line.Trim(), @"\s+");
            if (parts.Length != 1 && parts.Length != 3) throw bad;
            var ip = parts[0].Split('/');
            if (ip.Length > 2 || !Regex.IsMatch(ip[0], @"^[0-9A-Fa-f:.]+$")) throw bad;
            if (!ip[0].Contains(":") && !Regex.IsMatch(ip[0], @"^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$"))
                throw bad;
            IPAddress parsed;
            if (!IPAddress.TryParse(ip[0], out parsed) || parsed.IsIPv4MappedToIPv6) throw bad;
            var e = new Endpoint { Address = parsed.GetAddressBytes() };
            int max = e.Address.Length * 8;
            e.Prefix = max;
            if (ip.Length == 2 && (!Regex.IsMatch(ip[1], "^[1-9][0-9]{0,2}$") ||
                !Int32.TryParse(ip[1], out e.Prefix) || e.Prefix > max)) throw bad;
            for (int i = e.Prefix; i < max; i++)
                if ((e.Address[i/8] & (128 >> (i%8))) != 0)
                    throw new FormatException("Укажите адрес начала подсети для «" + line + "».");
            if (parts.Length == 3 && !ReadPort(parts[1], parts[2], out e.Protocol, out e.Port)) throw bad;
            return e;
        }

        public override string ToString()
        {
            return new IPAddress(Address).ToString() + (Prefix < Address.Length * 8 ? "/" + Prefix : "") +
                (Protocol == 0 ? "" : (Protocol == 17 ? " udp " : " tcp ") + Port);
        }
    }

    internal sealed class Layer
    {
        public readonly Guid Key;
        public readonly bool V6;
        public readonly string Label;
        Layer(string key, bool v6, string direction)
        {
            Key = new Guid(key);
            V6 = v6;
            Label = direction + (v6 ? " IPv6" : " IPv4");
        }
        public static readonly Layer[] All = {
            new Layer("09e61aea-d214-46e2-9b21-b26b0b2f28c8", false, "OUT"),
            new Layer("5926dfc8-e3cf-4426-a283-dc393f5d0f9d", false, "IN"),
            new Layer("e1735bde-013f-4655-b351-a49e15762df0", true, "OUT"),
            new Layer("634a869f-fc23-4b90-b0c1-bf620a36ae6f", true, "IN")
        };
        public static readonly Layer[] Forward = {
            new Layer("a82acc24-4ee1-4ee1-b465-fd1d25cb10a4", false, "FORWARD"),
            new Layer("7b964818-19c7-493a-b71f-832c3684d28c", true, "FORWARD")
        };
        public static readonly Layer[] Connect = {
            new Layer("c38d57d1-05a7-4c33-904f-7fbceee60e82", false, "CONNECT"),
            new Layer("4a72393b-319f-44bc-84c3-ba54dcb3b6b4", true, "CONNECT")
        };
        public static readonly Layer Accept4 = new Layer("e1cd9fe7-f4b5-4273-96c0-592e487b8650", false, "ACCEPT");
        public static readonly Layer[] Managed = All.Concat(Forward).Concat(Connect).Concat(new[] { Accept4 }).ToArray();
        public bool IsAle { get { return IsConnect || this == Accept4; } }
        public bool IsForward { get { return Forward.Contains(this); } }
        public bool IsConnect { get { return Connect.Contains(this); } }
    }

    internal sealed class Rule
    {
        public Layer Layer;
        public string Name;
        public bool Boot, Block;
        public bool Corporate, Tailscale, Scoped;
        public string App;
        public int Priority;
        // Corporate allow on TAP > corporate deny elsewhere > general VPN/direct.
        // DHCP must still renew leases on networks overlapping the corporate range.
        public int Weight { get { return Priority != 0 ? Priority : Corporate || Tailscale ? (Block ? 13 : 15) :
            Block ? 1 : (LocalPort != 0 && !Scoped ? 14 : 12); } }
        public Endpoint Remote, Local;
        public ulong Luid, Outgoing;
        public int Protocol, LocalPort, RemotePort;

        internal Rule(Layer layer, string label) { Layer = layer; Name = layer.Label + " / " + label; }

        public static List<Rule> Build(Profile profile, ulong luid, bool trial, ulong zyxel = 0, ulong uplink = 0, ulong tail = 0,
            IEnumerable<Tunnel> snapshot = null)
        {
            profile.Validate();
            if ((luid == 0) != (profile.TunnelId == ""))
                throw new ArgumentException("Не удалось определить VPN-интерфейс.");
            if (profile.Zyxel != null && zyxel == 0) zyxel = profile.Zyxel.Adapter().Luid;
            if (zyxel != 0 && (zyxel == luid || profile.Zyxel == null))
                throw new ArgumentException("Недопустимый адаптер Zyxel.");
            var direct = profile.Zyxel == null ? null : profile.Zyxel.Direct;
            if (direct != null && uplink == 0) uplink = direct.Uplink().Luid;
            if (direct != null && (uplink == 0 || uplink == zyxel || uplink == luid))
                throw new ArgumentException("Для сервера Zyxel требуется отдельный сетевой интерфейс.");
            var rdp = profile.Rdp;
            if (rdp != null && tail == 0) tail = rdp.Adapter().Luid;
            if (rdp != null && (tail == 0 || tail == zyxel || tail == uplink || tail == luid))
                throw new ArgumentException("Для RDP требуется отдельный адаптер Tailscale.");
            if (profile.Containers) snapshot = (snapshot ?? Tunnel.All()).ToArray();
            var devices = AdapterGrant.Resolve(profile, snapshot);
            var rules = new List<Rule>();
            foreach (var layer in Layer.All)
            {
                // Boot policy stays closed until BFE loads the runtime exceptions.
                if (!trial) rules.Add(new Rule(layer, "Boot") { Boot = true, Block = true });
                rules.Add(new Rule(layer, "Block") { Block = true });
                if (luid != 0) rules.Add(new Rule(layer, "VPN") { Luid = luid });
                if (profile.Grants != null)
                foreach (var grant in profile.Grants)
                {
                    ulong id = devices[grant.Id].Luid;
                    if (grant.Full)
                        rules.Add(new Rule(layer, "Adapter " + grant.Name + " / all") { Scoped = true, Luid = id });
                    foreach (var item in grant.Limits)
                    {
                        var limit = AdapterLimit.Parse(item);
                        if (limit.Address != null && limit.Address.V6 != layer.V6) continue;
                        rules.Add(new Rule(layer, "Adapter " + grant.Name + " / " + item) {
                            Scoped = true, Luid = id, Remote = limit.Address, Protocol = limit.Protocol,
                            LocalPort = limit.Local ? limit.Port : 0, RemotePort = limit.Local ? 0 : limit.Port
                        });
                    }
                }
                if (rdp != null && (!layer.V6 || rdp.Local6 != null))
                {
                    string range = layer.V6 ? TailRdp.Range6 : TailRdp.Range4;
                    string remote = rdp.AllClients ? range : rdp.Peer;
                    string local = layer.V6 ? rdp.Local6 : rdp.Local;
                    // RDP server on this PC. The local port stays 3389 on reply packets too.
                    foreach (int proto in new[] { 6, 17 })
                    {
                        string label = proto == 6 ? "TCP" : "UDP";
                        rules.Add(new Rule(layer, "Tailscale RDP " + remote + " to " + local + " port 3389 " + label)
                        {
                            Tailscale = true, Local = Endpoint.Parse(local), Remote = Endpoint.Parse(remote),
                            Luid = tail, Protocol = proto, LocalPort = 3389
                        });
                        rules.Add(new Rule(layer, "Other tailnet RDP to local 3389 " + label)
                        {
                            Tailscale = true, Block = true, Remote = Endpoint.Parse(range),
                            Protocol = proto, LocalPort = 3389
                        });
                    }
                }
                if (direct != null && !layer.V6)
                {
                    var e = Endpoint.Parse(direct.Server);
                    rules.Add(new Rule(layer, "Zyxel direct " + e) { Corporate = true, Remote = e, Luid = uplink,
                        Protocol = e.Protocol, RemotePort = e.Port });
                    rules.Add(new Rule(layer, "Zyxel wrong interface " + e) { Corporate = true, Remote = e, Block = true,
                        Protocol = e.Protocol, RemotePort = e.Port });
                }
                if (profile.Zyxel != null && !layer.V6)
                foreach (var subnet in profile.Zyxel.Networks)
                {
                    var remote = Endpoint.Parse(subnet);
                    rules.Add(new Rule(layer, "Zyxel " + subnet) { Corporate = true, Luid = zyxel, Remote = remote });
                    rules.Add(new Rule(layer, "Outside Zyxel " + subnet) { Corporate = true, Block = true, Remote = remote });
                }
                if (profile.Dhcp)
                    rules.Add(new Rule(layer, "DHCP") { Protocol = 17,
                        LocalPort = layer.V6 ? 546 : 68, RemotePort = layer.V6 ? 547 : 67 });
                // At TRANSPORT, ICMP type uses the local port field.
                if (profile.NeighborDiscovery && layer.V6)
                    for (int type = 133; type <= 136; type++)
                        rules.Add(new Rule(layer, "NDP " + type) { Protocol = 58, LocalPort = type });
                foreach (var e in profile.Allow.Select(Endpoint.Parse).Where(x => x.V6 == layer.V6))
                    rules.Add(new Rule(layer, e.ToString()) { Remote = e, Protocol = e.Protocol, RemotePort = e.Port });
            }
            if (profile.TailUplink != null) TailDirect.Append(rules, profile);
            if (profile.Containers) ContainerPolicy.Append(rules, profile, trial, snapshot);
            return rules;
        }
    }
}
