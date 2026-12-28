using System;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.Serialization;
using System.Text.RegularExpressions;

namespace KillSwitch
{
    // Profiles from 1.5 keep the original single peer until the user reselects RDP.
    [DataContract]
    internal sealed class TailRdp
    {
        [DataMember(IsRequired=true)] public string AdapterId;
        [DataMember(IsRequired=true)] public string Local;
        [DataMember(EmitDefaultValue=false)] public string Peer;
        [DataMember(EmitDefaultValue=false)] public string Local6;
        [DataMember(EmitDefaultValue=false)] public bool AllClients;
        public const string Range4 = "100.64.0.0/10", Range6 = "fd7a:115c:a1e0::/48";

        public static bool IsNode6(IPAddress ip)
        {
            var b = ip.GetAddressBytes();
            return b.Length == 16 && ip.ScopeId == 0 && b[0] == 0xfd && b[1] == 0x7a && b[2] == 0x11 &&
                b[3] == 0x5c && b[4] == 0xa1 && b[5] == 0xe0;
        }

        public static bool IsAdapter(NetworkInterface nic)
        {
            return (int)nic.NetworkInterfaceType == 53 &&
                Regex.IsMatch(nic.Description, @"^Tailscale Tunnel( #\d+)?$", RegexOptions.IgnoreCase);
        }

        internal static bool IsNode(IPAddress ip)
        {
            var b = ip.GetAddressBytes();
            return b.Length == 4 && b[0] == 100 && b[1] >= 64 && b[1] < 128 &&
                !ip.Equals(IPAddress.Parse("100.100.100.100"));
        }

        static string Node(string value)
        {
            Endpoint e = Endpoint.Parse(value);
            if (e.Prefix != 32 || e.Protocol != 0 || !IsNode(new IPAddress(e.Address)))
                throw new FormatException("Нужен один IPv4-адрес устройства Tailscale без порта и подсети.");
            return e.ToString();
        }

        public void Validate(Profile profile)
        {
            AdapterId = Guid.Parse(AdapterId).ToString("D");
            Local = Node(Local);
            if (!AllClients)
            {
                Peer = Node(Peer);
                if (Local6 != null) throw new FormatException("Профиль одного клиента поддерживает только IPv4.");
            }
            else
            {
                if (Peer != null) throw new FormatException("В режиме всех клиентов нельзя задавать отдельный адрес.");
                if (Local6 != null)
                {
                    IPAddress address;
                    if (!IPAddress.TryParse(Local6, out address) || !IsNode6(address))
                        throw new FormatException("Некорректный IPv6-адрес Tailscale.");
                    Local6 = address.ToString();
                }
            }
            if (Peer == Local || AdapterId == profile.TunnelId ||
                (profile.Zyxel != null && (AdapterId == profile.Zyxel.AdapterId ||
                (profile.Zyxel.Direct != null && AdapterId == profile.Zyxel.Direct.NetworkId))))
                throw new FormatException("Для RDP выберите Tailscale отдельно от основного VPN.");
        }

        public Tunnel Adapter()
        {
            var adapter = Tunnel.List(false, false, true).SingleOrDefault(t => t.Id == AdapterId);
            if (adapter == null || adapter.TailIP != Local || (Local6 != null && adapter.TailIP6 != Local6))
                throw new InvalidOperationException("Проверьте подключение и адрес Tailscale. Обновите параметры RDP.");
            return adapter;
        }

        public static TailRdp Capture(string peer)
        {
            var active = Tunnel.List(false, false, true).Where(item => item.TailIP != null).ToArray();
            if (active.Length != 1) throw new InvalidOperationException("Подключите Tailscale с одним IPv4-адресом.");
            var t = active[0];
            return new TailRdp { AdapterId = t.Id, Local = t.TailIP, Peer = peer,
                AllClients = peer == null, Local6 = peer == null ? t.TailIP6 : null };
        }
    }
}
