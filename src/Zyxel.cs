using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Text.RegularExpressions;

namespace KillSwitch
{
    [DataContract]
    internal sealed class CorporateNetwork
    {
        [DataMember(IsRequired=true)] public string AdapterId;
        [DataMember(IsRequired=true)] public string[] Networks;
        [DataMember(EmitDefaultValue=false)] public DirectLink Direct = null;
        [DataMember(EmitDefaultValue=false)] public string ViaId;
        [DataMember(EmitDefaultValue=false)] public string ViaName;

        public static bool IsAdapter(int type, string description)
        {
            return type == 6 && Regex.IsMatch(description,
                @"^TAP-Windows Adapter V9 for Zyxel SecuExtender( #\d+)?$", RegexOptions.IgnoreCase);
        }

        public Tunnel Adapter()
        {
            var tap = Tunnel.List(true).SingleOrDefault(t => t.Id == AdapterId);
            if (tap == null) throw new InvalidOperationException("Не найден сохранённый TAP-адаптер Zyxel. Загрузите сети заново.");
            return tap;
        }

        static bool Private(Endpoint e)
        {
            var b = e.Address;
            return !e.V6 && e.Protocol == 0 &&
                ((b[0] == 10 && e.Prefix >= 8) ||
                 (b[0] == 172 && b[1] >= 16 && b[1] <= 31 && e.Prefix >= 12) ||
                 (b[0] == 192 && b[1] == 168 && e.Prefix >= 16));
        }

        public bool Contains(IPAddress address)
        {
            var bytes = address.GetAddressBytes();
            if (bytes.Length != 4) return false;
            uint ip = Routes.Number(bytes);
            return Networks.Select(Endpoint.Parse).Any(e => !e.V6 &&
                (Routes.Number(e.Address) >> (32 - e.Prefix)) == (ip >> (32 - e.Prefix)));
        }

        public void Validate(Profile p)
        {
            AdapterId = Guid.Parse(AdapterId).ToString("D");
            if (ViaId != null || ViaName != null)
            {
                Guid via;
                if (Direct != null || !Guid.TryParse(ViaId, out via) || via == Guid.Empty ||
                    String.IsNullOrWhiteSpace(ViaName) || ViaName.Length > 256 || ViaName.Any(Char.IsControl))
                    throw new FormatException("Проверьте параметры подключения Zyxel через VPN.");
                ViaId = via.ToString("D");
                if (ViaId == AdapterId || (p.TunnelId != ViaId && !(p.Grants ?? new AdapterGrant[0])
                    .Any(g => g != null && g.Id == ViaId && g.Full)))
                    throw new FormatException("Zyxel подключён через " + ViaName +
                        ". Отметьте этот адаптер в режиме «Весь трафик» или обновите подключение в строке Zyxel.");
            }
            if ((p.TunnelId == "" && Direct == null && (p.Grants == null || !p.Grants.Any(g => g != null && g.Full))) || p.TunnelId == AdapterId)
                throw new FormatException("Выберите основной VPN отдельно от Zyxel.");
            if (Networks == null || Networks.Length == 0 || Networks.Length > 128)
                throw new FormatException("Требуется от 1 до 128 корпоративных сетей.");
            var entries = Networks.Select(Endpoint.Parse).ToArray();
            if (!entries.All(Private)) throw new FormatException("Для Zyxel допустимы только частные сети IPv4.");
            Networks = entries.Select(e => e.ToString()).Distinct().ToArray();
            if (Direct != null) Direct.Validate(p);
        }

        internal static CorporateNetwork CaptureCurrent()
        {
            var profile = Capture(false);
            Tunnel via;
            profile.Direct = DirectLink.Detect(out via);
            if (via != null)
            {
                profile.ViaId = via.Id;
                profile.ViaName = via.Name;
            }
            return profile;
        }

        public static CorporateNetwork Capture(bool independent)
        {
            var routes = Routes.Read();
            var active = new HashSet<Guid>(NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && IsAdapter((int)n.NetworkInterfaceType, n.Description))
                .Select(n => Guid.Parse(n.Id)));
            var profiles = new List<CorporateNetwork>();
            foreach (var t in Tunnel.List(true))
            {
                if (!active.Contains(Guid.Parse(t.Id))) continue;
                var networks = SelectNetworks(routes, t.Luid);
                if (networks.Length != 0)
                    profiles.Add(new CorporateNetwork { AdapterId = t.Id, Networks = networks });
            }
            if (profiles.Count != 1) throw new InvalidOperationException(
                "Подключите один Zyxel SecuExtender с маршрутами к частным сетям IPv4 и повторите загрузку.");
            if (independent) profiles[0].Direct = DirectLink.Detect();
            return profiles[0];
        }

        public static string[] SelectNetworks(IEnumerable<Routes.Row> rows, ulong id)
        {
            var list = new List<Endpoint>();
            foreach (var r in rows.Where(r => r.Luid == id && r.Managed))
            {
                if (r.Bits <= 1)
                    throw new InvalidOperationException("Zyxel использует полный туннель. Требуется раздельная маршрутизация.");
                var e = Endpoint.Parse(r.Cidr);
                if (Private(e)) list.Add(e);
            }
            var kept = new List<Endpoint>();
            foreach (var e in list.OrderBy(x => x.Prefix).ThenBy(x => x.ToString()))
            {
                uint ip = Routes.Number(e.Address);
                if (!kept.Any(x => (ip >> (32-x.Prefix)) == (Routes.Number(x.Address) >> (32-x.Prefix))))
                    kept.Add(e);
            }
            return kept.Select(e => e.ToString()).ToArray();
        }
    }

    // IPv4 snapshots use Windows IP Helper. No changes to either VPN client's own rows.
    internal static class Routes
    {
        // MIB_IPFORWARD_ROW2, x64. The two SOCKADDR_INET unions are IPv4 here.
        [StructLayout(LayoutKind.Explicit, Size=104)]
        internal struct Row
        {
            [FieldOffset(0)] public ulong Luid;
            [FieldOffset(8)] public uint IfIndex;
            [FieldOffset(12)] public ushort Family;
            [FieldOffset(16)] public uint Address;
            [FieldOffset(40)] public byte Bits;
            [FieldOffset(44)] public ushort NextFamily;
            [FieldOffset(48)] public uint Gateway;
            [FieldOffset(72)] public byte SiteBits;
            [FieldOffset(76)] public uint ValidLifetime;
            [FieldOffset(80)] public uint PreferredLifetime;
            [FieldOffset(84)] public uint Metric;
            [FieldOffset(88)] public uint Protocol;
            public string Cidr { get { return new IPAddress(BitConverter.GetBytes(Address)) + "/" + Bits; } }
            public bool Managed { get { return Family == 2 && Protocol == 3 && Gateway != 0; } }
        }

        const string Lib = "iphlpapi.dll";
        [DllImport(Lib)] static extern uint GetIpForwardTable2(ushort family, out IntPtr table);
        [DllImport(Lib)] static extern void FreeMibTable(IntPtr table);
        [DllImport(Lib)] static extern uint GetBestInterface(uint address, out uint index);

        static void Check(uint rc)
        {
            if (rc != 0) throw new Win32Exception((int)rc);
        }
        public static uint Number(byte[] b)
        {
            return (uint)b[0] << 24 | (uint)b[1] << 16 | (uint)b[2] << 8 | b[3];
        }

        public static Row[] Read()
        {
            IntPtr table;
            Check(GetIpForwardTable2(2, out table));
            try
            {
                var rows = new Row[Marshal.ReadInt32(table)];
                for (int i = 0; i < rows.Length; i++)
                    rows[i] = (Row)Marshal.PtrToStructure(table + 8 + 104*i, typeof(Row));
                return rows;
            }
            finally { FreeMibTable(table); }
        }

        internal static bool UsesInterface(IPAddress address, int expected)
        {
            uint index;
            Check(GetBestInterface(BitConverter.ToUInt32(address.GetAddressBytes(), 0), out index));
            return index == expected;
        }

    }
}
