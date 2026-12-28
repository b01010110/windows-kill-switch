using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.Serialization;
using System.Text.RegularExpressions;

namespace KillSwitch
{
    // One permit is the intersection of an adapter and a single optional restriction.
    // "tcp 443" denotes the remote port. "local tcp 3389" denotes the port on this PC.
    internal sealed class AdapterLimit
    {
        public Endpoint Address;
        public bool Local;
        public int Protocol, Port;

        public static AdapterLimit Parse(string raw)
        {
            if (String.IsNullOrWhiteSpace(raw) || raw.Length > 112) throw Error(raw);
            var words = Regex.Split(raw.ToLowerInvariant().Trim(), @"\s+").ToList();
            var result = new AdapterLimit();
            if (words.Count >= 2 && (words[words.Count-2] == "tcp" || words[words.Count-2] == "udp"))
            {
                int i = words.Count-2;
                if (!Endpoint.ReadPort(words[i], words[i+1], out result.Protocol, out result.Port)) throw Error(raw);
                words.RemoveRange(i, 2);
                if (words.LastOrDefault() == "local")
                {
                    result.Local = true;
                    words.RemoveAt(words.Count-1);
                }
            }
            if (words.Count > 1) throw Error(raw);
            if (words.Count == 1) result.Address = Endpoint.Parse(words[0]);
            if (result.Address == null && result.Port == 0) throw Error(raw);
            return result;
        }

        static FormatException Error(string raw)
        {
            return new FormatException("Проверьте правило «" + raw + "». Примеры — 10.0.0.0/8 tcp 443 или local tcp 3389.");
        }

        public override string ToString()
        {
            string s = Address == null ? "" : Address.ToString();
            if (Protocol == 0) return s;
            return (s + (Local ? " local" : "") + (Protocol == 6 ? " tcp " : " udp ") + Port).Trim();
        }
    }

    [DataContract]
    internal sealed class AdapterGrant
    {
        [DataMember(IsRequired=true)] public string Id;
        [DataMember(IsRequired=true)] public string Name;
        [DataMember(IsRequired=true)] public bool Full = false;
        [DataMember(IsRequired=true)] public string[] Limits = new string[0];

        public static void Validate(Profile p)
        {
            var used = new HashSet<string> { p.TunnelId };
            if (p.Zyxel != null) used.Add(p.Zyxel.AdapterId);
            if (p.Rdp != null) used.Add(p.Rdp.AdapterId);
            if (p.Grants == null) return;
            if (p.Grants.Length > 64) throw new FormatException("Можно выбрать до 64 адаптеров.");
            int total = 0;
            foreach (var g in p.Grants)
            {
                if (g == null || String.IsNullOrWhiteSpace(g.Name) || g.Name.Length > 256 || g.Name.Any(Char.IsControl))
                    throw new FormatException("Не указано имя адаптера.");
                var id = Guid.Parse(g.Id);
                g.Id = id.ToString("D");
                if (id == Guid.Empty || !used.Add(g.Id))
                    throw new FormatException("Повторное или неверное разрешение для адаптера «" + g.Name + "».");
                if (g.Limits == null || g.Full != (g.Limits.Length == 0))
                    throw new FormatException("Для «" + g.Name + "» укажите хотя бы одно правило или явно выберите весь трафик.");
                total += g.Limits.Length;
                if (total > 256) throw new FormatException("Можно указать до 256 правил адаптеров.");
                g.Limits = g.Limits.Select(x => AdapterLimit.Parse(x).ToString()).Distinct().ToArray();
            }
        }

        public static Tunnel Select(string value)
        {
            var matches = Tunnel.All().Where(n => n.Id.Equals(value, StringComparison.OrdinalIgnoreCase) ||
                n.Name.Equals(value, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (matches.Length != 1) throw new FormatException("Проверьте имя или GUID адаптера «" + value + "».");
            return matches[0];
        }

        public static Dictionary<string,Tunnel> Resolve(Profile profile, IEnumerable<Tunnel> snapshot = null)
        {
            var result = new Dictionary<string,Tunnel>();
            if (profile.Grants == null || profile.Grants.Length == 0) return result;
            var available = (snapshot ?? Tunnel.All()).ToDictionary(t => t.Id);
            foreach (var grant in profile.Grants)
            {
                Tunnel t;
                if (!available.TryGetValue(grant.Id, out t) || t.Luid == 0)
                    throw new InvalidOperationException("Адаптер «" + grant.Name + "» отсутствует. Подключите его или снимите флажок.");
                grant.Name = t.Name;
                result.Add(grant.Id, t);
            }
            return result;
        }

        public string Summary()
        {
            return Name + " — " + (Full ? "весь трафик" :
                String.Join(", ", Limits.Take(4)) + (Limits.Length > 4 ? " …" : ""));
        }
    }
}
