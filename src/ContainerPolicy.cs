using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace KillSwitch
{
    // Docker Desktop opens host sockets. Routed traffic from the WSL VM has a
    // separate path. Never copy host exceptions to either of the extra layers.
    internal static class ContainerPolicy
    {
        internal static readonly string Backend = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            @"Docker\Docker\resources\com.docker.backend.exe");

        internal static string Label(Tunnel t)
        {
            if (t == null || !Regex.IsMatch(t.Description ?? "", @"^Hyper-V Virtual Ethernet Adapter( #\d+)?$",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) return "";
            switch ((t.Name ?? "").ToLowerInvariant())
            {
                case "vethernet (wsl)":
                case "vethernet (wsl (hyper-v firewall))": return "WSL 2 / Docker";
                case "vethernet (dockernat)": return "DockerNAT";
                case "vethernet (default switch)": return "Hyper-V";
                default: return "";
            }
        }

        internal static bool Guest(Tunnel t)
        {
            var kind = Label(t);
            return kind == "WSL 2 / Docker" || kind == "DockerNAT";
        }

        internal static string Subnet(UnicastIPAddressInformation address)
        {
            if (address.Address.AddressFamily != AddressFamily.InterNetwork) return null;
            int bits = address.PrefixLength;
            if (bits < 1 || bits > 31) return null;
            var bytes = address.Address.GetAddressBytes();
            for (int i = bits; i < 32; i++) bytes[i / 8] &= (byte)~(128 >> (i % 8));
            return new IPAddress(bytes) + "/" + bits;
        }

        internal static bool Overlap(string subnet, string[] corporate)
        {
            if (subnet == null || corporate == null) return false;
            var left = Endpoint.Parse(subnet);
            foreach (var value in corporate)
            {
                var right = Endpoint.Parse(value);
                if (left.V6 || right.V6) continue;
                int shift = 32 - Math.Min(left.Prefix, right.Prefix);
                if ((Routes.Number(left.Address) >> shift) == (Routes.Number(right.Address) >> shift)) return true;
            }
            return false;
        }

        internal static Tunnel SelectVpn(Profile p, IEnumerable<Tunnel> devices)
        {
            var full = (p.Grants ?? new AdapterGrant[0]).Where(g => g.Full).Select(g => g.Id).ToList();
            if (!String.IsNullOrEmpty(p.TunnelId)) full.Add(p.TunnelId);
            var vpn = full.Count == 1 ? devices.SingleOrDefault(d => d.Id == full[0]) : null;
            if (vpn == null || vpn.DirectRisk || vpn.IsTail || vpn.IsZyxel || vpn.Luid == 0 || Label(vpn) != "")
                throw new FormatException("Для Docker и WSL выберите ровно один VPN в режиме «Весь трафик». Не отмечайте Ethernet или vEthernet.");
            return vpn;
        }

        internal static void Append(List<Rule> rules, Profile p, bool trial, IEnumerable<Tunnel> devices)
        {
            if (!File.Exists(Backend))
                throw new InvalidOperationException("Не найден Docker Desktop по пути " + Backend + ". Проверка процесса Docker обязательна.");
            BuildFilters(rules, p, trial, devices);
        }

        internal static void BuildFilters(List<Rule> rules, Profile p, bool trial, IEnumerable<Tunnel> devices)
        {
            var vpn = SelectVpn(p, devices);
            var guests = devices.Where(t => Guest(t) && t.Luid != 0).ToArray();
            if (guests.Length == 0)
                throw new InvalidOperationException("Не найден адаптер WSL 2 или DockerNAT. Запустите Docker Desktop в режиме WSL 2 и повторите проверку.");
            foreach (var layer in Layer.Connect)
            {
                rules.Add(new Rule(layer, "com.docker.backend.exe via " + vpn.Name) { Luid = vpn.Luid, App = Backend });
                rules.Add(new Rule(layer, "com.docker.backend.exe outside VPN") { Block = true, App = Backend, Priority = 10 });
            }
            foreach (var layer in Layer.Forward)
            {
                // A newly created interface cannot bypass the guard. Only the exact
                // pairs present at apply time have permits; never trust the default switch.
                if (!trial) rules.Add(new Rule(layer, "Boot") { Block = true, Boot = true });
                rules.Add(new Rule(layer, "Other forwarding") { Block = true });
                foreach (var guest in guests)
                {
                    rules.Add(new Rule(layer, guest.Name + " -> " + vpn.Name)
                        { Luid = guest.Luid, Outgoing = vpn.Luid });
                    rules.Add(new Rule(layer, vpn.Name + " -> " + guest.Name)
                        { Luid = vpn.Luid, Outgoing = guest.Luid });
                }
                // Do not let corporate destinations leave the VM via the Internet VPN.
                // Match the destination only: a WSL source may itself be inside 192.168/16.
                if (!layer.V6 && p.Zyxel != null)
                    foreach (var network in p.Zyxel.Networks)
                        rules.Add(new Rule(layer, "Zyxel protected " + network)
                            { Block = true, Corporate = true, Remote = Endpoint.Parse(network), Outgoing = vpn.Luid });
            }
        }
    }
}
