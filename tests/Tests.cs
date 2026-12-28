using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace KillSwitch
{
    internal static class Tests
    {
        static int checks;
        static void Assert(bool condition, string label)
        {
            if (!condition) throw new Exception("FAILED: " + label);
            checks++;
        }
        static void Bad(Action parse)
        {
            try { parse(); }
            catch (FormatException) { checks++; return; }
            throw new Exception("Invalid input accepted");
        }

        static void ContainerTests()
        {
            var vpn = new Tunnel { Name = "Office", Id = Guid.NewGuid().ToString(), Luid = 10 };
            var guest = new Tunnel { Name = "vEthernet (WSL (Hyper-V firewall))", Id = Guid.NewGuid().ToString(),
                Luid = 20, Description = "Hyper-V Virtual Ethernet Adapter #2", DirectRisk = true };
            var other = new Tunnel { Name = "vEthernet (Default Switch)", Id = Guid.NewGuid().ToString(),
                Luid = 30, Description = "Hyper-V Virtual Ethernet Adapter", DirectRisk = true };
            var all = new[] { vpn, guest, other };
            Assert(ContainerPolicy.Guest(guest) && !ContainerPolicy.Guest(other), "default switch never a trusted guest");
            Assert(ContainerPolicy.Overlap("192.168.176.0/20", new[] { "192.168.0.0/16" }), "WSL inside corporate subnet");
            Assert(ContainerPolicy.Overlap("192.168.176.0/20", new[] { "192.168.179.0/24" }), "smaller corporate subnet");
            Assert(!ContainerPolicy.Overlap("172.19.144.0/20", new[] { "192.168.0.0/16" }), "disjoint VM network");
            Assert(ContainerPolicy.Guest(new Tunnel { Name = "vEthernet (DockerNAT)", Description = other.Description }),
                "DockerNAT detected");
            Assert(!ContainerPolicy.Guest(new Tunnel { Name = guest.Name, Description = "Intel Ethernet" }), "alias insufficient");
            var p = new Profile { TunnelId = vpn.Id, TunnelName = vpn.Name, Allow = new[] { "203.0.113.5" },
                Zyxel = new CorporateNetwork { AdapterId = Guid.NewGuid().ToString(), Networks = new[] { "192.168.0.0/16","10.5.1.0/24" } } };
            Assert(!Profile.Decode(p.Encode()).Containers, "legacy profiles opt out");
            Assert(!Rule.Build(p, 10, false, 80).Any(r => r.Layer.IsForward || r.Layer.IsConnect), "no extra filters by default");
            p.Containers = true;
            Assert(Profile.Decode(p.Encode()).Containers && Cli.Parse(new[] { "--containers" }).Containers, "profile and CLI");
            Bad(() => ContainerPolicy.SelectVpn(new Profile(), all));
            Bad(() => ContainerPolicy.SelectVpn(new Profile { TunnelId = guest.Id }, all));
            var two = new Profile { TunnelId = vpn.Id, Grants = new[] { new AdapterGrant { Id = other.Id, Full = true } } };
            Bad(() => ContainerPolicy.SelectVpn(two, all));
            bool refused = false;
            try { ContainerPolicy.BuildFilters(new List<Rule>(), p, false, new[] { vpn }); }
            catch (InvalidOperationException) { refused = true; }
            Assert(refused, "missing VM cannot silently disable guard");
            foreach (bool trial in new[] { true, false })
            {
                var rules = new List<Rule>();
                ContainerPolicy.BuildFilters(rules, p, trial, all);
                foreach (var layer in Layer.Forward)
                {
                    var set = rules.Where(r => r.Layer == layer).ToArray();
                    Assert(set.Count(r => r.Boot) == (trial ? 0 : 1), "forward boot rules");
                    Assert(set.Count(r => !r.Block) == 2, "only VPN pair");
                    foreach (ulong from in new ulong[] { 10, 20, 30, 40 })
                    foreach (ulong to in new ulong[] { 10, 20, 30, 40 })
                    {
                        var match = set.Where(r => !r.Boot && r.Remote == null && (r.Luid == 0 || r.Luid == from) &&
                            (r.Outgoing == 0 || r.Outgoing == to)).OrderByDescending(r => r.Weight).First();
                        Assert(!match.Block == ((from == 20 && to == 10) || (from == 10 && to == 20)), "forward pair");
                    }
                    Assert(set.Count(r => r.Corporate) == (layer.V6 ? 0 : 2) &&
                        set.Where(r => r.Corporate).All(r => r.Block && r.Outgoing == 10 && r.Remote != null &&
                            r.Weight > set.First(x => !x.Block).Weight), "corporate deny only toward VPN");
                    foreach (var r in set)
                    using (var arena = new Arena())
                    {
                        var f = arena.Pack(r, trial, null);
                        Assert(f.Count == (r.Outgoing == 0 ? 0 : 2) && f.Layer == layer.Key, "forward conditions");
                        ulong source;
                        string binding = Engine.Binding(f, out source);
                        Assert(source == r.Luid && (r.Outgoing == 0 || binding.Contains(Native.ForwardInterface + "=" + r.Outgoing)),
                            "correct forward interface");
                        if (r.Corporate) Assert(binding.Contains(Native.Destination.ToString()), "corporate destination only");
                    }
                }
                foreach (var layer in Layer.Connect)
                {
                    var set = rules.Where(r => r.Layer == layer).ToArray();
                    Assert(set.Length == 2 && set.Single(r => !r.Block).Luid == vpn.Luid &&
                        set.Single(r => r.Block).Luid == 0 && set.All(r => r.Remote == null), "no direct exceptions for Docker");
                    if (!File.Exists(ContainerPolicy.Backend)) continue;
                    foreach (var r in set)
                    using (var arena = new Arena())
                    {
                        var f = arena.Pack(r, trial, null);
                        ulong source;
                        string key = Engine.Binding(f, out source);
                        Assert(f.Count == 2 && key.Contains(Native.AppId.ToString()) && source == r.Luid, "backend app ID");
                        Assert(key.Contains(Native.Flags + "=8/1") == r.Block, "preserve loopback");
                    }
                }
            }
        }

        static void PolicyTests()
        {
            foreach (string s in new[] { "", " ", "127.1", "2130706433", "example.net", "127.00.0.1",
                "10.0.0.0/0", "::/0", "10.0.0.9/24", "2001:db8::1/64", "fe80::1%12",
                "1.2.3.4/33", "::/129", "::ffff:192.0.2.1", "8.8.8.8 tcp 0", "1.2.3.4 udp 65536",
                "10.1.1.1 udp", "1.2.3.4 icmp 2", "1.2.3.4 tcp 80 extra", "1.2.3.4/24/1" })
                Bad(() => Endpoint.Parse(s));

            Assert(Endpoint.Parse("  2001:0db8:0::1/128   TCP 443 ").ToString() == "2001:db8::1 tcp 443", "canonical");
            var profile = Cli.Parse(new[] { "--allow", "203.0.113.10 udp 51820", "--allow", "2001:db8::/32",
                "--allow", "2001:DB8::/32", "--dhcp", "--ndp" });
            var p = Profile.Decode(profile.Encode());
            Assert(p.Dhcp && p.NeighborDiscovery && p.Allow.Length == 2, "JSON round trip and deduplication");
            Bad(() => new Profile { Allow = new string[257] }.Validate());
            var minimal = Rule.Build(new Profile(), 0, false);
            Assert(minimal.Count == 8 && minimal.All(x => x.Block), "default closed");
            p.TunnelId = Guid.NewGuid().ToString();
            foreach (bool test in new[] { true, false })
            {
                var rules = Rule.Build(p, 70001, test);
                Assert(rules.Count == (test ? 24 : 28), "total rules");
                foreach (var l in Layer.All)
                {
                    var group = rules.Where(x => x.Layer == l).ToList();
                    Assert(group.Count(x => x.Boot && x.Block) == (test ? 0 : 1), "boot");
                    Assert(group.Count(x => !x.Boot && x.Block) == 1, "runtime");
                    Assert(group.Count(x => x.Luid == 70001) == 1, "adapter");
                    Assert(group.Count(x => x.Remote != null && x.Remote.V6 == l.V6) == 1, "address family");
                    Assert(group.Count(x => x.Protocol == 58) == (l.V6 ? 4 : 0), "NDP");
                    Assert(group.Count(x => x.Protocol == 17 && x.LocalPort == (l.V6 ? 546 : 68) &&
                        x.RemotePort == (l.V6 ? 547 : 67)) == 1, "DHCP ports");
                }
                foreach (var rule in rules)
                using (var a = new Arena())
                {
                    var f = a.Pack(rule, test, null);
                    Assert(f.Flags == (test ? 0u : rule.Boot ? 2u : 1u), "WFP flags");
                    Assert(f.Count > 0 && f.Layer == rule.Layer.Key && f.SubLayer == Native.SubKey, "scope");
                    Assert(f.Action == (rule.Block ? 0x1001u : 0x1002u) &&
                        f.Weight.Data.ToInt32() == (rule.Block ? 1 : rule.LocalPort != 0 ? 14 : 12), "arbitration");
                    var first = (Native.Condition)Marshal.PtrToStructure(f.Conditions, typeof(Native.Condition));
                    if (rule.Block) Assert(first.Field == Native.Flags && first.Match == 8 && first.Value.Data == (IntPtr)1, "loopback");
                    if (rule.Luid != 0) Assert(Marshal.ReadInt64(first.Value.Data) == 70001, "LUID by pointer");
                    if (rule.RemotePort == 51820) Assert(f.Count == 3 && Marshal.ReadInt32(first.Value.Data, 4) == -1, "UDP endpoint");
                }
            }
        }

        static void LayoutTests()
        {
            Assert(Marshal.SizeOf(typeof(Native.Filter)) == 200, "FWPM_FILTER0");
            Assert(Marshal.SizeOf(typeof(Native.Condition)) == 40, "FWPM_FILTER_CONDITION0");
            Assert(Marshal.SizeOf(typeof(Native.Provider)) == 64, "FWPM_PROVIDER0");
            Assert(Marshal.SizeOf(typeof(Native.SubLayer)) == 72, "FWPM_SUBLAYER0");
            Assert(Marshal.SizeOf(typeof(Native.Session)) == 72, "FWPM_SESSION0");
            Assert(Marshal.SizeOf(typeof(Native.Template)) == 72, "FWPM_FILTER_ENUM_TEMPLATE0");
            Assert(Marshal.OffsetOf(typeof(Native.Filter), "Action").ToInt32() == 128, "action offset");
            Assert(Marshal.OffsetOf(typeof(Native.Filter), "Id").ToInt32() == 176, "filter id offset");
            using (var a = new Arena())
            {
                var v4 = a.Address(Endpoint.Parse("192.0.2.0/24"));
                Assert(Marshal.ReadInt32(v4.Value.Data) == unchecked((int)0xc0000200), "IPv4 order");
                Assert(Marshal.ReadInt32(v4.Value.Data, 4) == -256, "IPv4 mask");
                var v6 = a.Address(Endpoint.Parse("2001:db8::/32"));
                Assert(Marshal.ReadByte(v6.Value.Data) == 0x20 && Marshal.ReadByte(v6.Value.Data, 16) == 32, "IPv6 order");
            }
        }

        static Routes.Row Route(string ip, byte bits)
        {
            return new Routes.Row { Luid = 55, Family = 2, Protocol = 3, Gateway = 1,
                Address = BitConverter.ToUInt32(System.Net.IPAddress.Parse(ip).GetAddressBytes(), 0), Bits = bits };
        }

        // Evaluate IPv4 unicast examples against our own sublayer, without sending packets.
        static bool Permitted(List<Rule> rules, Layer layer, ulong nic, string ip, int protocol, int port,
            int localPort = 0, string local = "")
        {
            var bytes = System.Net.IPAddress.Parse(ip).GetAddressBytes();
            uint address = Routes.Number(bytes);
            var match = rules.Where(r => r.Layer == layer && !r.Boot && (r.Luid == 0 || r.Luid == nic) &&
                (r.Protocol == 0 || r.Protocol == protocol) && (r.LocalPort == 0 || r.LocalPort == localPort) &&
                (r.Local == null || r.Local.ToString() == local) &&
                (r.RemotePort == 0 || r.RemotePort == port) &&
                (r.Remote == null || (Routes.Number(r.Remote.Address) >> (32-r.Remote.Prefix)) ==
                (address >> (32-r.Remote.Prefix)))).OrderByDescending(r => r.Weight).First();
            return !match.Block;
        }

        static void StatusTests()
        {
            var ips = new[] { IPAddress.Parse("100.64.1.2") };
            const string running = "{\"BackendState\":\"Running\",\"TailscaleIPs\":[\"100.64.1.2\"],\"Self\":{\"Online\":true}}";
            var connected = ConnectionMonitor.TailStatus(running, ips);
            var stopped = ConnectionMonitor.TailStatus("{\"BackendState\":\"NoState\"}", ips);
            Assert(connected.Kind == LinkKind.Connected && stopped.Kind == LinkKind.Disconnected, "Tailscale transition");
            Assert(ConnectionMonitor.TailStatus(running, new IPAddress[0]).Kind == LinkKind.Unknown, "require address on adapter");
            Assert(ConnectionMonitor.TailStatus(running.Replace("true", "false"), ips).Kind == LinkKind.Unknown, "offline Tailscale");
            foreach (var response in new[] { null, "", "{", "{}", "{\"BackendState\":\"Unknown\"}" })
                Assert(ConnectionMonitor.TailStatus(response, ips).Kind == LinkKind.Unknown, "unknown client state");
            foreach (var value in new[] { "Starting", "NeedsMachineAuth" })
                Assert(ConnectionMonitor.TailStatus(running.Replace("Running", value), ips).Kind == LinkKind.Pending, "starting client");
            foreach (var value in new[] { "Stopped", "NeedsLogin" })
                Assert(ConnectionMonitor.TailStatus(running.Replace("Running", value), ips).Kind == LinkKind.Disconnected, "inactive client");
            var live = new Tunnel { Id = Guid.NewGuid().ToString(), Name = "Tailscale", IsTail = true,
                Up = true, Luid = 24, Description = "Tailscale Tunnel" };
            var row = new AdapterRow(live, new Profile(), message => { throw new Exception(message); });
            row.Check.IsChecked = true;
            var state = (TextBlock)row.View.FindName("State");
            var adapter = (TextBlock)row.View.FindName("InterfaceState");
            row.Status(live, stopped);
            Assert(state.Text == "VPN отключён" && adapter.Text == "Адаптер активен", "active adapter, disconnected client");
            row.Status(live, connected);
            Assert(state.Text == "VPN подключён" && adapter.Text == "Адаптер активен", "client reconnected");
            live.Up = false;
            row.Status(live);
            Assert(state.Text == "VPN отключён" && adapter.Text == "Адаптер отключён", "adapter down");
            row.Status(null);
            Assert(state.Text == "Нет адаптера" && adapter.Visibility == Visibility.Collapsed, "missing adapter");
            Assert(row.Enabled && row.Choice == AdapterRow.Rdp, "poll preserves grant");
            Assert(LinkStatus.Basic(new Tunnel { Up = true }).Kind == LinkKind.Interface, "ordinary adapter");

            Assert(ConnectionMonitor.ZyxelStatus(true, true, true).Kind == LinkKind.Connected, "Zyxel connected");
            Assert(ConnectionMonitor.ZyxelStatus(true, true, false).Kind == LinkKind.Disconnected, "Zyxel no TCP session");
            Assert(ConnectionMonitor.ZyxelStatus(false, true, true).Kind == LinkKind.Unconfirmed, "Zyxel needs address");
            Assert(ConnectionMonitor.ZyxelStatus(true, false, true).Kind == LinkKind.Unconfirmed, "Zyxel needs route");
            var client = new ConnectionMonitor();
            Assert(client.AmneziaStatus("one", true, true, 12).Kind == LinkKind.Unconfirmed, "first Amnezia sample");
            Assert(client.AmneziaStatus("one", true, true, 13).Kind == LinkKind.Connected, "new received data");
            Assert(client.AmneziaStatus("one", true, true, 13).Kind == LinkKind.Connected, "short pause");
            Assert(client.AmneziaStatus("one", true, true, 0).Kind == LinkKind.Unconfirmed, "receive counter reset");
            Assert(client.AmneziaStatus("two", true, true, 30).Kind == LinkKind.Unconfirmed, "new interface");
            Assert(client.AmneziaStatus("two", false, true, 31).Kind == LinkKind.Disconnected, "service stopped");
            Assert(client.AmneziaStatus("two", true, false, 32).Kind == LinkKind.Pending, "missing route");
            Assert(client.AmneziaStatus("two", true, true, 33).Kind == LinkKind.Unconfirmed, "fresh sample after restart");
        }

        static void DiscoveryTests()
        {
            var drivers = new Dictionary<string,string> {
                { "WireGuard Tunnel #2", "WireGuard" }, { "OpenVPN Data Channel Offload", "OpenVPN" },
                { "ovpn-dco", "OpenVPN" }, { "WINTUN Userspace Tunnel", "Wintun" },
                { "TAP-Windows Adapter V9 #4", "TAP" }, { "TAP-Win32 Adapter V9", "TAP" },
                { "AmneziaWG Tunnel", "AmneziaWG" }, { "SoftEther VPN Client Adapter", "SoftEther" },
                { "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter", "Cisco VPN" },
                { "Fortinet SSL VPN Virtual Ethernet Adapter", "Fortinet VPN" },
                { "PANGP Virtual Ethernet Adapter (GlobalProtect)", "GlobalProtect" },
                { "Microsoft Hyper-V Network Adapter", "" }, { "Desktop Ethernet", "" }
            };
            foreach (var pair in drivers)
            {
                var device = new Tunnel { Name = "WireGuard", Description = pair.Key, Up = true };
                Assert(ConnectionMonitor.Subtitle(device) == pair.Value, "identify by description " + pair.Key);
                Assert(LinkStatus.Basic(device).Kind == LinkKind.Interface, "no assumed VPN session " + pair.Key);
            }
            var desktop = new Desktop();
            desktop.Display(new State());
            desktop.SetAdapters(new Profile(), new Tunnel[0]);
            var statuses = new Dictionary<string,LinkStatus>();
            var first = new Tunnel { Id = Guid.NewGuid().ToString(), Name = "Office", Description = "WireGuard Tunnel",
                Luid = 11, Up = true };
            desktop.SyncAdapters(new[] { first }, statuses);
            var row = desktop.Rows.Single();
            Assert(!row.Enabled && desktop.Draft().Grants == null, "first adapter from empty list is unchecked");
            Assert(((TextBlock)row.View.FindName("InterfaceState")).Text == "WireGuard", "driver shown");
            row.Check.IsChecked = true;
            row.Mode.SelectedItem = AdapterRow.Custom;
            row.Limits.Text = "10.0.0.0/24 tcp ";
            row.Limits.CaretIndex = 3;
            var allow = (TextBox)desktop.Window.FindName("Allow");
            allow.Text = "192.0.2.";
            ((CheckBox)desktop.Window.FindName("Dhcp")).IsChecked = true;
            var second = new Tunnel { Id = Guid.NewGuid().ToString(), Name = "Office", Description = "TAP-Windows Adapter V9",
                Luid = 22, Up = true, DirectRisk = true };
            var tail = new Tunnel { Id = Guid.NewGuid().ToString(), Name = "Tailscale", Description = "Tailscale Tunnel",
                Luid = 33, Up = true, IsTail = true };
            statuses.Add(tail.Id, LinkStatus.Off("Stopped"));
            desktop.SyncAdapters(new[] { tail, second }, statuses);
            Assert(desktop.Rows.Count == 3 && desktop.Rows[0] == row && row.Enabled, "retain checked row when missing");
            Assert(((TextBlock)row.View.FindName("State")).Text == "Нет адаптера", "missing status");
            Assert(desktop.Rows.Skip(1).All(r => !r.Enabled), "no permission inherited by same name");
            Assert(desktop.Rows[1].Choice == AdapterRow.Custom && desktop.Rows[2].Choice == AdapterRow.Rdp,
                "new rows retain conservative modes");
            Assert(((TextBlock)desktop.Rows[2].View.FindName("State")).Text == "VPN отключён", "status applied immediately");
            var back = new Tunnel { Id = first.Id, Name = "Home", Description = "Wintun Userspace Tunnel", Luid = 44 };
            desktop.SyncAdapters(new[] { second, back, tail }, statuses);
            desktop.SyncAdapters(new[] { back, tail, second }, statuses);
            Assert(desktop.Rows.Count == 3 && ((StackPanel)desktop.Window.FindName("AdapterList")).Children.Count == 3,
                "no duplicates across polls");
            Assert(row.Device.Luid == 44 && ((TextBlock)row.View.FindName("Title")).Text == "Home" &&
                ((TextBlock)row.View.FindName("InterfaceState")).Text == "Wintun", "reconnect refreshes metadata");
            Assert(row.Enabled && row.Choice == AdapterRow.Custom && row.Limits.Text == "10.0.0.0/24 tcp " &&
                row.Limits.CaretIndex == 3, "preserve partial rule and caret");
            Assert(allow.Text == "192.0.2." && desktop.Draft(false).Dhcp, "preserve unsaved draft");
            allow.Text = "192.0.2.1";
            row.Limits.Text = "10.0.0.0/24 tcp 443";
            var saved = desktop.Draft();
            Assert(saved.Grants.Single().Id == first.Id, "only selected adapter in profile");
            desktop.SetAdapters(saved, new Tunnel[0]);
            desktop.SyncAdapters(new[] { back }, statuses);
            Assert(desktop.Rows.Single().Enabled && desktop.Draft().Encode().SequenceEqual(saved.Encode()),
                "saved adapter restored without changing grants");
            desktop.Window.Close();
        }

        static void AdapterTests()
        {
            var one = new Tunnel { Id = Guid.NewGuid().ToString(), Luid = 11, Name = "Office" };
            var two = new Tunnel { Id = Guid.NewGuid().ToString(), Luid = 22, Name = "Remote" };
            var three = new Tunnel { Id = Guid.NewGuid().ToString(), Luid = 33, Name = "TAP", DirectRisk = true };
            var devices = new[] { one, two, three };
            var p = new Profile { Grants = new[] {
                new AdapterGrant { Id = one.Id, Name = one.Name, Full = true },
                new AdapterGrant { Id = two.Id, Name = two.Name, Full = true },
                new AdapterGrant { Id = three.Id, Name = three.Name,
                    Limits = new[] { "10.8.0.0/16 tcp 443", "TCP 8443", "local udp 5100", "2001:db8::/32",
                        "10.4.0.1 local TCP 3389", "10.8.0.0/16 TCP 443" } } } };
            p.Validate();
            Assert(p.Grants[2].Limits.Length == 5, "adapter deduplication");
            var clone = Profile.Decode(p.Encode());
            Assert(clone.Grants.Length == 3 && clone.Grants[2].Limits[1] == "tcp 8443", "multiple adapters JSON");
            foreach (var input in new[] { "", "local", "udp 0", "local tcp 99999", "any", "10.4.0.0/0",
                "10.4.1.0/16", "10.4.0.1 local icmp 443", "localhost", "tcp 443 something" })
                Bad(() => AdapterLimit.Parse(input));
            foreach (bool trial in new[] { true, false })
            {
                var rules = Rule.Build(clone, 0, trial, 0, 0, 0, devices);
                Assert(rules.Where(r => r.Scoped).All(r => !r.Boot && r.Luid != 0 && r.Weight == 12), "bound only");
                foreach (var layer in Layer.All)
                {
                    var byLayer = rules.Where(r => r.Layer == layer && r.Scoped).ToArray();
                    Assert(byLayer.Count(r => r.Luid == 11 || r.Luid == 22) == 2, "two unrestricted adapters");
                    Assert(byLayer.Count(r => r.Luid == 33) == (layer.V6 ? 3 : 4), "family scope");
                    foreach (var r in byLayer)
                    using (var arena = new Arena())
                    {
                        var f = arena.Pack(r, trial, null);
                        ulong id;
                        Assert(Engine.Binding(f, out id).Contains(layer.Key.ToString()) && id == r.Luid, "LUID readback");
                    }
                    if (layer.V6) continue;
                    Assert(!Permitted(rules, layer, 99, "10.8.1.1", 6, 443), "unknown NIC denied");
                    Assert(Permitted(rules, layer, 33, "10.8.1.1", 6, 443), "CIDR and port allowed");
                    Assert(!Permitted(rules, layer, 33, "10.9.1.1", 6, 443), "wrong CIDR");
                    Assert(!Permitted(rules, layer, 33, "10.8.1.1", 17, 443), "wrong protocol");
                    Assert(!Permitted(rules, layer, 33, "10.8.1.1", 6, 444), "wrong remote port");
                    Assert(Permitted(rules, layer, 33, "10.4.0.1", 6, 50000, 3389), "specific local port");
                    Assert(!Permitted(rules, layer, 33, "10.4.0.1", 6, 3389, 50000), "no port reversal");
                    Assert(Permitted(rules, layer, 33, "198.51.100.2", 17, 50000, 5100), "UDP local");
                }
            }
            var replacement = new Tunnel { Id = Guid.NewGuid().ToString(), Name = one.Name, Luid = 101 };
            bool missing = false;
            try { AdapterGrant.Resolve(p, new[] { replacement, two, three }); }
            catch (InvalidOperationException) { missing = true; }
            Assert(missing, "no fallback to matching name");
            clone.Grants[2].Limits = new string[0];
            Bad(clone.Validate);
            clone.Grants[2].Full = true;
            clone.Grants[2].Id = one.Id;
            Bad(clone.Validate);
            var d = new Desktop();
            d.SetAdapters(p, devices);
            var draft = d.Draft();
            Assert(draft.Grants.Length == 3 && draft.Grants.Count(g => g.Full) == 2, "UI multi-select");
            d.SetAdapters(draft, new[] { replacement, two, three });
            Assert(!d.Rows.Single(r => r.Device.Id == replacement.Id).Enabled &&
                d.Rows.Single(r => r.Device.Id == one.Id).Enabled, "new adapter stays unselected");
            var limited = d.Rows.Single(r => r.Device.Id == three.Id);
            Assert(limited.Choice == AdapterRow.Custom && limited.Limits.Text.Contains("local tcp 3389"), "custom restored");
            limited.Limits.Text = "";
            Bad(() => d.Draft());
            limited.Check.IsChecked = false;
            Assert(d.Draft().Grants.Length == 2, "unchecked removed");
            d.Window.Close();
        }

        static void TailTests()
        {
            const string client = "100.70.1.2", host = "100.76.1.4";
            var p = new Profile { TunnelId = Guid.NewGuid().ToString(), Rdp = new TailRdp {
                AdapterId = Guid.NewGuid().ToString(), Local = host, Peer = client } };
            var decoded = Profile.Decode(p.Encode());
            Assert(decoded.Rdp.Peer == client && decoded.Rdp.AdapterId == p.Rdp.AdapterId &&
                decoded.Rdp.Local == host, "tail profile");
            var previous = Profile.Decode(new Profile().Encode());
            Assert(previous.Rdp == null && Rule.Build(previous, 0, false).All(r => !r.Tailscale), "tail opt in");
            foreach (string bad in new[] { host, "100.100.100.100", "100.63.1.2", "100.128.0.1", "100.64.0.0/10",
                "100.70.1.2 tcp 22", "::1", "", "192.168.0.1", "203.0.113.10" })
            {
                decoded.Rdp.Peer = bad;
                Bad(decoded.Validate);
            }
            decoded.Rdp.Peer = client;
            decoded.Rdp.AdapterId = decoded.TunnelId;
            Bad(decoded.Validate);
            foreach (bool trial in new[] { true, false })
            {
                var rules = Rule.Build(p, 77, trial, 0, 0, 88);
                var tail = rules.Where(r => r.Tailscale).ToArray();
                Assert(tail.Length == 8 && tail.All(r => !r.Layer.V6 && !r.Boot && r.LocalPort == 3389 &&
                    r.RemotePort == 0), "RDP v4 only");
                foreach (var permit in tail.Where(r => !r.Block))
                using (var a = new Arena())
                {
                    var f = a.Pack(permit, trial, null);
                    var fields = Enumerable.Range(0, (int)f.Count).Select(i =>
                        (Native.Condition)Marshal.PtrToStructure(f.Conditions + 40*i, typeof(Native.Condition))).ToList();
                    Assert(fields.Count == 5 && fields.Single(c => c.Field == Native.LocalPort).Value.Data.ToInt32() == 3389 &&
                        fields.Any(c => c.Field == Native.Local) && fields.Any(c => c.Field == Native.Remote) &&
                        fields.Any(c => c.Field == Native.Protocol) && fields.Any(c => c.Field == Native.LocalInterface),
                        "RDP five conditions");
                }
                foreach (var layer in Layer.All.Where(l => !l.V6))
                foreach (int proto in new[] { 6, 17 })
                {
                    foreach (ulong nic in new ulong[] { 55, 66, 77, 88 })
                    {
                        Assert(Permitted(rules, layer, nic, client, proto, 50000, 3389, host) == (nic == 88),
                            "RDP client and reply on Tail only");
                        Assert(!Permitted(rules, layer, nic, "100.70.1.3", proto, 50000, 3389, host), "other peer denied");
                    }
                    Assert(!Permitted(rules, layer, 88, client, proto, 50000, 3389, "100.70.2.50"), "wrong local IP");
                    Assert(!Permitted(rules, layer, 88, client, proto, 3389, 50000, host), "no reverse grant");
                    Assert(!Permitted(rules, layer, 88, client, proto, 50000, 445, host), "no SMB");
                    Assert(!Permitted(rules, layer, 66, "203.0.113.11", proto, 443, 41641, host), "no direct underlay");
                    Assert(!Permitted(rules, layer, 88, "203.0.113.11", proto, 443, 50000, host), "no exit node");
                }
            }
        }

        static void AllClientsTests()
        {
            var p = new Profile { TunnelId = Guid.NewGuid().ToString(),
                Rdp = new TailRdp { AdapterId = Guid.NewGuid().ToString(), Local = "100.64.5.6",
                    AllClients = true, Local6 = "fd7a:115c:a1e0::a1" } };
            var copy = Profile.Decode(p.Encode());
            Assert(copy.Rdp.AllClients && copy.Rdp.Peer == null && copy.Rdp.Local6 == p.Rdp.Local6, "all-client JSON");
            copy.Rdp.Peer = "100.65.2.3";
            Bad(copy.Validate);
            copy.Rdp.Peer = null;
            copy.Rdp.AllClients = false;
            Bad(copy.Validate);
            copy.Rdp.AllClients = true;
            foreach (var invalid in new[] { "::1", "fd7a:115c:a1e1::2", "2001:db8::1", "100.76.2.3" })
            {
                copy.Rdp.Local6 = invalid;
                Bad(copy.Validate);
            }
            foreach (bool trial in new[] { true, false })
            {
                var rules = Rule.Build(p, 77, trial, 0, 0, 88);
                Assert(rules.Count(r => r.Tailscale) == 16, "dual-stack Tailscale rules");
                foreach (var layer in Layer.All)
                foreach (int protocol in new[] { 6, 17 })
                {
                    var pair = rules.Where(r => r.Tailscale && r.Layer == layer && r.Protocol == protocol);
                    var permit = pair.Single(r => !r.Block);
                    var deny = pair.Single(r => r.Block);
                    Assert(permit.Weight > deny.Weight && permit.Luid == 88 && deny.Luid == 0 &&
                        permit.LocalPort == 3389 && deny.LocalPort == 3389 && !permit.Boot, "tail scope");
                    Assert(permit.Remote.ToString() == (layer.V6 ? TailRdp.Range6 : TailRdp.Range4) &&
                        permit.Remote.ToString() == deny.Remote.ToString() &&
                        permit.Local.ToString() == (layer.V6 ? p.Rdp.Local6 : p.Rdp.Local), "local IP and tail prefix");
                    using (var arena = new Arena())
                    {
                        var filter = arena.Pack(permit, trial, null);
                        Assert(filter.Count == 5 && filter.Layer == layer.Key, "tail permit layout");
                    }
                    if (layer.V6) continue;
                    foreach (string ip in new[] { "100.64.0.1", "100.80.1.15", "100.127.255.254" })
                    {
                        Assert(Permitted(rules, layer, 88, ip, protocol, 49152, 3389, p.Rdp.Local), "arbitrary tailnet client");
                        Assert(!Permitted(rules, layer, 77, ip, protocol, 49152, 3389, p.Rdp.Local), "no fallback on VPN");
                        Assert(!Permitted(rules, layer, 88, ip, protocol, 49152, 445, p.Rdp.Local), "RDP only");
                    }
                    Assert(!Permitted(rules, layer, 88, "100.128.0.1", protocol, 49152, 3389, p.Rdp.Local), "outside tailnet");
                }
            }
            p.Rdp.Local6 = null;
            Assert(Rule.Build(p, 77, false, 0, 0, 88).Count(r => r.Tailscale) == 8, "IPv4-only adapter");
        }

        static void RouteServiceTests()
        {
            var vpn = new Tunnel { Name = "AmneziaVPN", Up = true, Luid = 91, Id = Guid.NewGuid().ToString() };
            var lan = new Tunnel { Name = "Ethernet", Up = true, DirectRisk = true, Luid = 37, Id = Guid.NewGuid().ToString() };
            var devices = new[] { vpn, lan };
            var p = new Profile { TailUplink = lan.Id, Allow = new[] { "203.0.113.3 udp 1234" },
                Rdp = new TailRdp { AdapterId = Guid.NewGuid().ToString(), AllClients = true, Local = "100.72.1.1" },
                Grants = new[] { new AdapterGrant { Name = vpn.Name, Full = true, Id = vpn.Id } } };
            p.Validate();
            var state = new State { Profile = p, Installed = true };
            var routes = new[] { new Routes.Row { Family = 2, Luid = vpn.Luid, Protocol = 3 },
                new Routes.Row { Family = 2, Luid = lan.Luid, Gateway = 1 },
                new Routes.Row { Family = 2, Luid = lan.Luid, Gateway = 1, Bits = 32,
                    Address = BitConverter.ToUInt32(Endpoint.Parse("203.0.113.3").Address, 0) } };
            Func<ulong> selected = () => TailRouteService.SelectVpn(state, devices, routes);
            Assert(selected() == vpn.Luid, "validated Amnezia uplink");
            state.Trial = true; Assert(selected() == 0, "no trial routes"); state.Trial = false;
            state.Installed = false; Assert(selected() == 0, "no routes without WFP"); state.Installed = true;
            state.Warning = "warning"; Assert(selected() == 0, "fail closed on warning"); state.Warning = "";
            vpn.Up = false; Assert(selected() == 0, "VPN down"); vpn.Up = true;
            routes[2].Bits = 24; Assert(selected() == 0, "server host route required"); routes[2].Bits = 32;
            p.TailUplink = null; Assert(selected() == 0, "direct mode opt in");
            var pair = new[] { TailRouteService.Half(91, false), TailRouteService.Half(91, true) };
            Assert(pair[0].Cidr == "0.0.0.0/1" && pair[1].Cidr == "128.0.0.0/1", "IPv4 halves");
            Assert(TailRouteService.Covered(pair, 91) && !TailRouteService.Covered(pair, 37), "owned routes only");
            Assert(!TailRouteService.Covered(pair.Take(1).ToArray(), 91), "no partial coverage");
            Assert(!TailRouteService.Covered(new[] { pair[0], pair[0] }, 91), "no duplicate coverage");
            pair[1].Metric++;
            Assert(!TailRouteService.Covered(pair, 91) && !TailRouteService.OwnHalf(pair[1], 91), "foreign metric preserved");
        }

        static void TailDirectTests()
        {
            var nic = new Tunnel { Id = Guid.NewGuid().ToString(), Name = "Ethernet", Luid = 7 };
            var p = new Profile { Allow = new[] { "203.0.113.100", "192.0.2.20 tcp 8443", "192.0.2.25 udp 53" },
                Rdp = new TailRdp { AdapterId = Guid.NewGuid().ToString(), AllClients = true, Local = "100.70.0.5" } };
            var rules = Rule.Build(p, 0, false, 0, 0, 8);
            Assert(!rules.Any(r => r.Layer.IsAle) && Profile.Decode(p.Encode()).TailUplink == null, "direct service opt-in");
            p.TailUplink = p.Rdp.AdapterId;
            Bad(p.Validate);
            p.TailUplink = nic.Id;
            p.Grants = new[] { new AdapterGrant { Id = nic.Id, Name = "LAN", Full = true } };
            Bad(p.Validate);
            p.Grants = null;
            Assert(Profile.Decode(p.Encode()).TailUplink == nic.Id, "physical interface preserved");
            TailDirect.BuildFilters(rules, p, nic);
            foreach (var layer in new[] { Layer.All[0], Layer.All[1] })
            {
                Assert(Permitted(rules, layer, 7, "203.0.113.11", 6, 443, 51000), "transport HTTPS");
                Assert(Permitted(rules, layer, 7, "203.0.113.11", 17, 55555, 41641), "transport WireGuard");
                Assert(!Permitted(rules, layer, 7, "203.0.113.11", 17, 41641, 55555), "local UDP only");
                Assert(!Permitted(rules, layer, 7, "203.0.113.11", 6, 8443, 51000), "no alternate HTTPS");
                Assert(!Permitted(rules, layer, 7, "203.0.113.11", 6, 51000, 3389), "no physical RDP");
                Assert(!Permitted(rules, layer, 9, "203.0.113.11", 6, 443, 51000), "other interface closed");
            }
            foreach (var layer in new[] { Layer.Connect[0], Layer.Accept4 })
            {
                var all = rules.Where(r => r.Layer == layer).ToList();
                var other = all.Where(r => r.App == null).ToList();
                Assert(all.All(r => r.Luid == nic.Luid && !r.Boot), "ALE uplink only");
                Assert(all.Count(r => r.App == TailDirect.Service && !r.Block) == 2, "two service permits");
                Assert(all.Count(r => r.Block && r.App == null) == 2, "both guards");
                Assert(Permitted(all, layer, 7, "203.0.113.11", 6, 443, 51000), "service TCP");
                Assert(Permitted(all, layer, 7, "203.0.113.11", 17, 12345, 41641), "service UDP");
                Assert(!Permitted(other, layer, 7, "203.0.113.11", 6, 443, 51000), "other TCP blocked");
                Assert(!Permitted(other, layer, 7, "203.0.113.11", 17, 12345, 41641), "other UDP blocked");
                Assert(Permitted(other, layer, 7, "203.0.113.100", 6, 443, 51000), "explicit IP preserved");
                Assert(!Permitted(other, layer, 7, "192.0.2.20", 6, 443, 51000), "explicit alternate TCP stays narrow");
                Assert(!Permitted(other, layer, 7, "192.0.2.25", 17, 54, 41641), "UDP exception port");
                Assert(Permitted(other, layer, 7, "192.0.2.25", 17, 53, 41641), "explicit UDP preserved");
                foreach (var r in all.Where(r => r.App == null || File.Exists(TailDirect.Service)))
                using (var a = new Arena())
                {
                    ulong id;
                    var key = Engine.Binding(a.Pack(r, false, null), out id);
                    Assert(id == 7 && key.Contains(Native.AppId.ToString()) == (r.App != null), "service AppId and LUID");
                }
            }
            p.Rdp = null;
            Bad(p.Validate);
        }

        static Desktop OpenEditor(string file, Profile active = null)
        {
            var editor = new Desktop(file);
            editor.Display(new State { Installed = active != null, Profile = active });
            editor.SetDraft(active ?? new Profile());
            editor.RestoreSettings();
            return editor;
        }

        static void Toggle(AdapterRow row, bool value)
        {
            row.Check.IsChecked = value;
            row.Check.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        }

        static void SettingsTests()
        {
            var dir = Path.GetFullPath(Path.Combine("obj", "settings-" + Guid.NewGuid().ToString("N")));
            var file = Path.Combine(dir, "settings.json");
            var custom = Guid.NewGuid().ToString();
            var profile = new Profile {
                Dhcp = true, NeighborDiscovery = true, Allow = new[] { "198.51.100.7" },
                TunnelId = Guid.NewGuid().ToString(), TunnelName = "Main",
                Grants = new[] { new AdapterGrant { Id = custom, Name = "Резервный", Limits = new[] { "udp 443" } } },
                Rdp = new TailRdp { AdapterId = Guid.NewGuid().ToString(), Local = "100.70.0.6", AllClients = true },
                Zyxel = new CorporateNetwork { AdapterId = Guid.NewGuid().ToString(), Networks = new[] { "10.5.1.0/24" },
                    Direct = new DirectLink { NetworkId = Guid.NewGuid().ToString(), NetworkName = "Ethernet",
                        Server = "198.51.100.50 tcp 8443" } }
            };
            profile.Validate();
            try
            {
                var editor = OpenEditor(file, profile);
                Assert(((CheckBox)editor.Window.FindName("Containers")).IsChecked == false, "legacy editor state");
                ((CheckBox)editor.Window.FindName("Containers")).IsChecked = true;
                editor.SetTailDirect(profile.Zyxel.Direct.NetworkId);
                Assert(editor.SaveSettings() && EditorSettings.Load(file).Containers, "save Docker switch");
                editor.Window.Close();
                editor = OpenEditor(file, profile);
                Assert(editor.Draft().Containers, "restore Docker switch");
                Assert(editor.Draft().TailUplink == profile.Zyxel.Direct.NetworkId, "restore tailscale direct");
                editor.SetTailDirect(null);
                ((CheckBox)editor.Window.FindName("Containers")).IsChecked = false;
                Assert(editor.SaveSettings(), "clear Docker switch");
                Assert(EditorSettings.Load(file).Adapters.Length == 4, "seed enabled profile and presets");
                Assert(((TextBlock)editor.Window.FindName("ListStatus")).Text.Contains("settings.json"), "saved status");
                editor.Display(new State());
                editor.Window.Close();
                editor = OpenEditor(file);
                Assert(editor.Draft().Encode().SequenceEqual(profile.Encode()), "restore complete form after disabling");
                var row = editor.Rows.Single(r => r.Device.Id == custom);
                Toggle(row, false);
                var timer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(850) };
                var frame = new System.Windows.Threading.DispatcherFrame();
                timer.Tick += delegate { timer.Stop(); frame.Continue = false; };
                timer.Start();
                System.Windows.Threading.Dispatcher.PushFrame(frame);
                Assert(!EditorSettings.Load(file).Adapters.Single(a => a.Id == custom).Enabled,
                    "timer saved a click without closing or editing addresses");
                Toggle(row, true);
                row.Limits.Text = "10.0.1.0/24 tcp ";
                ((CheckBox)editor.Window.FindName("Dhcp")).IsChecked = false;
                editor.Window.Close();
                editor = OpenEditor(file, profile);
                Assert(((TextBlock)editor.Window.FindName("ListStatus")).Text.Contains("неприменённые"), "draft differs from WFP");
                row = editor.Rows.Single(r => r.Device.Id == custom);
                Assert(row.Enabled && row.Choice == AdapterRow.Custom && row.Limits.Text == "10.0.1.0/24 tcp ",
                    "unfinished rule survives restart over applied profile");
                Assert(!editor.Draft(false).Dhcp && editor.Draft(false).NeighborDiscovery && profile.Dhcp, "independent flags");
                Bad(() => editor.Draft());
                Toggle(row, false);
                row.Mode.SelectedItem = AdapterRow.Full;
                Toggle(editor.Rows.Single(r => r.Device.Id == profile.Rdp.AdapterId), false);
                editor.Window.Close();
                editor = OpenEditor(file);
                row = editor.Rows.Single(r => r.Device.Id == custom);
                Assert(!row.Enabled && row.Choice == AdapterRow.Full && row.Limits.Text == "10.0.1.0/24 tcp ",
                    "unchecked mode and hidden text restored");
                Assert(editor.Draft().Grants == null && editor.Draft().Rdp == null, "inactive rows grant nothing");
                var tail = editor.Rows.Single(r => r.Device.Id == profile.Rdp.AdapterId);
                Assert(!tail.Enabled && tail.Choice == AdapterRow.Rdp, "inactive RDP mode restored");
                Toggle(tail, true);
                Assert(editor.Draft().Rdp.AllClients && editor.Draft().Rdp.Local == profile.Rdp.Local, "RDP preset retained offline");
                var replacement = new Tunnel { Id = Guid.NewGuid().ToString(), Name = "Main", Luid = 22 };
                editor.SyncAdapters(new[] { replacement }, new Dictionary<string,LinkStatus>());
                Assert(!editor.Rows.Single(r => r.Device.Id == replacement.Id).Enabled, "GUID controls restore, not alias");
                editor.SetDraft(Profile.Decode(profile.Encode()));
                editor.Window.Close();
                editor = OpenEditor(file);
                Assert(editor.Draft().Encode().SequenceEqual(profile.Encode()), "import replaces draft even with identical addresses");
                editor.Window.Close();
                var oldList = Path.Combine(dir, "allow.txt");
                File.WriteAllText(oldList, "203.0.113.17");
                File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddMinutes(-1));
                editor = OpenEditor(file);
                Assert(editor.Draft().Allow.Single() == profile.Allow.Single() && editor.Draft().Zyxel.Direct != null,
                    "newer legacy file cannot override settings");
                ((TextBox)editor.Window.FindName("Allow")).Text = "192.0.2.1";
                editor.Window.Close();
                Assert(File.ReadAllText(oldList) == "203.0.113.17" &&
                    EditorSettings.Load(file).DirectConnections == "192.0.2.1", "only JSON is updated");
                File.WriteAllText(file, "{bad");
                editor = OpenEditor(file);
                Assert(File.ReadAllText(file) == "{bad" && editor.Draft().Allow.Length == 0,
                    "malformed settings preserved, no obsolete permissions restored");
                ((CheckBox)editor.Window.FindName("Ndp")).IsChecked = true;
                editor.Window.Close();
                Assert(EditorSettings.Load(file).NeighborDiscovery &&
                    File.ReadAllText(Directory.GetFiles(dir, "*.bak").Single()) == "{bad", "backup before replacing broken JSON");
            }
            finally
            {
                if (Directory.Exists(dir))
                {
                    foreach (var name in Directory.GetFiles(dir)) File.Delete(name);
                    Directory.Delete(dir);
                }
            }
        }

        static void AddressTests()
        {
            string dir = Path.GetFullPath(Path.Combine("obj", "test-" + Guid.NewGuid().ToString("N")));
            var file = Path.Combine(dir, "settings.json");
            string initial = "198.51.100.2 udp 32001";
            string revised = initial + "\r\n203.0.113.8 tcp 443\r\n2001:db8::1";
            try
            {
                var first = new Desktop(file);
                first.SetDraft(new Profile { Allow = new[] { initial } });
                first.RestoreSettings();
                Assert(EditorSettings.Load(file).DirectConnections == initial, "seed from active rules");
                ((TextBox)first.Window.FindName("Allow")).Text = revised;
                first.Window.Close();
                Assert(EditorSettings.Load(file).DirectConnections == revised, "close flushes pending changes");
                var next = new Desktop(file);
                next.SetDraft(new Profile());
                next.RestoreSettings();
                Assert(next.Draft().Allow.Length == 3 && next.Draft().Allow[0] == initial, "restore when disabled");
                var box = (TextBox)next.Window.FindName("Allow");
                box.Text = "unfinished.example";
                Assert(next.SaveSettings() && EditorSettings.Load(file).DirectConnections == box.Text, "draft may be incomplete");
                Bad(() => next.Draft());
                box.Text = "";
                next.Window.Close();
                var reopened = OpenEditor(file);
                Assert(reopened.Draft().Allow.Length == 0, "empty draft survives restart");
                reopened.Window.Close();
                Assert(Directory.GetFiles(dir).Single() == file, "only settings.json after save and restart");
                File.Delete(file);
                var fresh = OpenEditor(file);
                Assert(fresh.Draft().Allow.Length == 0 && Directory.GetFiles(dir).Single() == file,
                    "first launch creates only settings.json");
                fresh.Window.Close();
            }
            finally
            {
                if (File.Exists(file)) File.Delete(file);
                if (Directory.Exists(dir)) Directory.Delete(dir);
            }
            using (var s = typeof(Desktop).Assembly.GetManifestResourceStream("App.ico"))
            using (var icon = new System.Drawing.Icon(s, 32, 32))
                Assert(icon.Width == 32 && icon.Handle != IntPtr.Zero, "tray icon");
        }

        static void CorporateTests()
        {
            var dnsScope = new CorporateNetwork { Networks = new[] { "10.11.12.0/24" } };
            Assert(dnsScope.Contains(System.Net.IPAddress.Parse("10.11.12.1")), "in-scope DNS");
            Assert(!dnsScope.Contains(System.Net.IPAddress.Parse("10.11.13.1")), "reject other DNS");
            Assert(!dnsScope.Contains(System.Net.IPAddress.Parse("::1")), "no IPv6 DNS fallback");
            Assert(CorporateNetwork.IsAdapter(6, "TAP-Windows Adapter V9 for Zyxel SecuExtender"), "Zyxel TAP");
            Assert(!CorporateNetwork.IsAdapter(6, "Ethernet") &&
                !CorporateNetwork.IsAdapter(6, "TAP-Windows Adapter V9 for Zyxel SecuExtender-WFP Filter"), "no other Ethernet");
            var other = Route("10.4.1.0", 24);
            other.Luid++;
            var rows = new[] { Route("10.5.1.0", 24), Route("10.5.1.1", 32), Route("192.168.0.0", 16),
                Route("0.0.0.0", 32), Route("198.51.100.3", 32), other };
            var subnets = CorporateNetwork.SelectNetworks(rows, 55);
            Assert(subnets.SequenceEqual(new[] { "192.168.0.0/16", "10.5.1.0/24" }), "private routes scoped to TAP");
            bool rejected = false;
            try { CorporateNetwork.SelectNetworks(new[] { Route("0.0.0.0", 0) }, 55); }
            catch (InvalidOperationException) { rejected = true; }
            Assert(rejected, "full tunnel rejected");
            Assert(Marshal.SizeOf(typeof(Routes.Row)) == 104, "route layout");
            var p = new Profile { TunnelId = Guid.NewGuid().ToString(), Allow = new[] { "10.5.1.12" },
                Zyxel = new CorporateNetwork { AdapterId = Guid.NewGuid().ToString(), Networks = subnets } };
            var copy = Profile.Decode(p.Encode());
            Assert(copy.Zyxel.Networks.SequenceEqual(subnets), "corporate JSON");
            foreach (var test in new[] { true, false })
            {
                var rules = Rule.Build(copy, 77, test, 55);
                Assert(rules.Count(r => r.Corporate) == 8 && rules.All(r => !r.Corporate ||
                    (!r.Layer.V6 && !r.Boot && r.Remote != null)), "corporate IPv4 pairs only");
                foreach (var layer in Layer.All.Where(l => !l.V6))
                {
                    var group = rules.Where(r => r.Layer == layer).ToArray();
                    foreach (var network in subnets)
                    {
                        var pair = group.Where(r => r.Corporate && r.Remote.ToString() == network);
                        var permit = pair.Single(r => !r.Block);
                        var deny = pair.Single(r => r.Block);
                        Assert(permit.Luid == 55 && deny.Luid == 0 && permit.Weight > deny.Weight &&
                            group.Where(r => !r.Corporate).All(r => r.Weight < deny.Weight), "no fallback via main or direct");
                        using (var a = new Arena())
                        {
                            var f = a.Pack(permit, test, null);
                            Assert(f.Count == 2 && f.Weight.Data.ToInt32() == 15, "combined permit");
                            var first = (Native.Condition)Marshal.PtrToStructure(f.Conditions, typeof(Native.Condition));
                            var second = (Native.Condition)Marshal.PtrToStructure(f.Conditions + 40, typeof(Native.Condition));
                            Assert(first.Field == Native.LocalInterface && Marshal.ReadInt64(first.Value.Data) == 55 &&
                                second.Field == Native.Remote, "interface AND address");
                            var guard = a.Pack(deny, test, null);
                            Assert(guard.Action == Native.Block && guard.Count == 2 && guard.Weight.Data.ToInt32() == 13, "corporate block");
                        }
                    }
                }
            }
            var nested = Profile.Decode(copy.Encode());
            nested.Zyxel.ViaId = nested.TunnelId;
            nested.Zyxel.ViaName = "AmneziaVPN";
            nested = Profile.Decode(nested.Encode());
            Assert(nested.Zyxel.ViaId == nested.TunnelId && nested.Zyxel.ViaName == "AmneziaVPN", "nested VPN roundtrip");
            nested.TunnelId = "";
            Bad(() => nested.Validate());
            var main = new AdapterGrant { Id = Guid.NewGuid().ToString(), Name = "Other", Full = true };
            nested.Grants = new[] { main };
            Bad(() => nested.Validate());
            main.Id = nested.Zyxel.ViaId;
            main.Name = nested.Zyxel.ViaName;
            main.Full = false;
            main.Limits = new[] { "tcp 443" };
            Bad(() => nested.Validate());
            main.Full = true;
            main.Limits = new string[0];
            nested.Validate();
            var nestedRules = Rule.Build(nested, 0, false, 55, 0, 0, new[] {
                new Tunnel { Id = main.Id, Name = main.Name, Luid = 77 } });
            Assert(!nestedRules.Any(r => r.Corporate && r.RemotePort != 0), "no automatic direct gateway grant");
            foreach (var layer in Layer.All.Where(l => !l.V6))
            {
                Assert(Permitted(nestedRules, layer, 77, "198.51.100.50", 6, 8443) &&
                    !Permitted(nestedRules, layer, 66, "198.51.100.50", 6, 8443), "server via VPN only");
                Assert(Permitted(nestedRules, layer, 55, "10.5.1.12", 6, 443) &&
                    !Permitted(nestedRules, layer, 77, "10.5.1.12", 6, 443), "private addresses via Zyxel only");
            }
            copy.Zyxel.Direct = new DirectLink { NetworkId = Guid.NewGuid().ToString(),
                NetworkName = "Ethernet", Server = "198.51.100.50 tcp 8443" };
            nested.Zyxel.Direct = copy.Zyxel.Direct;
            Bad(() => nested.Validate());
            var direct = Profile.Decode(copy.Encode());
            Assert(direct.Zyxel.Direct.Server == copy.Zyxel.Direct.Server &&
                direct.Zyxel.Direct.NetworkId == copy.Zyxel.Direct.NetworkId, "independent JSON");
            foreach (var trial in new[] { true, false })
            {
                var rules = Rule.Build(direct, 77, trial, 55, 66);
                var gateway = rules.Where(r => r.Corporate && r.RemotePort != 0).ToList();
                Assert(gateway.Count == 4 && gateway.All(r => r.RemotePort == 8443 && r.Protocol == 6 &&
                    !r.Layer.V6 && !r.Boot && r.Remote.ToString() == direct.Zyxel.Direct.Server), "exact gateway");
                foreach (var layer in Layer.All.Where(l => !l.V6))
                {
                    var permit = gateway.Single(r => r.Layer == layer && !r.Block);
                    var deny = gateway.Single(r => r.Layer == layer && r.Block);
                    Assert(permit.Luid == 66 && deny.Luid == 0 && permit.Weight > deny.Weight && deny.Weight > 12,
                        "gateway restricted to uplink");
                    foreach (ulong nic in new ulong[] { 55, 66, 77, 88 })
                    {
                        Assert(Permitted(rules, layer, nic, "198.51.100.50", 6, 8443) == (nic == 66), "server via uplink only");
                        Assert(Permitted(rules, layer, nic, "10.5.1.12", 6, 443) == (nic == 55), "corporate guard overrides exception");
                        Assert(Permitted(rules, layer, nic, "10.5.1.4", 17, 53) == (nic == 55), "corporate DNS only on TAP");
                        Assert(Permitted(rules, layer, nic, "203.0.113.5", 6, 443) == (nic == 77), "internet only on primary");
                    }
                    Assert(!Permitted(rules, layer, 66, "198.51.100.50", 6, 443) &&
                        !Permitted(rules, layer, 66, "198.51.100.50", 17, 8443), "server exception is exact");
                    using (var a = new Arena())
                        Assert(a.Pack(permit, trial, null).Count == 4 && a.Pack(deny, trial, null).Count == 4,
                            "gateway WFP conditions");
                }
            }
            var standalone = Profile.Decode(direct.Encode());
            standalone.TunnelId = "";
            var limited = Rule.Build(standalone, 0, false, 55, 66);
            Assert(limited.Any(r => !r.Block && r.Luid == 55) && limited.All(r => r.Luid == 0 || r.Remote != null),
                "independent Zyxel can operate without a general VPN grant");
            foreach (var bad in new[] { "198.51.100.50", "198.51.100.50 udp 8443", "10.5.1.3 tcp 443",
                "198.51.100.0/24 tcp 8443", "127.0.0.1 tcp 443", "::1 tcp 443" })
            {
                direct.Zyxel.Direct.Server = bad;
                Bad(direct.Validate);
            }
            foreach (var invalid in new[] { "8.8.8.8", "192.168.0.0/15", "10.0.0.0/7", "10.1.1.1 udp 53", "fd00::/8" })
            {
                p.Zyxel.Networks = new[] { invalid };
                Bad(p.Validate);
            }
            p.Zyxel.Networks = subnets;
            p.TunnelId = "";
            Bad(p.Validate);
        }

        [DllImport("fwpuclnt.dll")]
        static extern uint FwpmLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr layer);

        static void InspectWfp()
        {
            var s = new Native.Session();
            IntPtr engine;
            Assert(Native.FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, ref s, out engine) == 0, "open WFP");
            try
            {
                foreach (var layer in Layer.Managed)
                {
                    var key = layer.Key;
                    IntPtr ptr;
                    uint rc = FwpmLayerGetByKey0(engine, ref key, out ptr);
                    if (rc == 5 && !Engine.IsAdmin) { Console.WriteLine("Layer inspection requires elevation. Skipped."); break; }
                    Assert(rc == 0, "layer lookup " + rc.ToString("X8"));
                    try
                    {
                        var available = new HashSet<Guid>();
                        int count = Marshal.ReadInt32(ptr, 36);
                        var fields = Marshal.ReadIntPtr(ptr, 40);
                        for (int i = 0; i < count; i++)
                            available.Add((Guid)Marshal.PtrToStructure(Marshal.ReadIntPtr(fields, i*16), typeof(Guid)));
                        foreach (var field in layer.IsForward ? new[] { Native.LocalInterface, Native.ForwardInterface, Native.Destination } :
                            layer.IsAle ? new[] { Native.AppId, Native.Flags, Native.LocalInterface, Native.Protocol,
                                Native.RemotePort, Native.LocalPort, Native.Remote } :
                            new[] { Native.Flags, Native.Remote, Native.Local, Native.Protocol,
                            Native.RemotePort, Native.LocalPort, Native.LocalInterface })
                            Assert(available.Contains(field), layer.Label + " field " + field);
                    }
                    finally { Native.FwpmFreeMemory0(ref ptr); }
                }
                var seen = new HashSet<Guid>();
                using (var a = new Arena())
                foreach (var layer in Layer.Managed)
                {
                    var q = Engine.FilterQuery(a, layer);
                    Assert(q.Layer != Guid.Empty && q.Layer == layer.Key && seen.Add(q.Layer), "distinct WFP layer " + layer.Label);
                    Assert((Guid)Marshal.PtrToStructure(q.Provider, typeof(Guid)) == Native.ProviderKey, "provider scope");
                    Assert(q.Flags == 24 && q.Actions == UInt32.MaxValue, "boot and disabled rules included");
                    IntPtr cursor;
                    uint rc = Native.FwpmFilterCreateEnumHandle0(engine, ref q, out cursor);
                    if (rc == 5 && !Engine.IsAdmin)
                    {
                        Console.WriteLine("WFP enumeration requires elevation. Skipped " + layer.Label);
                        continue;
                    }
                    Assert(rc == 0, "enumerator " + layer.Label + " " + rc.ToString("X8"));
                    Native.FwpmFilterDestroyEnumHandle0(engine, cursor);
                }
                Assert(seen.Count == 9, "all managed layers");
            }
            finally { Native.FwpmEngineClose0(engine); }
        }

        static void Render()
        {
            var d = new Desktop();
            if (Engine.IsAdmin) d.Refresh(true);
            else d.SetDraft(new Profile());
            d.Display(new State());
            var trial = (Button)d.Window.FindName("Trial");
            var apply = (Button)d.Window.FindName("Apply");
            var disable = (Button)d.Window.FindName("Disable");
            Assert(trial.IsEnabled && apply.IsEnabled && !disable.IsVisible, "inactive controls");
            d.Display(new State { Installed = true, Trial = true });
            Assert(!apply.IsEnabled && !trial.IsEnabled && disable.Visibility == Visibility.Collapsed, "external trial controls");
            d.Display(new State { Installed = true, Count = 8 });
            Assert(!trial.IsEnabled && apply.IsEnabled && disable.Visibility == Visibility.Visible, "active controls");
            d.Display(new State());
            Assert(d.Window.FindName("DnsName") == null && d.Window.FindName("Routing") == null &&
                d.Window.FindName("Independent") == null, "single Zyxel control");
            var previous = new Profile { TunnelId = Guid.NewGuid().ToString(), TunnelName = "Example VPN",
                Zyxel = new CorporateNetwork { AdapterId = Guid.NewGuid().ToString(), Networks = new[] { "10.5.1.0/24" } } };
            d.SetDraft(Profile.Decode(previous.Encode()));
            Assert(d.Draft().Zyxel.Direct == null && d.Draft().TunnelId == previous.TunnelId, "nested profile stays nested");
            previous.Zyxel.Direct = new DirectLink { NetworkId = Guid.NewGuid().ToString(), NetworkName = "Ethernet",
                Server = "198.51.100.50 tcp 8443" };
            d.SetDraft(Profile.Decode(previous.Encode()));
            Assert(d.Draft().Zyxel.Direct.Server == previous.Zyxel.Direct.Server &&
                d.Rows.Any(row => row.Enabled && row.Choice == AdapterRow.Company), "independent GUI roundtrip");
            previous.Rdp = new TailRdp { AdapterId = Guid.NewGuid().ToString(), Local = "100.70.0.6", Peer = "100.70.0.8" };
            d.SetDraft(Profile.Decode(previous.Encode()));
            Assert(d.Draft().Rdp.Peer == previous.Rdp.Peer && d.Draft().Zyxel.Direct.Server == previous.Zyxel.Direct.Server &&
                d.Rows.Any(row => row.Enabled && row.Choice == AdapterRow.Rdp), "RDP and Zyxel roundtrip");
            d.SetDraft(new Profile());
            Assert(d.Draft().Rdp == null && !d.Rows.Any(row => row.Enabled && row.Choice == AdapterRow.Rdp),
                "RDP reset on old profile");
            Assert(d.Draft().Zyxel == null && !d.Rows.Any(row => row.Enabled && row.Choice == AdapterRow.Company),
                "base profile has no direct gateway");
            var allow = (TextBox)d.Window.FindName("Allow");
            allow.Text = "";
            Assert(((TextBlock)d.Window.FindName("Hint")).Visibility == Visibility.Visible, "placeholder");
            allow.Text = "192.0.2.1";
            Assert(((TextBlock)d.Window.FindName("Hint")).Visibility == Visibility.Collapsed, "user input");
            allow.Text = "";
            var root = (FrameworkElement)d.Window.Content;
            SaveImage(root, d.Window, "obj/window.png");
            d.SetDraft(previous);
            previous.Rdp.Peer = null;
            previous.Rdp.AllClients = true;
            previous.Rdp.Local6 = "fd7a:115c:a1e0::1";
            d.SetDraft(previous);
            SaveImage(root, d.Window, "obj/window-rdp.png");
            Assert(d.Window.FindName("TailPeer") == null && d.Draft().Rdp.AllClients && d.Window.Icon != null &&
                ((TextBlock)d.Rows.Single(row => row.Enabled && row.Choice == AdapterRow.Rdp).View.FindName("Info")).Text.Contains(previous.Rdp.Local), "RDP editor layout");
            d.Window.Close();
        }

        static void SaveImage(FrameworkElement root, Window window, string path)
        {
            const int width = 744, height = 850;
            root.Measure(new Size(width, height));
            root.Arrange(new Rect(0,0,width,height));
            root.UpdateLayout();
            var target = new RenderTargetBitmap(width,height,96,96,PixelFormats.Pbgra32);
            var background = new DrawingVisual();
            using (var context = background.RenderOpen())
                context.DrawRectangle(window.Background, null, new Rect(0,0,width,height));
            target.Render(background);
            target.Render(root);
            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(target));
            using (var output = File.Create(path)) encoder.Save(output);
            Assert(root.ActualWidth > 500, "desktop layout");
        }

        // Optional integration test. Start with no rows and let the real five-second timer
        // discover existing interfaces. No profile file, WFP session or network changes.
        static void LiveDiscovery()
        {
            var devices = Tunnel.All().ToArray();
            Assert(devices.Length > 0, "at least one Windows interface");
            var desktop = new Desktop();
            var window = desktop.Window;
            window.ShowActivated = false;
            window.ShowInTaskbar = false;
            window.Opacity = 0;
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.Top = window.Left = -4000;
            try
            {
                desktop.Display(new State());
                desktop.SetAdapters(new Profile(), new Tunnel[0]);
                window.Show();
                var allow = (TextBox)window.FindName("Allow");
                allow.Text = "192.0.2.";
                WaitForRows(desktop, devices.Length);
                var list = (StackPanel)window.FindName("AdapterList");
                var omitted = desktop.Rows.FirstOrDefault(r => r.Device.IsTail) ?? desktop.Rows.Last();
                desktop.Rows.Remove(omitted);
                list.Children.Remove(omitted.View);
                Console.WriteLine("Omitted from UI only: " + omitted.Device.Name);
                WaitForRows(desktop, devices.Length);
                var restored = desktop.Rows.Single(r => r.Device.Id == omitted.Device.Id);
                Assert(restored != omitted && !restored.Enabled, "timer discovered unchecked row");
                Assert(allow.Text == "192.0.2." && !desktop.Rows.Any(r => r.Enabled), "live draft preserved");
                foreach (var row in desktop.Rows)
                    Console.WriteLine(row.Device.Name + "  " + ((TextBlock)row.View.FindName("State")).Text);
                allow.Clear();
                SaveImage((FrameworkElement)window.Content, window, "obj/status-1.9.png");
            }
            finally { window.Close(); }
        }

        static void WaitForRows(Desktop desktop, int expected)
        {
            var frame = new System.Windows.Threading.DispatcherFrame();
            var watch = System.Diagnostics.Stopwatch.StartNew();
            var poll = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
            poll.Tick += delegate {
                if (desktop.Rows.Count >= expected || watch.Elapsed.TotalSeconds > 16) frame.Continue = false;
            };
            poll.Start();
            try { System.Windows.Threading.Dispatcher.PushFrame(frame); }
            finally { poll.Stop(); }
            Console.WriteLine("Rows: {0}, elapsed: {1} ms", desktop.Rows.Count, watch.ElapsedMilliseconds);
            Assert(desktop.Rows.Count == expected, "discovered all adapters");
        }

        // Optional read-only test on a connected SecuExtender client.
        static void LiveZyxel()
        {
            var devices = Tunnel.All().ToArray();
            var tap = devices.Single(t => t.IsZyxel && t.Up);
            var profile = new Profile();
            var grants = new List<AdapterGrant>();
            var row = new AdapterRow(tap, profile, message => { throw new Exception(message); });
            row.Check.IsChecked = true;
            row.Check.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert(row.Enabled && row.Choice == AdapterRow.Company, "Zyxel checkbox remains selected");
            ((Button)row.View.FindName("Detect")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            row.Collect(profile, grants);
            var company = profile.Zyxel;
            Assert(company != null && company.AdapterId == tap.Id && company.Networks.Length > 0, "real TAP routes");
            Console.WriteLine(((TextBlock)row.View.FindName("Info")).Text);
            if (company.Direct == null)
            {
                Bad(() => profile.Validate());
                var vpn = devices.Single(t => t.Id == company.ViaId);
                var vpnRow = new AdapterRow(vpn, profile, message => { throw new Exception(message); });
                vpnRow.Check.IsChecked = true;
                vpnRow.Mode.SelectedItem = AdapterRow.Full;
                vpnRow.Collect(profile, grants);
                profile.Grants = grants.ToArray();
            }
            var live = Profile.Decode(profile.Encode());
            var rules = Rule.Build(live, 0, false);
            Assert(rules.Count(r => r.Corporate && r.RemotePort != 0) == (company.Direct == null ? 0 : 4),
                "gateway rules reflect actual route");
            var desktop = new Desktop();
            desktop.Display(new State());
            desktop.SetDraft(live);
            Assert(desktop.Draft().Encode().SequenceEqual(live.Encode()), "actual GUI profile roundtrip");
            var observation = new ConnectionMonitor().Read(devices);
            desktop.SyncAdapters(devices, observation);
            SaveImage((FrameworkElement)desktop.Window.Content, desktop.Window, "obj/zyxel-live.png");
            desktop.Window.Close();
        }

        // Verify the installed Docker backend and the saved configuration without
        // editing the user's settings, starting VMs or committing WFP filters.
        static void LiveContainers(string path)
        {
            var data = EditorSettings.Load(path);
            var devices = Tunnel.All().ToArray();
            var view = new Desktop();
            try
            {
                view.Display(new State());
                view.SetAdapters(new Profile(), devices, data.Adapters);
                ((TextBox)view.Window.FindName("Allow")).Text = data.DirectConnections;
                ((CheckBox)view.Window.FindName("Dhcp")).IsChecked = data.Dhcp;
                ((CheckBox)view.Window.FindName("Ndp")).IsChecked = data.NeighborDiscovery;
                ((CheckBox)view.Window.FindName("Containers")).IsChecked = true;
                view.SyncAdapters(devices, new ConnectionMonitor().Read(devices));
                var profile = view.Draft();
                var rules = Rule.Build(profile, profile.Resolve(), false);
                var guests = devices.Where(ContainerPolicy.Guest).ToArray();
                Assert(guests.Length > 0 && profile.Containers, "detected guest network");
                Assert(rules.Count(r => r.Layer.IsForward && !r.Block) == 4 * guests.Length, "both forwarding directions");
                Assert(rules.Count(r => r.Layer.IsConnect && r.App == ContainerPolicy.Backend) == 4, "dual stack Docker");
                if (profile.Rdp != null && File.Exists(TailDirect.Service))
                {
                    var nic = TailDirect.Select();
                    view.SetTailDirect(nic.Id);
                    var tcpPath = TailDirect.TcpPath();
                    ((TextBlock)view.Window.FindName("TailRoute")).Text = tcpPath;
                    var routing = TailDirect.RoutingStatus();
                    ((TextBlock)view.Window.FindName("TailRouting")).Text = routing;
                    Assert(!String.IsNullOrEmpty(routing), "route service status");
                    Console.WriteLine(routing);
                    Console.WriteLine(tcpPath);
                    profile = view.Draft();
                    rules = Rule.Build(profile, profile.Resolve(), false);
                    var guard = rules.Single(r => r.Layer == Layer.Connect[0] && r.App == ContainerPolicy.Backend && r.Block);
                    Assert(rules.Count(r => r.App == TailDirect.Service) == 4, "live Tailscale app guard");
                    Assert(rules.Where(r => r.Layer == Layer.Connect[0] && r.Luid == nic.Luid).All(r => r.Weight < guard.Weight),
                        "Docker guard higher than Tailscale or explicit direct permissions");
                    var area = (System.Windows.Controls.ScrollViewer)view.Window.FindName("EditorScroll");
                    if (area != null) area.ScrollToVerticalOffset(425);
                }
                Console.WriteLine(((TextBlock)view.Window.FindName("ContainerHint")).Text);
                foreach (var r in rules)
                using (var a = new Arena())
                {
                    var f = a.Pack(r, false, null);
                    Assert(f.Layer == r.Layer.Key && f.Action == (r.Block ? Native.Block : Native.Permit), "combined filter");
                }
                SaveImage((FrameworkElement)view.Window.Content, view.Window, "obj/containers.png");
            }
            finally { view.Window.Close(); }
        }

        [STAThread]
        public static int Main(string[] args)
        {
            try
            {
                PolicyTests();
                ContainerTests();
                CorporateTests();
                AdapterTests();
                StatusTests();
                DiscoveryTests();
                TailTests();
                AllClientsTests();
                TailDirectTests();
                RouteServiceTests();
                AddressTests();
                SettingsTests();
                LayoutTests();
                InspectWfp();
                Render();
                if (args.Contains("--live-discovery")) LiveDiscovery();
                if (args.Contains("--live-zyxel")) LiveZyxel();
                if (args.Contains("--live-containers")) LiveContainers(args[Array.IndexOf(args, "--live-containers") + 1]);
                Console.WriteLine("Passed {0} checks. No WFP changes.", checks);
                return 0;
            }
            catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
        }
    }
}
