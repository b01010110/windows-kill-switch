using System;
using System.ComponentModel;
using System.Linq;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;
using Microsoft.Win32;

namespace KillSwitch
{
    // Optional companion. No peer input, no changes to DNS or WFP. The VPN keeps
    // ordinary IPv4 traffic via two /1s while Tailscale selects the physical /0.
    internal sealed class TailRouteService : ServiceBase
    {
        internal const string Id = "WksTailRoute";
        internal const uint SplitMetric = 17007, DefaultMetric = 14040;
        const string Key = @"SYSTEM\CurrentControlSet\Services\WksTailRoute";
        readonly ManualResetEvent stop = new ManualResetEvent(false);
        Thread worker;
        RegistryKey journal;
        string lastMessage;

        [DllImport("iphlpapi.dll")] static extern uint CreateIpForwardEntry2(ref Routes.Row row);
        [DllImport("iphlpapi.dll")] static extern uint SetIpForwardEntry2(ref Routes.Row row);
        [DllImport("iphlpapi.dll")] static extern uint DeleteIpForwardEntry2(ref Routes.Row row);

        static void Check(uint result)
        {
            if (result != 0) throw new Win32Exception((int)result);
        }

        internal static ulong SelectVpn(State s, Tunnel[] devices, Routes.Row[] routes)
        {
            var p = s.Profile;
            if (!s.Installed || s.Trial || !String.IsNullOrEmpty(s.Warning) || p == null ||
                p.Rdp == null || p.TailUplink == null || p.Grants == null || p.TunnelId != "") return 0;
            var full = p.Grants.Where(g => g.Full).ToArray();
            if (full.Length != 1) return 0;
            var vpn = devices.SingleOrDefault(d => d.Id == full[0].Id && d.Up && !d.DirectRisk &&
                !d.IsTail && !d.IsZyxel && String.Equals(d.Name, "AmneziaVPN", StringComparison.OrdinalIgnoreCase));
            var nic = devices.SingleOrDefault(d => d.Id == p.TailUplink && d.Up && d.DirectRisk && !d.IsZyxel);
            if (vpn == null || nic == null || vpn.Luid == 0 || nic.Luid == 0 || vpn.Luid == nic.Luid) return 0;
            var defaults = routes.Where(r => r.Family == 2 && r.Bits == 0).ToArray();
            if (defaults.Length != 2 || !defaults.Any(r => r.Luid == nic.Luid && r.Gateway != 0) ||
                !defaults.Any(r => r.Luid == vpn.Luid && r.Gateway == 0 && r.Protocol == 3)) return 0;
            // Require an explicit physical route to an allowed VPN endpoint before touching the default.
            foreach (var value in p.Allow)
            {
                var e = Endpoint.Parse(value);
                if (!e.V6 && e.Prefix == 32 && routes.Any(r => r.Family == 2 && r.Bits == 32 &&
                    r.Luid == nic.Luid && r.Gateway != 0 && r.Address == BitConverter.ToUInt32(e.Address, 0)))
                    return vpn.Luid;
            }
            return 0;
        }

        internal static Routes.Row Half(ulong luid, bool upper)
        {
            // Address is stored in network byte order in the sockaddr union.
            return new Routes.Row { Luid = luid, Family = 2, NextFamily = 2, Address = upper ? 128u : 0u,
                Bits = 1, SiteBits = 1, Metric = SplitMetric, Protocol = 3,
                ValidLifetime = UInt32.MaxValue, PreferredLifetime = UInt32.MaxValue };
        }

        internal static bool OwnHalf(Routes.Row r, ulong owner)
        {
            return owner != 0 && r.Luid == owner && r.Family == 2 && r.Bits == 1 &&
                (r.Address == 0 || r.Address == 128) && r.Gateway == 0 && r.Protocol == 3 && r.Metric == SplitMetric;
        }

        internal static bool Covered(Routes.Row[] routes, ulong owner)
        {
            var halves = routes.Where(r => r.Family == 2 && r.Bits == 1).ToArray();
            return halves.Length == 2 && halves.All(r => OwnHalf(r, owner)) && halves[0].Address != halves[1].Address;
        }

        static Routes.Row Default(Routes.Row[] routes, ulong owner)
        {
            return routes.SingleOrDefault(r => r.Luid == owner && r.Family == 2 && r.Bits == 0 &&
                r.Address == 0 && r.Gateway == 0 && r.Protocol == 3);
        }

        ulong Owner { get { return (ulong)(long)journal.GetValue("Owner", 0L); } }

        // The volatile marker survives a service restart but not a reboot. IP Helper
        // entries are active-store only. Restore /0 before removing any coverage.
        void Restore()
        {
            ulong owner = Owner;
            if (owner == 0) return;
            var routes = Routes.Read();
            var current = Default(routes, owner);
            if (current.Metric == DefaultMetric)
            {
                current.Metric = 0;
                Check(SetIpForwardEntry2(ref current));
            }
            foreach (var half in routes.Where(r => OwnHalf(r, owner)))
            {
                var copy = half;
                Check(DeleteIpForwardEntry2(ref copy));
            }
            journal.DeleteValue("Owner", false);
        }

        void Report(string value)
        {
            if (value == lastMessage) return;
            journal.SetValue("Status", value);
            lastMessage = value;
        }

        void Reconcile()
        {
            State state;
            using (var engine = new Engine()) state = engine.Read();
            var routes = Routes.Read();
            var id = SelectVpn(state, Tunnel.All().ToArray(), routes);
            ulong owner = Owner;
            if (owner != 0)
            {
                if (owner == id && Covered(routes, id) && Default(routes, id).Metric == DefaultMetric)
                {
                    Report("Active");
                    return;
                }
                Restore();
                Report("Restored");
                return;
            }
            if (id == 0) { Report("Waiting for WFP, Tailscale and AmneziaVPN. " + state.Warning); return; }
            var original = Default(routes, id);
            if (original.Luid != id || original.Metric != 0 || routes.Any(r => r.Family == 2 && r.Bits == 1))
            {
                Report("Unexpected default or existing /1. Nothing changed.");
                return;
            }
            journal.SetValue("Owner", (long)id, RegistryValueKind.QWord);
            foreach (bool upper in new[] { false, true })
            {
                var row = Half(id, upper);
                Check(CreateIpForwardEntry2(ref row));
            }
            routes = Routes.Read();
            var next = Default(routes, id);
            if (!Covered(routes, id) || next.Luid != id || next.Metric != 0 ||
                SelectVpn(state, Tunnel.All().ToArray(), routes) != id)
                throw new InvalidOperationException("Routes changed while preparing coverage.");
            next.Metric = DefaultMetric;
            Check(SetIpForwardEntry2(ref next));
            routes = Routes.Read();
            if (!Covered(routes, id) || Default(routes, id).Metric != DefaultMetric)
                throw new InvalidOperationException("Route verification failed.");
            Report("Active");
        }

        void RunLoop()
        {
            using (var root = Registry.LocalMachine.OpenSubKey(Key, true))
            using (journal = root.CreateSubKey("Runtime", RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryOptions.Volatile))
            {
                try
                {
                    while (!stop.WaitOne(0))
                    {
                        try { Reconcile(); }
                        catch (Exception ex)
                        {
                            try { Restore(); Report("Paused: " + ex.Message); }
                            catch (Exception undo) { Report("Retry rollback: " + undo.Message); }
                        }
                        stop.WaitOne(4000);
                    }
                }
                finally
                {
                    for (int attempt = 0; ; attempt++)
                    {
                        try { Restore(); Report("Stopped"); break; }
                        catch (Exception) { if (attempt == 4) throw; Thread.Sleep(400); }
                    }
                }
            }
        }

        protected override void OnStart(string[] args)
        {
            stop.Reset();
            worker = new Thread(RunLoop) { IsBackground = true };
            worker.Start();
        }
        protected override void OnStop()
        {
            stop.Set();
            if (worker != null && !worker.Join(18000)) throw new System.TimeoutException("Route cleanup pending.");
        }
        protected override void OnShutdown() { OnStop(); }
        public static void Main()
        {
            ServiceBase.Run(new TailRouteService { ServiceName = Id, CanShutdown = true });
        }
    }
}
