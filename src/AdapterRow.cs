using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;

namespace KillSwitch
{
    internal sealed class AdapterRow
    {
        internal const string Full = "Весь трафик", Custom = "По списку", Company = "Сети Zyxel", Rdp = "Только RDP";
        internal readonly FrameworkElement View;
        internal Tunnel Device { get; private set; }
        internal readonly CheckBox Check;
        internal readonly ComboBox Mode;
        internal readonly TextBox Limits;
        internal bool Enabled { get { return Check.IsChecked == true; } }
        internal string Choice { get { return (string)Mode.SelectedItem; } }
        internal bool Present { get; private set; }
        internal string[] CorporateSubnets
        {
            get { return Enabled && Choice == Company && company != null ? company.Networks : null; }
        }
        readonly bool originalMain;
        CorporateNetwork company;
        TailRdp tail;
        string last;
        bool updating;
        bool remembered;
        readonly Action<string> warn;
        internal event Action Edited;

        T Get<T>(string name) where T : class { return (T)View.FindName(name); }

        internal AdapterRow(Tunnel device, Profile p, Action<string> warning, SavedAdapter saved = null)
        {
            Device = device;
            warn = warning;
            remembered = saved != null;
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("AdapterRow.xaml"))
                View = (FrameworkElement)XamlReader.Load(stream);
            Check = Get<CheckBox>("Trust");
            Mode = Get<ComboBox>("Mode");
            Limits = Get<TextBox>("Limits");
            ShowDevice(device);
            originalMain = saved == null ? device.Id == p.TunnelId : saved.Main;
            if (p.Zyxel != null && p.Zyxel.AdapterId == device.Id) company = p.Zyxel;
            if (p.Rdp != null && p.Rdp.AdapterId == device.Id) tail = p.Rdp;
            var grant = (p.Grants ?? new AdapterGrant[0]).SingleOrDefault(g => g.Id == device.Id);
            if (saved != null)
            {
                company = saved.Zyxel;
                tail = saved.Rdp;
            }
            if (device.IsZyxel || company != null || (saved != null && saved.Mode == Company)) Mode.Items.Add(Company);
            if (device.IsTail || tail != null || (saved != null && saved.Mode == Rdp)) Mode.Items.Add(Rdp);
            Mode.Items.Add(Full);
            Mode.Items.Add(Custom);
            last = saved != null ? saved.Mode : originalMain ? Full : grant != null ? (grant.Full ? Full : Custom) :
                company != null ? Company : tail != null ? Rdp : DefaultMode();
            Mode.SelectedItem = last;
            if (saved != null) Limits.Text = saved.Limits;
            else if (grant != null) Limits.Text = String.Join(Environment.NewLine, grant.Limits);
            Check.IsChecked = saved != null ? saved.Enabled : originalMain || grant != null || company != null || tail != null;
            Check.Click += delegate { Change(false); };
            Mode.SelectionChanged += delegate { Change(false); };
            Limits.TextChanged += delegate { NotifyEdit(); };
            Get<Button>("Detect").Click += delegate { Change(true); };
            Status(device.Luid == 0 ? null : device);
            Render();
        }

        string DefaultMode()
        {
            return Device.IsZyxel ? Company : Device.IsTail ? Rdp : Device.DirectRisk ? Custom : Full;
        }

        void NotifyEdit()
        {
            remembered = true;
            if (Edited != null) Edited();
        }

        internal SavedAdapter Snapshot()
        {
            // Do not accumulate rows for every transient, untouched Windows interface.
            if (!remembered && !Enabled && !originalMain && Choice == DefaultMode() && Limits.Text.Length == 0 &&
                company == null && tail == null) return null;
            return new SavedAdapter { Id = Device.Id, Name = Device.Name, Main = originalMain,
                Enabled = Enabled, Mode = Choice, Limits = Limits.Text, Zyxel = company, Rdp = tail };
        }

        void ShowDevice(Tunnel device)
        {
            Get<TextBlock>("Title").Text = device.Name;
            Get<TextBlock>("Driver").Text = device.Description;
            Check.ToolTip = device.Name + "\n" + device.Description + "\n" + device.Id;
            Get<TextBlock>("Driver").ToolTip = device.Description;
        }

        internal void Status(Tunnel live, LinkStatus observation = null)
        {
            Present = live != null;
            if (live != null)
            {
                if (live.Id != Device.Id) throw new ArgumentException("Другой идентификатор адаптера.");
                if (live.Name != Device.Name || live.Description != Device.Description) ShowDevice(live);
                bool changed = live.IsZyxel != Device.IsZyxel || live.IsTail != Device.IsTail ||
                    live.DirectRisk != Device.DirectRisk;
                Device = live;
                if (changed)
                {
                    if (live.IsZyxel && !Mode.Items.Contains(Company)) Mode.Items.Add(Company);
                    if (live.IsTail && !Mode.Items.Contains(Rdp)) Mode.Items.Add(Rdp);
                    Render();
                }
            }
            var state = Get<TextBlock>("State");
            var adapter = Get<TextBlock>("InterfaceState");
            var status = observation ?? LinkStatus.Basic(live);
            bool connected = status.Kind == LinkKind.Connected || (status.Kind == LinkKind.Interface && live != null && live.Up);
            bool off = status.Kind == LinkKind.Disconnected || status.Kind == LinkKind.Missing ||
                (status.Kind == LinkKind.Interface && !connected);
            state.Text = status.Label;
            state.Foreground = connected ? Brushes.Teal : off ? Brushes.SlateGray : Brushes.SaddleBrown;
            Get<System.Windows.Shapes.Ellipse>("StatusDot").Fill = state.Foreground;
            Get<StackPanel>("StatusPanel").ToolTip = status.Detail;
            adapter.Text = ConnectionMonitor.Subtitle(live);
            adapter.Visibility = adapter.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        void Change(bool force)
        {
            if (updating) return;
            updating = true;
            try
            {
                if (Enabled && Choice == Company && (company == null || force))
                {
                    var found = CorporateNetwork.CaptureCurrent();
                    if (found.AdapterId != Device.Id) throw new InvalidOperationException("Выбран другой адаптер Zyxel.");
                    company = found;
                }
                if (Enabled && Choice == Rdp && (tail == null || force))
                {
                    var found = TailRdp.Capture(null);
                    if (found.AdapterId != Device.Id) throw new InvalidOperationException("Выбран другой адаптер Tailscale.");
                    tail = found;
                }
                last = Choice;
            }
            catch (Exception ex)
            {
                if (last != Choice) Mode.SelectedItem = last;
                else if (!force) Check.IsChecked = false;
                warn(ex.Message);
            }
            finally { Render(); updating = false; }
            NotifyEdit();
        }

        void Render()
        {
            var info = Get<TextBlock>("Info");
            bool preset = Choice == Rdp || Choice == Company;
            bool caution = Enabled && Choice == Full && (Device.DirectRisk || Device.IsTail || Device.IsZyxel);
            Get<StackPanel>("FilterPanel").Visibility = Enabled && Choice == Custom ? Visibility.Visible : Visibility.Collapsed;
            Get<DockPanel>("Extra").Visibility = Enabled && (preset || caution) ? Visibility.Visible : Visibility.Collapsed;
            Get<Button>("Detect").Visibility = preset ? Visibility.Visible : Visibility.Collapsed;
            info.Foreground = caution ? Brushes.SaddleBrown : Brushes.Teal;
            if (!Enabled) return;
            if (Choice == Rdp && tail != null)
                info.Text = (tail.AllClients ? "Все клиенты Tailscale" : "Один клиент • «Обновить» разрешит всех") +
                    "  ·  TCP/UDP 3389  ·  Этот ПК " + tail.Local;
            else if (Choice == Company && company != null)
                info.Text = (company.Direct == null ? "Через " + (company.ViaName ?? "основной VPN") +
                    " • Без этого VPN связь с Zyxel может прерваться" : "Шлюз напрямую • " + company.Direct) +
                    "\n" + String.Join(", ", company.Networks);
            else if (caution)
                info.Text = Device.IsTail ? "Разрешены все порты и адреса Tailscale, включая выходной узел." :
                    Device.IsZyxel ? "Без привязки корпоративных сетей и без автоматического разрешения шлюза." :
                    "Возможен прямой доступ в интернет в обход VPN.";
        }

        internal void Collect(Profile p, List<AdapterGrant> grants)
        {
            if (!Enabled) return;
            if (Choice == Company)
            {
                if (company == null || p.Zyxel != null) throw new FormatException("Проверьте выбранный адаптер Zyxel.");
                p.Zyxel = company;
            }
            else if (Choice == Rdp)
            {
                if (tail == null || p.Rdp != null) throw new FormatException("Проверьте выбранный адаптер Tailscale.");
                p.Rdp = tail;
            }
            else if (Choice == Full && originalMain)
            {
                p.TunnelId = Device.Id;
                p.TunnelName = Device.Name;
            }
            else
            {
                grants.Add(new AdapterGrant { Id = Device.Id, Name = Device.Name, Full = Choice == Full,
                    Limits = Choice == Full ? new string[0] : Limits.Text.Split(new[] {'\r','\n'}, StringSplitOptions.RemoveEmptyEntries)
                    .Where(s => !String.IsNullOrWhiteSpace(s)).ToArray() });
            }
        }
    }
}
