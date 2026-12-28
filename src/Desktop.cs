using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace KillSwitch
{
    internal sealed class Desktop
    {
        public readonly Window Window;
        internal readonly List<AdapterRow> Rows = new List<AdapterRow>();
        readonly TextBox allow;
        readonly Button apply, disable, trial, verify;
        readonly DispatcherTimer clock = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        readonly Stopwatch elapsed = new Stopwatch();

        Engine temporary;
        System.Threading.Timer deadline;
        Forms.NotifyIcon tray;
        readonly DispatcherTimer monitor = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        readonly ConnectionMonitor connections = new ConnectionMonitor();
        bool checking, closed;
        int adapterVersion;
        readonly string settingsPath;
        readonly DispatcherTimer saveDelay = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(450) };
        bool ready, dirty, keepPrevious;
        Profile activeProfile;
        string tailUplink;

        internal void SetTailDirect(string id)
        {
            tailUplink = id;
            Find<CheckBox>("TailDirect").IsChecked = id != null;
            TailHint();
        }

        void TailHint()
        {
            var enabled = tailUplink != null;
            bool rdp = Rows.Any(r => r.Enabled && r.Choice == AdapterRow.Rdp);
            Find<Border>("TailPanel").Visibility = enabled || rdp ? Visibility.Visible : Visibility.Collapsed;
            Find<StackPanel>("TailSetup").Visibility = enabled ? Visibility.Visible : Visibility.Collapsed;
            var nic = Rows.FirstOrDefault(r => r.Device.Id == tailUplink && r.Present);
            Find<TextBlock>("TailHint").Text = !rdp ? "Выберите Tailscale в режиме «Только RDP» или снимите флажок." :
                !enabled ? "При отключении основного VPN удалённый доступ может прерваться." :
                nic == null ? "Адаптер недоступен. Снимите флажок и выберите заново." :
                nic.Device.Name + " • IPv4, TCP 443 и локальный UDP 41641. Доступ к этому ПК по RDP не расширяется.";
        }
        System.Drawing.Icon trayIcon;

        T Find<T>(string name) where T : class { return (T)Window.FindName(name); }

        Button Bind(string name, Action action)
        {
            var b = Find<Button>(name);
            b.Click += delegate { Guard(action); };
            return b;
        }

        void Guard(Action action)
        {
            try { action(); }
            catch (Exception e)
            {
                MessageBox.Show(Window, e.Message, "Windows Kill Switch", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        public Desktop(string settingsPath = null)
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("Main.xaml"))
                Window = (Window)XamlReader.Load(s);
            this.settingsPath = settingsPath;
            using (var icon = Assembly.GetExecutingAssembly().GetManifestResourceStream("App.ico"))
            {
                var frames = new System.Windows.Media.Imaging.IconBitmapDecoder(icon,
                    System.Windows.Media.Imaging.BitmapCreateOptions.PreservePixelFormat,
                    System.Windows.Media.Imaging.BitmapCacheOption.OnLoad).Frames;
                Window.Icon = frames.First(f => f.PixelWidth == 32);
                Find<Image>("AppLogo").Source = frames.First(f => f.PixelWidth == 128);
            }
            allow = Find<TextBox>("Allow");
            apply = Bind("Apply", Apply);
            disable = Bind("Disable", Disable);
            trial = Bind("Trial", Trial);
            verify = Bind("Verify", Verify);
            Bind("Refresh", () => {
                if (Confirm("Обновить данные? При включённой блокировке сохранённые настройки формы будут заменены действующими правилами."))
                    Refresh(true);
            });
            Find<TextBox>("TailPath").Text = TailDirect.Service;
            Find<CheckBox>("TailDirect").Click += delegate {
                try
                {
                    var selected = Find<CheckBox>("TailDirect").IsChecked == true;
                    SetTailDirect(selected ? TailDirect.Select().Id : null);
                    ScheduleSave();
                    UpdateStatus();
                }
                catch (Exception ex)
                {
                    SetTailDirect(null);
                    MessageBox.Show(Window, ex.Message, "Windows Kill Switch", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            };
            Bind("Import", Import);
            Bind("Export", Export);
            foreach (var name in new[] { "Dhcp", "Ndp", "Containers" })
            {
                var option = Find<CheckBox>(name);
                option.Checked += delegate { AdvancedTitle(); ScheduleSave(); };
                option.Unchecked += delegate { AdvancedTitle(); ScheduleSave(); };
            }
            monitor.Tick += delegate { UpdateStatus(); };
            Window.IsVisibleChanged += delegate {
                if (Window.IsVisible)
                {
                    monitor.Start();
                    Window.Dispatcher.BeginInvoke(new Action(UpdateStatus));
                }
                else monitor.Stop();
            };
            allow.TextChanged += delegate {
                Find<TextBlock>("Hint").Visibility = allow.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
                ScheduleSave();
            };
            saveDelay.Tick += delegate { SaveSettings(); };
            Window.Closing += (sender, args) => {
                if (!SaveSettings() && !Confirm("Не удалось сохранить настройки. Закрыть без сохранения?"))
                    args.Cancel = true;
            };
            Window.Closed += delegate {
                closed = true;
                monitor.Stop();
                saveDelay.Stop();
                if (tray != null) tray.Dispose();
                if (trayIcon != null) trayIcon.Dispose();
                EndTrial(false);
            };
            Window.StateChanged += delegate {
                if (tray != null && Window.WindowState == WindowState.Minimized) Window.Hide();
            };
            clock.Tick += delegate {
                if (elapsed.Elapsed.TotalSeconds >= 60) Guard(() => EndTrial(true));
                else trial.Content = "Завершить • " + (60 - (int)elapsed.Elapsed.TotalSeconds) + " с";
            };
        }

        async void UpdateStatus()
        {
            if (checking || closed || !Window.IsVisible || adapterVersion == 0) return;
            checking = true;
            int version = adapterVersion;
            bool showPath = tailUplink != null;
            try
            {
                var snapshot = await System.Threading.Tasks.Task.Run(() => {
                    var devices = Tunnel.All().ToArray();
                    return new { All = devices, Status = connections.Read(devices), Path = showPath ? TailDirect.TcpPath() : "",
                        Routing = showPath ? TailDirect.RoutingStatus() : "" };
                });
                if (!closed && version == adapterVersion)
                {
                    SyncAdapters(snapshot.All, snapshot.Status);
                    Find<TextBlock>("TailRoute").Text = snapshot.Path;
                    Find<TextBlock>("TailRouting").Text = snapshot.Routing;
                }
            }
            catch (Exception)
            {
                if (!closed && version == adapterVersion)
                {
                    Find<TextBlock>("TailRouting").Text = "";
                    Find<TextBlock>("TailRoute").Text = "Не удалось обновить данные о соединениях.";
                }
                if (!closed && version == adapterVersion) foreach (var row in Rows)
                    row.Status(null, LinkStatus.Unknown("Ошибка опроса Windows. Проверка повторится автоматически."));
            }
            finally
            {
                checking = false;
                if (!closed && version != adapterVersion) UpdateStatus();
            }
        }

        AdapterRow CreateRow(Tunnel device, Profile profile, SavedAdapter saved = null)
        {
            var row = new AdapterRow(device, profile, message => MessageBox.Show(Window, message, "Windows Kill Switch",
                MessageBoxButton.OK, MessageBoxImage.Warning), saved);
            row.Edited += delegate { ContainerHint(); ScheduleSave(); };
            return row;
        }

        // Keep controls, including partially entered rules. Only a matching GUID reuses a row.
        internal void SyncAdapters(Tunnel[] devices, IDictionary<string, LinkStatus> statuses)
        {
            var live = devices.ToDictionary(t => t.Id);
            var alert = Find<TextBlock>("TailHealth");
            var tail = devices.FirstOrDefault(d => d.IsTail && Rows.Any(r => r.Device.Id == d.Id && r.Enabled && r.Choice == AdapterRow.Rdp));
            LinkStatus tailStatus;
            bool confirmed = tail != null && statuses.TryGetValue(tail.Id, out tailStatus) && tailStatus.Kind == LinkKind.Connected;
            alert.Visibility = confirmed ? Visibility.Collapsed : Visibility.Visible;
            alert.Text = confirmed ? "" : "Связь с Tailscale не подтверждена. Проверьте статус клиента и исключения в VPN.";
            foreach (var row in Rows)
            {
                Tunnel device;
                LinkStatus status;
                live.TryGetValue(row.Device.Id, out device);
                statuses.TryGetValue(row.Device.Id, out status);
                row.Status(device, status);
                live.Remove(row.Device.Id);
            }
            if (live.Count == 0) { ContainerHint(); return; }
            var list = Find<StackPanel>("AdapterList");
            foreach (var device in live.Values.OrderBy(t => t.Name))
            {
                var row = CreateRow(device, new Profile());
                LinkStatus status;
                if (statuses.TryGetValue(device.Id, out status)) row.Status(device, status);
                list.Children.Add(row.View);
                Rows.Add(row);
            }
            ContainerHint();
        }

        void FileStatus(string text, bool error)
        {
            var status = Find<TextBlock>("ListStatus");
            status.Text = text;
            status.Foreground = error ? Brushes.Firebrick : Brushes.Teal;
            status.ToolTip = settingsPath;
        }

        void ScheduleSave()
        {
            if (!ready || settingsPath == null || closed) return;
            dirty = true;
            saveDelay.Stop();
            saveDelay.Start();
            FileStatus("Сохраняю…", false);
        }

        static byte[] Comparable(Profile value)
        {
            // A different display order does not mean that the user changed a rule.
            var copy = Profile.Decode(value.Encode());
            if (copy.Grants != null) copy.Grants = copy.Grants.OrderBy(g => g.Id).ToArray();
            return copy.Encode();
        }

        void SavedStatus()
        {
            bool differs = false;
            if (activeProfile != null)
            {
                try { differs = !Comparable(activeProfile).SequenceEqual(Comparable(Draft(false))); }
                catch (Exception) { differs = true; } // unfinished editor text is allowed
            }
            FileStatus(differs ? "Сохранено • есть неприменённые изменения" : "Сохранено в settings.json", differs);
        }

        internal void RestoreSettings()
        {
            if (settingsPath == null) return;
            ready = false;
            try
            {
                if (!File.Exists(settingsPath))
                {
                    dirty = true;
                    SaveSettings();
                    return;
                }
                var settings = EditorSettings.Load(settingsPath);
                SetAdapters(new Profile(), Tunnel.All(), settings.Adapters);
                allow.Text = settings.DirectConnections;
                Find<CheckBox>("Dhcp").IsChecked = settings.Dhcp;
                Find<CheckBox>("Ndp").IsChecked = settings.NeighborDiscovery;
                Find<CheckBox>("Containers").IsChecked = settings.Containers;
                SetTailDirect(settings.TailUplink);
                AdvancedTitle();
                SavedStatus();
            }
            catch (Exception ex)
            {
                keepPrevious = true;
                FileStatus("Ошибка чтения settings.json", true);
                Note("Не удалось загрузить settings.json. " + ex.Message + " При сохранении исходный файл останется в .bak.");
            }
            finally { ready = true; }
        }

        internal bool SaveSettings()
        {
            saveDelay.Stop();
            if (!dirty) return true;
            try
            {
                var snapshot = new EditorSettings {
                    DirectConnections = allow.Text,
                    TailUplink = tailUplink,
                    Dhcp = Find<CheckBox>("Dhcp").IsChecked == true,
                    NeighborDiscovery = Find<CheckBox>("Ndp").IsChecked == true,
                    Containers = Find<CheckBox>("Containers").IsChecked == true,
                    Adapters = Rows.Select(r => r.Snapshot()).Where(a => a != null).ToArray()
                };
                snapshot.Save(settingsPath, keepPrevious);
                keepPrevious = false;
                dirty = false;
                SavedStatus();
                return true;
            }
            catch (Exception ex)
            {
                FileStatus("Ошибка сохранения", true);
                Note("Не удалось сохранить настройки. " + ex.Message);
                return false;
            }
        }

        internal void SetAdapters(Profile p, IEnumerable<Tunnel> devices, SavedAdapter[] saved = null)
        {
            var list = Find<StackPanel>("AdapterList");
            var items = devices.ToDictionary(t => t.Id);
            Action<string, string> remember = (id, name) => {
                if (!String.IsNullOrEmpty(id) && !items.ContainsKey(id))
                    items.Add(id, new Tunnel { Id = id, Name = String.IsNullOrWhiteSpace(name) ? id : name,
                        Description = "Сохранённый адаптер • " + id, DirectRisk = true });
            };
            remember(p.TunnelId, p.TunnelName);
            if (p.Zyxel != null) remember(p.Zyxel.AdapterId, "Zyxel");
            if (p.Rdp != null) remember(p.Rdp.AdapterId, "Tailscale");
            foreach (var g in p.Grants ?? new AdapterGrant[0]) remember(g.Id, g.Name);
            var previous = (saved ?? new SavedAdapter[0]).ToDictionary(a => a.Id);
            foreach (var a in previous.Values) remember(a.Id, a.Name);
            var rows = items.Values.OrderBy(t => t.DirectRisk && !t.IsZyxel)
                .ThenBy(t => !t.Up).ThenBy(t => t.IsZyxel).ThenBy(t => t.Name)
                .Select(t => {
                    SavedAdapter a;
                    previous.TryGetValue(t.Id, out a);
                    return CreateRow(t, p, a);
                }).ToArray();
            adapterVersion++;
            Rows.Clear();
            list.Children.Clear();
            Rows.AddRange(rows);
            foreach (var row in Rows) list.Children.Add(row.View);
            ContainerHint();
            UpdateStatus();
        }

        void ContainerHint()
        {
            TailHint();
            bool enabled = Find<CheckBox>("Containers").IsChecked == true;
            Find<TextBlock>("ForwardWarning").Visibility = enabled ? Visibility.Visible : Visibility.Collapsed;
            var hint = Find<TextBlock>("ContainerHint");
            var full = Rows.Where(r => r.Enabled && r.Choice == AdapterRow.Full).ToArray();
            var guests = Rows.Where(r => r.Present && ContainerPolicy.Guest(r.Device)).ToArray();
            if (!enabled) hint.Text = "Оставьте vEthernet без галочек. Для опубликованных портов используйте localhost.";
            else if (!File.Exists(ContainerPolicy.Backend)) hint.Text = "Не найден com.docker.backend.exe в стандартной папке Docker Desktop.";
            else if (guests.Length == 0) hint.Text = "Запустите Docker Desktop с WSL 2 для обнаружения адаптера.";
            else if (full.Length != 1 || !full[0].Present || full[0].Device.DirectRisk || full[0].Device.IsTail || full[0].Device.IsZyxel)
                hint.Text = "Выберите только один VPN в режиме «Весь трафик».";
            else hint.Text = "Выход через " + full[0].Device.Name + ". Для локальных сервисов используйте localhost и опубликованный порт.";
            var corporate = Rows.Select(r => r.CorporateSubnets).FirstOrDefault(s => s != null);
            try
            {
                var conflict = guests.FirstOrDefault(r => ContainerPolicy.Overlap(r.Device.GuestSubnet, corporate));
                if (conflict != null)
                    hint.Text += "\nСеть " + conflict.Device.GuestSubnet + " пересекается с сетью Zyxel. Доступ по IP может не работать.";
            }
            catch (FormatException) { /* Incomplete profiles are checked before applying. */ }
        }

        void AdvancedTitle()
        {
            ContainerHint();
            Find<Expander>("Advanced").Header = "Сетевые настройки и профили" +
                (Find<CheckBox>("Dhcp").IsChecked == true ? "  •  DHCP" : "") +
                (Find<CheckBox>("Ndp").IsChecked == true ? "  •  NDP" : "");
        }

        internal void SetDraft(Profile p)
        {
            SetAdapters(p, Tunnel.All());
            allow.Text = String.Join(Environment.NewLine, p.Allow);
            Find<CheckBox>("Dhcp").IsChecked = p.Dhcp;
            Find<CheckBox>("Ndp").IsChecked = p.NeighborDiscovery;
            Find<CheckBox>("Containers").IsChecked = p.Containers;
            SetTailDirect(p.TailUplink);
            AdvancedTitle();
            ScheduleSave();
        }

        internal Profile Draft(bool validate = true)
        {
            var p = new Profile {
                TailUplink = tailUplink,
                Allow = allow.Text.Split(new[] {'\r','\n'}, StringSplitOptions.RemoveEmptyEntries)
                    .Where(x => !String.IsNullOrWhiteSpace(x)).ToArray(),
                Dhcp = Find<CheckBox>("Dhcp").IsChecked == true,
                NeighborDiscovery = Find<CheckBox>("Ndp").IsChecked == true,
                Containers = Find<CheckBox>("Containers").IsChecked == true
            };
            var grants = new List<AdapterGrant>();
            foreach (var row in Rows) row.Collect(p, grants);
            if (grants.Count > 0) p.Grants = grants.ToArray();
            if (validate) p.Validate();
            return p;
        }

        void Note(string value) { Find<TextBlock>("Message").Text = value; }

        internal void Display(State current)
        {

            activeProfile = current.Trial ? null : current.Profile;
            if (ready && !dirty) SavedStatus();
            Find<TextBlock>("Headline").Text = current.Caption;
            Find<Ellipse>("Dot").Fill = current.Warning != "" ? Brushes.Orange :
                current.Installed ? Brushes.Turquoise : Brushes.LightSteelBlue;
            Find<TextBlock>("Subtitle").Text = current.Warning != "" ? current.Warning :
                !current.Installed ? "Прямой доступ в сеть не ограничен этой программой." :
                current.Trial ? "При завершении теста временные фильтры удалятся." :
                current.MainOffline ? "Основной VPN отключён. Проверьте доступность подключений." :
                "После закрытия и перезагрузки • Фильтров WFP — " + current.Count;
            disable.Visibility = current.Installed && !current.Trial ? Visibility.Visible : Visibility.Collapsed;
            apply.Content = current.Installed ? "Применить" : "Включить";
            apply.IsEnabled = verify.IsEnabled = !current.Trial;
            trial.IsEnabled = !current.Installed || temporary != null;
            Find<Button>("Refresh").IsEnabled = temporary == null;
            Find<StackPanel>("Editor").IsEnabled = !current.Trial;
            if (tray != null) tray.Text = "Windows Kill Switch • " + current.Caption;
            Note(current.Trial ? "Проверьте доступ к VPN и исключениям. Тест не включает загрузочные правила." :
                "Настройки сохраняются автоматически. Для изменения правил требуется подтверждение.");
        }

        internal void Refresh(bool load)
        {
            try
            {
                State current;
                using (var engine = new Engine()) current = engine.Read();
                Display(current);
                if (Rows.Count == 0 && !ready)
                {
                    SetDraft(activeProfile ?? new Profile());
                    RestoreSettings();
                }
                else if (load && activeProfile != null) SetDraft(activeProfile);
                else if (load) UpdateStatus();
            }
            catch
            {
                Find<TextBlock>("Headline").Text = "Состояние неизвестно";
                Find<TextBlock>("Subtitle").Text = "Обновите данные или запустите Recovery.exe.";
                apply.IsEnabled = trial.IsEnabled = verify.IsEnabled = false;
                throw;
            }
        }

        bool Confirm(string text)
        {
            return MessageBox.Show(Window, text, "Windows Kill Switch", MessageBoxButton.YesNo,
                MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;
        }

        string Summary(Profile p)
        {
            p.Resolve();
            var devices = AdapterGrant.Resolve(p);
            var grants = p.Grants ?? new AdapterGrant[0];
            var names = grants.Select(g => g.Summary()).ToList();
            if (p.Containers)
            {
                var vpn = ContainerPolicy.SelectVpn(p, Tunnel.All());
                names.Add("Docker Desktop и WSL 2 через " + vpn.Name +
                    ". Остальная IP-пересылка Windows блокируется, включая другие виртуальные сети.");
            }
            if (p.TailUplink != null)
                names.Add("Прямой IPv4 для tailscaled.exe через " + TailDirect.Select(p.TailUplink).Name +
                    " (TCP 443, локальный UDP 41641). Маршрут выбирает Windows с учётом настроек Amnezia.");
            if (p.TunnelId != "") names.Insert(0, p.TunnelName + " — весь трафик");
            var risk = grants.Where(g => g.Full && devices[g.Id].DirectRisk).Select(g => g.Name).ToArray();
            return (risk.Length == 0 ? "" : "ВНИМАНИЕ! Возможен прямой интернет без VPN через " +
                String.Join(", ", risk) + ".\n\n") +
                (names.Count == 0 ? "Только исключения и специальные режимы" : String.Join("\n", names)) +
                (p.Zyxel == null ? "" : "\nТолько через Zyxel — " + String.Join(", ", p.Zyxel.Networks)) +
                (p.Zyxel == null ? "" : p.Zyxel.Direct == null ?
                    "\nШлюз Zyxel через " + (p.Zyxel.ViaName ?? "основной VPN") + ". Прямое разрешение для шлюза не добавляется." :
                    "\nШлюз Zyxel напрямую для всех приложений — " + p.Zyxel.Direct) +
                (p.Rdp == null ? "" : "\nRDP через Tailscale — " + (p.Rdp.AllClients ?
                    "все устройства вашей сети" : p.Rdp.Peer) + " → " + p.Rdp.Local +
                    (p.Rdp.Local6 == null ? "" : " / " + p.Rdp.Local6) + " (TCP/UDP 3389)") +
                "\nИсключений — " + p.Allow.Length + (p.Dhcp ? "  •  DHCP" : "") + (p.NeighborDiscovery ? "  •  NDP" : "") +
                (p.Allow.Length == 0 ? "" : "\n" + String.Join(", ", p.Allow.Take(6)) + (p.Allow.Length > 6 ? " …" : "")) +
                "\n\nМогут прерваться интернет, удалённый доступ и связь с локальной сетью.";
        }

        void Apply()
        {
            var p = Draft();
            if (!Confirm(Summary(p) + "\n\nБлокировка сохранится после перезагрузки. Откат — Recovery.exe.\nПрименить правила для всех пользователей?")) return;
            using (var engine = new Engine()) engine.Apply(p);
            Refresh(false);
        }

        void Disable()
        {
            if (!Confirm("Снять постоянную блокировку и разрешить прямой выход в сеть?")) return;
            using (var engine = new Engine()) engine.Remove();
            Refresh(false);
        }

        void Verify()
        {
            using (var engine = new Engine()) engine.Apply(Draft(), true);
            Note("WFP приняла правила. Транзакция отменена, соединения не проверялись.");
        }

        void Trial()
        {
            if (temporary != null) { EndTrial(true); return; }
            var p = Draft();
            if (!Confirm(Summary(p) + "\n\nВключить временную блокировку на 60 секунд?")) return;
            var session = new Engine(true);
            try
            {
                session.Apply(p);
                temporary = session;
                elapsed.Restart();
                // A separate timer also closes the dynamic session if the UI stalls.
                deadline = new System.Threading.Timer(delegate {
                    try { session.Dispose(); }
                    catch { /* The UI checks the WFP state when the timer expires. */ }
                }, null, 60000, System.Threading.Timeout.Infinite);
                clock.Start();
                Refresh(false);
            }
            catch
            {
                session.Dispose();
                EndTrial(false);
                throw;
            }
        }

        void EndTrial(bool refresh)
        {
            clock.Stop();
            if (deadline != null) deadline.Dispose();
            deadline = null;
            if (temporary != null) temporary.Dispose();
            temporary = null;
            trial.Content = "Тест на 60 с";
            if (refresh) Refresh(false);
        }

        void Import()
        {
            var d = new OpenFileDialog { Filter = "Профиль JSON|*.json" };
            if (d.ShowDialog(Window) == true)
            {
                SetDraft(Profile.Load(d.FileName));
                Note("Профиль загружен для редактирования. Правила в Windows не изменились.");
            }
        }

        void Export()
        {
            var p = Draft();
            var d = new SaveFileDialog { Filter = "Профиль JSON|*.json", FileName = "kill-switch.json" };
            if (d.ShowDialog(Window) == true)
            {
                File.WriteAllBytes(d.FileName, p.Encode());
                Note("Настройки из формы сохранены в JSON.");
            }
        }

        void Run()
        {
            Window.MaxHeight = SystemParameters.WorkArea.Height;
            using (var icon = Assembly.GetExecutingAssembly().GetManifestResourceStream("App.ico"))
                trayIcon = new System.Drawing.Icon(icon, 32, 32);
            tray = new Forms.NotifyIcon { Icon = trayIcon, Visible = true };
            tray.Click += delegate {
                Window.Show();
                Window.WindowState = WindowState.Normal;
                Window.Activate();
                Guard(() => Refresh(false));
            };
            Window.Loaded += delegate { Guard(() => Refresh(true)); };
            new Application().Run(Window);
        }

        [STAThread]
        public static void Main()
        {
            try
            {
                var dir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Windows Kill Switch");
                new Desktop(System.IO.Path.Combine(dir, "settings.json")).Run();
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message + "\nДля снятия блокировки запустите Recovery.exe.", "Windows Kill Switch");
            }
        }
    }
}
