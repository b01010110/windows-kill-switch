using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace KillSwitch
{
    internal sealed class State
    {
        public bool Installed, Trial;
        public bool MainOffline;
        public Profile Profile;
        public string Warning = "";
        public int Count;
        public string Caption
        {
            get
            {
                if (!Installed) return "Блокировка выключена";
                if (Warning != "") return "Проверьте фильтры";
                return Trial ? "Временная блокировка" : "Блокировка включена";
            }
        }
    }

    internal sealed class Engine : IDisposable
    {
        IntPtr handle;
        readonly bool trial;
        static readonly IntPtr Null = IntPtr.Zero;

        static void Check(uint error, string operation)
        {
            if (error == 0) return;
            string reason = error == 5 ? "Требуются права администратора." :
                new Win32Exception(unchecked((int)error)).Message;
            throw new InvalidOperationException(operation + " (0x" + error.ToString("X8") + "). " + reason);
        }

        public static bool IsAdmin
        {
            get { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
        }

        public Engine(bool temporary = false)
        {
            trial = temporary;
            var session = new Native.Session { Flags = trial ? 1u : 0u, Timeout = 5000 };
            Check(Native.FwpmEngineOpen0(Null, 10, Null, ref session, out handle), "Открытие WFP");
        }

        public void Dispose()
        {
            IntPtr old = System.Threading.Interlocked.Exchange(ref handle, Null);
            if (old != Null) Check(Native.FwpmEngineClose0(old), "Закрытие WFP");
        }

        void Transaction(Action body, bool dryRun)
        {
            if (!IsAdmin) throw new InvalidOperationException("Нужны права администратора.");
            Check(Native.FwpmTransactionBegin0(handle, 0), "Начало транзакции");
            bool committed = false;
            try
            {
                body();
                if (!dryRun)
                {
                    Check(Native.FwpmTransactionCommit0(handle), "Применение фильтров");
                    committed = true;
                }
            }
            finally
            {
                if (!committed) Check(Native.FwpmTransactionAbort0(handle), "Отмена транзакции");
            }
        }

        bool Installed(out bool temporary)
        {
            temporary = false;
            Guid key = Native.ProviderKey;
            IntPtr ptr;
            uint rc = Native.FwpmProviderGetByKey0(handle, ref key, out ptr);
            if (rc == Native.ProviderMissing) return false;
            Check(rc, "Чтение провайдера WFP");
            try
            {
                var p = (Native.Provider)Marshal.PtrToStructure(ptr, typeof(Native.Provider));
                temporary = (p.Flags & Native.Persistent) == 0;
                return true;
            }
            finally { Native.FwpmFreeMemory0(ref ptr); }
        }

        internal static Native.Template FilterQuery(Arena arena, Layer layer)
        {
            // A non-null FWPM_FILTER_ENUM_TEMPLATE0 needs a real layerKey.
            // Guid.Empty is not a wildcard and causes FWP_E_LAYER_NOT_FOUND.
            return new Native.Template {
                Provider = arena.Bytes(Native.ProviderKey.ToByteArray()),
                Layer = layer.Key,
                Flags = 0x08 | 0x10, // include boot-time and disabled filters
                Actions = UInt32.MaxValue
            };
        }

        // Callback pointers are only valid until FwpmFreeMemory0.
        void Visit(Action<Native.Filter> visit)
        {
            using (var a = new Arena())
            foreach (var layer in Layer.Managed)
            {
                var query = FilterQuery(a, layer);
                IntPtr cursor;
                Check(Native.FwpmFilterCreateEnumHandle0(handle, ref query, out cursor), "Поиск фильтров " + layer.Label);
                try
                {
                    uint count;
                    do
                    {
                        IntPtr page;
                        Check(Native.FwpmFilterEnum0(handle, cursor, 128, out page, out count), "Чтение фильтров " + layer.Label);
                        try
                        {
                            for (int i = 0; i < count; i++)
                            {
                                var ptr = Marshal.ReadIntPtr(page, i * IntPtr.Size);
                                var f = (Native.Filter)Marshal.PtrToStructure(ptr, typeof(Native.Filter));
                                if (f.Layer == layer.Key && f.SubLayer == Native.SubKey && f.Provider != Null &&
                                    (Guid)Marshal.PtrToStructure(f.Provider, typeof(Guid)) == Native.ProviderKey)
                                    visit(f);
                            }
                        }
                        finally { if (page != Null) Native.FwpmFreeMemory0(ref page); }
                    } while (count == 128);
                }
                finally { Native.FwpmFilterDestroyEnumHandle0(handle, cursor); }
            }
        }

        // General adapter rules can have exactly the same condition counts as the
        // Zyxel and Tailscale presets. Compare the actual per-layer permit bindings
        // with the generated ones, independent of WFP enumeration order.
        internal static string Binding(Native.Filter f, out ulong luid)
        {
            luid = 0;
            var fields = new List<string>();
            for (int i = 0; i < f.Count; i++)
            {
                var ptr = f.Conditions + i * Marshal.SizeOf(typeof(Native.Condition));
                var c = (Native.Condition)Marshal.PtrToStructure(ptr, typeof(Native.Condition));
                if (c.Field == Native.LocalInterface && c.Value.Type == Native.Kind.UInt64)
                    luid = unchecked((ulong)Marshal.ReadInt64(c.Value.Data));
                var field = c.Field.ToString();
                if (c.Field == Native.ForwardInterface && c.Value.Type == Native.Kind.UInt64)
                    field += "=" + Marshal.ReadInt64(c.Value.Data);
                if (c.Field == Native.AppId && c.Value.Type == Native.Kind.ByteBlob)
                {
                    var app = (Native.Blob)Marshal.PtrToStructure(c.Value.Data, typeof(Native.Blob));
                    if (app.Size == 0 || app.Size > 65536) throw new FormatException("Некорректный AppId.");
                    byte[] bytes = new byte[app.Size];
                    Marshal.Copy(app.Data, bytes, 0, bytes.Length);
                    field += "=" + Convert.ToBase64String(bytes);
                }
                if ((c.Field == Native.Destination || c.Field == Native.Remote || c.Field == Native.Local) && c.Value.Type == Native.Kind.V4Mask)
                    field += "=" + Marshal.ReadInt64(c.Value.Data);
                if (c.Field == Native.Flags)
                    field += "=" + c.Match + "/" + unchecked((uint)c.Value.Data.ToInt64());
                if (c.Field == Native.Protocol || c.Field == Native.RemotePort || c.Field == Native.LocalPort)
                    field += "=" + (c.Value.Data.ToInt64() & (c.Field == Native.Protocol ? 255 : 65535));
                fields.Add(field);
            }
            return f.Layer + "/" + luid + "/" + String.Join(",", fields.OrderBy(s => s, StringComparer.Ordinal));
        }

        public State Read()
        {
            var s = new State();
            s.Installed = Installed(out s.Trial);
            if (!s.Installed) return s;
            var blocks = new HashSet<Guid>();
            var boots = new HashSet<Guid>();
            var unrestricted = new HashSet<ulong>();
            var bindings = new List<string>();
            var guestBlocks = new List<string>();
            byte[] data = null;
            Visit(f => {
                s.Count++;
                bool boot = (f.Flags & Native.BootTime) != 0;
                bool extra = Layer.Managed.Any(l => (l.IsAle || l.IsForward) && l.Key == f.Layer);
                if (extra && f.Action == Native.Block && (f.Flags & Native.Disabled) == 0 &&
                    (s.Trial || boot || (f.Flags & Native.Persistent) != 0))
                {
                    ulong ignored;
                    guestBlocks.Add(boot + "/" + Binding(f, out ignored));
                }
                if (f.Action == Native.Block && f.Count == 1)
                {
                    var c = (Native.Condition)Marshal.PtrToStructure(f.Conditions, typeof(Native.Condition));
                    if (c.Field == Native.Flags && c.Match == 8 && c.Value.Type == Native.Kind.UInt32 &&
                        unchecked((uint)c.Value.Data.ToInt64()) == 1)
                    {
                        if (boot) boots.Add(f.Layer);
                        else if ((f.Flags & Native.Disabled) == 0 && (s.Trial || (f.Flags & Native.Persistent) != 0))
                            blocks.Add(f.Layer);
                    }
                }
                if (f.Data.Size > 0 && f.Data.Size <= 65536 && f.Data.Data != Null)
                {
                    data = new byte[f.Data.Size];
                    Marshal.Copy(f.Data.Data, data, 0, data.Length);
                }
                if (f.Action == Native.Permit)
                {
                    ulong id;
                    bindings.Add(Binding(f, out id));
                    if (!extra && f.Count == 1 && id != 0) unrestricted.Add(id);
                }
            });
            try
            {
                if (data == null) throw new FormatException("Не найден профиль.");
                s.Profile = Profile.Decode(data);
                ulong live = s.Profile.Resolve(true);
                s.MainOffline = live == 0 && s.Profile.TunnelId != "";
                if (s.MainOffline && unrestricted.Count == 1) live = unrestricted.Single();
                var expected = Rule.Build(s.Profile, live, s.Trial);
                if (Layer.All.Any(l => !blocks.Contains(l.Key) || (!s.Trial && !boots.Contains(l.Key))) ||
                    expected.Count != s.Count)
                    throw new InvalidOperationException("Неполный набор фильтров. Повторно примените настройки.");
                var wanted = new List<string>();
                var expectedBlocks = new List<string>();
                foreach (var r in expected.Where(r => r.Block && (r.Layer.IsForward || r.Layer.IsAle)))
                using (var a = new Arena())
                {
                    ulong ignored;
                    expectedBlocks.Add(r.Boot + "/" + Binding(a.Pack(r, s.Trial, null), out ignored));
                }
                if (!guestBlocks.OrderBy(v => v, StringComparer.Ordinal).SequenceEqual(expectedBlocks.OrderBy(v => v, StringComparer.Ordinal)))
                    throw new InvalidOperationException("Проверьте правила приложений и пересылки. Примените настройки заново.");
                foreach (var r in expected.Where(r => !r.Block))
                using (var a = new Arena())
                {
                    ulong id;
                    wanted.Add(Binding(a.Pack(r, s.Trial, null), out id));
                }
                if (!bindings.OrderBy(v => v, StringComparer.Ordinal).SequenceEqual(wanted.OrderBy(v => v, StringComparer.Ordinal)))
                    throw new InvalidOperationException("Изменились адаптеры или правила. Проверьте профиль и примените его заново.");
            }
            catch (Exception ex) { s.Warning = ex.Message; }
            return s;
        }

        void CreateOwner()
        {
            using (var a = new Arena())
            {
                var name = a.Title("Windows Kill Switch");
                var p = new Native.Provider { Key = Native.ProviderKey, Display = name, Flags = trial ? 0 : Native.Persistent };
                Check(Native.FwpmProviderAdd0(handle, ref p, Null), "Создание провайдера");
                var sub = new Native.SubLayer { Key = Native.SubKey, Provider = a.Bytes(p.Key.ToByteArray()),
                    Display = name, Flags = p.Flags, Weight = 0xF000 };
                Check(Native.FwpmSubLayerAdd0(handle, ref sub, Null), "Создание подуровня");
            }
        }

        void ClearFilters()
        {
            var keys = new List<Guid>();
            Visit(f => keys.Add(f.Key));
            foreach (var id in keys)
            {
                Guid key = id;
                Check(Native.FwpmFilterDeleteByKey0(handle, ref key), "Удаление фильтра");
            }
        }

        public void Apply(Profile profile, bool dryRun = false)
        {
            var rules = Rule.Build(profile, profile.Resolve(), trial);
            byte[] config = profile.Encode();
            if (config.Length > 65536) throw new FormatException("Профиль больше 64 КБ.");
            Transaction(() => {
                bool temporary;
                if (Installed(out temporary))
                {
                    if (temporary || trial) throw new InvalidOperationException("Сначала завершите текущую блокировку.");
                    ClearFilters();
                }
                else CreateOwner();

                foreach (var r in rules)
                using (var arena = new Arena())
                {
                    // Keep the active profile in WFP, in the very same transaction.
                    var filter = arena.Pack(r, trial, r.Block && !r.Boot && !r.Corporate && !r.Tailscale &&
                        r.Layer == Layer.All[0] ? config : null);
                    ulong id;
                    Check(Native.FwpmFilterAdd0(handle, ref filter, Null, out id), "Добавление " + r.Name);
                }
                // Validate the in-transaction snapshot before making any change visible.
                var snapshot = Read();
                if (!snapshot.Installed || snapshot.Trial != trial || snapshot.Count != rules.Count ||
                    snapshot.Warning != "")
                    throw new InvalidOperationException("Ошибка проверки добавленных фильтров. " + snapshot.Warning);
                if (dryRun) RemoveOwner();
            }, dryRun);
        }

        void RemoveOwner()
        {
            ClearFilters();
            var subKey = Native.SubKey;
            uint rc = Native.FwpmSubLayerDeleteByKey0(handle, ref subKey);
            if (rc != Native.SubLayerMissing) Check(rc, "Удаление подуровня");
            var providerKey = Native.ProviderKey;
            Check(Native.FwpmProviderDeleteByKey0(handle, ref providerKey), "Удаление провайдера");
        }

        public void Remove()
        {
            Transaction(() => {
                bool temporary;
                if (!Installed(out temporary)) return;
                if (temporary) throw new InvalidOperationException("Закройте окно теста или дождитесь окончания 60 секунд.");
                RemoveOwner();
            }, false);
        }
    }
}
