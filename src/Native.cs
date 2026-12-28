using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace KillSwitch
{
    // Windows SDK fwpmtypes.h, fwptypes.h and fwpmu.h. Compiled for x64 only.
    internal static class Native
    {
        public const uint Persistent = 1, BootTime = 2, Disabled = 32;
        public const uint Block = 0x1001, Permit = 0x1002;
        public const uint ProviderMissing = 0x80320005, SubLayerMissing = 0x80320007;
        public static readonly Guid ProviderKey = new Guid("2e668684-2bf4-478b-bdfb-bafdcdae1126");
        public static readonly Guid SubKey = new Guid("b8313c8f-f50d-47ab-9b20-e296e6a6b239");
        public static readonly Guid Remote = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
        public static readonly Guid Local = new Guid("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");
        public static readonly Guid LocalInterface = new Guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
        public static readonly Guid ForwardInterface = new Guid("1076b8a5-6323-4c5e-9810-e8d3fc9e6136");
        public static readonly Guid Destination = new Guid("2d79133b-b390-45c6-8699-acaceaafed33");
        public static readonly Guid AppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
        public static readonly Guid Protocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
        public static readonly Guid LocalPort = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");
        public static readonly Guid RemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
        public static readonly Guid Flags = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");

        public struct Display { public IntPtr Name, Description; }
        public struct Blob { public uint Size; public IntPtr Data; }
        public struct Session
        {
            public Guid Key;
            public Display Display;
            public uint Flags, Timeout, Pid;
            public IntPtr Sid, User;
            public int Kernel;
        }
        public struct Provider
        {
            public Guid Key;
            public Display Display;
            public uint Flags;
            public Blob Data;
            public IntPtr Service;
        }
        public struct SubLayer
        {
            public Guid Key;
            public Display Display;
            public uint Flags;
            public IntPtr Provider;
            public Blob Data;
            public ushort Weight;
        }
        public enum Kind : uint { UInt8 = 1, UInt16 = 2, UInt32 = 3, UInt64 = 4, ByteBlob = 12, V4Mask = 256, V6Mask = 257 }
        public struct Value
        {
            public Kind Type;
            public IntPtr Data;
            public Value(Kind type, IntPtr data) { Type = type; Data = data; }
        }
        public struct Condition
        {
            public Guid Field;
            public uint Match;
            public Value Value;
            public Condition(Guid field, Kind type, IntPtr data, uint match = 0)
            {
                Field = field;
                Match = match;
                Value = new Value(type, data);
            }
        }
        public struct Filter
        {
            public Guid Key;
            public Display Display;
            public uint Flags;
            public IntPtr Provider;
            public Blob Data;
            public Guid Layer, SubLayer;
            public Value Weight;
            public uint Count;
            public IntPtr Conditions;
            public uint Action;
            public Guid ActionKey;
            public ulong ContextLow, ContextHigh;
            public IntPtr Reserved;
            public ulong Id;
            public Value Effective;
        }
        public struct Template
        {
            public IntPtr Provider;
            public Guid Layer;
            public uint EnumType, Flags;
            public IntPtr Context;
            public uint Count;
            public IntPtr Conditions;
            public uint Actions;
            public IntPtr Callout;
        }

        const string Dll = "fwpuclnt.dll";
        [DllImport(Dll, CharSet=CharSet.Unicode, ExactSpelling=true)]
        public static extern uint FwpmGetAppIdFromFileName0(string file, out IntPtr appId);
        [DllImport(Dll)] public static extern uint FwpmEngineOpen0(IntPtr server, uint auth, IntPtr identity, ref Session session, out IntPtr engine);
        [DllImport(Dll)] public static extern uint FwpmEngineClose0(IntPtr engine);
        [DllImport(Dll)] public static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
        [DllImport(Dll)] public static extern uint FwpmTransactionAbort0(IntPtr engine);
        [DllImport(Dll)] public static extern uint FwpmTransactionCommit0(IntPtr engine);
        [DllImport(Dll)] public static extern uint FwpmProviderAdd0(IntPtr engine, ref Provider provider, IntPtr sd);
        [DllImport(Dll)] public static extern uint FwpmProviderGetByKey0(IntPtr engine, ref Guid key, out IntPtr provider);
        [DllImport(Dll)] public static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport(Dll)] public static extern uint FwpmSubLayerAdd0(IntPtr engine, ref SubLayer layer, IntPtr sd);
        [DllImport(Dll)] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport(Dll)] public static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr sd, out ulong id);
        [DllImport(Dll)] public static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport(Dll)] public static extern uint FwpmFilterCreateEnumHandle0(IntPtr engine, ref Template template, out IntPtr handle);
        [DllImport(Dll)] public static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engine, IntPtr handle);
        [DllImport(Dll)] public static extern uint FwpmFilterEnum0(IntPtr engine, IntPtr handle, uint limit, out IntPtr entries, out uint count);
        [DllImport(Dll)] public static extern void FwpmFreeMemory0(ref IntPtr pointer);
    }

    // WFP copies inputs during Add. Keep nested arrays, UTF-16 strings and
    // pointer-valued unions alive together until that call has returned.
    internal sealed class Arena : IDisposable
    {
        readonly List<IntPtr> allocations = new List<IntPtr>();
        IntPtr Alloc(int size)
        {
            IntPtr p = Marshal.AllocHGlobal(size);
            allocations.Add(p);
            return p;
        }
        public IntPtr Bytes(byte[] bytes)
        {
            var p = Alloc(bytes.Length);
            Marshal.Copy(bytes, 0, p, bytes.Length);
            return p;
        }
        public Native.Display Title(string text)
        {
            var p = Marshal.StringToHGlobalUni(text);
            allocations.Add(p);
            return new Native.Display { Name = p };
        }
        public void Dispose()
        {
            foreach (var p in allocations) Marshal.FreeHGlobal(p);
            allocations.Clear();
        }

        public Native.Condition Address(Endpoint e)
        {
            if (e.V6)
            {
                byte[] mask = new byte[17];
                e.Address.CopyTo(mask, 0);
                mask[16] = (byte)e.Prefix;
                return new Native.Condition(Native.Remote, Native.Kind.V6Mask, Bytes(mask));
            }
            // FWP_V4_ADDR_AND_MASK contains two host-order UINT32s.
            byte[] v4 = new byte[8];
            for (int i = 0; i < 4; i++) v4[i] = e.Address[3 - i];
            BitConverter.GetBytes(UInt32.MaxValue << (32 - e.Prefix)).CopyTo(v4, 4);
            return new Native.Condition(Native.Remote, Native.Kind.V4Mask, Bytes(v4));
        }

        Native.Condition Application(string path)
        {
            IntPtr id;
            uint rc = Native.FwpmGetAppIdFromFileName0(path, out id);
            if (rc != 0) throw new InvalidOperationException("Не удалось определить идентификатор " + path + " в WFP (0x" + rc.ToString("X8") + ").");
            try
            {
                var source = (Native.Blob)Marshal.PtrToStructure(id, typeof(Native.Blob));
                if (source.Size == 0 || source.Size > 65536) throw new InvalidOperationException("Некорректный идентификатор приложения.");
                byte[] bytes = new byte[source.Size];
                Marshal.Copy(source.Data, bytes, 0, bytes.Length);
                IntPtr copy = Alloc(Marshal.SizeOf(typeof(Native.Blob)));
                Marshal.StructureToPtr(new Native.Blob { Size = source.Size, Data = Bytes(bytes) }, copy, false);
                return new Native.Condition(Native.AppId, Native.Kind.ByteBlob, copy);
            }
            finally { Native.FwpmFreeMemory0(ref id); }
        }

        public Native.Filter Pack(Rule r, bool trial, byte[] config)
        {
            var conditions = new List<Native.Condition>();
            // FWP_MATCH_FLAGS_NONE_SET + FWP_CONDITION_FLAG_IS_LOOPBACK.
            if (r.Block && !r.Layer.IsForward) conditions.Add(new Native.Condition(Native.Flags, Native.Kind.UInt32, (IntPtr)1, 8));
            if (r.App != null)
            {
                if (!r.Layer.IsAle) throw new InvalidOperationException("Для приложения требуется фильтр ALE.");
                conditions.Add(Application(r.App));
            }
            if (r.Luid != 0) conditions.Add(new Native.Condition(Native.LocalInterface, Native.Kind.UInt64, Bytes(BitConverter.GetBytes(r.Luid))));
            if (r.Outgoing != 0) conditions.Add(new Native.Condition(Native.ForwardInterface, Native.Kind.UInt64, Bytes(BitConverter.GetBytes(r.Outgoing))));
            if (r.Remote != null)
            {
                var address = Address(r.Remote);
                if (r.Layer.IsForward) address.Field = Native.Destination;
                conditions.Add(address);
            }
            if (r.Local != null)
            {
                var local = Address(r.Local);
                local.Field = Native.Local;
                conditions.Add(local);
            }
            if (r.Protocol != 0) conditions.Add(new Native.Condition(Native.Protocol, Native.Kind.UInt8, (IntPtr)r.Protocol));
            if (r.LocalPort != 0) conditions.Add(new Native.Condition(Native.LocalPort, Native.Kind.UInt16, (IntPtr)r.LocalPort));
            if (r.RemotePort != 0) conditions.Add(new Native.Condition(Native.RemotePort, Native.Kind.UInt16, (IntPtr)r.RemotePort));
            if ((conditions.Count == 0 && !(r.Layer.IsForward && r.Block)) || (trial && r.Boot))
                throw new InvalidOperationException("Некорректный фильтр.");
            int size = Marshal.SizeOf(typeof(Native.Condition));
            var array = conditions.Count == 0 ? IntPtr.Zero : Alloc(size * conditions.Count);
            for (int i = 0; i < conditions.Count; i++)
                Marshal.StructureToPtr(conditions[i], array + size * i, false);

            var f = new Native.Filter {
                Key = Guid.NewGuid(), Display = Title("Windows Kill Switch / " + r.Name),
                Provider = Bytes(Native.ProviderKey.ToByteArray()), SubLayer = Native.SubKey,
                Layer = r.Layer.Key, Flags = trial ? 0 : (r.Boot ? Native.BootTime : Native.Persistent),
                Count = (uint)conditions.Count, Conditions = array,
                Weight = new Native.Value(Native.Kind.UInt8, (IntPtr)r.Weight),
                Action = r.Block ? Native.Block : Native.Permit
            };
            if (config != null) f.Data = new Native.Blob { Size = (uint)config.Length, Data = Bytes(config) };
            return f;
        }
    }
}
