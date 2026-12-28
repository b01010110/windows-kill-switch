using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;

namespace KillSwitch
{
    // UI state can contain incomplete input and inactive presets. It must never be applied
    // as a policy. Only Desktop.Draft() can turn the selected rows into a validated Profile.
    [DataContract]
    internal sealed class EditorSettings
    {
        const int MaxBytes = 2 * 1024 * 1024;
        [DataMember(IsRequired=true)] public int Version = 1;
        [DataMember(IsRequired=true)] public string DirectConnections;
        [DataMember(IsRequired=true)] public bool Dhcp;
        [DataMember(IsRequired=true)] public bool NeighborDiscovery;
        [DataMember(EmitDefaultValue=false)] public bool Containers;
        [DataMember(EmitDefaultValue=false)] public string TailUplink;
        [DataMember(IsRequired=true)] public SavedAdapter[] Adapters;

        void CheckStructure()
        {
            var ids = new HashSet<string>();
            if (Version != 1 || DirectConnections == null || Adapters == null ||
                Adapters.Length > 1024 || Adapters.Any(a => a == null || !a.Valid() || !ids.Add(a.Id)) ||
                Adapters.Count(a => a.Main) > 1)
                throw new InvalidDataException("Повреждённый или несовместимый файл settings.json.");
        }

        internal static EditorSettings Load(string path)
        {
            using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
            {
                if (input.Length > MaxBytes) throw new InvalidDataException("Файл settings.json больше 2 МБ.");
                var result = (EditorSettings)new DataContractJsonSerializer(typeof(EditorSettings)).ReadObject(input);
                if (result == null) throw new InvalidDataException("Пустые настройки.");
                result.CheckStructure();
                return result;
            }
        }

        static void WriteAtomic(string path, byte[] data, string backup)
        {
            string dir = Path.GetDirectoryName(path);
            Directory.CreateDirectory(dir);
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Папка настроек не должна быть ссылкой.");
            string temp = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (var f = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    f.Write(data, 0, data.Length);
                    f.Flush(true);
                }
                if (File.Exists(path)) File.Replace(temp, path, backup);
                else File.Move(temp, path);
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }

        internal void Save(string path, bool keepPrevious)
        {
            CheckStructure();
            using (var output = new MemoryStream())
            {
                new DataContractJsonSerializer(typeof(EditorSettings)).WriteObject(output, this);
                if (output.Length > MaxBytes) throw new InvalidDataException("Настройки больше 2 МБ.");
                string backup = keepPrevious ? path + "." + Guid.NewGuid().ToString("N") + ".bak" : null;
                WriteAtomic(path, output.ToArray(), backup);
            }
        }
    }

    [DataContract]
    internal sealed class SavedAdapter
    {
        [DataMember(IsRequired=true)] public string Id;
        [DataMember(IsRequired=true)] public string Name;
        [DataMember(IsRequired=true)] public bool Enabled;
        [DataMember(IsRequired=true)] public string Mode;
        [DataMember(IsRequired=true)] public string Limits;
        [DataMember(EmitDefaultValue=false)] public bool Main;
        [DataMember(EmitDefaultValue=false)] public CorporateNetwork Zyxel;
        [DataMember(EmitDefaultValue=false)] public TailRdp Rdp;

        internal bool Valid()
        {
            Guid id;
            if (!Guid.TryParse(Id, out id) || id == Guid.Empty || Id != id.ToString("D") ||
                String.IsNullOrWhiteSpace(Name) || Name.Length > 256 || Name.Any(Char.IsControl) || Limits == null)
                return false;
            if (Zyxel != null && (Zyxel.AdapterId != Id || Zyxel.Networks == null || Zyxel.Networks.Length > 128)) return false;
            if (Rdp != null && Rdp.AdapterId != Id) return false;
            switch (Mode)
            {
                case AdapterRow.Company: return !Enabled || Zyxel != null;
                case AdapterRow.Rdp: return !Enabled || Rdp != null;
                case AdapterRow.Custom:
                case AdapterRow.Full: return true;
                default: return false;
            }
        }
    }
}
