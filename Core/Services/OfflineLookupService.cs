using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Core.Services;

public readonly record struct MacAnalysisResult(
    string Vendor,
    DeviceCategory CategoryHint,
    bool IsRandomizedLaa,
    bool IsVirtualMachine,
    string DerivedOuiPrefix = "",
    string DerivedOuiVendor = "");

public sealed class OfflineLookupService
{
    private static readonly HashSet<string> KnownVmPrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "00:50:56", // VMware
        "00:0C:29", // VMware
        "00:05:69", // VMware
        "00:1C:14", // VMware
        "08:00:27", // Oracle VirtualBox
        "0A:00:27", // Oracle VirtualBox Host-Only
        "00:15:5D", // Microsoft Hyper-V
        "52:54:00", // QEMU / KVM
        "BC:24:11", // Proxmox VE
        "00:1C:42", // Parallels
        "00:16:3E"  // Xen
    };

    private readonly Dictionary<string, (string Vendor, DeviceCategory CategoryHint)> _ouiMap =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly Dictionary<ushort, (string VendorName, DeviceCategory DefaultCategory)> _profinetVendors = new();
    private readonly Dictionary<(ushort VendorId, ushort DeviceId), (string Family, DeviceCategory Category)> _profinetDevices = new();
    private readonly Dictionary<int, (string VendorName, DeviceCategory CategoryHint)> _snmpEnterprises = new();
    private readonly Dictionary<ushort, string> _cipVendors = new();
    private readonly Dictionary<ushort, (string TypeName, DeviceCategory Category)> _cipDeviceTypes = new();
    private readonly Dictionary<ushort, (string Vendor, string Model, DeviceCategory Category)> _profibusGsd = new();

    public int LoadedOuiCount => _ouiMap.Count;
    public int LoadedProfinetVendorCount => _profinetVendors.Count;
    public int LoadedSnmpEnterpriseCount => _snmpEnterprises.Count;
    public int LoadedCipVendorCount => _cipVendors.Count;
    public int LoadedProfibusGsdCount => _profibusGsd.Count;

    public void LoadAll(Action<LogEntry>? onLog = null)
    {
        LoadOuiDictionary(onLog);
        LoadProfinetDictionary(onLog);
        LoadSnmpEnterpriseDictionary(onLog);
        LoadCipDictionary(onLog);
        LoadProfibusGsdDictionary(onLog);
    }

    private void LoadOuiDictionary(Action<LogEntry>? onLog)
    {
        _ouiMap.Clear();
        int csvCount = 0;

        // 1) Tam IEEE OUI CSV veritabanını yükle (~40.600+ kayıt: XX:XX:XX;Vendor)
        var csvPath = ResolveDataFilePath("oui_full.csv");
        if (csvPath is not null)
        {
            try
            {
                foreach (var line in File.ReadLines(csvPath))
                {
                    if (string.IsNullOrWhiteSpace(line))
                        continue;

                    int sep = line.IndexOf(';');
                    if (sep < 6)
                        continue;

                    string prefix = NormalizePrefix(line[..sep]);
                    string vendor = line[(sep + 1)..].Trim();
                    if (prefix.Length == 8 && vendor.Length > 0)
                    {
                        _ouiMap[prefix] = (vendor, InferOuiCategoryHint(prefix, vendor));
                        csvCount++;
                    }
                }
            }
            catch (Exception ex)
            {
                onLog?.Invoke(new LogEntry
                {
                    Severity = LogSeverity.Warning,
                    Module = "OfflineData",
                    Message = $"oui_full.csv okunurken uyarı: {ex.Message}"
                });
            }
        }

        // 2) Endüstriyel özel kategori ipuçlarını içeren oui_vendors.json dosyasını üstüne işle
        var jsonPath = ResolveDataFilePath("oui_vendors.json");
        if (jsonPath is not null)
        {
            try
            {
                var json = File.ReadAllText(jsonPath);
                var doc = JsonSerializer.Deserialize<OuiDictionaryFile>(json, JsonOptions);
                if (doc?.Entries is not null)
                {
                    foreach (var entry in doc.Entries)
                    {
                        if (string.IsNullOrWhiteSpace(entry.Oui) || string.IsNullOrWhiteSpace(entry.Vendor))
                            continue;

                        var normalizedPrefix = NormalizePrefix(entry.Oui);
                        var category = ParseCategory(entry.CategoryHint);
                        _ouiMap[normalizedPrefix] = (entry.Vendor.Trim(), category);
                    }
                }
            }
            catch (Exception ex)
            {
                onLog?.Invoke(new LogEntry
                {
                    Severity = LogSeverity.Error,
                    Module = "OfflineData",
                    Message = $"oui_vendors.json okunurken hata: {ex.Message}"
                });
            }
        }

        // Sanal makine özel LAA öneklerini garanti altına al
        _ouiMap.TryAdd("52:54:00", ("QEMU / KVM Virtual NIC", DeviceCategory.PC));
        _ouiMap.TryAdd("0A:00:27", ("Oracle VirtualBox Host-Only", DeviceCategory.PC));

        onLog?.Invoke(new LogEntry
        {
            Severity = _ouiMap.Count > 0 ? LogSeverity.Info : LogSeverity.Warning,
            Module = "OfflineData",
            Message = $"Çevrimdışı IEEE OUI sözlüğü yüklendi ({_ouiMap.Count} MAC öneki, tam CSV: {csvCount})."
        });
    }

    private static DeviceCategory InferOuiCategoryHint(string prefix, string vendor)
    {
        if (KnownVmPrefixes.Contains(prefix))
            return DeviceCategory.PC;

        var u = vendor.ToUpperInvariant();
        if (u.Contains("VMWARE") || u.Contains("VIRTUALBOX") || u.Contains("PARALLELS"))
            return DeviceCategory.PC;

        if (u.Contains("HIRSCHMANN") || u.Contains("CISCO") || u.Contains("ARUBA") || u.Contains("JUNIPER") || u.Contains("EXTREME NETWORKS"))
            return DeviceCategory.Switch;

        if (u.Contains("ZYXEL") || u.Contains("MIKROTIK") || u.Contains("UBIQUITI") ||
            u.Contains("FORTINET") || u.Contains("NETGEAR") || u.Contains("KEENETIC") || u.Contains("DRAYTEK") ||
            u.Contains("MOXA") || u.Contains("HMS INDUSTRIAL"))
            return DeviceCategory.Gateway;

        return DeviceCategory.Unknown;
    }

    public MacAnalysisResult AnalyzeMac(string? macAddress)
    {
        if (string.IsNullOrWhiteSpace(macAddress))
            return new MacAnalysisResult(string.Empty, DeviceCategory.Unknown, false, false);

        var normalized = DiscoveredDevice.NormalizeMac(macAddress);
        if (normalized.Length < 8)
            return new MacAnalysisResult(string.Empty, DeviceCategory.Unknown, false, false);

        string prefix = normalized[..8];
        bool hasFirstByte = byte.TryParse(normalized[..2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte firstByte);

        // Unicast (bit 0 == 0) ve Locally Administered Address (bit 1 == 1 -> firstByte & 0x02 != 0)
        bool isLaaBitSet = hasFirstByte && (firstByte & 0x01) == 0 && (firstByte & 0x02) != 0;
        bool isKnownVm = KnownVmPrefixes.Contains(prefix);

        if (_ouiMap.TryGetValue(prefix, out var match))
        {
            var upperVendor = match.Vendor.ToUpperInvariant();
            if (upperVendor.Contains("VMWARE") || upperVendor.Contains("VIRTUALBOX") ||
                upperVendor.Contains("HYPER-V") || upperVendor.Contains("QEMU") ||
                upperVendor.Contains("PROXMOX") || upperVendor.Contains("PARALLELS") ||
                upperVendor.Contains("XEN "))
            {
                isKnownVm = true;
            }

            return new MacAnalysisResult(match.Vendor, match.CategoryHint, isLaaBitSet && !isKnownVm, isKnownVm);
        }

        if (isLaaBitSet)
        {
            // LAA biti (0x02) temizlenerek (firstByte & 0xFD) türetilmiş küresel OUI araması yapılır (örn. 7A:8C:B5 -> 78:8C:B5)
            byte clearedFirstByte = (byte)(firstByte & 0xFD);
            string derivedPrefix = $"{clearedFirstByte:X2}{prefix[2..]}";
            string derivedVendor = string.Empty;
            DeviceCategory derivedHint = DeviceCategory.Unknown;

            if (_ouiMap.TryGetValue(derivedPrefix, out var derivedMatch))
            {
                derivedVendor = derivedMatch.Vendor;
                derivedHint = derivedMatch.CategoryHint;
            }

            return new MacAnalysisResult(
                Fingerprinting.ClassificationRules.LaaOuiLabel,
                derivedHint,
                IsRandomizedLaa: true,
                IsVirtualMachine: false,
                DerivedOuiPrefix: derivedPrefix,
                DerivedOuiVendor: derivedVendor);
        }

        return new MacAnalysisResult(
            $"Kayıtsız OUI ({prefix})",
            DeviceCategory.Unknown,
            IsRandomizedLaa: false,
            IsVirtualMachine: false);
    }

    public (string Vendor, DeviceCategory CategoryHint) LookupOui(string? macAddress)
    {
        var res = AnalyzeMac(macAddress);
        return (res.Vendor, res.CategoryHint);
    }

    private void LoadProfinetDictionary(Action<LogEntry>? onLog)
    {
        var path = ResolveDataFilePath("profinet_vendors.json");
        if (path is null)
            return;

        try
        {
            var json = File.ReadAllText(path);
            var doc = JsonSerializer.Deserialize<ProfinetDictionaryFile>(json, JsonOptions);
            if (doc is null)
                return;

            _profinetVendors.Clear();
            if (doc.Vendors is not null)
            {
                foreach (var v in doc.Vendors)
                {
                    if (TryParseHexUshort(v.VendorIdHex, out var vid) && !string.IsNullOrWhiteSpace(v.Name))
                    {
                        _profinetVendors[vid] = (v.Name.Trim(), ParseCategory(v.DefaultCategory));
                    }
                }
            }

            _profinetDevices.Clear();
            if (doc.Devices is not null)
            {
                foreach (var d in doc.Devices)
                {
                    if (TryParseHexUshort(d.VendorIdHex, out var vid) &&
                        TryParseHexUshort(d.DeviceIdHex, out var did) &&
                        !string.IsNullOrWhiteSpace(d.Family))
                    {
                        _profinetDevices[(vid, did)] = (d.Family.Trim(), ParseCategory(d.Category));
                    }
                }
            }

            onLog?.Invoke(new LogEntry
            {
                Severity = LogSeverity.Info,
                Module = "OfflineData",
                Message = $"PROFINET sözlüğü yüklendi ({_profinetVendors.Count} üretici, {_profinetDevices.Count} cihaz profili)."
            });
        }
        catch (Exception ex)
        {
            onLog?.Invoke(new LogEntry
            {
                Severity = LogSeverity.Error,
                Module = "OfflineData",
                Message = $"profinet_vendors.json okunurken hata: {ex.Message}"
            });
        }
    }

    private void LoadSnmpEnterpriseDictionary(Action<LogEntry>? onLog)
    {
        var path = ResolveDataFilePath("snmp_enterprises.json");
        if (path is null)
            return;

        try
        {
            var json = File.ReadAllText(path);
            var doc = JsonSerializer.Deserialize<SnmpEnterpriseFile>(json, JsonOptions);
            if (doc?.Enterprises is null)
                return;

            _snmpEnterprises.Clear();
            foreach (var item in doc.Enterprises)
            {
                if (item.Pen > 0 && !string.IsNullOrWhiteSpace(item.Vendor))
                {
                    _snmpEnterprises[item.Pen] = (item.Vendor.Trim(), ParseCategory(item.CategoryHint));
                }
            }

            onLog?.Invoke(new LogEntry
            {
                Severity = LogSeverity.Info,
                Module = "OfflineData",
                Message = $"IANA SNMP Enterprise OID sözlüğü yüklendi ({_snmpEnterprises.Count} kayıt)."
            });
        }
        catch (Exception ex)
        {
            onLog?.Invoke(new LogEntry
            {
                Severity = LogSeverity.Error,
                Module = "OfflineData",
                Message = $"snmp_enterprises.json okunurken hata: {ex.Message}"
            });
        }
    }

    private void LoadCipDictionary(Action<LogEntry>? onLog)
    {
        var path = ResolveDataFilePath("cip_vendors.json");
        if (path is null)
            return;

        try
        {
            var json = File.ReadAllText(path);
            var doc = JsonSerializer.Deserialize<CipDictionaryFile>(json, JsonOptions);
            if (doc is null)
                return;

            _cipVendors.Clear();
            if (doc.Vendors is not null)
            {
                foreach (var v in doc.Vendors)
                {
                    if (!string.IsNullOrWhiteSpace(v.Name))
                        _cipVendors[v.Id] = v.Name.Trim();
                }
            }

            _cipDeviceTypes.Clear();
            if (doc.DeviceTypes is not null)
            {
                foreach (var dt in doc.DeviceTypes)
                {
                    if (!string.IsNullOrWhiteSpace(dt.Name))
                        _cipDeviceTypes[dt.Code] = (dt.Name.Trim(), ParseCategory(dt.Category));
                }
            }

            onLog?.Invoke(new LogEntry
            {
                Severity = LogSeverity.Info,
                Module = "OfflineData",
                Message = $"ODVA EtherNet/IP CIP sözlüğü yüklendi ({_cipVendors.Count} üretici, {_cipDeviceTypes.Count} cihaz tipi)."
            });
        }
        catch (Exception ex)
        {
            onLog?.Invoke(new LogEntry
            {
                Severity = LogSeverity.Error,
                Module = "OfflineData",
                Message = $"cip_vendors.json okunurken hata: {ex.Message}"
            });
        }
    }

    public (string VendorName, DeviceCategory DefaultCategory) LookupProfinetVendor(ushort vendorId)
    {
        return _profinetVendors.TryGetValue(vendorId, out var match)
            ? match
            : ($"Bilinmeyen Üretici (0x{vendorId:X4})", DeviceCategory.Unknown);
    }

    public (string Family, DeviceCategory Category)? LookupProfinetDevice(ushort vendorId, ushort deviceId)
    {
        return _profinetDevices.TryGetValue((vendorId, deviceId), out var match) ? match : null;
    }

    public (int EnterpriseNumber, string VendorName, DeviceCategory CategoryHint) LookupSnmpObjectId(string? sysObjectId)
    {
        if (string.IsNullOrWhiteSpace(sysObjectId))
            return (0, string.Empty, DeviceCategory.Unknown);

        var clean = sysObjectId.Trim().TrimStart('.');
        const string prefix = "1.3.6.1.4.1.";
        if (!clean.StartsWith(prefix, StringComparison.Ordinal))
            return (0, string.Empty, DeviceCategory.Unknown);

        var remainder = clean[prefix.Length..];
        var dotIdx = remainder.IndexOf('.');
        var penStr = dotIdx >= 0 ? remainder[..dotIdx] : remainder;

        if (!int.TryParse(penStr, out int pen) || pen <= 0)
            return (0, string.Empty, DeviceCategory.Unknown);

        if (_snmpEnterprises.TryGetValue(pen, out var match))
            return (pen, match.VendorName, match.CategoryHint);

        return (pen, $"IANA Enterprise #{pen}", DeviceCategory.Unknown);
    }

    public string LookupCipVendor(ushort vendorId)
    {
        return _cipVendors.TryGetValue(vendorId, out var name)
            ? name
            : $"CIP Vendor 0x{vendorId:X4} ({vendorId})";
    }

    public (string TypeName, DeviceCategory Category) LookupCipDeviceType(ushort deviceType)
    {
        return _cipDeviceTypes.TryGetValue(deviceType, out var dt)
            ? dt
            : ($"DeviceType 0x{deviceType:X2} ({deviceType})", DeviceCategory.Unknown);
    }

    public (string Vendor, string Model, DeviceCategory Category) LookupProfibusGsd(ushort identNumber)
    {
        if (identNumber == 0)
            return ("—", "Standart DP İstasyonu", DeviceCategory.Unknown);

        return _profibusGsd.TryGetValue(identNumber, out var entry)
            ? entry
            : ("Bilinmeyen GSD Üreticisi", $"PROFIBUS DP Slave (Ident: 0x{identNumber:X4})", DeviceCategory.RemoteIO);
    }

    private void LoadProfibusGsdDictionary(Action<LogEntry>? onLog)
    {
        var path = ResolveDataFilePath("profibus_gsd.json");
        if (path is null)
            return;

        try
        {
            var json = File.ReadAllText(path);
            var doc = JsonSerializer.Deserialize<ProfibusGsdFile>(json, JsonOptions);
            if (doc?.Slaves is null)
                return;

            _profibusGsd.Clear();
            foreach (var s in doc.Slaves)
            {
                if (TryParseHexUshort(s.IdentHex, out var ident) && !string.IsNullOrWhiteSpace(s.Model))
                {
                    _profibusGsd[ident] = (s.Vendor?.Trim() ?? string.Empty, s.Model.Trim(), ParseCategory(s.Category));
                }
            }

            onLog?.Invoke(new LogEntry
            {
                Severity = LogSeverity.Info,
                Module = "OfflineData",
                Message = $"PROFIBUS GSD Ident_Number sözlüğü yüklendi ({_profibusGsd.Count} saha cihazı profili)."
            });
        }
        catch (Exception ex)
        {
            onLog?.Invoke(new LogEntry
            {
                Severity = LogSeverity.Error,
                Module = "OfflineData",
                Message = $"profibus_gsd.json okunurken hata: {ex.Message}"
            });
        }
    }

    private static string? ResolveDataFilePath(string fileName)
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "Data", fileName),
            Path.Combine(Directory.GetCurrentDirectory(), "Data", fileName)
        };

        return candidates.FirstOrDefault(File.Exists);
    }

    private static string NormalizePrefix(string raw)
    {
        var hex = new string(raw.Where(Uri.IsHexDigit).Select(char.ToUpperInvariant).ToArray());
        if (hex.Length >= 6)
            return $"{hex[..2]}:{hex[2..4]}:{hex[4..6]}";
        return raw.Trim().ToUpperInvariant();
    }

    private static bool TryParseHexUshort(string? hex, out ushort value)
    {
        value = 0;
        if (string.IsNullOrWhiteSpace(hex))
            return false;

        var clean = hex.Trim();
        if (clean.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            clean = clean[2..];

        return ushort.TryParse(clean, NumberStyles.HexNumber, null, out value);
    }

    private static DeviceCategory ParseCategory(string? categoryText)
    {
        return Enum.TryParse<DeviceCategory>(categoryText, ignoreCase: true, out var cat)
            ? cat
            : DeviceCategory.Unknown;
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    private sealed class OuiDictionaryFile
    {
        [JsonPropertyName("entries")]
        public List<OuiEntryDto>? Entries { get; set; }
    }

    private sealed class OuiEntryDto
    {
        [JsonPropertyName("oui")]
        public string? Oui { get; set; }

        [JsonPropertyName("vendor")]
        public string? Vendor { get; set; }

        [JsonPropertyName("categoryHint")]
        public string? CategoryHint { get; set; }
    }

    private sealed class ProfinetDictionaryFile
    {
        [JsonPropertyName("vendors")]
        public List<ProfinetVendorDto>? Vendors { get; set; }

        [JsonPropertyName("devices")]
        public List<ProfinetDeviceDto>? Devices { get; set; }
    }

    private sealed class ProfinetVendorDto
    {
        [JsonPropertyName("vendorIdHex")]
        public string? VendorIdHex { get; set; }

        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("defaultCategory")]
        public string? DefaultCategory { get; set; }
    }

    private sealed class ProfinetDeviceDto
    {
        [JsonPropertyName("vendorIdHex")]
        public string? VendorIdHex { get; set; }

        [JsonPropertyName("deviceIdHex")]
        public string? DeviceIdHex { get; set; }

        [JsonPropertyName("family")]
        public string? Family { get; set; }

        [JsonPropertyName("category")]
        public string? Category { get; set; }
    }

    private sealed class SnmpEnterpriseFile
    {
        [JsonPropertyName("enterprises")]
        public List<SnmpEnterpriseDto>? Enterprises { get; set; }
    }

    private sealed class SnmpEnterpriseDto
    {
        [JsonPropertyName("pen")]
        public int Pen { get; set; }

        [JsonPropertyName("vendor")]
        public string? Vendor { get; set; }

        [JsonPropertyName("categoryHint")]
        public string? CategoryHint { get; set; }
    }

    private sealed class CipDictionaryFile
    {
        [JsonPropertyName("vendors")]
        public List<CipVendorDto>? Vendors { get; set; }

        [JsonPropertyName("deviceTypes")]
        public List<CipDeviceTypeDto>? DeviceTypes { get; set; }
    }

    private sealed class CipVendorDto
    {
        [JsonPropertyName("id")]
        public ushort Id { get; set; }

        [JsonPropertyName("name")]
        public string? Name { get; set; }
    }

    private sealed class CipDeviceTypeDto
    {
        [JsonPropertyName("code")]
        public ushort Code { get; set; }

        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("category")]
        public string? Category { get; set; }
    }

    private sealed class ProfibusGsdFile
    {
        [JsonPropertyName("slaves")]
        public List<ProfibusGsdSlaveDto>? Slaves { get; set; }
    }

    private sealed class ProfibusGsdSlaveDto
    {
        [JsonPropertyName("identHex")]
        public string? IdentHex { get; set; }

        [JsonPropertyName("vendor")]
        public string? Vendor { get; set; }

        [JsonPropertyName("model")]
        public string? Model { get; set; }

        [JsonPropertyName("category")]
        public string? Category { get; set; }
    }
}
