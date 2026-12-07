using System.Collections.ObjectModel;
using System.Net;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.UI.ViewModels;

public sealed class ProtocolFindingEntry
{
    public string Category { get; init; } = string.Empty;
    public string Key { get; init; } = string.Empty;
    public string Value { get; init; } = string.Empty;
}

public sealed class ProtocolCategoryGroup
{
    public string CategoryName { get; init; } = string.Empty;
    public ObservableCollection<ProtocolFindingEntry> Entries { get; } = new();
}

public sealed class ProfibusStationRow
{
    public int MasterSystemId { get; init; }
    public int StationAddress { get; init; }
    public string IdentHex { get; init; } = string.Empty;
    public string VendorName { get; init; } = string.Empty;
    public string ModelName { get; init; } = string.Empty;
    public string StatusSummary { get; init; } = string.Empty;
}

public sealed class DeviceDetailRow
{
    public string Field { get; init; } = string.Empty;
    public string Value { get; init; } = string.Empty;
}

public sealed class DeviceItemViewModel : ObservableObject
{
    public DiscoveredDevice Model { get; private set; }

    public DeviceItemViewModel(DiscoveredDevice model)
    {
        Model = model;
        RefreshFromModel(model);
    }

    private string _ipAddress = string.Empty;
    public string IpAddress { get => _ipAddress; private set => SetProperty(ref _ipAddress, value); }

    private ulong _ipSortKey;
    public ulong IpSortKey { get => _ipSortKey; private set => SetProperty(ref _ipSortKey, value); }

    private string _macAddress = string.Empty;
    public string MacAddress { get => _macAddress; private set => SetProperty(ref _macAddress, value); }

    private string _ouiVendor = string.Empty;
    public string OuiVendor { get => _ouiVendor; private set => SetProperty(ref _ouiVendor, value); }

    private string _macFlagsText = string.Empty;
    public string MacFlagsText { get => _macFlagsText; private set => SetProperty(ref _macFlagsText, value); }

    private string _manufacturer = string.Empty;
    public string Manufacturer { get => _manufacturer; private set => SetProperty(ref _manufacturer, value); }

    private DeviceCategory _category;
    public DeviceCategory Category { get => _category; private set => SetProperty(ref _category, value); }

    private string _categoryLabel = "Unknown";
    public string CategoryLabel { get => _categoryLabel; private set => SetProperty(ref _categoryLabel, value); }

    private string _confidenceScore = string.Empty;
    public string ConfidenceScore { get => _confidenceScore; private set => SetProperty(ref _confidenceScore, value); }

    private string _confidenceLevel = string.Empty;
    public string ConfidenceLevel { get => _confidenceLevel; private set => SetProperty(ref _confidenceLevel, value); }

    private string _classificationReason = string.Empty;
    public string ClassificationReason { get => _classificationReason; private set => SetProperty(ref _classificationReason, value); }

    private string _modelOrOrderCode = string.Empty;
    public string ModelOrOrderCode { get => _modelOrOrderCode; private set => SetProperty(ref _modelOrOrderCode, value); }

    private string _operatingSystem = string.Empty;
    public string OperatingSystem { get => _operatingSystem; private set => SetProperty(ref _operatingSystem, value); }

    private string _rolesText = string.Empty;
    public string RolesText { get => _rolesText; private set => SetProperty(ref _rolesText, value); }

    private string _presenceEvidence = string.Empty;
    public string PresenceEvidence { get => _presenceEvidence; private set => SetProperty(ref _presenceEvidence, value); }

    private string _warningsText = string.Empty;
    public string WarningsText { get => _warningsText; private set => SetProperty(ref _warningsText, value); }

    private string _profinetStationName = string.Empty;
    public string ProfinetStationName { get => _profinetStationName; private set => SetProperty(ref _profinetStationName, value); }

    private string _profinetRoleAndId = string.Empty;
    public string ProfinetRoleAndId { get => _profinetRoleAndId; private set => SetProperty(ref _profinetRoleAndId, value); }

    private string _firmwareVersion = string.Empty;
    public string FirmwareVersion { get => _firmwareVersion; private set => SetProperty(ref _firmwareVersion, value); }

    private string _serialNumber = string.Empty;
    public string SerialNumber { get => _serialNumber; private set => SetProperty(ref _serialNumber, value); }

    private string _hostname = string.Empty;
    public string Hostname { get => _hostname; private set => SetProperty(ref _hostname, value); }

    private string _netBiosSummary = string.Empty;
    public string NetBiosSummary { get => _netBiosSummary; private set => SetProperty(ref _netBiosSummary, value); }

    private string _dnsPtrName = string.Empty;
    public string DnsPtrName { get => _dnsPtrName; private set => SetProperty(ref _dnsPtrName, value); }

    private string _webTitle = string.Empty;
    public string WebTitle { get => _webTitle; private set => SetProperty(ref _webTitle, value); }

    private string _tlsCommonName = string.Empty;
    public string TlsCommonName { get => _tlsCommonName; private set => SetProperty(ref _tlsCommonName, value); }

    private string _pingAndOsText = string.Empty;
    public string PingAndOsText { get => _pingAndOsText; private set => SetProperty(ref _pingAndOsText, value); }

    private string _operatingState = string.Empty;
    public string OperatingState { get => _operatingState; private set => SetProperty(ref _operatingState, value); }

    private string _s7SecurityMode = string.Empty;
    public string S7SecurityMode { get => _s7SecurityMode; private set => SetProperty(ref _s7SecurityMode, value); }

    private string _connectedSwitchPort = string.Empty;
    public string ConnectedSwitchPort { get => _connectedSwitchPort; private set => SetProperty(ref _connectedSwitchPort, value); }

    private string _subModulesText = string.Empty;
    public string SubModulesText { get => _subModulesText; private set => SetProperty(ref _subModulesText, value); }

    private string _openProtocolsText = string.Empty;
    public string OpenProtocolsText { get => _openProtocolsText; private set => SetProperty(ref _openProtocolsText, value); }

    private string _openPortsText = string.Empty;
    public string OpenPortsText { get => _openPortsText; private set => SetProperty(ref _openPortsText, value); }

    public ObservableCollection<ProtocolCategoryGroup> ProtocolGroups { get; } = new();
    public ObservableCollection<ProtocolFindingEntry> FlatFindings { get; } = new();
    public ObservableCollection<ProfibusStationRow> ProfibusStations { get; } = new();

    public string UniqueKey => Model.UniqueKey;

    public void RefreshFromModel(DiscoveredDevice updated)
    {
        Model = updated;
        IpAddress = string.IsNullOrWhiteSpace(updated.IpAddress) ? "—" : updated.IpAddress;
        IpSortKey = ComputeIpSortKey(updated.IpAddress, updated.MacAddress);
        MacAddress = string.IsNullOrWhiteSpace(updated.MacAddress) ? "—" : updated.MacAddress;
        OuiVendor = string.IsNullOrWhiteSpace(updated.OuiVendor) ? "—" : updated.OuiVendor;

        if (updated.IsVirtualMachine)
            MacFlagsText = "Sanal Makine (VM)";
        else if (updated.IsRandomizedMac)
            MacFlagsText = "Rastgele / Yerel MAC (LAA)";
        else
            MacFlagsText = "IEEE Global OUI";

        Manufacturer = !string.IsNullOrWhiteSpace(updated.Manufacturer)
            ? updated.Manufacturer
            : "Bilinmiyor";

        Category = updated.Category;
        CategoryLabel = updated.Category.ToStandardLabel();
        ConfidenceScore = updated.ConfidenceScoreValue > 0 ? updated.ConfidenceScoreValue.ToString() : "—";
        ConfidenceLevel = string.IsNullOrWhiteSpace(updated.ConfidenceLevel) ? "—" : updated.ConfidenceLevel;
        ClassificationReason = string.IsNullOrWhiteSpace(updated.ClassificationReason) ? "—" : updated.ClassificationReason;

        ModelOrOrderCode = string.IsNullOrWhiteSpace(updated.ModelOrOrderCode) ? "—" : updated.ModelOrOrderCode;
        OperatingSystem = string.IsNullOrWhiteSpace(updated.OperatingSystem) ? "—" : updated.OperatingSystem;
        RolesText = string.IsNullOrWhiteSpace(updated.RolesText) ? "—" : updated.RolesText;
        PresenceEvidence = string.IsNullOrWhiteSpace(updated.PresenceEvidence) ? "—" : updated.PresenceEvidence;
        WarningsText = string.IsNullOrWhiteSpace(updated.WarningsText) ? "—" : updated.WarningsText;
        ProfinetStationName = string.IsNullOrWhiteSpace(updated.ProfinetStationName) ? "—" : updated.ProfinetStationName;

        var pnParts = new List<string>();
        if (!string.IsNullOrWhiteSpace(updated.ProfinetRole)) pnParts.Add(updated.ProfinetRole);
        if (!string.IsNullOrWhiteSpace(updated.ProfinetVendorId)) pnParts.Add($"VID:{updated.ProfinetVendorId}");
        if (!string.IsNullOrWhiteSpace(updated.ProfinetDeviceId)) pnParts.Add($"DID:{updated.ProfinetDeviceId}");
        ProfinetRoleAndId = pnParts.Count > 0 ? string.Join(" | ", pnParts) : "—";

        FirmwareVersion = string.IsNullOrWhiteSpace(updated.FirmwareVersion) ? "—" : updated.FirmwareVersion;
        SerialNumber = string.IsNullOrWhiteSpace(updated.SerialNumber) ? "—" : updated.SerialNumber;
        Hostname = string.IsNullOrWhiteSpace(updated.Hostname) ? "—" : updated.Hostname;

        if (!string.IsNullOrWhiteSpace(updated.NetBiosName) || !string.IsNullOrWhiteSpace(updated.WorkgroupOrDomain))
        {
            NetBiosSummary = !string.IsNullOrWhiteSpace(updated.WorkgroupOrDomain)
                ? $"{updated.NetBiosName} [{updated.WorkgroupOrDomain}]"
                : updated.NetBiosName;
        }
        else
        {
            NetBiosSummary = "—";
        }

        DnsPtrName = string.IsNullOrWhiteSpace(updated.DnsPtrName) ? "—" : updated.DnsPtrName;
        WebTitle = string.IsNullOrWhiteSpace(updated.WebTitle) ? "—" : updated.WebTitle;
        TlsCommonName = string.IsNullOrWhiteSpace(updated.TlsCommonName) ? "—" : updated.TlsCommonName;

        if (updated.PingRttMs is not null)
        {
            PingAndOsText = !string.IsNullOrWhiteSpace(updated.EstimatedOsByTtl)
                ? $"{updated.PingRttMs} ms | {updated.EstimatedOsByTtl}"
                : $"{updated.PingRttMs} ms";
        }
        else
        {
            PingAndOsText = "—";
        }

        OperatingState = string.IsNullOrWhiteSpace(updated.OperatingState) ? "Online" : updated.OperatingState;
        S7SecurityMode = string.IsNullOrWhiteSpace(updated.S7SecurityMode) ? "—" : updated.S7SecurityMode;
        ConnectedSwitchPort = string.IsNullOrWhiteSpace(updated.ConnectedSwitchPort) ? "—" : updated.ConnectedSwitchPort;

        var subs = updated.SnapshotSubModules();
        SubModulesText = subs.Count > 0 ? string.Join(" | ", subs) : "—";

        var protocols = updated.SnapshotProtocols();
        OpenProtocolsText = protocols.Count > 0 ? string.Join(", ", protocols) : "—";

        var ports = updated.SnapshotOpenPorts();
        OpenPortsText = ports.Count > 0 ? string.Join(", ", ports) : "—";

        RebuildProtocolCollections(updated.SnapshotFindings(), updated.SnapshotProfibusStations());
    }

    public static IReadOnlyList<DeviceDetailRow> BuildDetailRows(DeviceItemViewModel? device, bool isEn)
    {
        return new DeviceDetailRow[]
        {
            new() { Field = isEn ? "IP Address" : "IP Adresi", Value = device?.IpAddress ?? "—" },
            new() { Field = isEn ? "MAC Address" : "MAC Adresi", Value = device?.MacAddress ?? "—" },
            new() { Field = isEn ? "OUI Vendor (MAC)" : "OUI Üretici (MAC)", Value = device?.OuiVendor ?? "—" },
            new() { Field = isEn ? "MAC Type / VM" : "MAC Tipi / Sanal Makine", Value = device?.MacFlagsText ?? "—" },
            new() { Field = isEn ? "Manufacturer" : "Üretici", Value = device?.Manufacturer ?? "—" },
            new() { Field = isEn ? "Device Category" : "Cihaz Türü", Value = device?.CategoryLabel ?? "—" },
            new() { Field = isEn ? "Confidence Score" : "Güven Skoru", Value = device?.ConfidenceScore ?? "—" },
            new() { Field = isEn ? "Confidence Level" : "Güven Seviyesi", Value = device?.ConfidenceLevel ?? "—" },
            new() { Field = isEn ? "Classification Reason" : "Sınıflandırma Gerekçesi", Value = device?.ClassificationReason ?? "—" },
            new() { Field = isEn ? "Model / Order Code (MLFB)" : "Model / Sipariş Kodu (MLFB)", Value = device?.ModelOrOrderCode ?? "—" },
            new() { Field = isEn ? "Operating System" : "İşletim Sistemi", Value = device?.OperatingSystem ?? "—" },
            new() { Field = isEn ? "Role" : "Rol", Value = device?.RolesText ?? "—" },
            new() { Field = isEn ? "Presence Evidence" : "Çalışma Durumu Kanıtı", Value = device?.PresenceEvidence ?? "—" },
            new() { Field = isEn ? "Warnings" : "Uyarılar", Value = device?.WarningsText ?? "—" },
            new() { Field = isEn ? "PROFINET Station Name" : "PROFINET İstasyon Adı", Value = device?.ProfinetStationName ?? "—" },
            new() { Field = isEn ? "PROFINET Role & IDs" : "PROFINET Rol & ID", Value = device?.ProfinetRoleAndId ?? "—" },
            new() { Field = "Hostname", Value = device?.Hostname ?? "—" },
            new() { Field = isEn ? "NetBIOS / Domain" : "NetBIOS / Workgroup", Value = device?.NetBiosSummary ?? "—" },
            new() { Field = isEn ? "DNS PTR Name" : "DNS PTR Adı", Value = device?.DnsPtrName ?? "—" },
            new() { Field = isEn ? "Ping RTT & TTL OS" : "Ping RTT & TTL OS Tahmini", Value = device?.PingAndOsText ?? "—" },
            new() { Field = isEn ? "Serial Number" : "Seri Numarası", Value = device?.SerialNumber ?? "—" },
            new() { Field = "Firmware", Value = device?.FirmwareVersion ?? "—" },
            new() { Field = isEn ? "Operating State" : "Çalışma Durumu", Value = device?.OperatingState ?? "—" },
            new() { Field = isEn ? "S7 Security / Service Mode" : "S7 Güvenlik / Servis Modu", Value = device?.S7SecurityMode ?? "—" },
            new() { Field = isEn ? "Sub-Modules / Rack" : "Alt Modüller / Rack", Value = device?.SubModulesText ?? "—" },
            new() { Field = isEn ? "Web HTML <title>" : "Web Başlığı (<title>)", Value = device?.WebTitle ?? "—" },
            new() { Field = isEn ? "TLS Certificate CN" : "TLS Sertifika CN", Value = device?.TlsCommonName ?? "—" },
            new() { Field = isEn ? "Switch / Port (LLDP)" : "Bağlı Switch / Port (LLDP)", Value = device?.ConnectedSwitchPort ?? "—" },
            new() { Field = isEn ? "Open Ports" : "Açık Portlar", Value = device?.OpenPortsText ?? "—" },
            new() { Field = isEn ? "Active Protocols" : "Açık Protokoller", Value = device?.OpenProtocolsText ?? "—" }
        };
    }

    private void RebuildProtocolCollections(
        Dictionary<string, Dictionary<string, string>> snapshot,
        IReadOnlyList<ProfibusStationInfo> pbStations)
    {
        ProtocolGroups.Clear();
        FlatFindings.Clear();

        foreach (var (category, entries) in snapshot.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            var group = new ProtocolCategoryGroup { CategoryName = category };
            foreach (var (k, v) in entries.OrderBy(e => e.Key, StringComparer.OrdinalIgnoreCase))
            {
                var item = new ProtocolFindingEntry
                {
                    Category = category,
                    Key = k,
                    Value = v
                };
                group.Entries.Add(item);
                FlatFindings.Add(item);
            }
            ProtocolGroups.Add(group);
        }

        ProfibusStations.Clear();
        foreach (var s in pbStations)
        {
            ProfibusStations.Add(new ProfibusStationRow
            {
                MasterSystemId = s.MasterSystemId,
                StationAddress = s.StationAddress,
                IdentHex = s.IdentNumber > 0 ? $"0x{s.IdentNumber:X4}" : "N/A",
                VendorName = s.VendorName,
                ModelName = s.ModelName,
                StatusSummary = s.StatusSummary
            });
        }
    }

    private static ulong ComputeIpSortKey(string ipText, string macText)
    {
        if (IPAddress.TryParse(ipText, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            uint val = CidrHelper.ToUint32(ip);
            if (val == 0)
                return ulong.MaxValue - (ulong)(macText?.GetHashCode(StringComparison.OrdinalIgnoreCase) & 0xFFFF ?? 0);
            return val;
        }
        return ulong.MaxValue;
    }
}
