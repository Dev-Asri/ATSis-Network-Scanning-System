using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Core.Services;

public sealed class SavedPassiveDeviceState
{
    public bool IsSelectedForImport { get; set; }
    public bool IsMonitoringStopped { get; set; }
    public string StatusBadge { get; set; } = string.Empty;
    public string ActiveStatusBadge { get; set; } = string.Empty;
    public string DetectedIp { get; set; } = "—";
    public string SubnetStatus { get; set; } = string.Empty;
    public string MacAddress { get; set; } = string.Empty;
    public string OuiVendor { get; set; } = string.Empty;
    public string StationOrHostName { get; set; } = "—";
    public List<string> Protocols { get; set; } = new();
    public string VlanText { get; set; } = "—";
    public int PacketCount { get; set; }
    public string LastSeenTime { get; set; } = string.Empty;
    public string LastPacketSummary { get; set; } = string.Empty;
    public bool IsDifferentSubnet { get; set; }
    public bool IsCableSwapMatch { get; set; }
    public bool IsBaseline { get; set; }
}

public sealed class SavedPassiveEventState
{
    public string Time { get; set; } = string.Empty;
    public string EventType { get; set; } = string.Empty;
    public string SourceMac { get; set; } = string.Empty;
    public string DetectedIp { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
}

public sealed class SavedPingTargetState
{
    public bool IsSelectedForPing { get; set; } = true;
    public bool IsPinnedTop { get; set; }
    public string TargetHost { get; set; } = string.Empty;
    public string Label { get; set; } = "—";
    public PingProbeMode Mode { get; set; } = PingProbeMode.Icmp;
    public int TcpPort { get; set; } = 102;
}

public sealed class SavedPingEventState
{
    public string Time { get; set; } = string.Empty;
    public string Target { get; set; } = string.Empty;
    public string EventType { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
}

public sealed class SavedPingSampleLogState
{
    public int Sequence { get; set; }
    public string Time { get; set; } = string.Empty;
    public string Target { get; set; } = string.Empty;
    public string Mode { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string RttText { get; set; } = "—";
    public string TtlText { get; set; } = "—";
    public string Details { get; set; } = string.Empty;
    public bool IsFailure { get; set; }
    public bool IsHighLatency { get; set; }
}

public sealed class SavedTracerouteHopState
{
    public int Hop { get; set; }
    public string IpAddress { get; set; } = "*";
    public string Hostname { get; set; } = "—";
    public string RttText { get; set; } = "—";
    public string Status { get; set; } = string.Empty;
}

public sealed class SavedNtpTargetState
{
    public bool IsSelectedForTest { get; set; } = true;
    public bool IsPinnedTop { get; set; }
    public string TargetHost { get; set; } = string.Empty;
    public string Label { get; set; } = "—";
}

public sealed class SavedDdnsWatchTargetState
{
    public bool IsSelected { get; set; } = true;
    public string Hostname { get; set; } = string.Empty;
    public string DnsServer { get; set; } = string.Empty;
    public string FirstIp { get; set; } = "—";
    public string CurrentIp { get; set; } = "—";
    public int ChangeCount { get; set; }
    public string LastChangedText { get; set; } = "—";
}

public sealed class SavedDdnsChangeEventState
{
    public string Time { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string DnsServer { get; set; } = string.Empty;
    public string OldIp { get; set; } = "—";
    public string NewIp { get; set; } = "—";
    public string Details { get; set; } = string.Empty;
}

public sealed class AppStateSnapshot
{
    public int Version { get; set; } = 1;
    public DateTime SavedAtLocal { get; set; } = DateTime.Now;

    // Arayüz & Sekme Seçimleri
    public bool IsDarkTheme { get; set; } = false; // Varsayılan: Açık Tema
    public string Language { get; set; } = "tr";
    public bool Topmost { get; set; } = false;
    public int SelectedLeftTabIndex { get; set; } = 0;
    public int SelectedMainTabIndex { get; set; } = 0;
    public int SelectedPingBottomLeftTabIndex { get; set; } = 0;
    public int SelectedPingBottomRightTabIndex { get; set; } = 0;

    // Sol Panel — Ağ & Tarama Seçimleri
    public string? SelectedAdapterId { get; set; }
    public string TargetCidr { get; set; } = string.Empty;
    public string EditableAdapterIp { get; set; } = string.Empty;
    public string EditableAdapterSubnetMask { get; set; } = "255.255.255.0";
    public string EditableAdapterGateway { get; set; } = string.Empty;
    public int EstimatedDeviceCount { get; set; } = 25;
    public int SelectedSafetyProfileIndex { get; set; } = 0;
    public string SnmpCommunity { get; set; } = "public";
    public string SearchFilter { get; set; } = string.Empty;
    public string SelectedCategoryFilter { get; set; } = "Tümü";

    // Protokol Checkbox Seçimleri (18 protokol)
    public bool EnableArp { get; set; } = true;
    public bool EnableProfinetDcp { get; set; } = true;
    public bool EnableProfinetIm0 { get; set; } = true;
    public bool EnableLldp { get; set; } = true;
    public bool EnablePassiveMotionBus { get; set; } = true;
    public bool EnableS7Comm { get; set; } = true;
    public bool EnableModbusTcp { get; set; } = true;
    public bool EnableEtherNetIp { get; set; } = true;
    public bool EnableOpcUa { get; set; } = true;
    public bool EnableMultiVendorPlc { get; set; } = true;
    public bool EnableIcmpDns { get; set; } = true;
    public bool EnableNetBiosSmb { get; set; } = true;
    public bool EnableWsDiscovery { get; set; } = true;
    public bool EnableSnmp { get; set; } = true;
    public bool EnableHttpTls { get; set; } = true;
    public bool EnableMdnsSsdp { get; set; } = true;
    public bool EnableBannerHmi { get; set; } = true;
    public bool EnableProfibusBridge { get; set; } = true;
    public bool EnableNtp { get; set; } = true;
    public bool EnableDnsAudit { get; set; } = true;

    // Gelişmiş Ping Ayar Seçimleri
    public int SelectedPingModeIndex { get; set; } = 0;
    public int PingTcpPort { get; set; } = 102;
    public int PingIntervalMs { get; set; } = 1000;
    public int PingTimeoutMs { get; set; } = 1000;
    public int PingPayloadBytes { get; set; } = 32;
    public bool PingDontFragment { get; set; } = false;
    public bool PingContinuous { get; set; } = true;
    public int PingMaxCount { get; set; } = 20;
    public int PingHighLatencyThresholdMs { get; set; } = 20;
    public bool PingBeepOnAlert { get; set; } = false;

    // Tüm Listeler & Aktif Satır Seçimleri
    public List<DiscoveredDevice> Devices { get; set; } = new();
    public string? SelectedDeviceKey { get; set; }

    public List<SavedPassiveDeviceState> PassiveDevices { get; set; } = new();
    public List<SavedPassiveEventState> PassivePacketEvents { get; set; } = new();

    public List<SavedPingTargetState> PingTargets { get; set; } = new();
    public string? SelectedPingTargetKey { get; set; }
    public List<SavedPingEventState> PingEvents { get; set; } = new();
    public List<SavedPingSampleLogState> PingRawSamples { get; set; } = new();
    public List<SavedTracerouteHopState> TracerouteHops { get; set; } = new();

    // NTP Saat Testi & DNS / DDNS Seçimleri ve Listeleri
    public int NtpIntervalMs { get; set; } = 2000;
    public int NtpTimeoutMs { get; set; } = 1500;
    public int NtpOffsetAlertThresholdMs { get; set; } = 500;
    public bool NtpContinuous { get; set; } = true;
    public int NtpMaxCount { get; set; } = 20;
    public List<SavedNtpTargetState> NtpTargets { get; set; } = new();
    public string? SelectedNtpTargetKey { get; set; }

    public string DnsServersInput { get; set; } = string.Empty;
    public string DnsQueryName { get; set; } = string.Empty;
    public int SelectedDnsRecordTypeIndex { get; set; } = 0;
    public bool DnsOnlyResponding { get; set; } = false;
    public string DnsSrvDomain { get; set; } = string.Empty;
    public int DdnsIntervalSec { get; set; } = 15;
    public List<SavedDdnsWatchTargetState> DdnsWatchTargets { get; set; } = new();
    public List<SavedDdnsChangeEventState> DdnsChangeEvents { get; set; } = new();
}

/// <summary>
/// Uygulamanın tüm listelerini (Ana Envanter, Pasif/Sök-Tak, Gelişmiş Ping, Ping Verisi, Olaylar, Traceroute)
/// ve tüm kullanıcı seçimlerini (tema, dil, protokoller, adaptör, ping ayarları, checkbox seçimleri)
/// portable olarak uygulama klasöründeki JSON dosyasında saklar ve açılışta geri yükler.
/// </summary>
public static class AppStatePersistenceService
{
    public const string StateFileName = "atsis_user_state.json";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        PreferredObjectCreationHandling = JsonObjectCreationHandling.Populate
    };

    public static string GetStateFilePath(string baseDirectory) =>
        Path.Combine(baseDirectory, StateFileName);

    public static bool Save(string baseDirectory, AppStateSnapshot snapshot)
    {
        try
        {
            Directory.CreateDirectory(baseDirectory);
            snapshot.SavedAtLocal = DateTime.Now;
            string targetPath = GetStateFilePath(baseDirectory);
            string tempPath = targetPath + ".tmp";

            string json = JsonSerializer.Serialize(snapshot, JsonOptions);
            File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, targetPath, overwrite: true);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static AppStateSnapshot? Load(string baseDirectory)
    {
        try
        {
            string path = GetStateFilePath(baseDirectory);
            if (!File.Exists(path))
                return null;

            string json = File.ReadAllText(path, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(json))
                return null;

            return JsonSerializer.Deserialize<AppStateSnapshot>(json, JsonOptions);
        }
        catch
        {
            return null;
        }
    }
}
