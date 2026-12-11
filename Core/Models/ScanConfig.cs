using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Core.Models;

public sealed class ScanConfig
{
    public NetworkAdapterInfo? SelectedAdapter { get; set; }
    public string TargetCidr { get; set; } = string.Empty;

    // Layer 2 Modülleri
    public bool EnableArp { get; set; } = true;
    public bool EnableProfinetDcp { get; set; } = true;
    public bool EnableLldp { get; set; } = true;
    public bool EnablePassiveMotion { get; set; } = true; // EtherCAT (0x88A4) / SERCOS III (0x88CD) / POWERLINK (0x88AB) pasif dinleyici

    // Layer 3/4 Endüstriyel (OT) Yoklama Modülleri
    public bool EnableProfinetIm0 { get; set; } = true;    // 34964/UDP DCE/RPC I&M0 - I&M1
    public bool EnableS7Comm { get; set; } = true;         // 102/TCP Çoklu TSAP + S7CommPlus/S7DOS ayrımı
    public bool EnableModbusTcp { get; set; } = true;      // 502/TCP FC43/MEI 14 + FC17
    public bool EnableEtherNetIp { get; set; } = true;     // 44818/UDP-TCP CIP ListIdentity
    public bool EnableOpcUa { get; set; } = true;          // 4840/TCP GetEndpoints
    public bool EnableMultiVendorPlc { get; set; } = true; // Beckhoff ADS (48898), CODESYS (11740), Omron FINS (9600), MELSEC (5007), BACnet (47808)

    // Layer 3/4 BT (IT) / PC / HMI Keşif Modülleri
    public bool EnableIcmpAndDns { get; set; } = true;          // ICMP Echo (RTT+TTL) & Reverse DNS PTR
    public bool EnableNetBiosSmb { get; set; } = true;          // NetBIOS-NS (137/UDP) & SMB2/NTLMSSP Challenge (445/TCP)
    public bool EnableWsDiscoveryAndLlmnr { get; set; } = true; // WS-Discovery (3702/UDP) & LLMNR (5355/UDP)
    public bool EnableSnmp { get; set; } = true;                // 161/UDP SNMPv2c
    public bool EnableHttpTls { get; set; } = true;             // 80, 443, 8080, 8443, 8000/TCP Web & TLS
    public bool EnableMdnsSsdp { get; set; } = true;            // 5353/UDP mDNS & 1900/UDP SSDP + UPnP XML
    public bool EnableBannerAndHmiProbes { get; set; } = true;  // SSH (22), RDP (3389), VNC/Sm@rtServer (5900/5800) & HMI servis portları
    public bool EnableNtp { get; set; } = true;                 // 123/UDP Salt-Okunur NTPv4 Zaman Sunucusu & Sapma Denetimi
    public bool EnableDnsAudit { get; set; } = true;            // 53/UDP Yerel DNS Sunucu Keşfi & Bayat DDNS (PTR↔A) Doğrulaması

    // PROFIBUS Köprü Modülü
    public bool EnableProfibusSzl { get; set; } = true;

    // OT Otomatik Trafik Bütçesi Girişleri (Kullanıcı yalnızca tahmini cihaz sayısı ve profili seçer)
    public int EstimatedDeviceCount { get; set; } = 25;
    public OtSafetyProfile SafetyProfile { get; set; } = OtSafetyProfile.LiveProduction;
    public bool EnforceAutoTrafficBudget { get; set; } = true;

    // OT Güvenlik Sınırları (Otomatik hesaplanıp kilitlenen değerler)
    public int MaxConcurrency { get; set; } = 3;
    public int InterProbeDelayMs { get; set; } = 150;
    public int SocketTimeoutMs { get; set; } = 1100;
    public int ArpBatchSize { get; set; } = 4;
    public int ArpBatchDelayMs { get; set; } = 200;
    public int ArpPacketsPerSecond { get; set; } = 20;
    public int LldpListenSeconds { get; set; } = 35;

    // SNMP Salt-Okunur Ayarı
    public string SnmpCommunity { get; set; } = "public";

    /// <summary>
    /// Aktif faz içi (ör. ARP 254 IP taraması) canlı ilerleme bildirimi (0.0 – 1.0).
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public Action<double, string>? OnPhaseSubProgress { get; set; }

    /// <summary>
    /// Tahmini cihaz sayısına göre OT trafik bütçesini otomatik hesaplayıp kilitler ve sınırları zorunlu kılar.
    /// </summary>
    public ScanConfig ValidateAndClamp()
    {
        EstimatedDeviceCount = Math.Clamp(
            EstimatedDeviceCount,
            OtTrafficBudgetCalculator.MinEstimatedDevices,
            OtTrafficBudgetCalculator.MaxEstimatedDevices);

        if (EnforceAutoTrafficBudget)
        {
            var plan = OtTrafficBudgetCalculator.Calculate(EstimatedDeviceCount, SafetyProfile);
            MaxConcurrency = plan.MaxConcurrency;
            InterProbeDelayMs = plan.InterProbeDelayMs;
            SocketTimeoutMs = plan.SocketTimeoutMs;
            ArpBatchSize = plan.ArpBatchSize;
            ArpBatchDelayMs = plan.ArpBatchDelayMs;
            ArpPacketsPerSecond = plan.ArpPacketsPerSecond;
        }
        else
        {
            MaxConcurrency = Math.Clamp(MaxConcurrency, 1, 15);
            InterProbeDelayMs = Math.Clamp(InterProbeDelayMs, 0, 2000);
            SocketTimeoutMs = Math.Clamp(SocketTimeoutMs, 800, 1500);
            ArpBatchSize = Math.Clamp(ArpBatchSize, 1, 24);
            ArpBatchDelayMs = Math.Clamp(ArpBatchDelayMs, 20, 1000);
            ArpPacketsPerSecond = Math.Clamp(ArpPacketsPerSecond, 5, 100);
        }

        LldpListenSeconds = Math.Clamp(LldpListenSeconds, 35, 60);
        if (string.IsNullOrWhiteSpace(SnmpCommunity))
            SnmpCommunity = "public";

        return this;
    }
}
