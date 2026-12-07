using System.Collections.Concurrent;
using System.Text;
using ATSisNetworkScanningSystem.Core.Fingerprinting;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using ATSisNetworkScanningSystem.Probes.Active;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

/// <summary>
/// 5 gerçek saha regresyon senaryosu:
/// 1) 192.168.1.1  Zyxel EX3501-T0 (UPnP IGD + EcoNet alt yanıtı)
/// 2) 192.168.1.4  TP-Link TL-WA854RE (7A:8C:B5 LAA Sanal/Proxy MAC, OpenSSH 6.6.0, HTTPS->HTTP 307)
/// 3) 192.168.1.91 UZMANLAPTOP1 (IIS + WinCC Unified + Port 102 COTP reddi + 11 OPC UA policy)
/// 4) 192.168.1.15 DESKTOP-0K15BNK (ARP + DNS PTR, TCP yanıtsız)
/// 5) 192.168.1.124 NMRLAPTOP (AzureWave OUI, ARP + DNS PTR, TCP yanıtsız)
/// </summary>
public sealed class AuditRegressionFixtureTests
{
    private readonly OfflineLookupService _lookup;
    private readonly DeviceClassifier _classifier;
    private readonly ClassificationContext _lanContext;

    public AuditRegressionFixtureTests()
    {
        _lookup = new OfflineLookupService();
        _lookup.LoadAll();
        _classifier = new DeviceClassifier(_lookup);
        _lanContext = new ClassificationContext
        {
            DefaultGatewayIps = new[] { "192.168.1.1" },
            LocalMachineIps = new[] { "192.168.1.91" },
            LocalMachineMacs = new[] { "4C:D5:77:C1:C5:3B" }
        };
    }

    [Fact]
    public void Fixture1_192_168_1_1_ZyxelEx3501_UpnpIgdAndEconetSubResponse()
    {
        // İki ayrı UPnP XML yanıtını (önce EcoNet alt servisi, sonra ZYXEL IGD kökü) konsolide et
        var econetSubDoc = new MdnsSsdpDiscoveryProvider.ParsedUpnpDocument
        {
            RootDeviceType = "urn:schemas-wifialliance-org:device:WFADevice:1",
            FriendlyName = "Econet Wireless Access Point",
            Manufacturer = "Econet Technology, Corp.",
            ModelName = "Econet Wireless Access Point",
            ModelNumber = "Econet-Modem",
            SerialNumber = "12345678"
        };

        var zyxelIgdDoc = new MdnsSsdpDiscoveryProvider.ParsedUpnpDocument
        {
            RootDeviceType = "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            FriendlyName = "EX3501-T0",
            Manufacturer = "ZYXEL",
            ModelName = "EX3501-T0",
            ModelNumber = "EX3501-T0",
            SerialNumber = "12345678",
            NestedDeviceTypes = new[]
            {
                "urn:schemas-upnp-org:device:WANDevice:1",
                "urn:schemas-upnp-org:device:WANConnectionDevice:1"
            }
        };

        var consolidated = MdnsSsdpDiscoveryProvider.ConsolidateUpnpDocuments(new[] { econetSubDoc, zyxelIgdDoc });
        Assert.NotNull(consolidated);
        Assert.Equal("ZYXEL", consolidated!.Manufacturer);
        Assert.Equal("EX3501-T0", consolidated.ModelName);
        Assert.Equal("urn:schemas-upnp-org:device:InternetGatewayDevice:1", consolidated.RootDeviceType);

        // Orchestrator birleştirmesinde önce Econet gelip sonra ZYXEL konsolide gelse bile uyarı kalmamalı
        var orchestrator = new ScanOrchestrator(
            Array.Empty<ILayer2DiscoveryProvider>(),
            Array.Empty<IProtocolProbe>(),
            Array.Empty<IFieldbusGatewayProbe>(),
            _classifier);
        var registry = new ConcurrentDictionary<string, DiscoveredDevice>(StringComparer.OrdinalIgnoreCase);

        var devPart1 = new DiscoveredDevice
        {
            IpAddress = "192.168.1.1",
            MacAddress = "BC:7E:C3:29:36:40",
            NetBiosName = "GATEWAY",
            PingRttMs = 4,
            IcmpTtl = 64
        };
        devPart1.AddProtocol("ARP");
        devPart1.AddProtocol("ICMP");
        devPart1.AddProtocol("SSDP");
        devPart1.AddProtocol("HTTP (80)");
        devPart1.AddProtocol("HTTPS (443)");
        devPart1.AddProtocol("SMB (445)");
        devPart1.AddOpenPort(80);
        devPart1.AddOpenPort(443);
        devPart1.AddOpenPort(445);
        devPart1.AddOpenPort(5000);
        devPart1.AddOpenPort(49152);
        devPart1.SetFinding("mDNS / SSDP", "SSDP Server", "OpenWrt/4.4.115 UPnP/1.1 MiniUPnPd/2.3.1");
        devPart1.SetFinding("HTTP / TLS", "HTTP (80) HTML <title>", ".::Welcome to the Web-Based Configurator::.");
        devPart1.SetFinding("HTTP / TLS", "TLS Sertifika CN", "ZyXELcert");
        devPart1.SetFinding("HTTP / TLS", "TLS Sertifika Subject", "CN=ZyXELcert, O=ZyXEL");
        devPart1.SetFinding("SMB / NTLMSSP", "SMB Sunucu Türü", "Samba (Linux / Gömülü)");
        MdnsSsdpDiscoveryProvider.ApplyConsolidatedUpnpToDevice(devPart1, econetSubDoc);

        var merged = orchestrator.MergeOrAddDevice(registry, devPart1);
        _classifier.Classify(merged, _lanContext);

        // Şimdi konsolide IGD belgesi geldiğinde Econet uyarısı tamamen temizlenmeli
        var devPart2 = new DiscoveredDevice { IpAddress = "192.168.1.1" };
        MdnsSsdpDiscoveryProvider.ApplyConsolidatedUpnpToDevice(devPart2, consolidated);
        merged = orchestrator.MergeOrAddDevice(registry, devPart2);
        _classifier.Classify(merged, _lanContext);

        Assert.Equal("Router / Gateway", merged.Category.ToStandardLabel());
        Assert.Equal("Zyxel Communications Corporation", merged.Manufacturer);
        Assert.Equal("EX3501-T0", merged.ModelOrOrderCode);
        Assert.DoesNotContain("Econet", merged.WarningsText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("UPnP üretici", merged.WarningsText, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(".::Welcome to the Web-Based Configurator::.", merged.WebTitle);
        Assert.Equal(string.Empty, merged.FirmwareVersion);
        Assert.Equal("OpenWrt (Linux 4.4.115)", merged.OperatingSystem);
        Assert.Contains("Ağ Geçidi (Router / NAT)", merged.RolesText);

        // Marka normalizasyon doğrudan doğrulaması
        Assert.True(ClassificationRules.AreSameVendorBrand("ZYXEL", "Zyxel Communications Corporation"));
    }

    [Fact]
    public void Fixture2_192_168_1_4_TpLinkRepeater_VirtualLaa_EmbeddedLinux_OpenSshAndHttpsDowngrade()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.4",
            MacAddress = "7A:8C:B5:02:28:C4",
            DnsPtrName = "TL-WA854RE.home",
            PingRttMs = 4,
            IcmpTtl = 64
        };
        dev.AddProtocol("ARP");
        dev.AddProtocol("ICMP");
        dev.AddFilteredPort(445);

        // Önce sadece 445 filtreliyken sınıflandır (erken faz simülasyonu)
        _classifier.Classify(dev, _lanContext);

        // Ardından açık portlar (22, 80, 443) tespit edilip yeniden sınıflandırıldığında "yanıt yok" tamamen silinmeli
        dev.AddProtocol("HTTP (80)");
        dev.AddProtocol("HTTPS (443)");
        dev.AddProtocol("SSH (22)");
        dev.AddOpenPort(22);
        dev.AddOpenPort(80);
        dev.AddOpenPort(443);

        dev.SetFinding("HTTP / TLS", "HTTP (80) HTML <title>", "Opening...");
        dev.SetFinding("HTTP / TLS", "HTTPS (443) Yönlendirme (307)", "http://192.168.1.4/");
        dev.SetFinding("HTTP / TLS", "TLS Sertifika CN", "tplinkrepeater.net");
        dev.SetFinding("Banner / Uzak Erişim", "SSH Banner (22/TCP)", "SSH-2.0-OpenSSH_6.6.0");

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("Access Point / Repeater", dev.Category.ToStandardLabel());
        Assert.True(dev.IsVirtualProxyMac);
        Assert.False(dev.IsRandomizedMac);
        Assert.Equal("78:8C:B5", dev.DerivedOuiPrefix);
        Assert.Contains("TP-Link", dev.DerivedOuiVendor, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("TP-Link Systems Inc (Türetilmiş - LAA)", dev.OuiVendor);
        Assert.Equal("Linux (Gömülü)", dev.OperatingSystem);
        Assert.Contains("Wi-Fi Menzil Genişletici (Repeater)", dev.RolesText);
        Assert.Contains("OpenSSH 6.6.0", dev.WarningsText);
        Assert.Contains("HTTPS şifresiz HTTP'ye yönlendiriyor", dev.WarningsText);

        string csv = ExportService.BuildCsvContent(new[] { dev });
        var cols = SplitCsvLine(csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries)[1]);
        Assert.Equal("TP-Link Systems Inc (Türetilmiş - LAA)", cols[2]);
        Assert.Equal("Sanal / Proxy MAC (LAA)", cols[3]);
        Assert.Contains("[Layer 2 / ARP] Türetilmiş OUI=78:8C:B5 (TP-Link Systems Inc)", cols[32]);
        Assert.DoesNotContain("Sorgulanan TCP portlarından yanıt yok", cols[32], StringComparison.OrdinalIgnoreCase);
        Assert.Contains("[TCP Tarama] Filtreli Portlar=445 (1 port)", cols[32]);
    }

    [Fact]
    public void Fixture3_192_168_1_91_UzmanLaptop_PcWith11OpcUaPoliciesAndCleanPipeSummary()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.91",
            MacAddress = "4C:D5:77:C1:C5:3B",
            NetBiosName = "UZMANLAPTOP1",
            DnsPtrName = "UZMANLAPTOP1.home",
            PingRttMs = 0,
            IcmpTtl = 128
        };
        dev.AddProtocol("ARP");
        dev.AddProtocol("ICMP");
        dev.SetFinding("Layer 2 / ARP", "Keşif Yöntemi", "Yerel Ağ Adaptörü");

        // Erken ARP fazında henüz port taraması bitmeden sınıflandırıldığında da sahte "yanıt yok" kalmamalı
        _classifier.Classify(dev, _lanContext);

        dev.AddProtocol("HTTP (80)");
        dev.AddProtocol("HTTPS (443)");
        dev.AddProtocol("SMB (445)");
        dev.AddProtocol("OPC UA (4840)");
        dev.AddProtocol("ISO-on-TCP (102, doğrulanamadı)");
        dev.AddOpenPort(80);
        dev.AddOpenPort(102);
        dev.AddOpenPort(443);
        dev.AddOpenPort(445);
        dev.AddOpenPort(4840);

        dev.SetFinding("HTTP / TLS", "HTTP (80) Server Başlığı", "Microsoft-IIS/10.0");
        dev.SetFinding("HTTP / TLS", "HTTP (80) HTML <title>", "IIS Windows");
        dev.SetFinding("HTTP / TLS", "HTTPS (443) HTML <title>", "WinCC Unified");
        dev.SetFinding("HTTP / TLS", "TLS Sertifika CN", "UZMANLAPTOP1_WINCC_250AY");
        dev.SetFinding("SMB / NTLMSSP", "Windows Sürümü", "Windows 10 / Server (10.0 Build 19041)");
        dev.SetFinding("Siemens S7comm", "COTP", "Reddedildi");
        dev.SetFinding("OPC UA", "ApplicationName", "UA Local Discovery Server");

        // 11 OPC UA policy ham ' | ' ile gelse bile CSV Ham Protokol Özeti ayırıcısını bozmamalı
        var elevenPolicies = new[]
        {
            "None (None)", "Basic128Rsa15 (Sign)", "Basic128Rsa15 (SignAndEncrypt)",
            "Basic256 (Sign)", "Basic256 (SignAndEncrypt)", "Basic256Sha256 (Sign)",
            "Basic256Sha256 (SignAndEncrypt)", "Aes128_Sha256_RsaOaep (Sign)",
            "Aes128_Sha256_RsaOaep (SignAndEncrypt)", "Aes256_Sha256_RsaPss (Sign)",
            "Aes256_Sha256_RsaPss (SignAndEncrypt)"
        };
        dev.SetFinding("OPC UA", "Security Policies", string.Join(" | ", elevenPolicies));

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("PC", dev.Category.ToStandardLabel());
        Assert.Equal(string.Empty, dev.S7SecurityMode);

        string csv = ExportService.BuildCsvContent(new[] { dev });
        var cols = SplitCsvLine(csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries)[1]);
        string rawSummary = cols[32];

        Assert.DoesNotContain("Sorgulanan TCP portlarından yanıt yok", rawSummary, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("[TCP Tarama]", rawSummary, StringComparison.OrdinalIgnoreCase);

        // ' | ' ile bölündüğünde HER parça "[Kategori] Anahtar=Değer" formatında olmalı
        var entries = rawSummary.Split(" | ", StringSplitOptions.RemoveEmptyEntries);
        Assert.All(entries, e => Assert.StartsWith("[", e));

        string policyEntry = Assert.Single(entries, e => e.StartsWith("[OPC UA] Security Policies="));
        Assert.Contains("None (None), Basic128Rsa15 (Sign)", policyEntry);
        Assert.Contains("Aes256_Sha256_RsaPss (SignAndEncrypt)", policyEntry);
    }

    [Fact]
    public void Fixture4_192_168_1_15_DesktopSilent_HasTcpScanSummaryInRawFindings()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.15",
            MacAddress = "FC:9D:05:2A:38:2D",
            DnsPtrName = "DESKTOP-0K15BNK.home"
        };
        dev.AddProtocol("ARP");
        dev.AddProtocol("DNS PTR");
        int[] fifteenPorts = { 22, 80, 102, 443, 445, 502, 2308, 3389, 4840, 5800, 5900, 8000, 8080, 8443, 20248 };
        foreach (int p in fifteenPorts)
            dev.AddFilteredPort(p);

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("PC", dev.Category.ToStandardLabel());
        Assert.Equal("Micro-Star INTL CO., LTD.", dev.Manufacturer);
        Assert.Contains("sorgulanan TCP portlarından yanıt yok", dev.ClassificationReason, StringComparison.OrdinalIgnoreCase);

        string csv = ExportService.BuildCsvContent(new[] { dev });
        var cols = SplitCsvLine(csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries)[1]);
        // 15 port belirtildiyse 15 portun tamamı eksiksiz listelenmeli
        Assert.Contains("[TCP Tarama] Sonuç=Sorgulanan TCP portlarından yanıt yok / filtreli (15 port: 22, 80, 102, 443, 445, 502, 2308, 3389, 4840, 5800, 5900, 8000, 8080, 8443, 20248)", cols[32]);
    }

    [Fact]
    public void Fixture6_192_168_1_146_AndroidMobile_PopulatesAndroidOsAndMobileClientRole()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.146",
            MacAddress = "04:10:6B:9E:76:BE",
            PingRttMs = 11,
            IcmpTtl = 64
        };
        dev.AddProtocol("ARP");
        dev.AddProtocol("ICMP");
        dev.AddProtocol("mDNS");
        dev.SetFinding("mDNS / SSDP", "mDNS Hostname", "Android.local");
        dev.SetFinding("mDNS / SSDP", "mDNS Servisleri", "_mi-connect._udp.local");

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("Mobil / İstemci", dev.Category.ToStandardLabel());
        Assert.Equal("Android", dev.OperatingSystem);
        Assert.Equal("Mobil İstemci", dev.RolesText);

        // Yalnızca _mi-connect._udp.local + TTL=64 ile (Android.local olmadan) de Android tanınmalı
        var devMiOnly = new DiscoveredDevice
        {
            IpAddress = "192.168.1.147",
            MacAddress = "04:10:6B:9E:76:BF",
            PingRttMs = 9,
            IcmpTtl = 64
        };
        devMiOnly.AddProtocol("ARP");
        devMiOnly.AddProtocol("ICMP");
        devMiOnly.AddProtocol("mDNS");
        devMiOnly.SetFinding("mDNS / SSDP", "mDNS Servisleri", "_mi-connect._udp.local");

        _classifier.Classify(devMiOnly, _lanContext);
        Assert.Equal("Android", devMiOnly.OperatingSystem);
        Assert.Equal("Mobil İstemci", devMiOnly.RolesText);
    }

    [Fact]
    public void Fixture5_192_168_1_124_NmrLaptopAzureWaveSilent_UnknownManufacturerAndTcpScanSummary()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.124",
            MacAddress = "DC:85:DE:8B:E1:25",
            DnsPtrName = "NMRLAPTOP.home"
        };
        dev.AddProtocol("ARP");
        dev.AddProtocol("DNS PTR");
        dev.AddFilteredPort(80);
        dev.AddFilteredPort(445);

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("PC", dev.Category.ToStandardLabel());
        Assert.Equal("Bilinmiyor", dev.Manufacturer);
        Assert.Equal("AzureWave Technology Inc.", dev.OuiVendor);
        Assert.Contains("sorgulanan TCP portlarından yanıt yok", dev.ClassificationReason, StringComparison.OrdinalIgnoreCase);

        string csv = ExportService.BuildCsvContent(new[] { dev });
        var cols = SplitCsvLine(csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries)[1]);
        Assert.Equal("Bilinmiyor", cols[5]);
        Assert.Contains("[TCP Tarama] Sonuç=", cols[32]);
    }

    private static string[] SplitCsvLine(string line)
    {
        var result = new List<string>();
        var current = new StringBuilder();
        bool inQuotes = false;

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (inQuotes)
            {
                if (c == '"' && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else if (c == '"')
                {
                    inQuotes = false;
                }
                else
                {
                    current.Append(c);
                }
            }
            else
            {
                if (c == '"')
                {
                    inQuotes = true;
                }
                else if (c == ';')
                {
                    result.Add(current.ToString());
                    current.Clear();
                }
                else
                {
                    current.Append(c);
                }
            }
        }
        result.Add(current.ToString());
        return result.ToArray();
    }
}
