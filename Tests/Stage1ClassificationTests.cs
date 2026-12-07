using System.Collections.Concurrent;
using ATSisNetworkScanningSystem.Core.Fingerprinting;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

/// <summary>
/// Aşama 1 (G1–G9) kabul ve regresyon testleri.
/// Referans girdi: OT_Cihaz_Envanteri_20261205_144148.csv içindeki 7 gerçek cihazın ham bulguları.
/// </summary>
public sealed class Stage1ClassificationTests
{
    private readonly OfflineLookupService _lookup;
    private readonly DeviceClassifier _classifier;
    private readonly ClassificationContext _lanContext;

    public Stage1ClassificationTests()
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
    public void G1_SameMacMultipleIps_MergesSingleRowWithConsistentArpIpAndWarning()
    {
        var orchestrator = new ScanOrchestrator(
            Array.Empty<ILayer2DiscoveryProvider>(),
            Array.Empty<IProtocolProbe>(),
            Array.Empty<IFieldbusGatewayProbe>(),
            _classifier);

        var registry = new ConcurrentDictionary<string, DiscoveredDevice>(StringComparer.OrdinalIgnoreCase);

        var first = new DiscoveredDevice { IpAddress = "192.168.1.5", MacAddress = "7A:8C:B5:02:28:C4" };
        first.AddProtocol("ARP");
        first.AddOpenPort(80);
        first.SetFinding("Layer 2 / ARP", "IP Adresi", "192.168.1.5");

        var second = new DiscoveredDevice { IpAddress = "192.168.1.3", MacAddress = "7A:8C:B5:02:28:C4" };
        second.AddProtocol("ARP");
        second.SetFinding("Layer 2 / ARP", "IP Adresi", "192.168.1.3");

        orchestrator.MergeOrAddDevice(registry, first);
        var merged = orchestrator.MergeOrAddDevice(registry, second);

        // Tek satır üretir
        Assert.Single(registry);
        // Aktif portu olan yönetim IP'si korunur ve ham ARP IP alanı ana IP ile birebir tutarlıdır
        Assert.Equal("192.168.1.5", merged.IpAddress);
        Assert.Equal("192.168.1.5", merged.SnapshotFindings()["Layer 2 / ARP"]["IP Adresi"]);
        Assert.Contains("192.168.1.3", merged.WarningsText);
        Assert.Contains("MAC birden fazla IP ile görüldü", merged.WarningsText);
    }

    [Fact]
    public void G1_SameMacTwoArpOnlyIps_KeepsLatestIpAndProducesWarning()
    {
        var orchestrator = new ScanOrchestrator(
            Array.Empty<ILayer2DiscoveryProvider>(),
            Array.Empty<IProtocolProbe>(),
            Array.Empty<IFieldbusGatewayProbe>(),
            _classifier);

        var registry = new ConcurrentDictionary<string, DiscoveredDevice>(StringComparer.OrdinalIgnoreCase);

        var first = new DiscoveredDevice { IpAddress = "192.168.1.3", MacAddress = "7A:8C:B5:02:28:C4" };
        first.AddProtocol("ARP");
        first.SetFinding("Layer 2 / ARP", "IP Adresi", "192.168.1.3");

        var second = new DiscoveredDevice { IpAddress = "192.168.1.5", MacAddress = "7A:8C:B5:02:28:C4" };
        second.AddProtocol("ARP");
        second.SetFinding("Layer 2 / ARP", "IP Adresi", "192.168.1.5");

        orchestrator.MergeOrAddDevice(registry, first);
        var merged = orchestrator.MergeOrAddDevice(registry, second);

        Assert.Single(registry);
        Assert.Equal("192.168.1.5", merged.IpAddress);
        Assert.Equal("192.168.1.5", merged.SnapshotFindings()["Layer 2 / ARP"]["IP Adresi"]);
        Assert.Contains("192.168.1.3", merged.WarningsText);
    }

    [Fact]
    public void Regression_192_168_1_91_LocalEngineeringWinCcPc()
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

        dev.SetFinding("Layer 2 / ARP", "Keşif Yöntemi", "Yerel Ağ Adaptörü");
        dev.SetFinding("HTTP / TLS", "HTTP (80) Server Başlığı", "Microsoft-IIS/10.0");
        dev.SetFinding("HTTP / TLS", "HTTP (80) HTML <title>", "IIS Windows");
        dev.SetFinding("HTTP / TLS", "HTTPS (443) HTML <title>", "WinCC Unified");
        dev.SetFinding("HTTP / TLS", "TLS Sertifika CN", "UZMANLAPTOP1_WINCC_250AY");
        dev.SetFinding("HTTP / TLS", "TLS Sertifika Subject", "DC=UZMANLAPTOP1, O=Siemens AG, CN=UZMANLAPTOP1_WINCC_250AY");
        dev.SetFinding("SMB / NTLMSSP", "Windows Sürümü", "Windows 10 / Server (10.0 Build 19041)");
        dev.SetFinding("Siemens S7comm", "COTP", "Reddedildi");
        dev.SetFinding("OPC UA", "ApplicationName", "UA Local Discovery Server");

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("PC", dev.Category.ToStandardLabel());
        Assert.Equal("Bilinmiyor", dev.Manufacturer); // G5: Chongqing Fugui NIC üreticisi
        Assert.Equal("CHONGQING FUGUI ELECTRONICS CO.,LTD.", dev.OuiVendor);
        Assert.Equal(string.Empty, dev.ModelOrOrderCode); // G7: MLFB boş
        Assert.Equal("Windows 10 / Server (10.0 Build 19041)", dev.OperatingSystem); // G7
        Assert.Equal("SCADA/HMI Runtime (WinCC Unified); Tarayıcı makine (bu bilgisayar)", dev.RolesText); // G7 + G10
        Assert.Equal("WinCC Unified", dev.WebTitle); // G2: HTTPS önceliği, IIS Windows elenir
        Assert.Equal("UZMANLAPTOP1", dev.Hostname);
        Assert.Equal(string.Empty, dev.S7SecurityMode); // G6: COTP reddedildiyse sütun boş
        Assert.DoesNotContain("S7comm (102)", dev.SnapshotProtocols()); // G6
        Assert.Contains("ISO-on-TCP (102, doğrulanamadı)", dev.SnapshotProtocols()); // G6
    }

    [Fact]
    public void Regression_192_168_1_1_ZyxelOpenWrtGatewayWithEconetUpnpConflict()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.1",
            MacAddress = "BC:7E:C3:29:36:40",
            NetBiosName = "GATEWAY",
            SerialNumber = "12345678", // Placeholder ön-dolu gelse bile temizlenmeli (G4)
            PingRttMs = 5,
            IcmpTtl = 64
        };
        dev.AddProtocol("ARP");
        dev.AddProtocol("ICMP");
        dev.AddProtocol("HTTP (80)");
        dev.AddProtocol("HTTPS (443)");
        dev.AddProtocol("SMB (445)");
        dev.AddProtocol("SSDP");
        dev.AddProtocol("UPnP");
        dev.AddOpenPort(80);
        dev.AddOpenPort(443);
        dev.AddOpenPort(445);
        dev.AddOpenPort(5000);

        dev.SetFinding("mDNS / SSDP", "SSDP Server", "OpenWrt/4.4.115 UPnP/1.1 MiniUPnPd/2.3.1");
        dev.SetFinding("mDNS / SSDP", "UPnP Üretici", "Econet Technology, Corp.");
        dev.SetFinding("mDNS / SSDP", "UPnP Model Adı", "Econet Wireless Access Point");
        dev.SetFinding("mDNS / SSDP", "UPnP Model No", "Econet-Modem");
        dev.SetFinding("mDNS / SSDP", "UPnP Seri No", "12345678");
        dev.SetFinding("mDNS / SSDP", "UPnP Cihaz Tipi", "urn:schemas-wifialliance-org:device:WFADevice:1");
        dev.SetFinding("SMB / NTLMSSP", "SMB Sunucu Türü", "Samba (Linux / Gömülü)");
        dev.SetFinding("HTTP / TLS", "HTTP (80) HTML <title>", ".::Welcome to the Web-Based Configurator::.");
        dev.SetFinding("HTTP / TLS", "TLS Sertifika CN", "ZyXELcert");
        dev.SetFinding("HTTP / TLS", "TLS Sertifika Subject", "CN=ZyXELcert, OU=ZyXELcert, O=ZyXEL, S=TWN, C=TW");

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("Router / Gateway", dev.Category.ToStandardLabel());
        Assert.Equal("Zyxel Communications Corporation", dev.Manufacturer); // G4: OUI > UPnP Econet
        Assert.Equal(string.Empty, dev.SerialNumber); // G4: 12345678 placeholder temizlendi
        Assert.Equal(".::Welcome to the Web-Based Configurator::.", dev.WebTitle); // Gerçek yönetim başlığı korunur
        Assert.Contains("UPnP üretici (Econet Technology, Corp.) ≠ OUI (Zyxel Communications Corporation)", dev.WarningsText); // Tekil Econet yanıtında uyarı
        Assert.DoesNotContain("InternetGatewayDevice", dev.ClassificationReason); // Gerçek okunan tipten üretilmeli
        Assert.Equal(string.Empty, dev.FirmwareVersion); // SSDP Server Firmware'e yazılmaz
        Assert.Equal("OpenWrt (Linux 4.4.115)", dev.OperatingSystem);
        Assert.Contains("Ağ Geçidi (Router / NAT)", dev.RolesText);
    }

    [Fact]
    public void Regression_192_168_1_5_TpLinkRepeaterWithLaaAndTransientTitle()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.5",
            MacAddress = "7A:8C:B5:02:28:C4",
            DnsPtrName = "TL-WA854RE.home",
            WebTitle = "Opening...", // Geçici başlık ön-dolu gelse bile temizlenmeli (G2)
            PingRttMs = 4,
            IcmpTtl = 64
        };
        dev.AddProtocol("ARP");
        dev.AddProtocol("ICMP");
        dev.AddProtocol("HTTP (80)");
        dev.AddProtocol("HTTPS (443)");
        dev.AddProtocol("SSH (22)");
        dev.AddOpenPort(22);
        dev.AddOpenPort(80);
        dev.AddOpenPort(443);
        dev.SetFinding("HTTP / TLS", "HTTP (80) HTML <title>", "Opening...");
        dev.SetFinding("HTTP / TLS", "TLS Sertifika CN", "tplinkrepeater.net");
        dev.SetFinding("Banner / Uzak Erişim", "SSH Banner (22/TCP)", "SSH-2.0-OpenSSH_6.6.0");

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("Access Point / Repeater", dev.Category.ToStandardLabel()); // G2
        Assert.Equal("TP-Link Corporation", dev.Manufacturer);
        Assert.True(dev.IsVirtualProxyMac);
        Assert.Equal("TP-Link Systems Inc (Türetilmiş - LAA)", dev.OuiVendor);
        Assert.Contains("TP-Link", dev.DerivedOuiVendor, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("TL-WA854RE", dev.ModelOrOrderCode);
        Assert.Equal("TL-WA854RE", dev.Hostname);
        Assert.NotEqual("Opening...", dev.WebTitle); // G2
        Assert.Equal(string.Empty, dev.WebTitle);
        Assert.Equal("Linux (Gömülü)", dev.OperatingSystem);
        Assert.Contains("OpenSSH 6.6.0", dev.WarningsText);
        Assert.Contains("TL-WA854RE", dev.ClassificationReason); // G8: somut kanıt listelenir
    }

    [Fact]
    public void Regression_192_168_1_15_SilentMsiDesktopPc()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.15",
            MacAddress = "FC:9D:05:2A:38:2D",
            DnsPtrName = "DESKTOP-0K15BNK.home"
        };
        dev.AddProtocol("ARP");
        dev.AddFilteredPort(80);
        dev.AddFilteredPort(445);

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("PC", dev.Category.ToStandardLabel()); // G8
        Assert.Equal("Micro-Star INTL CO., LTD.", dev.Manufacturer); // G5: Micro-Star sistem üreticisi korunur
        Assert.Equal("DESKTOP-0K15BNK", dev.Hostname);
        Assert.True(dev.ConfidenceScoreValue <= 50); // G8: yalnızca hostname/OUI kanıtı <= %50
        Assert.DoesNotContain("kapalı", dev.ClassificationReason, StringComparison.OrdinalIgnoreCase); // G9
        Assert.Contains("filtreli", dev.ClassificationReason, StringComparison.OrdinalIgnoreCase); // G9
        Assert.Equal("ARP", dev.PresenceEvidence); // G9
    }

    [Fact]
    public void Regression_192_168_1_85_LaaSilentMobileClient()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.85",
            MacAddress = "EE:84:1D:03:40:41",
            PingRttMs = 8,
            IcmpTtl = 64
        };
        dev.AddProtocol("ARP");
        dev.AddProtocol("ICMP");
        dev.AddFilteredPort(80);

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("Mobil / İstemci", dev.Category.ToStandardLabel()); // G3 + G8
        Assert.Equal("Bilinmiyor", dev.Manufacturer); // G3
        Assert.Equal("Yok (LAA)", dev.OuiVendor); // G3
        Assert.InRange(dev.ConfidenceScoreValue, 30, 45); // G3: düşük güven (~%40)
        Assert.Equal("Düşük", dev.ConfidenceLevel);
        Assert.Equal("ARP+ICMP", dev.PresenceEvidence);
    }

    [Fact]
    public void Regression_192_168_1_146_XiaomiAndroidMobile()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.146",
            MacAddress = "04:10:6B:9E:76:BE",
            DnsPtrName = "Android.local", // .local temizlenmeli (G11)
            PingRttMs = 12,
            IcmpTtl = 64
        };
        dev.AddProtocol("ARP");
        dev.AddProtocol("ICMP");
        dev.AddProtocol("mDNS");
        dev.SetFinding("mDNS / SSDP", "mDNS Hostname", "Android.local");

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("Mobil / İstemci", dev.Category.ToStandardLabel()); // G8
        Assert.Equal("Xiaomi Communications Co Ltd", dev.Manufacturer);
        Assert.Equal("Android", dev.Hostname);
        Assert.Equal("Android", dev.OperatingSystem);
        Assert.Equal("Mobil İstemci", dev.RolesText);
        Assert.Equal(string.Empty, dev.DnsPtrName); // .local DNS PTR sütununa yazılmaz
    }

    [Fact]
    public void Regression_192_168_1_124_SilentAzureWaveLaptop()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.124",
            MacAddress = "DC:85:DE:8B:E1:25",
            DnsPtrName = "NMRLAPTOP.home"
        };
        dev.AddProtocol("ARP");
        dev.AddFilteredPort(445);

        _classifier.Classify(dev, _lanContext);

        Assert.Equal("PC", dev.Category.ToStandardLabel()); // G8
        Assert.Equal("Bilinmiyor", dev.Manufacturer); // G5: AzureWave NIC üreticisi
        Assert.Equal("AzureWave Technology Inc.", dev.OuiVendor);
        Assert.Equal("NMRLAPTOP", dev.Hostname);
        Assert.Equal("ARP", dev.PresenceEvidence); // G9
        Assert.DoesNotContain("kapalı", dev.ClassificationReason, StringComparison.OrdinalIgnoreCase); // G9
    }

    [Fact]
    public void G9_AllClosedRstPorts_SaysClosedRstAndIncludesTcpPresence()
    {
        var dev = new DiscoveredDevice
        {
            IpAddress = "192.168.1.200",
            MacAddress = "FC:9D:05:2A:38:2D",
            DnsPtrName = "DESKTOP-ABC1234.home"
        };
        dev.AddProtocol("ARP");
        dev.AddClosedPort(80);
        dev.AddClosedPort(445);

        _classifier.Classify(dev, _lanContext);

        Assert.Contains("kapalı (RST)", dev.ClassificationReason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("ARP+TCP", dev.PresenceEvidence);
    }

    [Fact]
    public void ExportService_PreservesFirst33ColumnsAndAppends5NewColumns()
    {
        var headers = ExportService.CsvHeaderLine.Split(';');
        Assert.Equal(38, headers.Length);
        Assert.Equal("IP Adresi", headers[0]);
        Assert.Equal("Güven Skoru", headers[7]);
        Assert.Equal("Ham Protokol Özeti", headers[32]);
        Assert.Equal("İşletim Sistemi", headers[33]);
        Assert.Equal("Rol", headers[34]);
        Assert.Equal("Güven Seviyesi", headers[35]);
        Assert.Equal("Çalışma Durumu Kanıtı", headers[36]);
        Assert.Equal("Uyarılar", headers[37]);
    }
}
