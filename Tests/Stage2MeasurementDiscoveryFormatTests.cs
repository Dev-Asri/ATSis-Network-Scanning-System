using System.Buffers.Binary;
using System.IO;
using System.Text;
using ATSisNetworkScanningSystem.Core.Fingerprinting;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using ATSisNetworkScanningSystem.Probes.Active;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

/// <summary>
/// Aşama 2 (G10–G15) ölçüm, keşif, biçim ve uçtan uca CSV/Özet kabul testleri.
/// </summary>
public sealed class Stage2MeasurementDiscoveryFormatTests
{
    [Fact]
    public void G10_ComputeMedianRtt_ReturnsExactMedianForOutlierSample()
    {
        // Kabul ölçütü: sahte RTT dizisi [200, 4, 5, 6, 5] -> 5
        long median = IcmpDnsProbe.ComputeMedianRtt(new long[] { 200, 4, 5, 6, 5 });
        Assert.Equal(5, median);

        // Çift elemanlı örnek: [100, 2, 4, 6] -> (4+6)/2 = 5
        Assert.Equal(5, IcmpDnsProbe.ComputeMedianRtt(new long[] { 100, 2, 4, 6 }));
    }

    [Fact]
    public void G12a_UpnpXmlParser_SeparatesRootDeviceTypeFromNestedDevices()
    {
        const string sampleXml = """
            <?xml version="1.0"?>
            <root xmlns="urn:schemas-upnp-org:device-1-0">
              <device>
                <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
                <friendlyName>Zyxel Router</friendlyName>
                <manufacturer>Zyxel</manufacturer>
                <modelName>VMG3625-T50B</modelName>
                <modelNumber>T50B</modelNumber>
                <serialNumber>12345678</serialNumber>
                <deviceList>
                  <device>
                    <deviceType>urn:schemas-wifialliance-org:device:WFADevice:1</deviceType>
                  </device>
                  <device>
                    <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
                  </device>
                </deviceList>
              </device>
            </root>
            """;

        var parsed = MdnsSsdpDiscoveryProvider.ParseUpnpXml(sampleXml);
        Assert.NotNull(parsed);
        Assert.Equal("urn:schemas-upnp-org:device:InternetGatewayDevice:1", parsed!.RootDeviceType);
        Assert.Contains("urn:schemas-wifialliance-org:device:WFADevice:1", parsed.NestedDeviceTypes);
        Assert.Contains("urn:schemas-upnp-org:device:WANDevice:1", parsed.NestedDeviceTypes);
    }

    [Theory]
    [InlineData(0x0202, "SMB 2.0.2 (0x0202)")]
    [InlineData(0x0210, "SMB 2.1 (0x0210)")]
    [InlineData(0x0300, "SMB 3.0 (0x0300)")]
    [InlineData(0x0302, "SMB 3.0.2 (0x0302)")]
    [InlineData(0x0311, "SMB 3.1.1 (0x0311)")]
    public void G12c_Smb2NegotiateDialect_ParsesExactDialectRevision(ushort dialectCode, string expected)
    {
        byte[] fakeSmb2Resp = new byte[72];
        fakeSmb2Resp[0] = 0xFE;
        fakeSmb2Resp[1] = (byte)'S';
        fakeSmb2Resp[2] = (byte)'M';
        fakeSmb2Resp[3] = (byte)'B';
        BinaryPrimitives.WriteUInt16LittleEndian(fakeSmb2Resp.AsSpan(68, 2), dialectCode);

        bool ok = NetBiosSmbProbe.TryParseSmb2NegotiateDialect(fakeSmb2Resp, out var label);
        Assert.True(ok);
        Assert.Equal(expected, label);
    }

    [Fact]
    public void G12c_NtlmChallenge_BuildZeroSambaNeverOutputsSmbV61()
    {
        // Sahte NTLMSSP_CHALLENGE (Type 2): Major=6, Minor=1, Build=0 (Samba)
        byte[] packet = new byte[64];
        "NTLMSSP\0"u8.CopyTo(packet.AsSpan(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(8, 4), 2);          // MessageType = 2 (Challenge)
        BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(20, 4), 0x02000000); // NTLMSSP_NEGOTIATE_VERSION
        packet[48] = 6; // Major
        packet[49] = 1; // Minor
        BinaryPrimitives.WriteUInt16LittleEndian(packet.AsSpan(50, 2), 0);          // Build = 0 (Samba)

        bool ok = NetBiosSmbProbe.TryParseNtlmChallenge(packet, out var info);
        Assert.True(ok);
        Assert.True(info.IsSamba);
        Assert.Equal("Samba (Linux / Gömülü)", info.OsVersionText);
        Assert.DoesNotContain("SMB v6.1", info.OsVersionText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void G12d_SsdpServerHeader_ExtractsOpenWrtFirmwareString()
    {
        string fw = DeviceClassifier.ParseFirmwareFromSsdpServer("OpenWrt/4.4.115 UPnP/1.1 MiniUPnPd/2.3.1");
        Assert.Equal("OpenWrt, Linux 4.4.115, MiniUPnPd 2.3.1", fw);
    }

    [Fact]
    public void G13_OpcUaSecurityPolicyCheck_FlagsOnlyDeprecatedPolicies()
    {
        Assert.True(OpcUaProbe.HasDeprecatedSecurityPolicies(new[]
        {
            "http://opcfoundation.org/UA/SecurityPolicy#None",
            "http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15"
        }));

        Assert.True(OpcUaProbe.HasDeprecatedSecurityPolicies(new[]
        {
            "http://opcfoundation.org/UA/SecurityPolicy#Basic256"
        }));

        Assert.False(OpcUaProbe.HasDeprecatedSecurityPolicies(new[]
        {
            "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
            "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss"
        }));
    }

    [Fact]
    public void G14_ScanSummaryText_ReportsWifiWarningAndZeroRespondersAndCompanionFileName()
    {
        var summary = new ScanExecutionSummary
        {
            AdapterName = "Wi-Fi",
            AdapterInterfaceType = "Wi-Fi",
            IsWireless = true,
            TargetCidr = "192.168.1.0/24",
            IsNpcapActive = true,
            TotalDiscoveredDevices = 7
        };
        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "PROFINET DCP Identify All (EtherType 0x8892)",
            Executed = true,
            ResponderCount = 0
        });
        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "LLDP Pasif Dinleme (EtherType 0x88CC)",
            Executed = false,
            ResponderCount = 0,
            Note = "Wi-Fi arayüzde DCP/LLDP görülemez"
        });

        string text = ExportService.BuildScanSummaryText(summary);
        Assert.Contains("Wi-Fi arayüzde DCP/LLDP görülemez", text);
        Assert.Contains("0 yanıt", text);

        string companion = ExportService.ResolveCompanionSummaryPath(@"D:\Raporlar\OT_Cihaz_Envanteri_20261206_131500.csv");
        Assert.Equal(@"D:\Raporlar\OT_Tarama_Ozeti_20261206_131500.txt", companion);

        // G14c: LLDP minimum 35 sn zorunluluğu
        var cfg = new ScanConfig { LldpListenSeconds = 4 }.ValidateAndClamp();
        Assert.True(cfg.LldpListenSeconds >= 35);
    }

    [Fact]
    public void G15_EndToEndCsvExport_NumericConfidenceSeparateLevelAndNoSmbV61()
    {
        var lookup = new OfflineLookupService();
        lookup.LoadAll();
        var classifier = new DeviceClassifier(lookup);
        var ctx = new ClassificationContext
        {
            DefaultGatewayIps = new[] { "192.168.1.1" },
            LocalMachineIps = new[] { "192.168.1.91" },
            LocalMachineMacs = new[] { "4C:D5:77:C1:C5:3B" }
        };

        var pc = new DiscoveredDevice
        {
            IpAddress = "192.168.1.91",
            MacAddress = "4C:D5:77:C1:C5:3B",
            NetBiosName = "UZMANLAPTOP1",
            DnsPtrName = "UZMANLAPTOP1.home",
            PingRttMs = 0,
            IcmpTtl = 128
        };
        pc.AddProtocol("ARP");
        pc.AddProtocol("ICMP");
        pc.AddProtocol("SMB (445)");
        pc.AddProtocol("ISO-on-TCP (102, doğrulanamadı)");
        pc.AddOpenPort(80);
        pc.AddOpenPort(102);
        pc.AddOpenPort(443);
        pc.AddOpenPort(445);
        pc.AddOpenPort(4840);
        pc.SetFinding("Layer 2 / ARP", "Keşif Yöntemi", "Yerel Ağ Adaptörü");
        pc.SetFinding("HTTP / TLS", "HTTP (80) Server Başlığı", "Microsoft-IIS/10.0");
        pc.SetFinding("HTTP / TLS", "HTTPS (443) HTML <title>", "WinCC Unified");
        pc.SetFinding("SMB / NTLMSSP", "Windows Sürümü", "Windows 10 / Server (10.0 Build 19041)");
        pc.AddWarning("Eski OPC UA güvenlik politikaları etkin");
        classifier.Classify(pc, ctx);

        var router = new DiscoveredDevice
        {
            IpAddress = "192.168.1.1",
            MacAddress = "BC:7E:C3:29:36:40",
            NetBiosName = "GATEWAY",
            PingRttMs = 4,
            IcmpTtl = 64
        };
        router.AddProtocol("ARP");
        router.AddProtocol("ICMP");
        router.AddProtocol("SSDP");
        router.AddProtocol("UPnP");
        router.AddProtocol("SMB (445)");
        router.AddOpenPort(80);
        router.AddOpenPort(443);
        router.AddOpenPort(445);
        router.AddOpenPort(5000);
        router.SetFinding("mDNS / SSDP", "SSDP Server", "OpenWrt/4.4.115 UPnP/1.1 MiniUPnPd/2.3.1");
        router.SetFinding("mDNS / SSDP", "UPnP Üretici", "Econet Technology, Corp.");
        router.SetFinding("mDNS / SSDP", "UPnP Seri No", "12345678");
        router.SetFinding("mDNS / SSDP", "UPnP Kök Cihaz Tipi", "urn:schemas-wifialliance-org:device:WFADevice:1");
        router.SetFinding("SMB / NTLMSSP", "SMB Sunucu Türü", "Samba (Linux / Gömülü)");
        router.SetFinding("SMB / NTLMSSP", "SMB Sürümü (Dialect)", "SMB 2.1 (0x0210)");
        classifier.Classify(router, ctx);

        string csv = ExportService.BuildCsvContent(new[] { pc, router });
        Assert.Contains("\r\n", csv); // CRLF satır sonu
        Assert.DoesNotContain("SMB v6.1", csv, StringComparison.OrdinalIgnoreCase);

        var lines = csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, lines.Length); // 1 başlık + 2 veri satırı

        // G15: Güven Skoru sütunu yalnızca sayısal (95, 92 vb.) ve Güven Seviyesi ayrı sütunda
        string[] pcCols = SplitCsvLine(lines[1]);
        Assert.Equal(38, pcCols.Length);
        Assert.True(int.TryParse(pcCols[7], out int pcScore));
        Assert.InRange(pcScore, 85, 100);
        Assert.Equal("Yüksek", pcCols[35]);
        Assert.Contains("PC", DeviceCategoryExtensions.StandardCategoryLabels);
        Assert.Equal("PC", pcCols[6]);
        Assert.Equal("Bilinmiyor", pcCols[5]);
        Assert.Equal(string.Empty, pcCols[9]);  // MLFB boş
        Assert.Equal(string.Empty, pcCols[26]); // S7 Güvenlik sütunu boş
        Assert.Equal("SCADA/HMI Runtime (WinCC Unified); Tarayıcı makine (bu bilgisayar)", pcCols[34]);

        string[] gwCols = SplitCsvLine(lines[2]);
        Assert.Equal(38, gwCols.Length);
        Assert.True(int.TryParse(gwCols[7], out _));
        Assert.Equal("Router / Gateway", gwCols[6]);
        Assert.Equal("Zyxel Communications Corporation", gwCols[5]);
        Assert.Equal(string.Empty, gwCols[23]); // Seri No boş
        Assert.Equal(string.Empty, gwCols[24]); // SSDP Server Firmware sütununa yazılmaz
        Assert.Equal("OpenWrt (Linux 4.4.115)", gwCols[33]); // İşletim Sistemi sütununa yazılır
        Assert.Contains("Ağ Geçidi (Router / NAT)", gwCols[34]);
        Assert.Contains("5000", gwCols[29]); // Açık Portlar'da 5000 var
        Assert.Contains("UPnP üretici (Econet Technology, Corp.) ≠ OUI", gwCols[37]);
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
