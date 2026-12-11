using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Probes.Active;
using ATSisNetworkScanningSystem.Probes.Layer2;
using SharpPcap;

namespace ATSisNetworkScanningSystem.Core.Services;

public sealed class ParsedPassiveFrame
{
    public string SourceMac { get; init; } = string.Empty;
    public string DetectedIp { get; init; } = string.Empty;
    public string ProtocolTag { get; init; } = string.Empty;
    public string Summary { get; init; } = string.Empty;
    public bool IsLinkUpTrigger { get; init; }
    public ushort? VlanId { get; init; }
    public string StationOrHostName { get; init; } = string.Empty;
}

/// <summary>
/// IP alt ağı bilinmeyen (ör. PC 100.100.100.99 iken cihaz 10.10.10.66) cihazları tespit etmek için
/// %100 salt-okunur Npcap Promiscuous pasif dinleyici, "Ethernet Kablosu Sök-Tak" (RFC 5227 ARP Probe,
/// Gratuitous ARP, DHCP Discover, PROFINET DCP Hello, IGMP) yakalayıcı ve alt ağ bağımsız L2/Broadcast dürtme servisi.
/// </summary>
public sealed class PassiveUnknownIpSnifferService : IDisposable
{
    private ILiveDevice? _liveDevice;
    private PacketArrivalEventHandler? _packetHandler;
    private readonly object _sync = new();
    private bool _isRunning;

    public bool IsRunning
    {
        get { lock (_sync) return _isRunning; }
    }

    public event Action<ParsedPassiveFrame>? FrameCaptured;
    public event Action<string>? StatusMessage;

    public bool Start(NetworkAdapterInfo adapter, bool canUseNpcap, out string errorMessage)
    {
        errorMessage = string.Empty;

        lock (_sync)
        {
            if (_isRunning)
                return true;

            if (!canUseNpcap || string.IsNullOrWhiteSpace(adapter.PcapDeviceName))
            {
                errorMessage = "Pasif Layer 2 dinleme ve Sök-Tak yakalama için Yönetici yetkisi ve Npcap sürücüsü gereklidir.";
                return false;
            }

            try
            {
                var device = CaptureDeviceList.Instance
                    .FirstOrDefault(d => string.Equals(d.Name, adapter.PcapDeviceName, StringComparison.OrdinalIgnoreCase));

                if (device is null)
                {
                    errorMessage = $"Npcap yakalama arayüzü bulunamadı: {adapter.PcapDeviceName}";
                    return false;
                }

                string localMac = DiscoveredDevice.NormalizeMac(adapter.MacAddress);

                device.Open(DeviceModes.Promiscuous | DeviceModes.MaxResponsiveness, 150);

                _packetHandler = (_, e) =>
                {
                    try
                    {
                        var raw = e.GetPacket();
                        var parsed = ParseEthernetFrame(raw.Data);
                        if (parsed is null)
                            return;

                        // Kendi bilgisayarımızın gönderdiği giden çerçeveleri filtrele (gürültüyü önler)
                        if (!string.IsNullOrWhiteSpace(localMac) &&
                            string.Equals(parsed.SourceMac, localMac, StringComparison.OrdinalIgnoreCase))
                        {
                            return;
                        }

                        FrameCaptured?.Invoke(parsed);
                    }
                    catch
                    {
                        // Bozuk ham çerçeveleri sessizce atla
                    }
                };

                device.OnPacketArrival += _packetHandler;
                device.StartCapture();

                _liveDevice = device;
                _isRunning = true;
                StatusMessage?.Invoke($"Promiscuous pasif dinleme aktif: {adapter.Name} ({adapter.IpAddress})");
                return true;
            }
            catch (Exception ex)
            {
                errorMessage = $"Pasif dinleyici başlatılamadı: {ex.Message}";
                StopInternal();
                return false;
            }
        }
    }

    public void Stop()
    {
        lock (_sync)
        {
            StopInternal();
        }
    }

    private void StopInternal()
    {
        if (_liveDevice is not null)
        {
            try { _liveDevice.StopCapture(); } catch { }
            if (_packetHandler is not null)
                _liveDevice.OnPacketArrival -= _packetHandler;
            try { _liveDevice.Close(); } catch { }
            _liveDevice = null;
            _packetHandler = null;
        }
        _isRunning = false;
    }

    /// <summary>
    /// Alt ağdan bağımsız %100 salt-okunur Layer 2 (PROFINET DCP Identify All) ve
    /// Limited Broadcast (255.255.255.255: EtherNet/IP, Beckhoff ADS, CODESYS) sorguları gönderir.
    /// Yazma / IP atama (DCP Set) KESİNLİKLE yapılmaz.
    /// </summary>
    public async Task SendSubnetIndependentReadOnlyProbesAsync(
        NetworkAdapterInfo adapter,
        CancellationToken ct)
    {
        // 1) PROFINET DCP Identify All (0x8892 -> 01:0E:CF:00:00:00) — tüm alt ağlardan ve 0.0.0.0'dan yanıt alır
        lock (_sync)
        {
            if (_liveDevice is IInjectionDevice injector && !string.IsNullOrWhiteSpace(adapter.MacAddress))
            {
                try
                {
                    var srcMacBytes = PhysicalAddress.Parse(adapter.MacAddress.Replace(":", "-")).GetAddressBytes();
                    uint xid = (uint)Random.Shared.Next(0x10000000, int.MaxValue);
                    byte[] dcpFrame = ProfinetDcpDiscoveryProvider.BuildIdentifyAllFrame(srcMacBytes, xid);
                    injector.SendPacket(dcpFrame);
                    StatusMessage?.Invoke("PROFINET DCP Identify All (0x8892) multicast çerçevesi gönderildi.");
                }
                catch
                {
                    // Yoksay
                }
            }
        }

        // 2) Limited Broadcast 255.255.255.255 UDP (EtherNet/IP 44818, Beckhoff ADS 48898, CODESYS 11740)
        if (!IPAddress.TryParse(adapter.IpAddress, out var localIp))
            return;

        try
        {
            using var udp = new UdpClient(new IPEndPoint(localIp, 0))
            {
                EnableBroadcast = true
            };

            // EtherNet/IP ListIdentity (0x0063)
            byte[] cipPkt = EtherNetIpProbe.BuildListIdentityPacket();
            await udp.SendAsync(cipPkt, new IPEndPoint(IPAddress.Broadcast, 44818), ct);

            // Beckhoff ADS Discover (ServiceId = 1)
            byte[] adsPkt = new byte[24];
            adsPkt[0] = 0x03; adsPkt[1] = 0x66; adsPkt[2] = 0x14; adsPkt[3] = 0x71;
            BinaryPrimitives.WriteUInt32LittleEndian(adsPkt.AsSpan(8, 4), 1);
            adsPkt[16] = 1; adsPkt[17] = 1;
            BinaryPrimitives.WriteUInt16LittleEndian(adsPkt.AsSpan(18, 2), 10000);
            await udp.SendAsync(adsPkt, new IPEndPoint(IPAddress.Broadcast, 48898), ct);

            // CODESYS V3 NameService IdentRequest
            byte[] cdsPkt =
            {
                0xC5, 0x6B, 0x40, 0x00, 0x00, 0x00, 0x01, 0x00,
                0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00
            };
            await udp.SendAsync(cdsPkt, new IPEndPoint(IPAddress.Broadcast, 11740), ct);

            StatusMessage?.Invoke("Alt ağ bağımsız 255.255.255.255 broadcast (EtherNet/IP, Beckhoff ADS, CODESYS) gönderildi.");
        }
        catch
        {
            // Yoksay
        }
    }

    /// <summary>
    /// Ham Ethernet çerçevesini alt ağ bağımsız olarak ayrıştırır (ARP Probe, Gratuitous ARP, ARP, DHCP,
    /// PROFINET DCP/Hello, LLDP, IPv4, IPv6, Motion Bus ve 802.1Q VLAN etiketleri).
    /// </summary>
    public static ParsedPassiveFrame? ParseEthernetFrame(ReadOnlySpan<byte> frame)
    {
        if (frame.Length < 14)
            return null;

        // Multicast/Broadcast veya 00:00:00:00:00:00 kaynak MAC'leri geç
        if ((frame[6] & 0x01) != 0)
            return null;

        string srcMac = FormatMac(frame.Slice(6, 6));
        if (srcMac == "00:00:00:00:00:00")
            return null;

        ushort etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(12, 2));
        int offset = 14;
        ushort? vlanId = null;

        // IEEE 802.1Q / 802.1ad VLAN etiketi varsa soy ve VLAN ID'yi sakla
        if (etherType is 0x8100 or 0x88A8)
        {
            if (frame.Length < 18)
                return null;
            vlanId = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(14, 2)) & 0x0FFF);
            etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(16, 2));
            offset = 18;
        }

        switch (etherType)
        {
            case 0x0806: // ARP (RFC 826 & RFC 5227 ACD Probe / Gratuitous ARP)
                return ParseArpPayload(frame[offset..], srcMac, vlanId);

            case 0x8892: // PROFINET RT / DCP (Identify Response & Cable Plug-In DCP Hello)
                return ParseProfinetPayload(frame, offset, srcMac, vlanId);

            case 0x88CC: // LLDP
                return ParseLldpPayload(frame, srcMac, vlanId);

            case 0x0800: // IPv4 (DHCP, IGMP, mDNS, SSDP, NetBIOS, CIP, ADS, Genel IPv4)
                return ParseIpv4Payload(frame[offset..], srcMac, vlanId);

            case 0x86DD: // IPv6 (Link-Up Neighbor / Router Solicitation)
                return ParseIpv6Payload(frame[offset..], srcMac, vlanId);

            case 0x88A4:
                return new ParsedPassiveFrame
                {
                    SourceMac = srcMac,
                    ProtocolTag = "EtherCAT (0x88A4)",
                    Summary = "Gerçek zamanlı EtherCAT çerçevesi yakalandı",
                    VlanId = vlanId
                };

            case 0x88CD:
                return new ParsedPassiveFrame
                {
                    SourceMac = srcMac,
                    ProtocolTag = "SERCOS III (0x88CD)",
                    Summary = "Gerçek zamanlı SERCOS III çerçevesi yakalandı",
                    VlanId = vlanId
                };

            case 0x88AB:
                return new ParsedPassiveFrame
                {
                    SourceMac = srcMac,
                    ProtocolTag = "POWERLINK (0x88AB)",
                    Summary = "Ethernet POWERLINK çerçevesi yakalandı",
                    VlanId = vlanId
                };

            default:
                return null;
        }
    }

    private static ParsedPassiveFrame? ParseArpPayload(ReadOnlySpan<byte> arp, string srcMac, ushort? vlanId)
    {
        if (arp.Length < 28)
            return null;

        ushort htype = BinaryPrimitives.ReadUInt16BigEndian(arp.Slice(0, 2));
        ushort ptype = BinaryPrimitives.ReadUInt16BigEndian(arp.Slice(2, 2));
        if (htype != 1 || ptype != 0x0800) // Ethernet + IPv4
            return null;

        ushort opcode = BinaryPrimitives.ReadUInt16BigEndian(arp.Slice(6, 2));
        string senderIp = new IPAddress(arp.Slice(14, 4)).ToString();
        string targetIp = new IPAddress(arp.Slice(24, 4)).ToString();

        // 1) RFC 5227 ARP Probe (Kablo takıldığında / açılışta cihaz SPA=0.0.0.0, TPA=Kendi_IP gönderir!)
        if (opcode == 1 && senderIp == "0.0.0.0" && targetIp != "0.0.0.0")
        {
            return new ParsedPassiveFrame
            {
                SourceMac = srcMac,
                DetectedIp = targetIp,
                ProtocolTag = "ARP Probe (Link-Up)",
                Summary = $"RFC 5227 ARP Probe (Sök-Tak/Açılış): Cihaz kendi IP'sini ({targetIp}) doğruluyor",
                IsLinkUpTrigger = true,
                VlanId = vlanId
            };
        }

        // 2) Gratuitous ARP Announcement (Kablo takıldığında SPA == TPA == Kendi_IP gönderir!)
        if (senderIp != "0.0.0.0" && senderIp == targetIp)
        {
            return new ParsedPassiveFrame
            {
                SourceMac = srcMac,
                DetectedIp = senderIp,
                ProtocolTag = "Gratuitous ARP (Link-Up)",
                Summary = $"Gratuitous ARP (Sök-Tak/Açılış): {senderIp} ağa katılım duyurusu yaptı",
                IsLinkUpTrigger = true,
                VlanId = vlanId
            };
        }

        // 3) Standart ARP Request / Reply (Farklı alt ağdaki cihazın Who-Has sorgusundan da IP'sini yakalar!)
        if (senderIp != "0.0.0.0")
        {
            string tag = opcode == 1 ? "ARP Request" : "ARP Reply";
            string desc = opcode == 1
                ? $"ARP Who-has {targetIp}? Tell {senderIp}"
                : $"ARP Reply: {senderIp} -> {srcMac}";

            return new ParsedPassiveFrame
            {
                SourceMac = srcMac,
                DetectedIp = senderIp,
                ProtocolTag = tag,
                Summary = desc,
                IsLinkUpTrigger = false,
                VlanId = vlanId
            };
        }

        return null;
    }

    private static ParsedPassiveFrame? ParseProfinetPayload(ReadOnlySpan<byte> fullFrame, int offset, string srcMac, ushort? vlanId)
    {
        if (fullFrame.Length < offset + 4)
            return null;

        ushort frameId = BinaryPrimitives.ReadUInt16BigEndian(fullFrame.Slice(offset, 2));

        // 0xFEFC = PROFINET DCP Hello (Cihaz kablosu takılınca veya açılınca otomatik gönderir!)
        if (frameId == 0xFEFC)
        {
            return new ParsedPassiveFrame
            {
                SourceMac = srcMac,
                ProtocolTag = "PROFINET DCP Hello (Link-Up)",
                Summary = "PROFINET DCP Hello: Cihaz kablo bağlantısı / açılış duyurusu yaptı",
                IsLinkUpTrigger = true,
                VlanId = vlanId
            };
        }

        // 0xFEFF = PROFINET DCP Identify Response
        if (ProfinetDcpDiscoveryProvider.TryParseDcpIdentifyResponse(fullFrame, expectedXid: 0, out var dcp) && dcp is not null)
        {
            string ip = dcp.IpAddress == "0.0.0.0" ? string.Empty : dcp.IpAddress;
            return new ParsedPassiveFrame
            {
                SourceMac = srcMac,
                DetectedIp = ip,
                StationOrHostName = dcp.StationName,
                ProtocolTag = "PROFINET DCP",
                Summary = $"PROFINET DCP: İstasyon={dcp.StationName}, IP={dcp.IpAddress}, Aile={dcp.DeviceTypeOfStation}",
                IsLinkUpTrigger = false,
                VlanId = vlanId
            };
        }

        return new ParsedPassiveFrame
        {
            SourceMac = srcMac,
            ProtocolTag = $"PROFINET RT (0x{frameId:X4})",
            Summary = $"PROFINET çerçevesi yakalandı (FrameID=0x{frameId:X4})",
            VlanId = vlanId
        };
    }

    private static ParsedPassiveFrame? ParseLldpPayload(ReadOnlySpan<byte> fullFrame, string srcMac, ushort? vlanId)
    {
        if (LldpPassiveDiscoveryProvider.TryParseLldpFrame(fullFrame, out var lldp) && lldp is not null)
        {
            return new ParsedPassiveFrame
            {
                SourceMac = lldp.EffectiveMac,
                DetectedIp = lldp.ManagementIp,
                StationOrHostName = lldp.SystemName,
                ProtocolTag = "LLDP",
                Summary = $"LLDP: Sistem={lldp.SystemName}, Port={lldp.PortId}, Yönetim IP={lldp.ManagementIp}",
                IsLinkUpTrigger = true,
                VlanId = vlanId
            };
        }

        return new ParsedPassiveFrame
        {
            SourceMac = srcMac,
            ProtocolTag = "LLDP",
            Summary = "LLDP komşu çerçevesi yakalandı",
            IsLinkUpTrigger = true,
            VlanId = vlanId
        };
    }

    private static ParsedPassiveFrame? ParseIpv4Payload(ReadOnlySpan<byte> ipv4, string srcMac, ushort? vlanId)
    {
        if (ipv4.Length < 20)
            return null;

        int ihl = (ipv4[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > ipv4.Length)
            return null;

        byte proto = ipv4[9];
        string srcIp = new IPAddress(ipv4.Slice(12, 4)).ToString();
        string dstIp = new IPAddress(ipv4.Slice(16, 4)).ToString();

        if (proto == 2) // IGMP (Link-Up multicast katılımı)
        {
            return new ParsedPassiveFrame
            {
                SourceMac = srcMac,
                DetectedIp = srcIp == "0.0.0.0" ? string.Empty : srcIp,
                ProtocolTag = "IGMP (Link-Up)",
                Summary = $"IGMP Multicast katılımı: {srcIp} -> {dstIp}",
                IsLinkUpTrigger = true,
                VlanId = vlanId
            };
        }

        if (proto == 17 && ipv4.Length >= ihl + 8) // UDP
        {
            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(ipv4.Slice(ihl, 2));
            ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(ipv4.Slice(ihl + 2, 2));

            // DHCP Discover / Request (Kablo takıldığında otomatik gönderilir!)
            if (srcPort == 68 && dstPort == 67)
            {
                string requestedIp = ExtractDhcpRequestedIp(ipv4[(ihl + 8)..]);
                string effectiveIp = srcIp != "0.0.0.0" ? srcIp : requestedIp;
                return new ParsedPassiveFrame
                {
                    SourceMac = srcMac,
                    DetectedIp = effectiveIp,
                    ProtocolTag = "DHCP (Link-Up)",
                    Summary = string.IsNullOrWhiteSpace(effectiveIp)
                        ? "DHCP Discover/Request: Cihaz IP adresi istiyor (Kablo takıldı / Açılış)"
                        : $"DHCP İsteği (Sök-Tak/Açılış): İstenen/Mevcut IP={effectiveIp}",
                    IsLinkUpTrigger = true,
                    VlanId = vlanId
                };
            }

            // NTP (123/UDP — Unicast / Broadcast / Multicast 224.0.1.1)
            if ((srcPort == 123 || dstPort == 123) && ipv4.Length >= ihl + 8 + 48)
            {
                int ntpOff = ihl + 8;
                int ntpMode = ipv4[ntpOff] & 0x07;
                int stratum = ipv4[ntpOff + 1];
                string roleLabel = ntpMode switch
                {
                    3 => $"NTP İstemci → Sunucu: {dstIp}",
                    4 => $"NTP Sunucu (Stratum={stratum}) → {dstIp}",
                    5 => $"NTP Broadcast/Multicast (Stratum={stratum}) → {dstIp}",
                    _ => $"NTP (Mod={ntpMode}, Stratum={stratum}) {srcIp} → {dstIp}"
                };
                return new ParsedPassiveFrame
                {
                    SourceMac = srcMac,
                    DetectedIp = srcIp == "0.0.0.0" ? string.Empty : srcIp,
                    ProtocolTag = "NTP (123/UDP)",
                    Summary = roleLabel,
                    IsLinkUpTrigger = false,
                    VlanId = vlanId
                };
            }

            // DNS & RFC 2136 Dynamic DNS (DDNS) Update (53/UDP)
            if ((srcPort == 53 || dstPort == 53) && ipv4.Length >= ihl + 8 + 12)
            {
                byte[] udpPayload = ipv4[(ihl + 8)..].ToArray();
                var dns = DnsDiagnosticsService.TryParsePassiveDnsHeader(udpPayload, 0, udpPayload.Length);
                if (dns.IsValid)
                {
                    string qLabel = string.IsNullOrWhiteSpace(dns.QuestionName) ? "(alan adı yok)" : dns.QuestionName;

                    if (dns.Opcode == 5) // RFC 2136 Dynamic DNS Update
                    {
                        string ddnsSummary = dns.IsResponse
                            ? $"DDNS Update Yanıtı ({dns.RCodeName}): {qLabel} ({srcIp} → {dstIp})"
                            : $"DDNS Update İsteği: {qLabel} → DNS {dstIp}";
                        return new ParsedPassiveFrame
                        {
                            SourceMac = srcMac,
                            DetectedIp = srcIp == "0.0.0.0" ? string.Empty : srcIp,
                            StationOrHostName = dns.QuestionName,
                            ProtocolTag = "DDNS Update (RFC 2136)",
                            Summary = ddnsSummary,
                            IsLinkUpTrigger = false,
                            VlanId = vlanId
                        };
                    }

                    if (dns.IsResponse && (dns.RCode == 3 || dns.RCode == 2))
                    {
                        return new ParsedPassiveFrame
                        {
                            SourceMac = srcMac,
                            DetectedIp = srcIp == "0.0.0.0" ? string.Empty : srcIp,
                            ProtocolTag = $"DNS Hata ({dns.RCodeName})",
                            Summary = $"DNS {dns.RCodeName}: {qLabel} (DNS {srcIp} → {dstIp})",
                            IsLinkUpTrigger = false,
                            VlanId = vlanId
                        };
                    }

                    return new ParsedPassiveFrame
                    {
                        SourceMac = srcMac,
                        DetectedIp = srcIp == "0.0.0.0" ? string.Empty : srcIp,
                        ProtocolTag = "DNS (53/UDP)",
                        Summary = dns.IsResponse
                            ? $"DNS Yanıtı ({dns.RCodeName}): {qLabel} ({srcIp} → {dstIp})"
                            : $"DNS Sorgusu: {qLabel} → {dstIp}",
                        IsLinkUpTrigger = false,
                        VlanId = vlanId
                    };
                }
            }

            string udpTag = (srcPort, dstPort) switch
            {
                (_, 5353) or (5353, _) => "mDNS (5353/UDP)",
                (_, 5355) or (5355, _) => "LLMNR (5355/UDP)",
                (_, 1900) or (1900, _) => "SSDP (1900/UDP)",
                (_, 137) or (_, 138) => "NetBIOS (UDP)",
                (_, 3702) => "WS-Discovery",
                (44818, _) or (_, 44818) => "EtherNet/IP (44818)",
                (48898, _) or (_, 48898) => "Beckhoff ADS (48898)",
                (11740, _) or (_, 11740) => "CODESYS (11740)",
                (47808, _) or (_, 47808) => "BACnet/IP (47808)",
                _ => "IPv4 / UDP"
            };

            return new ParsedPassiveFrame
            {
                SourceMac = srcMac,
                DetectedIp = srcIp == "0.0.0.0" ? string.Empty : srcIp,
                ProtocolTag = udpTag,
                Summary = $"{udpTag}: {srcIp}:{srcPort} -> {dstIp}:{dstPort}",
                IsLinkUpTrigger = false,
                VlanId = vlanId
            };
        }

        if (srcIp == "0.0.0.0")
            return null;

        string protoName = proto switch
        {
            1 => "ICMP",
            6 => "IPv4 / TCP",
            _ => $"IPv4 (Proto {proto})"
        };

        return new ParsedPassiveFrame
        {
            SourceMac = srcMac,
            DetectedIp = srcIp,
            ProtocolTag = protoName,
            Summary = $"{protoName}: {srcIp} -> {dstIp}",
            VlanId = vlanId
        };
    }

    private static ParsedPassiveFrame? ParseIpv6Payload(ReadOnlySpan<byte> ipv6, string srcMac, ushort? vlanId)
    {
        if (ipv6.Length < 42)
            return null;

        byte nextHeader = ipv6[6];
        if (nextHeader == 58) // ICMPv6
        {
            byte icmpType = ipv6[40];
            // 133 = Router Solicitation, 135 = Neighbor Solicitation (DAD), 143 = MLDv2 — kablo takılınca anında gelir!
            if (icmpType is 133 or 135 or 143)
            {
                return new ParsedPassiveFrame
                {
                    SourceMac = srcMac,
                    ProtocolTag = "IPv6 Link-Up (ICMPv6)",
                    Summary = $"IPv6 Link-Up / DAD sinyali yakalandı (ICMPv6 Tip={icmpType})",
                    IsLinkUpTrigger = true,
                    VlanId = vlanId
                };
            }
        }

        return null;
    }

    private static string ExtractDhcpRequestedIp(ReadOnlySpan<byte> dhcp)
    {
        // BOOTP (236B) + Magic Cookie 63 82 53 63 (4B) = 240B
        if (dhcp.Length < 244)
            return string.Empty;

        if (dhcp[236] != 0x63 || dhcp[237] != 0x82 || dhcp[238] != 0x53 || dhcp[239] != 0x63)
            return string.Empty;

        // ciaddr (offset 12..15)
        string ciaddr = new IPAddress(dhcp.Slice(12, 4)).ToString();
        if (ciaddr != "0.0.0.0")
            return ciaddr;

        int cur = 240;
        while (cur < dhcp.Length)
        {
            byte opt = dhcp[cur++];
            if (opt == 0xFF) // End
                break;
            if (opt == 0x00) // Pad
                continue;
            if (cur >= dhcp.Length)
                break;

            byte len = dhcp[cur++];
            if (cur + len > dhcp.Length)
                break;

            if (opt == 50 && len == 4) // Option 50: Requested IP Address
                return new IPAddress(dhcp.Slice(cur, 4)).ToString();

            cur += len;
        }

        return string.Empty;
    }

    /// <summary>
    /// Tespit edilen IP'nin seçili ağ adaptörünün alt ağıyla aynı olup olmadığını kontrol eder ve öneri üretir.
    /// </summary>
    public static (bool IsDifferentSubnet, string StatusLabel) EvaluateSubnetRelation(
        string? detectedIp,
        string? adapterIp,
        string? adapterMask)
    {
        if (string.IsNullOrWhiteSpace(detectedIp) || detectedIp == "0.0.0.0")
            return (false, "IP Yok (Yalnızca L2 MAC)");

        if (!IPAddress.TryParse(detectedIp, out var devIp) ||
            !IPAddress.TryParse(adapterIp, out var nicIp) ||
            !IPAddress.TryParse(adapterMask, out var maskIp))
        {
            return (false, "Bilinmiyor");
        }

        uint mask = CidrHelper.ToUint32(maskIp);
        bool sameSubnet = (CidrHelper.ToUint32(devIp) & mask) == (CidrHelper.ToUint32(nicIp) & mask);

        if (sameSubnet)
            return (false, "Aynı Alt Ağ");

        var b = devIp.GetAddressBytes();
        return (true, $"Farklı Alt Ağ! (Erişim için PC: {b[0]}.{b[1]}.{b[2]}.x)");
    }

    private static string FormatMac(ReadOnlySpan<byte> macBytes)
        => string.Join(":", macBytes.ToArray().Select(b => b.ToString("X2")));

    public void Dispose()
    {
        Stop();
    }
}
