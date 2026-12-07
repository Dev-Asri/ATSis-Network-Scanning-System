using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Text;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using SharpPcap;

namespace ATSisNetworkScanningSystem.Probes.Layer2;

/// <summary>
/// IEEE 802.1AB LLDP (Link Layer Discovery Protocol - EtherType 0x88CC) pasif dinleyici modülü.
/// Ağ üzerine hiçbir paket göndermez; 01-80-C2-00-00-0E çerçevelerini dinleyerek komşu switch/port topolojisini çıkarır.
/// </summary>
public sealed class LldpPassiveDiscoveryProvider : ILayer2DiscoveryProvider
{
    private const ushort EtherTypeLldp = 0x88CC;
    private const ushort EtherTypeVlan8021Q = 0x8100;

    private readonly OfflineLookupService _lookupService;

    public LldpPassiveDiscoveryProvider(OfflineLookupService lookupService)
    {
        _lookupService = lookupService;
    }

    public string ProtocolName => "LLDP";
    public bool RequiresNpcap => true;

    public bool IsEnabled(ScanConfig config) => config.EnableLldp;

    public async Task DiscoverAsync(
        ScanConfig config,
        bool isNpcapAvailable,
        Action<DiscoveredDevice> onDeviceDiscovered,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (!isNpcapAvailable || config.SelectedAdapter is null || string.IsNullOrWhiteSpace(config.SelectedAdapter.PcapDeviceName))
        {
            onLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "LLDP",
                Message = "Npcap arayüzü hazır olmadığından pasif LLDP dinleyicisi çalıştırılamadı."
            });
            return;
        }

        ILiveDevice? liveDevice = null;
        try
        {
            liveDevice = CaptureDeviceList.Instance
                .FirstOrDefault(d => string.Equals(d.Name, config.SelectedAdapter.PcapDeviceName, StringComparison.OrdinalIgnoreCase));

            if (liveDevice is null)
                return;

            int listenSeconds = Math.Clamp(config.LldpListenSeconds, 35, 60);
            var seenNeighbors = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

            liveDevice.Open(DeviceModes.Promiscuous | DeviceModes.MaxResponsiveness, 250);
            liveDevice.Filter = "ether proto 0x88cc or (vlan and ether proto 0x88cc)";

            PacketArrivalEventHandler handler = (_, e) =>
            {
                try
                {
                    var raw = e.GetPacket();
                    if (TryParseLldpFrame(raw.Data, out var parsed) && parsed is not null)
                    {
                        string dedupKey = $"{parsed.EffectiveMac}|{parsed.PortId}";
                        if (!seenNeighbors.TryAdd(dedupKey, 1))
                            return;

                        var neighborDevice = BuildNeighborDevice(parsed);
                        onDeviceDiscovered(neighborDevice);

                        // Doğrudan bağlı yerel adaptör kaydına da bağlı olduğu upstream Switch/Port bilgisini işle
                        if (!string.IsNullOrWhiteSpace(config.SelectedAdapter.MacAddress))
                        {
                            string upstreamLabel = BuildTopologyLabel(parsed);
                            var localLinkUpdate = new DiscoveredDevice
                            {
                                IpAddress = config.SelectedAdapter.IpAddress,
                                MacAddress = config.SelectedAdapter.MacAddress,
                                ConnectedSwitchPort = upstreamLabel
                            };
                            localLinkUpdate.SetFinding("LLDP (Komşu Topoloji)", "Bağlı Komşu Sistem", parsed.SystemName);
                            localLinkUpdate.SetFinding("LLDP (Komşu Topoloji)", "Bağlı Komşu Port", parsed.PortId);
                            localLinkUpdate.SetFinding("LLDP (Komşu Topoloji)", "Komşu Chassis ID", parsed.ChassisId);
                            onDeviceDiscovered(localLinkUpdate);
                        }
                    }
                }
                catch
                {
                    // Hatalı çerçeveleri sessizce atla
                }
            };

            liveDevice.OnPacketArrival += handler;
            liveDevice.StartCapture();

            onLog(new LogEntry
            {
                Severity = LogSeverity.Info,
                Module = "LLDP",
                Message = $"01:80:C2:00:00:0E (0x88CC) pasif LLDP dinleyicisi aktif ({listenSeconds} sn boyunca paket göndermeden dinleniyor)..."
            });

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(listenSeconds), cancellationToken);
            }
            finally
            {
                try { liveDevice.StopCapture(); } catch { }
                liveDevice.OnPacketArrival -= handler;
            }

            onLog(new LogEntry
            {
                Severity = seenNeighbors.Count > 0 ? LogSeverity.Success : LogSeverity.Info,
                Module = "LLDP",
                Message = $"LLDP pasif dinleme tamamlandı: {seenNeighbors.Count} komşu topoloji çerçevesi yakalandı."
            });
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            onLog(new LogEntry
            {
                Severity = LogSeverity.Error,
                Module = "LLDP",
                Message = $"LLDP dinleme hatası: {ex.Message}"
            });
        }
        finally
        {
            try { liveDevice?.Close(); } catch { }
        }
    }

    internal static bool TryParseLldpFrame(ReadOnlySpan<byte> frame, out ParsedLldpNeighbor? neighbor)
    {
        neighbor = null;
        if (frame.Length < 18)
            return false;

        string srcMac = FormatMac(frame.Slice(6, 6));
        ushort etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(12, 2));
        int offset = 14;

        if (etherType is EtherTypeVlan8021Q or 0x88A8)
        {
            if (frame.Length < 22)
                return false;
            etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(16, 2));
            offset = 18;
        }

        if (etherType != EtherTypeLldp)
            return false;

        var info = new ParsedLldpNeighbor
        {
            SourceMac = srcMac
        };

        int cursor = offset;
        while (cursor + 2 <= frame.Length)
        {
            ushort tlvHeader = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(cursor, 2));
            int tlvType = (tlvHeader >> 9) & 0x7F;
            int tlvLen = tlvHeader & 0x01FF;
            cursor += 2;

            if (tlvType == 0) // End of LLDPDU
                break;

            if (cursor + tlvLen > frame.Length)
                break;

            var value = frame.Slice(cursor, tlvLen);
            ParseTlv(tlvType, value, info);
            cursor += tlvLen;
        }

        if (string.IsNullOrWhiteSpace(info.ChassisId) && string.IsNullOrWhiteSpace(info.PortId))
            return false;

        neighbor = info;
        return true;
    }

    private static void ParseTlv(int type, ReadOnlySpan<byte> value, ParsedLldpNeighbor info)
    {
        switch (type)
        {
            case 1: // Chassis ID
                if (value.Length >= 2)
                {
                    byte subtype = value[0];
                    var data = value[1..];
                    if (subtype == 4 && data.Length >= 6) // MAC Address
                    {
                        info.ChassisMac = FormatMac(data[..6]);
                        info.ChassisId = info.ChassisMac;
                    }
                    else if (subtype == 5 && data.Length >= 5 && data[0] == 1) // IPv4 Network Address
                    {
                        info.ChassisId = new IPAddress(data.Slice(1, 4)).ToString();
                        if (string.IsNullOrWhiteSpace(info.ManagementIp))
                            info.ManagementIp = info.ChassisId;
                    }
                    else
                    {
                        info.ChassisId = CleanText(data);
                    }
                }
                break;

            case 2: // Port ID
                if (value.Length >= 2)
                {
                    byte subtype = value[0];
                    var data = value[1..];
                    info.PortId = (subtype == 3 && data.Length >= 6)
                        ? FormatMac(data[..6])
                        : CleanText(data);
                }
                break;

            case 3: // TTL
                if (value.Length >= 2)
                {
                    info.TtlSeconds = BinaryPrimitives.ReadUInt16BigEndian(value[..2]);
                }
                break;

            case 4: // Port Description
                info.PortDescription = CleanText(value);
                break;

            case 5: // System Name
                info.SystemName = CleanText(value);
                break;

            case 6: // System Description
                info.SystemDescription = CleanText(value);
                break;

            case 7: // System Capabilities
                if (value.Length >= 4)
                {
                    ushort enabledCaps = BinaryPrimitives.ReadUInt16BigEndian(value.Slice(2, 2));
                    info.CapabilitiesMask = enabledCaps;
                    info.CapabilitiesText = FormatCapabilities(enabledCaps);
                }
                break;

            case 8: // Management Address
                if (value.Length >= 6)
                {
                    int addrLen = value[0];
                    if (addrLen >= 5 && value.Length >= 1 + addrLen)
                    {
                        byte addrSubtype = value[1]; // 1 = IPv4
                        if (addrSubtype == 1)
                        {
                            info.ManagementIp = new IPAddress(value.Slice(2, 4)).ToString();
                        }
                    }
                }
                break;

            case 127: // Organizationally Specific TLV
                if (value.Length >= 4)
                {
                    // IEEE 802.1 OUI = 00-80-C2, Subtype 1 = Port VLAN ID
                    if (value[0] == 0x00 && value[1] == 0x80 && value[2] == 0xC2 && value[3] == 0x01 && value.Length >= 6)
                    {
                        info.PortVlanId = BinaryPrimitives.ReadUInt16BigEndian(value.Slice(4, 2));
                    }
                    // PROFINET OUI = 00-0E-CF, Subtype 5 = Chassis MAC
                    else if (value[0] == 0x00 && value[1] == 0x0E && value[2] == 0xCF && value[3] == 0x05 && value.Length >= 10)
                    {
                        info.ChassisMac = FormatMac(value.Slice(4, 6));
                    }
                }
                break;
        }
    }

    private DiscoveredDevice BuildNeighborDevice(ParsedLldpNeighbor info)
    {
        string mac = info.EffectiveMac;
        var (ouiVendor, categoryHint) = _lookupService.LookupOui(mac);

        DeviceCategory category = categoryHint;
        // System Capabilities Bridge (0x0004) veya Router (0x0010) aktifse ve PLC değilse Switch olarak işaretle
        if ((info.CapabilitiesMask & 0x0004) != 0 && category == DeviceCategory.Unknown)
        {
            category = DeviceCategory.Switch;
        }

        string ip = string.IsNullOrWhiteSpace(info.ManagementIp) ? "0.0.0.0" : info.ManagementIp;
        string topoLabel = BuildTopologyLabel(info);

        var device = new DiscoveredDevice
        {
            IpAddress = ip,
            MacAddress = mac,
            OuiVendor = ouiVendor,
            Manufacturer = ouiVendor,
            Hostname = info.SystemName,
            Category = category,
            ConnectedSwitchPort = $"Yerel Port: {info.PortId}",
            OperatingState = ip == "0.0.0.0" ? "L2 Komşu (LLDP)" : "Online (LLDP)"
        };

        // System Description içinden model/firmware ipucu varsa özetle (ör. Siemens SCALANCE "6GK5 ..., FW: V...")
        if (!string.IsNullOrWhiteSpace(info.SystemDescription))
        {
            device.ModelOrOrderCode = ExtractShortModelFromSysDescr(info.SystemDescription);
        }

        device.AddProtocol("LLDP");
        device.SetFinding("LLDP", "Chassis ID", info.ChassisId);
        device.SetFinding("LLDP", "Port ID", info.PortId);
        device.SetFinding("LLDP", "Port Description", info.PortDescription);
        device.SetFinding("LLDP", "System Name", info.SystemName);
        device.SetFinding("LLDP", "System Description", info.SystemDescription);
        device.SetFinding("LLDP", "Management IP", info.ManagementIp);
        device.SetFinding("LLDP", "Enabled Capabilities", info.CapabilitiesText);
        device.SetFinding("LLDP", "TTL (sn)", info.TtlSeconds > 0 ? info.TtlSeconds.ToString() : null);
        if (info.PortVlanId > 0)
            device.SetFinding("LLDP", "Port VLAN ID (PVID)", info.PortVlanId.ToString());
        device.SetFinding("LLDP", "Topoloji Bağlantısı", topoLabel);

        return device;
    }

    private static string BuildTopologyLabel(ParsedLldpNeighbor info)
    {
        string sys = !string.IsNullOrWhiteSpace(info.SystemName) ? info.SystemName : info.ChassisId;
        string port = !string.IsNullOrWhiteSpace(info.PortId) ? info.PortId : info.PortDescription;
        return string.IsNullOrWhiteSpace(port) ? sys : $"{sys} / {port}";
    }

    private static string ExtractShortModelFromSysDescr(string sysDescr)
    {
        var firstLine = sysDescr.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? string.Empty;
        return firstLine.Length <= 64 ? firstLine : firstLine[..64] + "...";
    }

    private static string FormatCapabilities(ushort mask)
    {
        var caps = new List<string>();
        if ((mask & 0x0002) != 0) caps.Add("Repeater");
        if ((mask & 0x0004) != 0) caps.Add("Bridge/Switch");
        if ((mask & 0x0008) != 0) caps.Add("WLAN AP");
        if ((mask & 0x0010) != 0) caps.Add("Router");
        if ((mask & 0x0080) != 0) caps.Add("Station Only");
        return caps.Count > 0 ? string.Join(", ", caps) : $"0x{mask:X4}";
    }

    private static string FormatMac(ReadOnlySpan<byte> macBytes)
    {
        return string.Join(":", macBytes.ToArray().Select(b => b.ToString("X2")));
    }

    private static string CleanText(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
            return string.Empty;

        int nullIdx = bytes.IndexOf((byte)0);
        if (nullIdx >= 0)
            bytes = bytes[..nullIdx];

        return Encoding.UTF8.GetString(bytes).Trim();
    }

    internal sealed class ParsedLldpNeighbor
    {
        public string SourceMac { get; set; } = string.Empty;
        public string ChassisMac { get; set; } = string.Empty;
        public string ChassisId { get; set; } = string.Empty;
        public string PortId { get; set; } = string.Empty;
        public string PortDescription { get; set; } = string.Empty;
        public string SystemName { get; set; } = string.Empty;
        public string SystemDescription { get; set; } = string.Empty;
        public string ManagementIp { get; set; } = string.Empty;
        public ushort TtlSeconds { get; set; }
        public ushort CapabilitiesMask { get; set; }
        public string CapabilitiesText { get; set; } = string.Empty;
        public ushort PortVlanId { get; set; }

        /// <summary>
        /// Port MAC yerine varsa şasi (Chassis) MAC adresini tercih eder; böylece ARP/DCP kayıtlarıyla tekilleşir.
        /// </summary>
        public string EffectiveMac => !string.IsNullOrWhiteSpace(ChassisMac) ? ChassisMac : SourceMac;
    }
}
