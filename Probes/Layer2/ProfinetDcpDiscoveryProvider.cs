using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using SharpPcap;

namespace ATSisNetworkScanningSystem.Probes.Layer2;

/// <summary>
/// PROFINET DCP (Discovery and Basic Configuration Protocol - EtherType 0x8892) modülü.
/// KESİN OT KURALI: Yalnızca Multicast "Identify All" Request (ServiceID=0x05, ServiceType=0x00) gönderir.
/// DCP Set (0x04) veya Reset çerçevesi oluşturması yapısal olarak yasaklanmıştır.
/// </summary>
public sealed class ProfinetDcpDiscoveryProvider : ILayer2DiscoveryProvider
{
    private static readonly byte[] PnMulticastIdentifyMac = { 0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00 };

    private const ushort EtherTypeProfinetRt = 0x8892;
    private const ushort EtherTypeVlan8021Q = 0x8100;
    private const ushort FrameIdIdentifyRequest = 0xFEFE;
    private const ushort FrameIdIdentifyResponse = 0xFEFF;

    // Yalnızca Identify (0x05) okuma servisi tanımlıdır; Set (0x04) sabiti bile bulunmaz.
    private const byte DcpServiceIdIdentify = 0x05;
    private const byte DcpServiceTypeRequest = 0x00;
    private const byte DcpServiceTypeResponseSuccess = 0x01;

    private readonly OfflineLookupService _lookupService;

    public ProfinetDcpDiscoveryProvider(OfflineLookupService lookupService)
    {
        _lookupService = lookupService;
    }

    public string ProtocolName => "PROFINET DCP";
    public bool RequiresNpcap => true;

    public bool IsEnabled(ScanConfig config) => config.EnableProfinetDcp;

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
                Module = "PROFINET DCP",
                Message = "Npcap arayüzü hazır olmadığından PROFINET DCP katmanı çalıştırılamadı."
            });
            return;
        }

        ILiveDevice? liveDevice = null;
        try
        {
            liveDevice = CaptureDeviceList.Instance
                .FirstOrDefault(d => string.Equals(d.Name, config.SelectedAdapter.PcapDeviceName, StringComparison.OrdinalIgnoreCase));

            if (liveDevice is not IInjectionDevice injectionDevice)
            {
                onLog(new LogEntry
                {
                    Severity = LogSeverity.Warning,
                    Module = "PROFINET DCP",
                    Message = "Seçili ağ adaptörü ham paket yakalama/gönderme (IInjectionDevice) desteklemiyor."
                });
                return;
            }

            var srcMacBytes = PhysicalAddress.Parse(config.SelectedAdapter.MacAddress.Replace(":", "-")).GetAddressBytes();
            uint xid = (uint)Random.Shared.Next(0x10000000, int.MaxValue);
            var seenMacs = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

            liveDevice.Open(DeviceModes.Promiscuous | DeviceModes.MaxResponsiveness, 200);
            // Hem etiketsiz 0x8892 hem de 802.1Q öncelik etiketli (VLAN 0 / PCP 6) PROFINET yanıtlarını yakala
            liveDevice.Filter = "ether proto 0x8892 or (vlan and ether proto 0x8892)";

            PacketArrivalEventHandler handler = (_, e) =>
            {
                try
                {
                    var raw = e.GetPacket();
                    if (TryParseDcpIdentifyResponse(raw.Data, xid, out var parsed) && parsed is not null)
                    {
                        if (!seenMacs.TryAdd(parsed.SourceMac, 1))
                            return;

                        var device = BuildDeviceFromDcpResponse(parsed);
                        onDeviceDiscovered(device);
                    }
                }
                catch
                {
                    // Bozuk endüstriyel çerçeveleri sessizce atla
                }
            };

            liveDevice.OnPacketArrival += handler;
            liveDevice.StartCapture();

            try
            {
                byte[] requestFrame = BuildIdentifyAllFrame(srcMacBytes, xid);

                onLog(new LogEntry
                {
                    Severity = LogSeverity.Info,
                    Module = "PROFINET DCP",
                    Message = $"01:0E:CF:00:00:00 adresine salt-okunur 'Identify All' (0xFEFE, Xid=0x{xid:X8}) gönderildi."
                });

                injectionDevice.SendPacket(requestFrame);

                // G14c: Yanıtları en az 3 sn dinle; ilk 1.3 sn sonunda hiç yanıt gelmediyse 1 kez salt-okunur Identify All tekrar gönder
                int totalListenMs = Math.Max(3000, config.SocketTimeoutMs + 2000);
                int firstWaitMs = 1300;
                await Task.Delay(firstWaitMs, cancellationToken);

                if (seenMacs.IsEmpty)
                {
                    injectionDevice.SendPacket(requestFrame);
                }

                await Task.Delay(totalListenMs - firstWaitMs, cancellationToken);
            }
            finally
            {
                try { liveDevice.StopCapture(); } catch { }
                liveDevice.OnPacketArrival -= handler;
            }

            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "PROFINET DCP",
                Message = $"PROFINET DCP keşfi tamamlandı: {seenMacs.Count} PROFINET istasyonu yanıt verdi."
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
                Module = "PROFINET DCP",
                Message = $"PROFINET DCP hatası: {ex.Message}"
            });
        }
        finally
        {
            try { liveDevice?.Close(); } catch { }
        }
    }

    /// <summary>
    /// IEC 61158-6-10 standardına uygun 60 baytlık salt-okunur PROFINET DCP Identify All Ethernet çerçevesi üretir.
    /// </summary>
    public static byte[] BuildIdentifyAllFrame(byte[] sourceMac, uint transactionId)
    {
        if (sourceMac.Length < 6)
            throw new ArgumentException("Kaynak MAC adresi 6 bayt olmalıdır.", nameof(sourceMac));

        // Minimum Ethernet çerçeve boyutu (FCS hariç 60 bayt)
        byte[] frame = new byte[60];

        // 0..5: Multicast hedef MAC 01:0E:CF:00:00:00 (PN-MC_IDENTIFY)
        Buffer.BlockCopy(PnMulticastIdentifyMac, 0, frame, 0, 6);

        // 6..11: Kaynak MAC
        Buffer.BlockCopy(sourceMac, 0, frame, 6, 6);

        // 12..13: EtherType = 0x8892 (PROFINET RT)
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12, 2), EtherTypeProfinetRt);

        // 14..15: FrameID = 0xFEFE (DCP Identify Multicast Request)
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(14, 2), FrameIdIdentifyRequest);

        // 16: ServiceID = 0x05 (Identify - Salt Okunur)
        frame[16] = DcpServiceIdIdentify;

        // 17: ServiceType = 0x00 (Request)
        frame[17] = DcpServiceTypeRequest;

        // 18..21: Xid (Transaction ID)
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(18, 4), transactionId);

        // 22..23: ResponseDelayFactor = 0x0040 (~640ms yayılım ile switch tampon taşmasını önler)
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(22, 2), 0x0040);

        // 24..25: DCPDataLength = 4 bayt (AllSelector bloğu)
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(24, 2), 4);

        // 26..29: Block Option=0xFF, Suboption=0xFF (All Selector), BlockLength=0x0000
        frame[26] = 0xFF;
        frame[27] = 0xFF;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(28, 2), 0);

        return frame;
    }

    internal static bool TryParseDcpIdentifyResponse(
        ReadOnlySpan<byte> frame,
        uint expectedXid,
        out ParsedDcpResponse? result)
    {
        result = null;
        if (frame.Length < 30)
            return false;

        string srcMac = string.Join(":", frame.Slice(6, 6).ToArray().Select(b => b.ToString("X2")));
        ushort etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(12, 2));
        int offset = 14;

        // IEEE 802.1Q VLAN / Priority Tag (0x8100 veya 0x88A8) varsa 4 bayt ilerle
        // QinQ (çift etiket): 802.1ad (0x88A8) + 802.1Q (0x8100) için ikinci etiketi de atla
        if (etherType is EtherTypeVlan8021Q or 0x88A8)
        {
            if (frame.Length < 34)
                return false;
            etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(16, 2));
            offset = 18;

            if ((etherType is EtherTypeVlan8021Q or 0x88A8) && frame.Length >= 38)
            {
                etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(20, 2));
                offset = 22;
            }
        }

        if (etherType != EtherTypeProfinetRt || frame.Length < offset + 12)
            return false;

        ushort frameId = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(offset, 2));
        if (frameId != FrameIdIdentifyResponse)
            return false;

        byte serviceId = frame[offset + 2];
        byte serviceType = frame[offset + 3];
        if (serviceId != DcpServiceIdIdentify || (serviceType & 0x03) != DcpServiceTypeResponseSuccess)
            return false;

        uint xid = BinaryPrimitives.ReadUInt32BigEndian(frame.Slice(offset + 4, 4));
        if (expectedXid != 0 && xid != expectedXid)
            return false;

        ushort dcpDataLength = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(offset + 10, 2));
        int blockCursor = offset + 12;
        int blockEnd = Math.Min(frame.Length, blockCursor + dcpDataLength);

        var parsed = new ParsedDcpResponse
        {
            SourceMac = srcMac,
            TransactionId = xid
        };

        while (blockCursor + 4 <= blockEnd)
        {
            byte option = frame[blockCursor];
            byte suboption = frame[blockCursor + 1];
            ushort blockLen = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(blockCursor + 2, 2));
            blockCursor += 4;

            if (blockCursor + blockLen > blockEnd)
                break;

            var blockPayload = frame.Slice(blockCursor, blockLen);
            ParseDcpBlock(option, suboption, blockPayload, parsed);

            blockCursor += blockLen;
            // PROFINET DCP 16-bit hizalama kuralı: Tek uzunluklu blokların sonunda 1 bayt padding bulunur
            if ((blockLen & 1) == 1 && blockCursor < blockEnd)
            {
                blockCursor++;
            }
        }

        result = parsed;
        return true;
    }

    private static void ParseDcpBlock(byte option, byte suboption, ReadOnlySpan<byte> payload, ParsedDcpResponse target)
    {
        // Tüm standart DCP yanıt bloklarının ilk 2 baytı BlockInfo alanıdır
        if (payload.Length < 2)
            return;

        ushort blockInfo = BinaryPrimitives.ReadUInt16BigEndian(payload[..2]);
        var data = payload[2..];

        switch (option)
        {
            case 0x01: // IP Option
                if (suboption is 0x02 or 0x03 && data.Length >= 12)
                {
                    target.IpAddress = new IPAddress(data.Slice(0, 4)).ToString();
                    target.SubnetMask = new IPAddress(data.Slice(4, 4)).ToString();
                    target.Gateway = new IPAddress(data.Slice(8, 4)).ToString();
                    target.IpStatus = (blockInfo & 0x0007) switch
                    {
                        0x0000 => "IP Atanmamış (0.0.0.0)",
                        0x0001 => "Statik IP Yapılandırılmış",
                        0x0002 => "DHCP ile Yapılandırılmış",
                        _ => $"Durum Kodu 0x{blockInfo:X4}"
                    };
                    if ((blockInfo & 0x0080) != 0)
                        target.IpStatus += " [IP Çakışması!]";
                }
                break;

            case 0x02: // Device Properties Option
                switch (suboption)
                {
                    case 0x01: // Device Vendor / Type of Station (Family)
                        target.DeviceTypeOfStation = CleanAscii(data);
                        break;

                    case 0x02: // Name of Station
                        target.StationName = CleanAscii(data);
                        break;

                    case 0x03: // Device ID (VendorID + DeviceID)
                        if (data.Length >= 4)
                        {
                            target.VendorId = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(0, 2));
                            target.DeviceId = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(2, 2));
                            target.HasVendorDeviceId = true;
                        }
                        break;

                    case 0x04: // Device Role
                        if (data.Length >= 1)
                        {
                            target.DeviceRoleMask = data[0];
                            target.DeviceRoleText = FormatDeviceRole(data[0]);
                        }
                        break;

                    case 0x06: // Alias Name
                        target.AliasName = CleanAscii(data);
                        break;

                    case 0x07: // Device Instance
                        if (data.Length >= 2)
                        {
                            target.DeviceInstance = $"{data[0]}.{data[1]}";
                        }
                        break;
                }
                break;
        }
    }

    private DiscoveredDevice BuildDeviceFromDcpResponse(ParsedDcpResponse resp)
    {
        string ip = string.IsNullOrWhiteSpace(resp.IpAddress) ? "0.0.0.0" : resp.IpAddress;
        var (ouiVendor, ouiCategory) = _lookupService.LookupOui(resp.SourceMac);

        string vendorName = ouiVendor;
        DeviceCategory category = ouiCategory;
        string modelText = resp.DeviceTypeOfStation;

        if (resp.HasVendorDeviceId)
        {
            var (pnVendor, pnDefaultCat) = _lookupService.LookupProfinetVendor(resp.VendorId);
            if (!pnVendor.StartsWith("Bilinmeyen", StringComparison.OrdinalIgnoreCase))
            {
                vendorName = pnVendor;
            }
            else if (string.IsNullOrWhiteSpace(vendorName))
            {
                vendorName = pnVendor;
            }

            if (category == DeviceCategory.Unknown && pnDefaultCat != DeviceCategory.Unknown)
                category = pnDefaultCat;

            var deviceMatch = _lookupService.LookupProfinetDevice(resp.VendorId, resp.DeviceId);
            if (deviceMatch is not null)
            {
                if (string.IsNullOrWhiteSpace(modelText))
                    modelText = deviceMatch.Value.Family;
                else if (!modelText.Contains(deviceMatch.Value.Family, StringComparison.OrdinalIgnoreCase))
                    modelText = $"{modelText} ({deviceMatch.Value.Family})";

                if (deviceMatch.Value.Category != DeviceCategory.Unknown)
                    category = deviceMatch.Value.Category;
            }
        }

        // Device Role ipucu: IO-Controller ise yüksek olasılıkla PLC'dir
        if (category == DeviceCategory.Unknown && (resp.DeviceRoleMask & 0x02) != 0)
        {
            category = DeviceCategory.PLC;
        }

        var device = new DiscoveredDevice
        {
            IpAddress = ip,
            MacAddress = resp.SourceMac,
            OuiVendor = ouiVendor,
            Manufacturer = vendorName,
            Category = category,
            ProfinetStationName = resp.StationName,
            ProfinetVendorId = resp.HasVendorDeviceId ? $"0x{resp.VendorId:X4}" : string.Empty,
            ProfinetDeviceId = resp.HasVendorDeviceId ? $"0x{resp.DeviceId:X4}" : string.Empty,
            ProfinetRole = resp.DeviceRoleText,
            ModelOrOrderCode = modelText,
            OperatingState = ip == "0.0.0.0" ? "IP Atanmamış (DCP)" : "PROFINET Aktif"
        };

        device.AddProtocol("PROFINET DCP");
        device.SetFinding("PROFINET DCP", "Station Name", resp.StationName);
        device.SetFinding("PROFINET DCP", "Type of Station (Family)", resp.DeviceTypeOfStation);
        device.SetFinding("PROFINET DCP", "MAC Adresi", resp.SourceMac);
        device.SetFinding("PROFINET DCP", "IP Adresi", ip);
        device.SetFinding("PROFINET DCP", "Alt Ağ Maskesi", resp.SubnetMask);
        device.SetFinding("PROFINET DCP", "Varsayılan Ağ Geçidi", resp.Gateway);
        device.SetFinding("PROFINET DCP", "IP Durumu", resp.IpStatus);

        if (resp.HasVendorDeviceId)
        {
            device.SetFinding("PROFINET DCP", "Vendor ID", $"0x{resp.VendorId:X4} ({resp.VendorId})");
            device.SetFinding("PROFINET DCP", "Device ID", $"0x{resp.DeviceId:X4} ({resp.DeviceId})");
            device.SetFinding("PROFINET DCP", "PROFINET Üretici", vendorName);
        }

        device.SetFinding("PROFINET DCP", "Device Role", resp.DeviceRoleText);
        device.SetFinding("PROFINET DCP", "Alias Name", resp.AliasName);
        device.SetFinding("PROFINET DCP", "Device Instance", resp.DeviceInstance);

        return device;
    }

    private static string FormatDeviceRole(byte roleMask)
    {
        var roles = new List<string>();
        if ((roleMask & 0x01) != 0) roles.Add("IO-Device");
        if ((roleMask & 0x02) != 0) roles.Add("IO-Controller");
        if ((roleMask & 0x04) != 0) roles.Add("IO-Multidevice");
        if ((roleMask & 0x08) != 0) roles.Add("PN-Supervisor");

        return roles.Count > 0 ? string.Join(", ", roles) : $"0x{roleMask:X2}";
    }

    private static string CleanAscii(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
            return string.Empty;

        int len = bytes.IndexOf((byte)0);
        if (len < 0)
            len = bytes.Length;

        return Encoding.UTF8.GetString(bytes[..len]).Trim();
    }

    internal sealed class ParsedDcpResponse
    {
        public string SourceMac { get; set; } = string.Empty;
        public uint TransactionId { get; set; }
        public string StationName { get; set; } = string.Empty;
        public string DeviceTypeOfStation { get; set; } = string.Empty;
        public string IpAddress { get; set; } = "0.0.0.0";
        public string SubnetMask { get; set; } = string.Empty;
        public string Gateway { get; set; } = string.Empty;
        public string IpStatus { get; set; } = string.Empty;
        public bool HasVendorDeviceId { get; set; }
        public ushort VendorId { get; set; }
        public ushort DeviceId { get; set; }
        public byte DeviceRoleMask { get; set; }
        public string DeviceRoleText { get; set; } = string.Empty;
        public string AliasName { get; set; } = string.Empty;
        public string DeviceInstance { get; set; } = string.Empty;
    }
}
