using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// EtherNet/IP - CIP (44818/UDP ve 44818/TCP) salt-okunur ListIdentity (0x0063) yoklama ve broadcast modülü.
/// </summary>
public sealed class EtherNetIpProbe : IProtocolProbe, ILayer2DiscoveryProvider
{
    private static readonly int[] Ports = { 44818 };
    private const ushort CipCommandListIdentity = 0x0063;
    private const ushort CipItemIdentity = 0x000C;

    private readonly OfflineLookupService _lookupService;

    public EtherNetIpProbe(OfflineLookupService lookupService)
    {
        _lookupService = lookupService;
    }

    public string ProtocolName => "EtherNet/IP (CIP)";
    public IReadOnlyList<int> DefinedPorts => Ports;

    // Layer 3 UDP Broadcast yeteneği Npcap olmadan da çalışır
    public bool RequiresNpcap => false;

    public bool IsEnabled(ScanConfig config) => config.EnableEtherNetIp;

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        return config.EnableEtherNetIp &&
               !string.IsNullOrWhiteSpace(device.IpAddress) &&
               device.IpAddress != "0.0.0.0" &&
               !device.SnapshotProtocols().Contains("EtherNet/IP (CIP)");
    }

    /// <summary>
    /// Alt ağ broadcast (ve 255.255.255.255) üzerinden UDP 44818 ListIdentity (0x0063) keşfi yapar.
    /// </summary>
    public async Task DiscoverAsync(
        ScanConfig config,
        bool isNpcapAvailable,
        Action<DiscoveredDevice> onDeviceDiscovered,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (config.SelectedAdapter is null || !IPAddress.TryParse(config.SelectedAdapter.IpAddress, out var localIp))
            return;

        try
        {
            using var udp = new UdpClient(new IPEndPoint(localIp, 0))
            {
                EnableBroadcast = true
            };

            byte[] packet = BuildListIdentityPacket();

            // Alt ağ broadcast adresini hesapla
            IPAddress broadcastIp = IPAddress.Broadcast;
            if (IPAddress.TryParse(config.SelectedAdapter.SubnetMask, out var mask))
            {
                uint ipVal = CidrHelper.ToUint32(localIp);
                uint maskVal = CidrHelper.ToUint32(mask);
                broadcastIp = CidrHelper.FromUint32(ipVal | ~maskVal);
            }

            await udp.SendAsync(packet, new IPEndPoint(broadcastIp, 44818), cancellationToken);
            if (!broadcastIp.Equals(IPAddress.Broadcast))
            {
                await udp.SendAsync(packet, new IPEndPoint(IPAddress.Broadcast, 44818), cancellationToken);
            }

            onLog(new LogEntry
            {
                Severity = LogSeverity.Info,
                Module = "EtherNet/IP",
                Message = $"UDP 44818 Broadcast ListIdentity (0x0063) gönderildi ({broadcastIp}:44818)."
            });

            int found = 0;
            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            waitCts.CancelAfter(config.SocketTimeoutMs);

            while (!waitCts.IsCancellationRequested)
            {
                try
                {
                    var recv = await udp.ReceiveAsync(waitCts.Token);
                    if (TryParseListIdentityResponse(recv.Buffer, out var identity) && identity is not null)
                    {
                        var dev = new DiscoveredDevice
                        {
                            IpAddress = recv.RemoteEndPoint.Address.ToString(),
                            OperatingState = "Online"
                        };
                        ApplyIdentity(dev, identity, "UDP 44818 Broadcast");
                        onDeviceDiscovered(dev);
                        found++;
                    }
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }
            }

            if (found > 0)
            {
                onLog(new LogEntry
                {
                    Severity = LogSeverity.Success,
                    Module = "EtherNet/IP",
                    Message = $"EtherNet/IP Broadcast keşfinde {found} CIP cihazı yanıt verdi."
                });
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            onLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "EtherNet/IP",
                Message = $"UDP 44818 broadcast uyarısı: {ex.Message}"
            });
        }
    }

    /// <summary>
    /// Bulunan IP adresine unicast UDP 44818 ve yanıt yoksa TCP 44818 üzerinden ListIdentity (0x0063) gönderir.
    /// </summary>
    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(device.IpAddress, out var targetIp))
            return;

        // 1) Önce hafif UDP 44818 Unicast ListIdentity
        var udpIdentity = await QueryUdpUnicastAsync(targetIp, config.SocketTimeoutMs, cancellationToken);
        if (udpIdentity is not null)
        {
            ApplyIdentity(device, udpIdentity, "UDP 44818 Unicast");
            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "EtherNet/IP",
                Message = $"{device.IpAddress}:44818/UDP CIP kimliği okundu ({udpIdentity.ProductName})."
            });
            return;
        }

        // 2) TCP 44818 kontrolü ve TCP ListIdentity
        var tcpIdentity = await QueryTcpAsync(targetIp, config.SocketTimeoutMs, cancellationToken);
        if (tcpIdentity is not null)
        {
            ApplyIdentity(device, tcpIdentity, "TCP 44818");
            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "EtherNet/IP",
                Message = $"{device.IpAddress}:44818/TCP CIP kimliği okundu ({tcpIdentity.ProductName})."
            });
        }
    }

    private static async Task<CipIdentityInfo?> QueryUdpUnicastAsync(
        IPAddress targetIp,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        // UDP güvenilirliği: ilk pakete yanıt gelmezse 1 kez tekrar dene (salt-okunur ListIdentity 0x0063)
        for (int attempt = 0; attempt < 2; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var udp = new UdpClient(AddressFamily.InterNetwork);
                byte[] req = BuildListIdentityPacket();
                await udp.SendAsync(req, new IPEndPoint(targetIp, 44818), cancellationToken);

                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(attempt == 0 ? Math.Min(timeoutMs, 900) : Math.Min(timeoutMs, 600));

                var resp = await udp.ReceiveAsync(cts.Token);
                if (TryParseListIdentityResponse(resp.Buffer, out var id))
                    return id;
                return null;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (SocketException)
            {
                return null;
            }
            catch
            {
                // İlk deneme zaman aşımı -> 1 kez tekrar dene
            }
        }
        return null;
    }

    private static async Task<CipIdentityInfo?> QueryTcpAsync(
        IPAddress targetIp,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        using var tcp = new TcpClient(AddressFamily.InterNetwork);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeoutMs);

        try
        {
            await tcp.ConnectAsync(targetIp, 44818, cts.Token);
            var stream = tcp.GetStream();
            byte[] req = BuildListIdentityPacket();
            await stream.WriteAsync(req, cts.Token);

            byte[] buffer = new byte[512];
            int read = await stream.ReadAsync(buffer, cts.Token);
            if (read >= 26 && TryParseListIdentityResponse(buffer.AsSpan(0, read), out var id))
            {
                return id;
            }
            return null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// 24 baytlık standart ODVA CIP Encapsulation ListIdentity (0x0063) paketi üretir (Salt-Okunur).
    /// </summary>
    public static byte[] BuildListIdentityPacket()
    {
        byte[] packet = new byte[24];
        BinaryPrimitives.WriteUInt16LittleEndian(packet.AsSpan(0, 2), CipCommandListIdentity); // Command = 0x0063
        BinaryPrimitives.WriteUInt16LittleEndian(packet.AsSpan(2, 2), 0);                      // Length = 0
        BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(4, 4), 0);                      // SessionHandle = 0
        BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(8, 4), 0);                      // Status = 0
        Encoding.ASCII.GetBytes("OTDISCOV", packet.AsSpan(12, 8));                             // SenderContext (8B)
        BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(20, 4), 0);                     // Options = 0
        return packet;
    }

    internal static bool TryParseListIdentityResponse(ReadOnlySpan<byte> data, out CipIdentityInfo? info)
    {
        info = null;
        if (data.Length < 26)
            return false;

        ushort command = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(0, 2));
        uint status = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(8, 4));
        if (command != CipCommandListIdentity || status != 0)
            return false;

        ushort itemCount = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(24, 2));
        int cursor = 26;

        for (int i = 0; i < itemCount && cursor + 4 <= data.Length; i++)
        {
            ushort itemType = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(cursor, 2));
            ushort itemLength = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(cursor + 2, 2));
            cursor += 4;

            if (cursor + itemLength > data.Length)
                break;

            if (itemType == CipItemIdentity && itemLength >= 33)
            {
                var item = data.Slice(cursor, itemLength);
                ushort vendorId = BinaryPrimitives.ReadUInt16LittleEndian(item.Slice(18, 2));
                ushort deviceType = BinaryPrimitives.ReadUInt16LittleEndian(item.Slice(20, 2));
                ushort productCode = BinaryPrimitives.ReadUInt16LittleEndian(item.Slice(22, 2));
                byte revMajor = item[24];
                byte revMinor = item[25];
                ushort cipStatus = BinaryPrimitives.ReadUInt16LittleEndian(item.Slice(26, 2));
                uint serial = BinaryPrimitives.ReadUInt32LittleEndian(item.Slice(28, 4));
                int nameLen = item[32];

                string productName = string.Empty;
                if (nameLen > 0 && 33 + nameLen <= item.Length)
                {
                    productName = Encoding.UTF8.GetString(item.Slice(33, nameLen)).Trim('\0', ' ');
                }

                byte? state = 33 + nameLen < item.Length ? item[33 + nameLen] : null;

                info = new CipIdentityInfo
                {
                    VendorId = vendorId,
                    DeviceType = deviceType,
                    ProductCode = productCode,
                    Revision = $"{revMajor}.{revMinor}",
                    StatusWord = cipStatus,
                    SerialNumberHex = $"0x{serial:X8}",
                    ProductName = productName,
                    DeviceState = state
                };
                return true;
            }

            cursor += itemLength;
        }

        return false;
    }

    private void ApplyIdentity(DiscoveredDevice device, CipIdentityInfo id, string transport)
    {
        string vendorName = _lookupService.LookupCipVendor(id.VendorId);
        var (typeName, category) = _lookupService.LookupCipDeviceType(id.DeviceType);

        device.AddOpenPort(44818);
        device.AddProtocol("EtherNet/IP (CIP)");

        if (!vendorName.StartsWith("CIP Vendor", StringComparison.OrdinalIgnoreCase))
            device.Manufacturer = vendorName;
        else if (string.IsNullOrWhiteSpace(device.Manufacturer))
            device.Manufacturer = vendorName;

        if (category != DeviceCategory.Unknown && device.Category == DeviceCategory.Unknown)
            device.Category = category;

        if (!string.IsNullOrWhiteSpace(id.ProductName))
            device.ModelOrOrderCode = id.ProductName;

        if (string.IsNullOrWhiteSpace(device.SerialNumber))
            device.SerialNumber = id.SerialNumberHex;

        if (string.IsNullOrWhiteSpace(device.FirmwareVersion))
            device.FirmwareVersion = $"Rev {id.Revision}";

        device.SetFinding("EtherNet/IP (CIP)", "Taşıma", transport);
        device.SetFinding("EtherNet/IP (CIP)", "Vendor ID", $"{id.VendorId} ({vendorName})");
        device.SetFinding("EtherNet/IP (CIP)", "Device Type", $"{id.DeviceType} ({typeName})");
        device.SetFinding("EtherNet/IP (CIP)", "Product Code", id.ProductCode.ToString());
        device.SetFinding("EtherNet/IP (CIP)", "Product Name", id.ProductName);
        device.SetFinding("EtherNet/IP (CIP)", "Revision", id.Revision);
        device.SetFinding("EtherNet/IP (CIP)", "Serial Number", id.SerialNumberHex);
        device.SetFinding("EtherNet/IP (CIP)", "Status Word", $"0x{id.StatusWord:X4}");
        if (id.DeviceState.HasValue)
            device.SetFinding("EtherNet/IP (CIP)", "CIP State", FormatCipState(id.DeviceState.Value));
    }

    private static string FormatCipState(byte state) => state switch
    {
        0 => "Nonexistent (0)",
        1 => "Device Self Testing (1)",
        2 => "Standby (2)",
        3 => "Operational (3)",
        4 => "Major Recoverable Fault (4)",
        5 => "Major Unrecoverable Fault (5)",
        _ => $"0x{state:X2}"
    };

    internal sealed class CipIdentityInfo
    {
        public ushort VendorId { get; init; }
        public ushort DeviceType { get; init; }
        public ushort ProductCode { get; init; }
        public string Revision { get; init; } = string.Empty;
        public ushort StatusWord { get; init; }
        public string SerialNumberHex { get; init; } = string.Empty;
        public string ProductName { get; init; } = string.Empty;
        public byte? DeviceState { get; init; }
    }
}
