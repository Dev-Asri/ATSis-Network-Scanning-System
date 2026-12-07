using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// PROFINET IO Connectionless DCE/RPC (34964/UDP - PNIO ReadImplicit) üzerinden
/// Record Index 0xAFF0 (I&amp;M0) ve 0xAFF1 (I&amp;M1) salt-okunur donanım kimliği okuma modülü.
/// Siemens PLC, Comfort/Unified HMI, SINAMICS (V90/S120/S210/G120) servo sürücüler ve ET 200 uzak I/O
/// modüllerinden kesin sipariş kodu (MLFB), seri no, donanım/firmware revizyonu ve tesis etiketini çeker.
/// </summary>
public sealed class ProfinetIm0Probe : IProtocolProbe
{
    private const int PnioRpcPort = 34964;
    private static readonly int[] Ports = { PnioRpcPort };
    private static readonly (ushort Slot, ushort Subslot)[] CandidateSlots =
    {
        (0, 1),      // Standart PROFINET DAP (S7-1200/1500, SINAMICS, Comfort/Unified HMI, ET200SP)
        (0, 0x8000), // Interface Subslot
        (1, 1),      // Modüler Cihaz / Sürücü Kontrol Ünitesi
        (2, 1)       // Klasik S7-300 PN CPU
    };

    private readonly OfflineLookupService _lookupService;

    public ProfinetIm0Probe(OfflineLookupService lookupService)
    {
        _lookupService = lookupService;
    }

    public string ProtocolName => "PROFINET I&M0 (DCE/RPC)";
    public IReadOnlyList<int> DefinedPorts => Ports;

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        if (!config.EnableProfinetIm0 ||
            string.IsNullOrWhiteSpace(device.IpAddress) ||
            device.IpAddress == "0.0.0.0")
        {
            return false;
        }

        // PROFINET DCP yanıtı veren veya 102/TCP açık olan ya da endüstriyel OUI'ye sahip cihazları yokla
        var protos = device.SnapshotProtocols();
        if (protos.Any(p => p.Contains("PROFINET", StringComparison.OrdinalIgnoreCase) ||
                            p.Contains("S7comm", StringComparison.OrdinalIgnoreCase) ||
                            p.Contains("LLDP", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return !device.IsRandomizedMac;
    }

    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(device.IpAddress, out var ip))
            return;

        // DCP'den biliniyorsa gerçek VendorID, DeviceID ve Instance değerlerini al; yoksa Siemens varsayılanı (0x002A / 0x0001) kullan
        ushort vendorId = ParseHexPrefix(device.ProfinetVendorId, fallback: 0x002A);
        ushort deviceId = ParseHexPrefix(device.ProfinetDeviceId, fallback: 0x0101);
        ushort instance = ParseDeviceInstance(device);

        Guid activityUuid = Guid.NewGuid();
        int timeoutMs = Math.Min(config.SocketTimeoutMs, 850);

        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            var endpoint = new IPEndPoint(ip, PnioRpcPort);

            bool im0Success = false;
            ushort workingSlot = 0;
            ushort workingSubslot = 1;

            uint seq = 0;
            foreach (var (slot, subslot) in CandidateSlots)
            {
                cancellationToken.ThrowIfCancellationRequested();

                byte[] reqIm0 = BuildReadImplicitPacket(activityUuid, seq++, vendorId, deviceId, instance, slot, subslot, index: 0xAFF0);
                await udp.SendAsync(reqIm0, endpoint, cancellationToken);

                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(seq == 1 ? timeoutMs : 400);

                try
                {
                    var res = await udp.ReceiveAsync(cts.Token);
                    if (TryParseIm0Block(res.Buffer, out var im0))
                    {
                        im0Success = true;
                        workingSlot = slot;
                        workingSubslot = subslot;
                        ApplyIm0ToDevice(device, im0, slot, subslot);
                        break;
                    }

                    // Eğer yanıt geldi ama bu slot için hata döndüyse cihaz 34964 konuşuyor demektir, sonraki slotu dene;
                    // hiç yanıt gelmezse (timeout) boşuna 4 slot beklemeden çık!
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    // İlk pakete UDP yanıtı hiç gelmediyse port kapalı/filtrelidir -> diğer slotları bekletme
                    if (seq == 1)
                        return;
                }
                catch (SocketException)
                {
                    // ICMP Port Unreachable -> port kesin kapalı
                    return;
                }
            }

            if (!im0Success)
                return;

            // I&M0 başarılıysa aynı Slot/Subslot üzerinden I&M1 (0xAFF1 - Tesis ve Konum Etiketi) oku
            try
            {
                byte[] reqIm1 = BuildReadImplicitPacket(activityUuid, seq, vendorId, deviceId, instance, workingSlot, workingSubslot, index: 0xAFF1);
                await udp.SendAsync(reqIm1, endpoint, cancellationToken);

                using var ctsIm1 = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                ctsIm1.CancelAfter(450);

                var resIm1 = await udp.ReceiveAsync(ctsIm1.Token);
                if (TryParseIm1Block(resIm1.Buffer, out var tagFunction, out var tagLocation))
                {
                    if (!string.IsNullOrWhiteSpace(tagFunction))
                        device.SetFinding("PROFINET I&M", "Tesis Fonksiyon Kodu (I&M1)", tagFunction);
                    if (!string.IsNullOrWhiteSpace(tagLocation))
                        device.SetFinding("PROFINET I&M", "Pano / Konum Etiketi (I&M1)", tagLocation);
                }
            }
            catch
            {
                // I&M1 opsiyoneldir
            }

            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "PROFINET I&M0",
                Message = $"{device.IpAddress}:34964 I&M0 okundu -> MLFB: {device.ModelOrOrderCode}, Seri: {device.SerialNumber}, FW: {device.FirmwareVersion}"
            });
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Yoksay
        }
    }

    private void ApplyIm0ToDevice(DiscoveredDevice device, ParsedIm0Data im0, ushort slot, ushort subslot)
    {
        device.AddOpenPort(PnioRpcPort);
        device.AddProtocol("PROFINET I&M0");

        var (pnVendor, _) = _lookupService.LookupProfinetVendor(im0.VendorId);
        device.SetFinding("PROFINET I&M", "Manufacturer ID", $"0x{im0.VendorId:X4} ({pnVendor})");
        device.SetFinding("PROFINET I&M", "Okunan Slot / Subslot", $"Slot {slot} / Subslot 0x{subslot:X4}");

        if (!string.IsNullOrWhiteSpace(im0.OrderId))
        {
            device.ModelOrOrderCode = im0.OrderId;
            device.SetFinding("PROFINET I&M", "OrderID (MLFB)", im0.OrderId);
            device.AddSubModule($"Slot {slot}/Subslot {subslot}: {im0.OrderId} ({im0.SoftwareRevision})");
        }

        if (!string.IsNullOrWhiteSpace(im0.SerialNumber))
        {
            device.SerialNumber = im0.SerialNumber;
            device.SetFinding("PROFINET I&M", "Serial Number", im0.SerialNumber);
        }

        device.SetFinding("PROFINET I&M", "Hardware Revision", $"HW {im0.HardwareRevision}");

        if (!string.IsNullOrWhiteSpace(im0.SoftwareRevision))
        {
            device.FirmwareVersion = im0.SoftwareRevision;
            device.SetFinding("PROFINET I&M", "Software Revision (FW)", im0.SoftwareRevision);
        }

        device.SetFinding("PROFINET I&M", "Profile ID", $"0x{im0.ProfileId:X4}");
    }

    private static byte[] BuildReadImplicitPacket(
        Guid activityUuid,
        uint sequenceNum,
        ushort vendorId,
        ushort deviceId,
        ushort instance,
        ushort slot,
        ushort subslot,
        ushort index)
    {
        // 80B DCE/RPC Connectionless Header (LE NDR: drep = 0x10, 0x00, 0x00) + 20B NDR Stub Header + 64B IODReadReqHeader = 164B
        byte[] pkt = new byte[164];

        pkt[0] = 4;    // rpc_vers = 4 (Connectionless)
        pkt[1] = 0;    // ptype = Request (0)
        pkt[2] = 0x20; // flags1 = Idempotent (Salt-Okunur)
        pkt[3] = 0x00; // flags2
        pkt[4] = 0x10; // drep[0] = Little-Endian int, ASCII
        pkt[5] = 0x00; // drep[1] = IEEE float
        pkt[6] = 0x00;

        // Object UUID (offset 8..23): DEA00000-6C97-11D1-8271-<InstHi><InstLo><DevHi><DevLo><VenHi><VenLo>
        BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(8, 4), 0xDEA00000);
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(12, 2), 0x6C97);
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(14, 2), 0x11D1);
        pkt[16] = 0x82;
        pkt[17] = 0x71;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(18, 2), instance);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), deviceId);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), vendorId);

        // Interface UUID (offset 24..39): DEA00001-6C97-11D1-8271-00A02442DF7D (PNIO_DeviceInterface)
        BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(24, 4), 0xDEA00001);
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(28, 2), 0x6C97);
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(30, 2), 0x11D1);
        pkt[32] = 0x82;
        pkt[33] = 0x71;
        pkt[34] = 0x00;
        pkt[35] = 0xA0;
        pkt[36] = 0x24;
        pkt[37] = 0x42;
        pkt[38] = 0xDF;
        pkt[39] = 0x7D;

        // Activity UUID (offset 40..55)
        activityUuid.TryWriteBytes(pkt.AsSpan(40, 16));

        // ServerBootTime = 0 (offset 56..59)
        // InterfaceVersion = 1 (offset 60..63)
        BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(60, 4), 1);
        // SequenceNumber (offset 64..67)
        BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(64, 4), sequenceNum);
        // Opnum = 5 (ReadImplicit - Salt Okunur!) (offset 68..69)
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(68, 2), 5);
        // InterfaceHint & ActivityHint = 0xFFFF (offset 70..73)
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(70, 2), 0xFFFF);
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(72, 2), 0xFFFF);
        // Fragment Length = 84 (offset 74..75)
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(74, 2), 84);

        // NDR Stub Header (offset 80..99, LE)
        BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(80, 4), 4096); // ArgsMaximum
        BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(84, 4), 64);   // ArgsLength
        BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(88, 4), 4096); // MaxCount
        BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(92, 4), 0);    // Offset
        BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(96, 4), 64);   // ActualCount

        // IODReadReqHeader (offset 100..163, Big-Endian PNIO Block)
        var pnio = pkt.AsSpan(100, 64);
        BinaryPrimitives.WriteUInt16BigEndian(pnio.Slice(0, 2), 0x0009); // BlockType = IODReadReqHeader
        BinaryPrimitives.WriteUInt16BigEndian(pnio.Slice(2, 2), 60);     // BlockLength = 60
        pnio[4] = 1; // BlockVersionHigh = 1
        pnio[5] = 0; // BlockVersionLow = 0
        BinaryPrimitives.WriteUInt16BigEndian(pnio.Slice(6, 2), (ushort)sequenceNum);
        // 8..23: ARUUID = Nil (ReadImplicit için 0)
        // 24..27: API = 0
        BinaryPrimitives.WriteUInt16BigEndian(pnio.Slice(28, 2), slot);
        BinaryPrimitives.WriteUInt16BigEndian(pnio.Slice(30, 2), subslot);
        BinaryPrimitives.WriteUInt16BigEndian(pnio.Slice(34, 2), index); // 0xAFF0 veya 0xAFF1
        BinaryPrimitives.WriteUInt32BigEndian(pnio.Slice(36, 4), 4096);  // RecordDataLength

        return pkt;
    }

    internal static bool TryParseIm0Block(ReadOnlySpan<byte> udpPayload, out ParsedIm0Data result)
    {
        result = default;
        // 80B DCE/RPC Header + IODReadResHeader + 60B I&M0 Block
        if (udpPayload.Length < 140 || udpPayload[0] != 4 || udpPayload[1] != 2) // rpc_vers=4, ptype=Response(2)
            return false;

        var body = udpPayload[80..];
        // BlockType = 0x0020 (I&M0), BlockLength = 0x0038 (56), VersionHigh = 0x01
        ReadOnlySpan<byte> sig = stackalloc byte[] { 0x00, 0x20, 0x00, 0x38, 0x01 };
        int idx = body.IndexOf(sig);
        if (idx < 0 || idx + 60 > body.Length)
            return false;

        var im0 = body.Slice(idx + 6, 54);
        ushort vendorId = BinaryPrimitives.ReadUInt16BigEndian(im0.Slice(0, 2));
        string orderId = CleanAscii(im0.Slice(2, 20));
        string serial = CleanAscii(im0.Slice(22, 16));
        ushort hwRev = BinaryPrimitives.ReadUInt16BigEndian(im0.Slice(38, 2));

        char swPrefix = (char)im0[40];
        if (swPrefix is < 'A' or > 'Z')
            swPrefix = 'V';
        string swRev = $"{swPrefix}{im0[41]}.{im0[42]}.{im0[43]}";
        ushort profileId = BinaryPrimitives.ReadUInt16BigEndian(im0.Slice(46, 2));

        if (string.IsNullOrWhiteSpace(orderId) && string.IsNullOrWhiteSpace(serial))
            return false;

        result = new ParsedIm0Data(vendorId, orderId, serial, hwRev, swRev, profileId);
        return true;
    }

    private static bool TryParseIm1Block(ReadOnlySpan<byte> udpPayload, out string tagFunction, out string tagLocation)
    {
        tagFunction = string.Empty;
        tagLocation = string.Empty;

        if (udpPayload.Length < 140 || udpPayload[0] != 4 || udpPayload[1] != 2)
            return false;

        var body = udpPayload[80..];
        ReadOnlySpan<byte> sig = stackalloc byte[] { 0x00, 0x21, 0x00, 0x38, 0x01 };
        int idx = body.IndexOf(sig);
        if (idx < 0 || idx + 60 > body.Length)
            return false;

        var im1 = body.Slice(idx + 6, 54);
        tagFunction = CleanAscii(im1.Slice(0, 32));
        tagLocation = CleanAscii(im1.Slice(32, 22));
        return !string.IsNullOrWhiteSpace(tagFunction) || !string.IsNullOrWhiteSpace(tagLocation);
    }

    private static ushort ParseHexPrefix(string? raw, ushort fallback)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return fallback;

        var token = raw.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0].Trim();
        if (token.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            token = token[2..];

        return ushort.TryParse(token, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ushort v) ? v : fallback;
    }

    private static ushort ParseDeviceInstance(DiscoveredDevice device)
    {
        var findings = device.SnapshotFindings();
        if (findings.TryGetValue("PROFINET DCP", out var dcp) &&
            dcp.TryGetValue("Device Instance", out var inst) &&
            !string.IsNullOrWhiteSpace(inst))
        {
            var parts = inst.Split('.');
            if (parts.Length == 2 &&
                byte.TryParse(parts[0], out byte hi) &&
                byte.TryParse(parts[1], out byte lo))
            {
                ushort combined = (ushort)((hi << 8) | lo);
                if (combined > 0)
                    return combined;
            }
        }
        return 0x0001;
    }

    private static string CleanAscii(ReadOnlySpan<byte> span)
    {
        int end = span.IndexOf((byte)0);
        if (end < 0)
            end = span.Length;
        return Encoding.ASCII.GetString(span[..end]).Trim();
    }

    internal readonly record struct ParsedIm0Data(
        ushort VendorId,
        string OrderId,
        string SerialNumber,
        ushort HardwareRevision,
        string SoftwareRevision,
        ushort ProfileId);
}
