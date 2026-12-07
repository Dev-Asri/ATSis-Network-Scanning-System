using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// Çoklu marka PLC ve bina otomasyon kontrolörleri için %100 salt-okunur kimlik keşif modülü:
///   - Beckhoff ADS / TwinCAT Discovery (48898/UDP - ServiceId 0x00000001)
///   - Omron FINS Controller Data Read (9600/UDP - MRC=0x05, SRC=0x01)
///   - CODESYS V3 / V2 Runtime Discovery (11740/UDP &amp; 1217/TCP)
///   - Mitsubishi MELSEC MC 3E Read Type Name (5007/TCP, 5002/TCP, 5006/UDP - Command 0x0101)
///   - BACnet/IP Who-Is &amp; ReadProperty (47808/UDP - Vendor-Name, Model-Name, Firmware-Revision)
/// </summary>
public sealed class MultiVendorPlcProbe : IProtocolProbe
{
    private static readonly int[] Ports = { 48898, 9600, 11740, 1217, 5007, 5002, 5006, 47808 };

    public string ProtocolName => "Çoklu Marka PLC (ADS/FINS/CODESYS/MELSEC/BACnet)";
    public IReadOnlyList<int> DefinedPorts => Ports;

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        if (!config.EnableMultiVendorPlc ||
            string.IsNullOrWhiteSpace(device.IpAddress) ||
            device.IpAddress == "0.0.0.0")
        {
            return false;
        }

        // Rastgele mobil MAC kullanan telefonlarda gereksiz endüstriyel PLC yoklaması yapma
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

        byte localNodeByte = 250;
        if (config.SelectedAdapter is not null && IPAddress.TryParse(config.SelectedAdapter.IpAddress, out var localIp))
        {
            localNodeByte = localIp.GetAddressBytes()[3];
        }

        int udpTimeout = Math.Min(config.SocketTimeoutMs, 550);

        // Hafif salt-okunur UDP kimlik sorgularını eşzamanlı koştur (toplam bekleme en fazla ~550 ms)
        await Task.WhenAll(
            ProbeBeckhoffAdsUdpAsync(device, ip, udpTimeout, onLog, cancellationToken),
            ProbeOmronFinsUdpAsync(device, ip, localNodeByte, udpTimeout, onLog, cancellationToken),
            ProbeCodesysUdpAndTcpAsync(device, ip, udpTimeout, onLog, cancellationToken),
            ProbeBacnetIpUdpAsync(device, ip, udpTimeout, onLog, cancellationToken));

        // Mitsubishi MELSEC 3E (5007/TCP, 5002/TCP veya 5006/UDP)
        await ProbeMitsubishiMelsecAsync(device, ip, udpTimeout, onLog, cancellationToken);
    }

    // ==================== 1. BECKHOFF ADS DISCOVERY (48898/UDP) ====================
    private static async Task ProbeBeckhoffAdsUdpAsync(
        DiscoveredDevice device,
        IPAddress ip,
        int timeoutMs,
        Action<LogEntry> onLog,
        CancellationToken ct)
    {
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            // 20B AMS UDP Discovery Request: Magic(03 66 14 71) + InvokeId(0) + ServiceId(1) + AmsNetId(6B) + Port(10000) + Count(0)
            byte[] req = new byte[24];
            req[0] = 0x03; req[1] = 0x66; req[2] = 0x14; req[3] = 0x71;
            BinaryPrimitives.WriteUInt32LittleEndian(req.AsSpan(8, 4), 1); // ServiceId = 1 (Discover)
            req[16] = 1; req[17] = 1;
            BinaryPrimitives.WriteUInt16LittleEndian(req.AsSpan(18, 2), 10000);

            await udp.SendAsync(req, new IPEndPoint(ip, 48898), ct);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);

            var res = await udp.ReceiveAsync(cts.Token);
            if (!TryParseBeckhoffAdsResponse(res.Buffer, out var amsNetId, out var hostName, out var tcVersion, out var osInfo))
                return;

            device.AddOpenPort(48898);
            device.AddProtocol("Beckhoff ADS");
            device.SetFinding("Beckhoff ADS", "AMS NetId", amsNetId);
            device.SetFinding("Beckhoff ADS", "Hostname", hostName);
            device.SetFinding("Beckhoff ADS", "TwinCAT Sürümü", tcVersion);
            device.SetFinding("Beckhoff ADS", "OS Bilgisi", osInfo);

            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "Beckhoff ADS",
                Message = $"{device.IpAddress}:48898 Beckhoff TwinCAT keşfedildi (AMS NetId: {amsNetId}, TwinCAT: {tcVersion})."
            });
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Yoksay
        }
    }

    private static bool TryParseBeckhoffAdsResponse(
        ReadOnlySpan<byte> buf,
        out string amsNetId,
        out string hostName,
        out string tcVersion,
        out string osInfo)
    {
        amsNetId = string.Empty;
        hostName = string.Empty;
        tcVersion = string.Empty;
        osInfo = string.Empty;

        if (buf.Length < 24 || buf[0] != 0x03 || buf[1] != 0x66 || buf[2] != 0x14 || buf[3] != 0x71)
            return false;

        amsNetId = string.Join(".", buf.Slice(12, 6).ToArray());
        uint blockCount = BinaryPrimitives.ReadUInt32LittleEndian(buf.Slice(20, 4));
        int cursor = 24;

        for (int i = 0; i < blockCount && cursor + 4 <= buf.Length; i++)
        {
            ushort tag = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(cursor, 2));
            ushort len = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(cursor + 2, 2));
            cursor += 4;
            if (cursor + len > buf.Length)
                break;

            var valSpan = buf.Slice(cursor, len);
            switch (tag)
            {
                case 5:
                    hostName = CleanAscii(valSpan);
                    break;
                case 7 when len >= 4:
                    ushort build = BinaryPrimitives.ReadUInt16LittleEndian(valSpan.Slice(2, 2));
                    tcVersion = $"{valSpan[0]}.{valSpan[1]}.{build}";
                    break;
                case 4 or 6:
                    string txt = CleanAscii(valSpan);
                    if (!string.IsNullOrWhiteSpace(txt))
                        osInfo = txt;
                    break;
            }
            cursor += len;
        }

        return true;
    }

    // ==================== 2. OMRON FINS CONTROLLER DATA READ (9600/UDP) ====================
    private static async Task ProbeOmronFinsUdpAsync(
        DiscoveredDevice device,
        IPAddress ip,
        byte localNodeByte,
        int timeoutMs,
        Action<LogEntry> onLog,
        CancellationToken ct)
    {
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            byte destNode = ip.GetAddressBytes()[3];

            // 12B FINS Header (10B) + MRC=0x05, SRC=0x01 (Controller Data Read)
            byte[] req =
            {
                0x80, 0x00, 0x02,       // ICF=0x80, RSV=0x00, GCT=0x02
                0x00, destNode, 0x00,   // DNA=0, DA1=hedef son oktet (veya 0), DA2=0
                0x00, localNodeByte, 0x00, // SNA=0, SA1=yerel son oktet, SA2=0
                0x42,                   // SID
                0x05, 0x01              // MRC=0x05, SRC=0x01 (Controller Data Read - Salt Okunur)
            };

            await udp.SendAsync(req, new IPEndPoint(ip, 9600), ct);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);

            var res = await udp.ReceiveAsync(cts.Token);
            var buf = res.Buffer;
            // FINS Yanıt: ICF bit6=1 (0xC0 veya 0xC1), MRC=0x05, SRC=0x01, MRES=0x00, SRES=0x00 + en az 40B model/version
            if (buf.Length < 34 || (buf[0] & 0xC0) != 0xC0 || buf[10] != 0x05 || buf[11] != 0x01 || buf[12] != 0x00)
                return;

            string model = CleanAscii(buf.AsSpan(14, Math.Min(20, buf.Length - 14)));
            string version = buf.Length >= 54 ? CleanAscii(buf.AsSpan(34, 20)) : string.Empty;

            device.AddOpenPort(9600);
            device.AddProtocol("Omron FINS");
            device.SetFinding("Omron FINS", "Controller Model", model);
            device.SetFinding("Omron FINS", "Controller Version", version);

            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "Omron FINS",
                Message = $"{device.IpAddress}:9600 Omron PLC doğrulandı: {model} ({version})."
            });
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Yoksay
        }
    }

    // ==================== 3. CODESYS V3 / V2 RUNTIME DISCOVERY (11740/UDP & 1217/TCP) ====================
    private static async Task ProbeCodesysUdpAndTcpAsync(
        DiscoveredDevice device,
        IPAddress ip,
        int timeoutMs,
        Action<LogEntry> onLog,
        CancellationToken ct)
    {
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            // CODESYS V3 NameService IdentRequest çerçevesi (11740/UDP)
            byte[] nsReq =
            {
                0xC5, 0x6B, 0x40, 0x00, 0x00, 0x00, 0x01, 0x00,
                0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00
            };

            await udp.SendAsync(nsReq, new IPEndPoint(ip, 11740), ct);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);

            var res = await udp.ReceiveAsync(cts.Token);
            if (res.Buffer.Length >= 16)
            {
                device.AddOpenPort(11740);
                device.AddProtocol("CODESYS V3");

                var strings = ExtractUnicodeOrAsciiStrings(res.Buffer);
                if (strings.Count > 0)
                    device.SetFinding("CODESYS V3", "Target Name", strings[0]);
                if (strings.Count > 1)
                    device.SetFinding("CODESYS V3", "Device Name", strings[1]);
                if (strings.Count > 2)
                    device.SetFinding("CODESYS V3", "Vendor Name", strings[2]);

                onLog(new LogEntry
                {
                    Severity = LogSeverity.Success,
                    Module = "CODESYS",
                    Message = $"{device.IpAddress}:11740 CODESYS V3 PLC/HMI runtime yanıt verdi."
                });
                return;
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // UDP 11740 yanıtsızsa 1217/TCP CODESYS Gateway portunu kontrol et
        }

        if (await SocketProbeHelper.IsTcpPortOpenAsync(device.IpAddress, 1217, 400, ct))
        {
            device.AddOpenPort(1217);
            device.AddProtocol("CODESYS (1217)");
            device.SetFinding("CODESYS V3", "Servis Durumu", "CODESYS Runtime / Gateway Portu Açık (1217/TCP)");
        }
    }

    // ==================== 4. MITSUBISHI MELSEC MC 3E READ TYPE NAME (5007/5002/TCP, 5006/UDP) ====================
    private static async Task ProbeMitsubishiMelsecAsync(
        DiscoveredDevice device,
        IPAddress ip,
        int timeoutMs,
        Action<LogEntry> onLog,
        CancellationToken ct)
    {
        // Binary 3E Frame Read Type Name (Command 0x0101, Subcommand 0x0000 - Salt Okunur)
        byte[] frame3E =
        {
            0x50, 0x00, // Subheader (3E Req)
            0x00,       // Network No
            0xFF,       // PC No
            0xFF, 0x03, // Request Destination Module I/O (0x03FF LE)
            0x00,       // Request Destination Multidrop Station
            0x06, 0x00, // Request Data Length = 6 bytes (LE)
            0x04, 0x00, // CPU Monitoring Timer = 4 (1 sn)
            0x01, 0x01, // Command = 0x0101 (Read Type Name)
            0x00, 0x00  // Subcommand = 0x0000
        };

        foreach (int tcpPort in new[] { 5007, 5002 })
        {
            ct.ThrowIfCancellationRequested();
            if (!await SocketProbeHelper.IsTcpPortOpenAsync(device.IpAddress, tcpPort, 380, ct))
                continue;

            try
            {
                using var tcp = new TcpClient(AddressFamily.InterNetwork);
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(timeoutMs);

                await tcp.ConnectAsync(ip, tcpPort, cts.Token);
                var stream = tcp.GetStream();
                await stream.WriteAsync(frame3E, cts.Token);

                byte[] resp = new byte[64];
                int n = await stream.ReadAsync(resp, cts.Token);
                if (TryParseMelsec3ETypeResponse(resp.AsSpan(0, n), out var cpuModel, out var cpuCode))
                {
                    device.AddOpenPort(tcpPort);
                    device.AddProtocol($"MELSEC ({tcpPort})");
                    device.SetFinding("Mitsubishi MELSEC", "CPU Model", cpuModel);
                    device.SetFinding("Mitsubishi MELSEC", "CPU Tip Kodu", $"0x{cpuCode:X4}");

                    onLog(new LogEntry
                    {
                        Severity = LogSeverity.Success,
                        Module = "MELSEC",
                        Message = $"{device.IpAddress}:{tcpPort} Mitsubishi PLC doğrulandı: {cpuModel} (0x{cpuCode:X4})."
                    });
                    return;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Yoksay
            }
        }

        // UDP 5006 kontrolü
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            await udp.SendAsync(frame3E, new IPEndPoint(ip, 5006), ct);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(400);

            var res = await udp.ReceiveAsync(cts.Token);
            if (TryParseMelsec3ETypeResponse(res.Buffer, out var cpuModel, out var cpuCode))
            {
                device.AddOpenPort(5006);
                device.AddProtocol("MELSEC (5006/UDP)");
                device.SetFinding("Mitsubishi MELSEC", "CPU Model", cpuModel);
                device.SetFinding("Mitsubishi MELSEC", "CPU Tip Kodu", $"0x{cpuCode:X4}");
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Yoksay
        }
    }

    private static bool TryParseMelsec3ETypeResponse(ReadOnlySpan<byte> resp, out string cpuModel, out ushort cpuCode)
    {
        cpuModel = string.Empty;
        cpuCode = 0;

        // 3E Binary Response: D0 00 + Net(1) + PC(1) + IO(2) + Stn(1) + Len(2) + EndCode(2) + Model(16B ASCII) + Code(2B) = 29B
        if (resp.Length < 29 || resp[0] != 0xD0 || resp[1] != 0x00)
            return false;

        ushort endCode = BinaryPrimitives.ReadUInt16LittleEndian(resp.Slice(9, 2));
        if (endCode != 0x0000)
            return false;

        cpuModel = Encoding.ASCII.GetString(resp.Slice(11, 16)).Trim('\0', ' ');
        cpuCode = BinaryPrimitives.ReadUInt16LittleEndian(resp.Slice(27, 2));
        return !string.IsNullOrWhiteSpace(cpuModel);
    }

    // ==================== 5. BACNET/IP WHO-IS & READPROPERTY (47808/UDP) ====================
    private static async Task ProbeBacnetIpUdpAsync(
        DiscoveredDevice device,
        IPAddress ip,
        int timeoutMs,
        Action<LogEntry> onLog,
        CancellationToken ct)
    {
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            var ep = new IPEndPoint(ip, 47808);

            // BACnet/IP Unicast Who-Is (BVLC=0x81, Original-Unicast-NPDU=0x0A, Len=12)
            byte[] whoIs =
            {
                0x81, 0x0A, 0x00, 0x0C,
                0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF,
                0x10, 0x08 // Unconfirmed-REQ Who-Is
            };

            await udp.SendAsync(whoIs, ep, ct);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);

            var res = await udp.ReceiveAsync(cts.Token);
            if (!TryParseBacnetIAm(res.Buffer, out uint deviceInstance, out ushort bacnetVendorId))
                return;

            device.AddOpenPort(47808);
            device.AddProtocol("BACnet/IP");
            device.SetFinding("BACnet/IP", "Device Instance", deviceInstance.ToString());
            device.SetFinding("BACnet/IP", "BACnet Vendor ID", bacnetVendorId.ToString());

            // Salt-okunur ReadProperty: Vendor-Name (121), Model-Name (70), Firmware-Revision (44)
            byte invokeId = 1;
            string? vendorName = await ReadBacnetDeviceStringPropertyAsync(udp, ep, deviceInstance, 121, invokeId++, ct);
            string? modelName = await ReadBacnetDeviceStringPropertyAsync(udp, ep, deviceInstance, 70, invokeId++, ct);
            string? fwRev = await ReadBacnetDeviceStringPropertyAsync(udp, ep, deviceInstance, 44, invokeId, ct);

            if (!string.IsNullOrWhiteSpace(vendorName))
                device.SetFinding("BACnet/IP", "Vendor-Name", vendorName);
            if (!string.IsNullOrWhiteSpace(modelName))
                device.SetFinding("BACnet/IP", "Model-Name", modelName);
            if (!string.IsNullOrWhiteSpace(fwRev))
                device.SetFinding("BACnet/IP", "Firmware-Revision", fwRev);

            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "BACnet/IP",
                Message = $"{device.IpAddress}:47808 BACnet kontrolörü bulundu (Instance #{deviceInstance}, Model: {modelName ?? "—"})."
            });
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Yoksay
        }
    }

    private static bool TryParseBacnetIAm(ReadOnlySpan<byte> pkt, out uint deviceInstance, out ushort vendorId)
    {
        deviceInstance = 0;
        vendorId = 0;

        if (pkt.Length < 16 || pkt[0] != 0x81)
            return false;

        // APDU başlangıcını bul: Unconfirmed-REQ (0x10), Service = I-Am (0x00), ObjectIdentifier Tag = 0xC4
        ReadOnlySpan<byte> sig = stackalloc byte[] { 0x10, 0x00, 0xC4 };
        int idx = pkt.IndexOf(sig);
        if (idx < 0 || idx + 7 > pkt.Length)
            return false;

        uint objIdRaw = BinaryPrimitives.ReadUInt32BigEndian(pkt.Slice(idx + 3, 4));
        // Üst 10 bit ObjectType (8 = Device), alt 22 bit Instance
        if ((objIdRaw >> 22) != 8)
            return false;

        deviceInstance = objIdRaw & 0x003FFFFF;

        // Son alan VendorID (Application Tag Unsigned Int: 0x21 + 1B veya 0x22 + 2B)
        int cur = idx + 7;
        while (cur + 2 <= pkt.Length)
        {
            byte tag = pkt[cur];
            int len = tag & 0x07;
            if (cur + 1 + len > pkt.Length)
                break;

            // VendorID I-Am paketindeki son unsigned alandır
            if ((tag & 0xF0) == 0x20 && len is 1 or 2)
            {
                vendorId = len == 1 ? pkt[cur + 1] : BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(cur + 1, 2));
            }
            cur += 1 + len;
        }

        return true;
    }

    private static async Task<string?> ReadBacnetDeviceStringPropertyAsync(
        UdpClient udp,
        IPEndPoint ep,
        uint deviceInstance,
        byte propertyId,
        byte invokeId,
        CancellationToken ct)
    {
        try
        {
            uint objectId = (8u << 22) | (deviceInstance & 0x003FFFFFu);
            byte[] req = new byte[17];
            req[0] = 0x81; req[1] = 0x0A; req[2] = 0x00; req[3] = 17; // BVLC
            req[4] = 0x01; req[5] = 0x04;                               // NPDU (Expecting Reply)
            req[6] = 0x00;                                              // Confirmed-REQ PDU
            req[7] = 0x05;                                              // Max APDU 1476
            req[8] = invokeId;
            req[9] = 0x0C;                                              // Service = ReadProperty (12)
            req[10] = 0x0C;                                             // Context Tag 0 (ObjectIdentifier, 4B)
            BinaryPrimitives.WriteUInt32BigEndian(req.AsSpan(11, 4), objectId);
            req[15] = 0x19;                                             // Context Tag 1 (PropertyIdentifier, 1B)
            req[16] = propertyId;

            await udp.SendAsync(req, ep, ct);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(380);

            var res = await udp.ReceiveAsync(cts.Token);
            var buf = res.Buffer;

            // Opening Tag [3] = 0x3E, Application CharacterString Tag = 0x75 (Extended len) veya 0x71..0x74
            int openIdx = Array.IndexOf(buf, (byte)0x3E);
            if (openIdx < 0 || openIdx + 3 >= buf.Length)
                return null;

            int sPos = openIdx + 1;
            byte appTag = buf[sPos];
            if ((appTag & 0xF8) != 0x70)
                return null;

            int strByteLen = appTag & 0x07;
            sPos++;
            if (strByteLen == 5)
            {
                if (sPos >= buf.Length)
                    return null;
                strByteLen = buf[sPos++];
            }

            if (strByteLen <= 1 || sPos + strByteLen > buf.Length)
                return null;

            // İlk bayt karakter kodlaması (0 = UTF-8)
            return Encoding.UTF8.GetString(buf, sPos + 1, strByteLen - 1).Trim('\0', ' ');
        }
        catch
        {
            return null;
        }
    }

    private static List<string> ExtractUnicodeOrAsciiStrings(ReadOnlySpan<byte> payload)
    {
        var list = new List<string>();

        // UTF-16LE dizgeleri tara (CODESYS V3 bloklarında yaygın)
        var sb = new StringBuilder();
        for (int i = 0; i + 1 < payload.Length; i += 2)
        {
            char c = (char)BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(i, 2));
            if (c >= 32 && c <= 125)
            {
                sb.Append(c);
            }
            else
            {
                if (sb.Length >= 4)
                    list.Add(sb.ToString().Trim());
                sb.Clear();
            }
        }
        if (sb.Length >= 4)
            list.Add(sb.ToString().Trim());

        if (list.Count == 0)
        {
            sb.Clear();
            foreach (byte b in payload)
            {
                if (b >= 32 && b <= 125)
                    sb.Append((char)b);
                else
                {
                    if (sb.Length >= 4)
                        list.Add(sb.ToString().Trim());
                    sb.Clear();
                }
            }
            if (sb.Length >= 4)
                list.Add(sb.ToString().Trim());
        }

        return list.Distinct(StringComparer.OrdinalIgnoreCase).Take(4).ToList();
    }

    private static string CleanAscii(ReadOnlySpan<byte> span)
    {
        int end = span.IndexOf((byte)0);
        if (end < 0)
            end = span.Length;
        return Encoding.ASCII.GetString(span[..end]).Trim();
    }
}
