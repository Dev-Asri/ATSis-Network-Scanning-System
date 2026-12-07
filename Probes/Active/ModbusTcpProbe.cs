using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using NModbus;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// Modbus TCP (502/TCP) salt-okunur kimlik okuma modülü.
/// Önce Function Code 43 / MEI Type 14 (0x2B / 0x0E - Read Device Identification, Basic &amp; Regular) dener.
/// Cihaz FC43 desteklemiyorsa yazma yapmadan NModbus ile salt-okunur servis varlığını doğrular.
/// </summary>
public sealed class ModbusTcpProbe : IProtocolProbe
{
    private static readonly int[] Ports = { 502 };
    private static readonly byte[] CandidateUnitIds = { 1, 0, 255 };

    public string ProtocolName => "Modbus TCP";
    public IReadOnlyList<int> DefinedPorts => Ports;

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        return config.EnableModbusTcp &&
               !string.IsNullOrWhiteSpace(device.IpAddress) &&
               device.IpAddress != "0.0.0.0";
    }

    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(device.IpAddress, out var ip))
            return;

        using var tcpClient = new TcpClient(AddressFamily.InterNetwork);
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectCts.CancelAfter(config.SocketTimeoutMs);

        try
        {
            await tcpClient.ConnectAsync(ip, 502, connectCts.Token);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            device.AddFilteredPort(502);
            return;
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            device.AddClosedPort(502);
            return;
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.TimedOut)
        {
            device.AddFilteredPort(502);
            return;
        }
        catch
        {
            return;
        }

        device.AddOpenPort(502);
        device.AddProtocol("Modbus TCP (502)");

        try
        {
            var stream = tcpClient.GetStream();
            ushort txId = 1;
            bool fc43Supported = false;
            bool modbusConfirmedViaException = false;

            foreach (byte unitId in CandidateUnitIds)
            {
                cancellationToken.ThrowIfCancellationRequested();

                // ReadDeviceIdCode = 0x01 (Basic: VendorName, ProductCode, MajorMinorRevision)
                var basicOutcome = await SendMeiReadDeviceIdAsync(
                    stream,
                    txId++,
                    unitId,
                    readDeviceIdCode: 0x01,
                    startObjectId: 0x00,
                    config.SocketTimeoutMs,
                    cancellationToken);

                if (basicOutcome.Objects.Count > 0)
                {
                    fc43Supported = true;
                    ApplyMeiObjects(device, unitId, basicOutcome.Objects);

                    // ReadDeviceIdCode = 0x02 (Regular: VendorUrl, ProductName, ModelName, UserApplicationName)
                    var regularOutcome = await SendMeiReadDeviceIdAsync(
                        stream,
                        txId++,
                        unitId,
                        readDeviceIdCode: 0x02,
                        startObjectId: 0x03,
                        config.SocketTimeoutMs,
                        cancellationToken);

                    if (regularOutcome.Objects.Count > 0)
                    {
                        ApplyMeiObjects(device, unitId, regularOutcome.Objects);
                    }

                    break;
                }

                if (basicOutcome.ModbusExceptionCode is not null)
                {
                    modbusConfirmedViaException = true;
                    // 0x0B = Gateway Target Device Failed to Respond -> diğer UnitId denenebilir,
                    // 0x01 = Illegal Function -> cihaz kesin Modbus konuşuyor fakat FC43 desteklemiyor
                    if (basicOutcome.ModbusExceptionCode == 0x01)
                    {
                        device.SetFinding("Modbus TCP", "Servis Durumu", "Modbus TCP Servisi Aktif (FC43/MEI 14 Desteklenmiyor)");
                        device.SetFinding("Modbus TCP", "Unit ID", unitId.ToString());
                        break;
                    }
                }
            }

            if (!fc43Supported)
            {
                // FC43 desteklenmiyorsa ikincil olarak FC17 (0x11 - Report Server ID) salt-okunur sorgusunu dene
                foreach (byte unitId in CandidateUnitIds)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (await TryReadReportServerIdFc17Async(stream, txId++, unitId, config.SocketTimeoutMs, device, cancellationToken))
                    {
                        modbusConfirmedViaException = true;
                        break;
                    }
                }
            }

            if (!fc43Supported && !modbusConfirmedViaException)
            {
                // FC43 ve FC17'ye sessiz kalan eski PLC'lerde NModbus üzerinden salt-okunur FC03 (1 word) ile Modbus doğrulaması
                bool verifiedByNModbus = await VerifyWithNModbusReadOnlyAsync(tcpClient, config.SocketTimeoutMs);
                device.SetFinding(
                    "Modbus TCP",
                    "Servis Durumu",
                    verifiedByNModbus
                        ? "Modbus TCP Servisi Aktif (FC03 Doğrulandı, FC43/FC17 Desteklenmiyor)"
                        : "Modbus TCP Servisi Aktif (Port 502 Açık)");
            }

            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "Modbus TCP",
                Message = fc43Supported
                    ? $"{device.IpAddress}:502 FC43/MEI 14 kimlik okundu ({device.Manufacturer} / {device.ModelOrOrderCode})."
                    : $"{device.IpAddress}:502 Modbus TCP servisi aktif."
            });
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            device.SetFinding("Modbus TCP", "Servis Durumu", "Modbus TCP Servisi Aktif");
            onLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "Modbus TCP",
                Message = $"{device.IpAddress}:502 FC43 okuma zaman aşımı/uyarısı: {ex.Message}"
            });
        }
    }

    private static async Task<MeiQueryResult> SendMeiReadDeviceIdAsync(
        NetworkStream stream,
        ushort transactionId,
        byte unitId,
        byte readDeviceIdCode,
        byte startObjectId,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        var objects = new Dictionary<byte, string>();

        // 11 bayt MBAP (7) + FC43 MEI 14 PDU (4)
        byte[] request = new byte[11];
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(0, 2), transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(2, 2), 0x0000); // Protocol ID = 0
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(4, 2), 0x0005); // Length = 5 (UnitId + 4B PDU)
        request[6] = unitId;
        request[7] = 0x2B; // Function Code 43
        request[8] = 0x0E; // MEI Type 14 (Read Device Identification)
        request[9] = readDeviceIdCode;
        request[10] = startObjectId;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeoutMs);

        try
        {
            await stream.WriteAsync(request, cts.Token);

            byte[] mbap = new byte[7];
            if (!await ReadExactAsync(stream, mbap, cts.Token))
                return new MeiQueryResult(objects, null);

            ushort respTxId = BinaryPrimitives.ReadUInt16BigEndian(mbap.AsSpan(0, 2));
            ushort respProto = BinaryPrimitives.ReadUInt16BigEndian(mbap.AsSpan(2, 2));
            ushort respLen = BinaryPrimitives.ReadUInt16BigEndian(mbap.AsSpan(4, 2));

            if (respProto != 0 || respLen < 2 || respLen > 260)
                return new MeiQueryResult(objects, null);

            int pduLen = respLen - 1;
            byte[] pdu = new byte[pduLen];
            if (!await ReadExactAsync(stream, pdu, cts.Token))
                return new MeiQueryResult(objects, null);

            if (respTxId != transactionId)
                return new MeiQueryResult(objects, null);

            byte fc = pdu[0];
            // Modbus Exception (0x2B | 0x80 = 0xAB)
            if (fc == 0xAB && pdu.Length >= 2)
            {
                return new MeiQueryResult(objects, pdu[1]);
            }

            if (fc != 0x2B || pdu.Length < 7 || pdu[1] != 0x0E)
                return new MeiQueryResult(objects, null);

            int numObjects = pdu[6];
            int cursor = 7;
            for (int i = 0; i < numObjects && cursor + 2 <= pdu.Length; i++)
            {
                byte objId = pdu[cursor];
                int objLen = pdu[cursor + 1];
                cursor += 2;

                if (cursor + objLen > pdu.Length)
                    break;

                string val = Encoding.UTF8.GetString(pdu, cursor, objLen).Trim('\0', ' ', '\r', '\n');
                if (!string.IsNullOrWhiteSpace(val))
                    objects[objId] = val;

                cursor += objLen;
            }

            return new MeiQueryResult(objects, null);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new MeiQueryResult(objects, null);
        }
        catch
        {
            return new MeiQueryResult(objects, null);
        }
    }

    private static async Task<bool> TryReadReportServerIdFc17Async(
        NetworkStream stream,
        ushort transactionId,
        byte unitId,
        int timeoutMs,
        DiscoveredDevice device,
        CancellationToken cancellationToken)
    {
        // MBAP (7B) + FC17 (0x11 - 1B) = 8B salt-okunur Report Server ID isteği
        byte[] request = new byte[8];
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(0, 2), transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(2, 2), 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(4, 2), 0x0002); // UnitId + FC
        request[6] = unitId;
        request[7] = 0x11; // Function Code 17 (Report Server ID)

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(Math.Min(timeoutMs, 750));

        try
        {
            await stream.WriteAsync(request, cts.Token);

            byte[] mbap = new byte[7];
            if (!await ReadExactAsync(stream, mbap, cts.Token))
                return false;

            ushort respTxId = BinaryPrimitives.ReadUInt16BigEndian(mbap.AsSpan(0, 2));
            ushort respProto = BinaryPrimitives.ReadUInt16BigEndian(mbap.AsSpan(2, 2));
            ushort respLen = BinaryPrimitives.ReadUInt16BigEndian(mbap.AsSpan(4, 2));
            if (respProto != 0 || respLen < 2 || respLen > 260)
                return false;

            byte[] pdu = new byte[respLen - 1];
            if (!await ReadExactAsync(stream, pdu, cts.Token) || respTxId != transactionId)
                return false;

            if (pdu[0] != 0x11 || pdu.Length < 3)
                return false;

            int byteCount = pdu[1];
            if (2 + byteCount > pdu.Length || byteCount < 1)
                return false;

            ApplyFc17Payload(pdu, byteCount, device);
            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    private static void ApplyFc17Payload(byte[] pdu, int byteCount, DiscoveredDevice device)
    {
        var dataSpan = pdu.AsSpan(2, byteCount);
        byte runIndicator = dataSpan[^1];
        var idSlice = byteCount > 1 ? dataSpan[..^1] : dataSpan;

        string asciiId = new string(Encoding.ASCII.GetString(idSlice).Where(c => c >= 32 && c <= 126).ToArray()).Trim();
        string hexId = BitConverter.ToString(idSlice.ToArray());

        device.SetFinding("Modbus TCP", "FC17 Server ID", !string.IsNullOrWhiteSpace(asciiId) ? $"{asciiId} ({hexId})" : hexId);
        device.SetFinding("Modbus TCP", "FC17 RUN Göstergesi", runIndicator == 0xFF ? "RUN (0xFF)" : $"0x{runIndicator:X2}");
        device.SetFinding("Modbus TCP", "Servis Durumu", "FC17 Report Server ID Okundu");
    }

    private static async Task<bool> VerifyWithNModbusReadOnlyAsync(TcpClient tcpClient, int timeoutMs)
    {
        try
        {
            tcpClient.ReceiveTimeout = timeoutMs;
            tcpClient.SendTimeout = timeoutMs;
            var factory = new ModbusFactory();
            using var master = factory.CreateMaster(tcpClient);
            master.Transport.ReadTimeout = timeoutMs;
            master.Transport.WriteTimeout = timeoutMs;
            master.Transport.Retries = 0;

            // Salt-okunur FC03 (1 Holding Register okuma)
            _ = await master.ReadHoldingRegistersAsync(1, 0, 1);
            return true;
        }
        catch (SlaveException)
        {
            // SlaveException dönmesi cihazın gerçek Modbus TCP konuştuğunu kanıtlar
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void ApplyMeiObjects(DiscoveredDevice device, byte unitId, Dictionary<byte, string> objects)
    {
        device.SetFinding("Modbus TCP", "Servis Durumu", "FC43 / MEI 14 Kimlik Okundu");
        device.SetFinding("Modbus TCP", "Unit ID", unitId.ToString());

        if (objects.TryGetValue(0x00, out var vendorName))
        {
            device.SetFinding("Modbus TCP", "VendorName (0x00)", vendorName);
            if (string.IsNullOrWhiteSpace(device.Manufacturer))
                device.Manufacturer = vendorName;
        }

        if (objects.TryGetValue(0x01, out var productCode))
        {
            device.SetFinding("Modbus TCP", "ProductCode (0x01)", productCode);
            if (string.IsNullOrWhiteSpace(device.ModelOrOrderCode))
                device.ModelOrOrderCode = productCode;
        }

        if (objects.TryGetValue(0x02, out var revision))
        {
            device.SetFinding("Modbus TCP", "MajorMinorRevision (0x02)", revision);
            if (string.IsNullOrWhiteSpace(device.FirmwareVersion))
                device.FirmwareVersion = revision;
        }

        if (objects.TryGetValue(0x03, out var vendorUrl))
            device.SetFinding("Modbus TCP", "VendorUrl (0x03)", vendorUrl);

        if (objects.TryGetValue(0x04, out var productName))
        {
            device.SetFinding("Modbus TCP", "ProductName (0x04)", productName);
            if (string.IsNullOrWhiteSpace(device.ModelOrOrderCode))
                device.ModelOrOrderCode = productName;
        }

        if (objects.TryGetValue(0x05, out var modelName))
        {
            device.SetFinding("Modbus TCP", "ModelName (0x05)", modelName);
            device.ModelOrOrderCode = modelName;
        }

        if (objects.TryGetValue(0x06, out var appName))
            device.SetFinding("Modbus TCP", "UserApplicationName (0x06)", appName);
    }

    private static async Task<bool> ReadExactAsync(NetworkStream stream, byte[] buffer, CancellationToken ct)
    {
        int readTotal = 0;
        while (readTotal < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(readTotal, buffer.Length - readTotal), ct);
            if (n <= 0)
                return false;
            readTotal += n;
        }
        return true;
    }

    private sealed record MeiQueryResult(Dictionary<byte, string> Objects, byte? ModbusExceptionCode);
}
