using System.Buffers.Binary;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using Sharp7;

namespace ATSisNetworkScanningSystem.Probes.Fieldbus;

/// <summary>
/// Ethernet üzerinden erişilen bir Siemens S7 PLC'nin (S7-300/400/1200/1500) SZL diagnostik bloklarını
/// salt-okunur sorgulayarak bağlı PROFIBUS DP alt ağ istasyonlarını (0..126), hata durumlarını ve
/// EN 50170 standart slave diagnostiğinden GSD Ident_Number kimliğini okuyan köprü modülü.
/// </summary>
public sealed class S7ProfibusSzlGatewayProbe : IFieldbusGatewayProbe
{
    private static readonly (int Rack, int Slot)[] CandidateRackSlots =
    {
        (0, 2), // S7-300/400 (PROFIBUS DP Master sahada en yaygın)
        (0, 1), // S7-1200/1500 CM 1243-5 / CM 1542-5
        (0, 3)
    };

    private readonly OfflineLookupService _lookupService;

    public S7ProfibusSzlGatewayProbe(OfflineLookupService lookupService)
    {
        _lookupService = lookupService;
    }

    public string ProbeName => "Siemens S7 SZL PROFIBUS DP Köprüsü";
    public bool RequiresHardwareAdapter => false;

    public bool CanInspect(DiscoveredDevice gatewayDevice, ScanConfig config)
    {
        if (!config.EnableProfibusSzl)
            return false;

        if (string.IsNullOrWhiteSpace(gatewayDevice.IpAddress) || gatewayDevice.IpAddress == "0.0.0.0")
            return false;

        return gatewayDevice.SnapshotOpenPorts().Contains(102) ||
               gatewayDevice.SnapshotProtocols().Any(p => p.StartsWith("S7comm", StringComparison.OrdinalIgnoreCase));
    }

    public async Task<IReadOnlyList<ProfibusStationInfo>> ProbeFieldbusAsync(
        DiscoveredDevice gatewayDevice,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        return await Task.Run(() => ReadProfibusViaSzl(gatewayDevice, config, onLog, cancellationToken), cancellationToken);
    }

    private IReadOnlyList<ProfibusStationInfo> ReadProfibusViaSzl(
        DiscoveredDevice gatewayDevice,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        var stations = new List<ProfibusStationInfo>();
        var client = new S7Client
        {
            ConnTimeout = config.SocketTimeoutMs,
            RecvTimeout = config.SocketTimeoutMs,
            SendTimeout = config.SocketTimeoutMs
        };

        try
        {
            client.SetConnectionType(S7Client.CONNTYPE_OP);

            bool connected = false;
            foreach (var (rack, slot) in CandidateRackSlots)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (client.ConnectTo(gatewayDevice.IpAddress, rack, slot) == 0 && client.Connected)
                {
                    connected = true;
                    break;
                }
            }

            if (!connected)
                return stations;

            // DP Master System ID 1..4 için SZL 0x0094 (S7-300/400/1500 Subnetwork Beklenen İstasyonlar)
            // ve SZL 0x0294 (Arızalı / Erişilemeyen İstasyonlar) bit maskelerini oku
            for (int masterSysId = 1; masterSysId <= 4; masterSysId++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var configuredAddresses = ReadStationBitmask(client, szlId: 0x0094, index: masterSysId);
                if (configuredAddresses.Count == 0 && masterSysId == 1)
                {
                    // Eski S7-300 CPU'lar için SZL 0x0092 yedeği
                    configuredAddresses = ReadStationBitmask(client, szlId: 0x0092, index: 0);
                }

                if (configuredAddresses.Count == 0)
                    continue;

                var faultyAddresses = ReadStationBitmask(client, szlId: 0x0294, index: masterSysId);
                if (faultyAddresses.Count == 0 && masterSysId == 1)
                {
                    faultyAddresses = ReadStationBitmask(client, szlId: 0x0292, index: 0);
                }

                foreach (int stationAddr in configuredAddresses.Where(a => a is >= 1 and <= 126).OrderBy(a => a))
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    bool hasFault = faultyAddresses.Contains(stationAddr);
                    ushort identNo = TryReadSlaveIdentNumber(client, stationAddr);
                    var (gsdVendor, gsdModel, _) = _lookupService.LookupProfibusGsd(identNo);

                    string statusText = hasFault ? "Arızalı / Yanıt Yok (BF)" : "Aktif (Data Exchange)";
                    var info = new ProfibusStationInfo
                    {
                        StationAddress = stationAddr,
                        MasterSystemId = masterSysId,
                        IdentNumber = identNo,
                        VendorName = gsdVendor,
                        ModelName = gsdModel,
                        IsConfigured = true,
                        IsActive = !hasFault,
                        HasFault = hasFault,
                        StatusSummary = statusText
                    };

                    stations.Add(info);

                    string identLabel = identNo > 0 ? $"0x{identNo:X4}" : "N/A";
                    gatewayDevice.SetFinding(
                        "PROFIBUS DP (S7 SZL)",
                        $"DP#{masterSysId} İstasyon {stationAddr}",
                        $"{gsdModel} [{gsdVendor}] | Ident={identLabel} | {statusText}");
                }
            }

            if (stations.Count > 0)
            {
                gatewayDevice.SetProfibusStations(stations);
                gatewayDevice.AddProtocol($"PROFIBUS-DP ({stations.Count} Slave)");
                onLog(new LogEntry
                {
                    Severity = LogSeverity.Success,
                    Module = "PROFIBUS SZL",
                    Message = $"{gatewayDevice.IpAddress} PLC üzerinde {stations.Count} adet PROFIBUS DP alt ağ istasyonu tespit edildi."
                });
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            onLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "PROFIBUS SZL",
                Message = $"{gatewayDevice.IpAddress} SZL diagnostik okuma uyarısı: {ex.Message}"
            });
        }
        finally
        {
            try { client.Disconnect(); } catch { }
        }

        return stations;
    }

    private static HashSet<int> ReadStationBitmask(S7Client client, int szlId, int index)
    {
        var result = new HashSet<int>();
        var szl = new S7Client.S7SZL
        {
            Data = new byte[4096]
        };
        int size = szl.Data.Length;

        int rc = client.ReadSZL(szlId, index, ref szl, ref size);
        if (rc != 0 || szl.Header.LENTHDR < 16 || size < 16)
            return result;

        // SZL 0x0094/0x0294 kaydı: İlk 2 veya 4 bayt alt ağ bilgisi, devamındaki 16 bayt (128 bit) istasyon 0..127 bit maskesi
        int bitmaskOffset = szl.Header.LENTHDR >= 20 ? 4 : (szl.Header.LENTHDR >= 18 ? 2 : 0);
        if (bitmaskOffset + 16 > szl.Data.Length)
            return result;

        for (int byteIdx = 0; byteIdx < 16; byteIdx++)
        {
            byte b = szl.Data[bitmaskOffset + byteIdx];
            if (b == 0)
                continue;

            for (int bit = 0; bit < 8; bit++)
            {
                if ((b & (1 << bit)) != 0)
                {
                    int addr = byteIdx * 8 + bit;
                    if (addr <= 126)
                        result.Add(addr);
                }
            }
        }

        return result;
    }

    /// <summary>
    /// SZL 0x00B4 (Standart EN 50170 DP Slave Diagnostik Verisi) içindeki 4..5. baytlardan
    /// slave cihazın 16-bit PROFIBUS GSD Ident_Number kodunu okur.
    /// </summary>
    private static ushort TryReadSlaveIdentNumber(S7Client client, int stationAddress)
    {
        var szl = new S7Client.S7SZL
        {
            Data = new byte[512]
        };
        int size = szl.Data.Length;

        int rc = client.ReadSZL(0x00B4, stationAddress, ref szl, ref size);
        if (rc == 0 && size >= 6)
        {
            return BinaryPrimitives.ReadUInt16BigEndian(szl.Data.AsSpan(4, 2));
        }

        return 0;
    }
}
