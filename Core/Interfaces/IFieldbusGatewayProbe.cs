using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Core.Interfaces;

public sealed class ProfibusStationInfo
{
    public int StationAddress { get; init; }
    public int MasterSystemId { get; init; }
    public ushort IdentNumber { get; init; }
    public string VendorName { get; init; } = string.Empty;
    public string ModelName { get; init; } = string.Empty;
    public bool IsConfigured { get; init; }
    public bool IsActive { get; init; }
    public bool HasFault { get; init; }
    public string StatusSummary { get; init; } = string.Empty;
}

/// <summary>
/// IP dışı seri saha ağları (PROFIBUS DP/PA) için S7 SZL köprüsü veya donanım adaptörü (CP5711 vb.) arayüzü.
/// </summary>
public interface IFieldbusGatewayProbe
{
    string ProbeName { get; }
    bool RequiresHardwareAdapter { get; }

    bool CanInspect(DiscoveredDevice gatewayDevice, ScanConfig config);

    Task<IReadOnlyList<ProfibusStationInfo>> ProbeFieldbusAsync(
        DiscoveredDevice gatewayDevice,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken);
}
