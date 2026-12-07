using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Core.Interfaces;

/// <summary>
/// Bulunan bir IP adresini ilgili tanımlı port/protokol üzerinden salt-okunur zenginleştiren modüller için arayüz.
/// </summary>
public interface IProtocolProbe
{
    string ProtocolName { get; }
    IReadOnlyList<int> DefinedPorts { get; }

    bool CanProbe(DiscoveredDevice device, ScanConfig config);

    Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken);
}
