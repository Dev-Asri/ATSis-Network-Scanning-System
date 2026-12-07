using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Core.Interfaces;

/// <summary>
/// Ham Ethernet çerçevesi (Layer 2) veya yerel ARP ile pasif/aktif keşif yapan modüller için arayüz.
/// </summary>
public interface ILayer2DiscoveryProvider
{
    string ProtocolName { get; }
    bool RequiresNpcap { get; }
    bool IsEnabled(ScanConfig config);

    Task DiscoverAsync(
        ScanConfig config,
        bool isNpcapAvailable,
        Action<DiscoveredDevice> onDeviceDiscovered,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken);
}
