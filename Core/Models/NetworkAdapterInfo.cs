using System.Net.NetworkInformation;

namespace ATSisNetworkScanningSystem.Core.Models;

public sealed class NetworkAdapterInfo
{
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string IpAddress { get; init; } = string.Empty;
    public string SubnetMask { get; init; } = string.Empty;
    public string DefaultCidr { get; init; } = string.Empty;
    public string MacAddress { get; init; } = string.Empty;
    public string? PcapDeviceName { get; set; }
    public NetworkInterfaceType InterfaceType { get; init; } = NetworkInterfaceType.Unknown;
    public IReadOnlyList<string> GatewayIpAddresses { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> DnsServerAddresses { get; init; } = Array.Empty<string>();
    public string DnsSuffix { get; init; } = string.Empty;

    public bool IsWireless =>
        InterfaceType == NetworkInterfaceType.Wireless80211 ||
        Name.Contains("Wi-Fi", StringComparison.OrdinalIgnoreCase) ||
        Description.Contains("Wireless", StringComparison.OrdinalIgnoreCase) ||
        Description.Contains("Wi-Fi", StringComparison.OrdinalIgnoreCase);

    public string InterfaceTypeLabel => IsWireless ? "Wi-Fi" : "Ethernet";

    public string DisplayName => $"{Name} ({IpAddress} — {Description})";

    public override string ToString() => DisplayName;
}
