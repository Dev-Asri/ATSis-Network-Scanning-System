using System.Net.NetworkInformation;
using System.Net.Sockets;
using ATSisNetworkScanningSystem.Core.Models;
using SharpPcap;

namespace ATSisNetworkScanningSystem.Core.Services;

public sealed class NetworkInterfaceService
{
    public IReadOnlyList<NetworkAdapterInfo> GetActiveAdapters(bool npcapAvailable)
    {
        var result = new List<NetworkAdapterInfo>();
        IReadOnlyList<ILiveDevice>? pcapDevices = null;

        if (npcapAvailable)
        {
            try
            {
                CaptureDeviceList.Instance.Refresh();
                pcapDevices = CaptureDeviceList.Instance.ToList();
            }
            catch
            {
                pcapDevices = null;
            }
        }

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
                continue;

            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                continue;

            var ipProps = nic.GetIPProperties();
            var ipv4 = ipProps.UnicastAddresses
                .FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork && u.IPv4Mask is not null);

            if (ipv4?.IPv4Mask is null)
                continue;

            var macBytes = nic.GetPhysicalAddress().GetAddressBytes();
            if (macBytes.Length < 6)
                continue;

            var macFormatted = string.Join(":", macBytes.Take(6).Select(b => b.ToString("X2")));
            var cidr = CidrHelper.CalculateCidr(ipv4.Address, ipv4.IPv4Mask);

            string? matchedPcapName = null;
            if (pcapDevices is not null)
            {
                var matched = pcapDevices.FirstOrDefault(d =>
                    (!string.IsNullOrEmpty(nic.Id) && d.Name.Contains(nic.Id, StringComparison.OrdinalIgnoreCase)) ||
                    (d.MacAddress is not null &&
                     DiscoveredDevice.NormalizeMac(d.MacAddress.ToString()) == macFormatted));

                matchedPcapName = matched?.Name;
            }

            var gateways = ipProps.GatewayAddresses
                .Where(g => g.Address.AddressFamily == AddressFamily.InterNetwork && g.Address.ToString() != "0.0.0.0")
                .Select(g => g.Address.ToString())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var dnsServers = ipProps.DnsAddresses
                .Where(d => d.AddressFamily == AddressFamily.InterNetwork && d.ToString() != "0.0.0.0")
                .Select(d => d.ToString())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            result.Add(new NetworkAdapterInfo
            {
                Id = nic.Id,
                Name = nic.Name,
                Description = nic.Description,
                IpAddress = ipv4.Address.ToString(),
                SubnetMask = ipv4.IPv4Mask.ToString(),
                DefaultCidr = cidr,
                MacAddress = macFormatted,
                PcapDeviceName = matchedPcapName,
                InterfaceType = nic.NetworkInterfaceType,
                GatewayIpAddresses = gateways,
                DnsServerAddresses = dnsServers,
                DnsSuffix = ipProps.DnsSuffix ?? string.Empty
            });
        }

        return result;
    }
}
