using System.Net;
using ATSisNetworkScanningSystem.Core.Services;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

public sealed class LocalAdapterIpServiceTests
{
    [Theory]
    [InlineData("10.10.10.99", "255.255.255.0", "", true)]
    [InlineData("192.168.1.250", "255.255.255.0", "192.168.1.1", true)]
    [InlineData("100.100.100.99", "255.255.0.0", null, true)]
    [InlineData("127.0.0.1", "255.255.255.0", "", false)]
    [InlineData("0.0.0.0", "255.255.255.0", "", false)]
    [InlineData("224.0.0.1", "255.255.255.0", "", false)]
    [InlineData("10.10.10.99", "255.0.255.0", "", false)]
    [InlineData("10.10.10.99", "255.255.255.255", "", false)]
    [InlineData("10.10.10.99", "255.255.255.0", "not-an-ip", false)]
    public void ValidateStaticIpConfig_ValidatesIpMaskAndGateway(
        string ip,
        string mask,
        string? gw,
        bool expectedValid)
    {
        bool ok = LocalAdapterIpService.ValidateStaticIpConfig(ip, mask, gw, out string err);
        Assert.Equal(expectedValid, ok);
        if (!expectedValid)
            Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Fact]
    public void BuildNetshArguments_FormatsStaticAndDhcpCleanly()
    {
        string noGw = LocalAdapterIpService.BuildNetshStaticArguments("Ethernet 2", "10.10.10.99", "255.255.255.0", "");
        Assert.Equal("interface ipv4 set address name=\"Ethernet 2\" source=static address=10.10.10.99 mask=255.255.255.0 gateway=none", noGw);

        string withGw = LocalAdapterIpService.BuildNetshStaticArguments("Ethernet 2", "10.10.10.99", "255.255.255.0", "10.10.10.1");
        Assert.Equal("interface ipv4 set address name=\"Ethernet 2\" source=static address=10.10.10.99 mask=255.255.255.0 gateway=10.10.10.1 gwmetric=1", withGw);

        string dhcp = LocalAdapterIpService.BuildNetshDhcpArguments("Ethernet 2");
        Assert.Equal("interface ipv4 set address name=\"Ethernet 2\" source=dhcp", dhcp);
    }

    [Fact]
    public void IsValidContiguousSubnetMask_AcceptsStandardMasksAndRejectsNonContiguous()
    {
        Assert.True(LocalAdapterIpService.IsValidContiguousSubnetMask(IPAddress.Parse("255.255.255.0")));
        Assert.True(LocalAdapterIpService.IsValidContiguousSubnetMask(IPAddress.Parse("255.255.252.0")));
        Assert.True(LocalAdapterIpService.IsValidContiguousSubnetMask(IPAddress.Parse("255.0.0.0")));
        Assert.False(LocalAdapterIpService.IsValidContiguousSubnetMask(IPAddress.Parse("255.0.255.0")));
        Assert.False(LocalAdapterIpService.IsValidContiguousSubnetMask(IPAddress.Parse("0.0.0.0")));
    }
}
