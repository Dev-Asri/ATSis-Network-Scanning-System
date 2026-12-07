using System.Buffers.Binary;
using System.Net;
using ATSisNetworkScanningSystem.Core.Services;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

public sealed class PassiveSnifferTests
{
    private static readonly byte[] TestDeviceMac = { 0x00, 0x1B, 0x1B, 0xAA, 0xBB, 0xCC }; // Siemens OUI
    private static readonly byte[] BroadcastMac = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

    [Fact]
    public void ParseEthernetFrame_Rfc5227ArpProbe_DetectsTargetIpAsLinkUpTrigger()
    {
        // PC = 100.100.100.99, Device = 10.10.10.66 -> Cable plug-in sends ARP Probe (SPA=0.0.0.0, TPA=10.10.10.66)
        byte[] frame = BuildArpFrame(
            srcMac: TestDeviceMac,
            opcode: 1,
            senderIp: "0.0.0.0",
            targetIp: "10.10.10.66");

        var parsed = PassiveUnknownIpSnifferService.ParseEthernetFrame(frame);

        Assert.NotNull(parsed);
        Assert.Equal("00:1B:1B:AA:BB:CC", parsed.SourceMac);
        Assert.Equal("10.10.10.66", parsed.DetectedIp);
        Assert.True(parsed.IsLinkUpTrigger);
        Assert.Contains("ARP Probe", parsed.ProtocolTag, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ParseEthernetFrame_GratuitousArp_DetectsIpAsLinkUpTrigger()
    {
        byte[] frame = BuildArpFrame(
            srcMac: TestDeviceMac,
            opcode: 1,
            senderIp: "10.10.10.66",
            targetIp: "10.10.10.66");

        var parsed = PassiveUnknownIpSnifferService.ParseEthernetFrame(frame);

        Assert.NotNull(parsed);
        Assert.Equal("10.10.10.66", parsed.DetectedIp);
        Assert.True(parsed.IsLinkUpTrigger);
        Assert.Contains("Gratuitous ARP", parsed.ProtocolTag, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ParseEthernetFrame_VlanTaggedArp_ExtractsVlanIdAndIp()
    {
        byte[] frame = BuildArpFrame(
            srcMac: TestDeviceMac,
            opcode: 1,
            senderIp: "10.10.10.66",
            targetIp: "10.10.10.1",
            vlanId: 10);

        var parsed = PassiveUnknownIpSnifferService.ParseEthernetFrame(frame);

        Assert.NotNull(parsed);
        Assert.Equal((ushort)10, parsed.VlanId);
        Assert.Equal("10.10.10.66", parsed.DetectedIp);
        Assert.Equal("ARP Request", parsed.ProtocolTag);
    }

    [Fact]
    public void ParseEthernetFrame_ProfinetDcpHello_FlagsLinkUpTrigger()
    {
        byte[] frame = new byte[14 + 12];
        // PROFINET DCP Hello multicast 01:0E:CF:00:00:01
        frame[0] = 0x01; frame[1] = 0x0E; frame[2] = 0xCF; frame[3] = 0x00; frame[4] = 0x00; frame[5] = 0x01;
        TestDeviceMac.CopyTo(frame, 6);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12, 2), 0x8892); // PROFINET
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(14, 2), 0xFEFC); // DCP Hello FrameID

        var parsed = PassiveUnknownIpSnifferService.ParseEthernetFrame(frame);

        Assert.NotNull(parsed);
        Assert.Equal("00:1B:1B:AA:BB:CC", parsed.SourceMac);
        Assert.True(parsed.IsLinkUpTrigger);
        Assert.Contains("PROFINET DCP Hello", parsed.ProtocolTag, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ParseEthernetFrame_DhcpDiscoverWithOption50_ExtractsRequestedIp()
    {
        // Ethernet (14) + IPv4 (20) + UDP (8) + BOOTP/DHCP (248)
        int dhcpLen = 248;
        int udpLen = 8 + dhcpLen;
        int ipLen = 20 + udpLen;
        byte[] frame = new byte[14 + ipLen];

        BroadcastMac.CopyTo(frame, 0);
        TestDeviceMac.CopyTo(frame, 6);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12, 2), 0x0800); // IPv4

        int ipOff = 14;
        frame[ipOff] = 0x45; // IPv4, IHL=20
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(ipOff + 2, 2), (ushort)ipLen);
        frame[ipOff + 9] = 17; // UDP
        // Src IP 0.0.0.0, Dst IP 255.255.255.255
        frame[ipOff + 16] = 255; frame[ipOff + 17] = 255; frame[ipOff + 18] = 255; frame[ipOff + 19] = 255;

        int udpOff = ipOff + 20;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(udpOff, 2), 68); // Src Port 68
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(udpOff + 2, 2), 67); // Dst Port 67
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(udpOff + 4, 2), (ushort)udpLen);

        int dhcpOff = udpOff + 8;
        frame[dhcpOff] = 1; // BOOTREQUEST
        // Magic Cookie 63 82 53 63 at offset 236
        frame[dhcpOff + 236] = 0x63;
        frame[dhcpOff + 237] = 0x82;
        frame[dhcpOff + 238] = 0x53;
        frame[dhcpOff + 239] = 0x63;
        // Option 50 (Requested IP Address = 10.10.10.66)
        frame[dhcpOff + 240] = 50;
        frame[dhcpOff + 241] = 4;
        IPAddress.Parse("10.10.10.66").GetAddressBytes().CopyTo(frame, dhcpOff + 242);
        frame[dhcpOff + 246] = 0xFF; // End

        var parsed = PassiveUnknownIpSnifferService.ParseEthernetFrame(frame);

        Assert.NotNull(parsed);
        Assert.Equal("10.10.10.66", parsed.DetectedIp);
        Assert.True(parsed.IsLinkUpTrigger);
        Assert.Contains("DHCP", parsed.ProtocolTag, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void EvaluateSubnetRelation_DifferentSubnet_ReturnsTrueAndSuggestedPcSubnet()
    {
        var (isDiff, label) = PassiveUnknownIpSnifferService.EvaluateSubnetRelation(
            detectedIp: "10.10.10.66",
            adapterIp: "100.100.100.99",
            adapterMask: "255.255.255.0");

        Assert.True(isDiff);
        Assert.Contains("Farklı Alt Ağ", label, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("10.10.10.x", label, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void EvaluateSubnetRelation_SameSubnet_ReturnsFalse()
    {
        var (isDiff, label) = PassiveUnknownIpSnifferService.EvaluateSubnetRelation(
            detectedIp: "100.100.100.10",
            adapterIp: "100.100.100.99",
            adapterMask: "255.255.255.0");

        Assert.False(isDiff);
        Assert.Equal("Aynı Alt Ağ", label);
    }

    private static byte[] BuildArpFrame(
        byte[] srcMac,
        ushort opcode,
        string senderIp,
        string targetIp,
        ushort? vlanId = null)
    {
        int headerLen = vlanId.HasValue ? 18 : 14;
        byte[] frame = new byte[headerLen + 28];

        BroadcastMac.CopyTo(frame, 0);
        srcMac.CopyTo(frame, 6);

        if (vlanId.HasValue)
        {
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12, 2), 0x8100);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(14, 2), vlanId.Value);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(16, 2), 0x0806);
        }
        else
        {
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12, 2), 0x0806);
        }

        int off = headerLen;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(off, 2), 1); // Ethernet
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(off + 2, 2), 0x0800); // IPv4
        frame[off + 4] = 6; // HLEN
        frame[off + 5] = 4; // PLEN
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(off + 6, 2), opcode);
        srcMac.CopyTo(frame, off + 8);
        IPAddress.Parse(senderIp).GetAddressBytes().CopyTo(frame, off + 14);
        IPAddress.Parse(targetIp).GetAddressBytes().CopyTo(frame, off + 24);

        return frame;
    }
}
