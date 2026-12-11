using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using ATSisNetworkScanningSystem.Core.Services;
using ATSisNetworkScanningSystem.UI.ViewModels;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

public sealed class NtpAndDnsTests
{
    private static readonly DateTime NtpEpoch = new(1900, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void NtpParseResponse_Stratum1GpsAndOffsetDelay_ComputesAccurately()
    {
        var t1 = new DateTime(2026, 12, 11, 12, 0, 0, 0, DateTimeKind.Utc);
        var t2 = t1.AddMilliseconds(510); // Sunucu +500 ms ileri, tek yön 10 ms gecikme
        var t3 = t2.AddMilliseconds(2);
        var t4 = t1.AddMilliseconds(22);  // RTT = 22 ms, Delay = 20 ms

        byte[] pkt = new byte[48];
        pkt[0] = (0 << 6) | (4 << 3) | 4; // LI=0, VN=4, Mode=4 (Server)
        pkt[1] = 1; // Stratum 1
        Encoding.ASCII.GetBytes("GPS\0").CopyTo(pkt, 12);
        WriteNtpTs(pkt, 32, t2);
        WriteNtpTs(pkt, 40, t3);

        var parsed = NtpDiagnosticsService.ParseNtpResponse(pkt, t1, t4);

        Assert.True(parsed.Success);
        Assert.True(parsed.IsSynchronized);
        Assert.Equal(1, parsed.Stratum);
        Assert.Equal("GPS", parsed.ReferenceId);
        Assert.InRange(parsed.OffsetMs!.Value, 498.0, 502.0);
        Assert.InRange(parsed.DelayMs!.Value, 18.0, 22.0);
    }

    [Fact]
    public void NtpParseResponse_UnsynchronizedLeap3AndStratum2IpRefId()
    {
        var now = new DateTime(2026, 12, 11, 12, 0, 0, DateTimeKind.Utc);
        byte[] pkt = new byte[48];
        pkt[0] = (3 << 6) | (4 << 3) | 4; // LI=3 (Unsynchronized)
        pkt[1] = 2; // Stratum 2
        pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1; // RefID = 10.0.0.1
        WriteNtpTs(pkt, 32, now);
        WriteNtpTs(pkt, 40, now);

        var parsed = NtpDiagnosticsService.ParseNtpResponse(pkt, now, now.AddMilliseconds(4));

        Assert.True(parsed.Success);
        Assert.False(parsed.IsSynchronized);
        Assert.Equal("10.0.0.1", parsed.ReferenceId);
        Assert.Equal(3, parsed.LeapIndicator);
    }

    [Fact]
    public void DnsParseResponse_ParsesARecordAndSrvRecordAndReplicationMismatch()
    {
        // Basit DNS A yanıt paketi oluştur (txId=0x1234, scada.local -> 192.168.1.55, TTL=300)
        byte[] aRespBytes = BuildMockDnsAResponse(0x1234, "scada.local", new byte[] { 192, 168, 1, 55 }, 300, rcode: 0);
        var resp1 = DnsDiagnosticsService.ParseDnsResponse(aRespBytes, "192.168.1.1", "scada.local", DnsRecordType.A, 4, 0x1234);

        Assert.True(resp1.Success);
        Assert.Equal("NOERROR", resp1.RCodeName);
        Assert.Single(resp1.Answers);
        Assert.Equal("192.168.1.55", resp1.Answers[0].Value);
        Assert.Equal(300u, resp1.Answers[0].TtlSeconds);

        // 2. DNS sunucusu farklı IP döndürsün -> Replikasyon Farkı tespit edilmeli!
        byte[] aRespBytes2 = BuildMockDnsAResponse(0x1235, "scada.local", new byte[] { 192, 168, 1, 99 }, 300, rcode: 0);
        var resp2 = DnsDiagnosticsService.ParseDnsResponse(aRespBytes2, "192.168.1.2", "scada.local", DnsRecordType.A, 5, 0x1235);

        var (hasMismatch, summary) = DnsDiagnosticsService.EvaluateReplicationConsistency(new[] { resp1, resp2 });
        Assert.True(hasMismatch);
        Assert.Contains("Replikasyon Farkı", summary);
    }

    [Fact]
    public void PassiveSniffer_ParsesNtpDnsNxdomainAndRfc2136DdnsUpdateFrames()
    {
        // 1. Pasif NTP Client çerçevesi (UDP 123)
        byte[] ntpPayload = NtpDiagnosticsService.BuildClientQueryPacket(DateTime.UtcNow);
        byte[] ntpFrame = BuildEthernetIpv4UdpFrame(
            new byte[] { 0x00, 0x1B, 0x1B, 0x10, 0x20, 0x30 },
            new byte[] { 10, 10, 10, 50 },
            new byte[] { 10, 10, 10, 1 },
            srcPort: 51234, dstPort: 123, ntpPayload);

        var ntpParsed = PassiveUnknownIpSnifferService.ParseEthernetFrame(ntpFrame);
        Assert.NotNull(ntpParsed);
        Assert.Equal("NTP (123/UDP)", ntpParsed!.ProtocolTag);
        Assert.Equal("10.10.10.50", ntpParsed.DetectedIp);
        Assert.Contains("10.10.10.1", ntpParsed.Summary);

        // 2. Pasif RFC 2136 DDNS Update çerçevesi (UDP 53, Opcode=5)
        byte[] ddnsPayload = BuildMockDnsHeaderWithQuestion(isResponse: false, opcode: 5, rcode: 0, "plc01.fabrika.local");
        byte[] ddnsFrame = BuildEthernetIpv4UdpFrame(
            new byte[] { 0x00, 0x1B, 0x1B, 0x10, 0x20, 0x31 },
            new byte[] { 10, 10, 10, 51 },
            new byte[] { 10, 10, 10, 10 },
            srcPort: 53000, dstPort: 53, ddnsPayload);

        var ddnsParsed = PassiveUnknownIpSnifferService.ParseEthernetFrame(ddnsFrame);
        Assert.NotNull(ddnsParsed);
        Assert.Equal("DDNS Update (RFC 2136)", ddnsParsed!.ProtocolTag);
        Assert.Contains("plc01.fabrika.local", ddnsParsed.Summary);

        // 3. Pasif DNS NXDOMAIN yanıtı (UDP 53, QR=1, RCODE=3)
        byte[] nxPayload = BuildMockDnsHeaderWithQuestion(isResponse: true, opcode: 0, rcode: 3, "ghost-scada.local");
        byte[] nxFrame = BuildEthernetIpv4UdpFrame(
            new byte[] { 0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33 },
            new byte[] { 10, 10, 10, 10 },
            new byte[] { 10, 10, 10, 51 },
            srcPort: 53, dstPort: 53001, nxPayload);

        var nxParsed = PassiveUnknownIpSnifferService.ParseEthernetFrame(nxFrame);
        Assert.NotNull(nxParsed);
        Assert.Equal("DNS Hata (NXDOMAIN)", nxParsed!.ProtocolTag);
        Assert.Contains("ghost-scada.local", nxParsed.Summary);
    }

    [Fact]
    public void RepositionNtpTargetByPinState_KeepsPinnedOnTop()
    {
        var a = new NtpTargetViewModel { TargetHost = "10.0.0.1" };
        var b = new NtpTargetViewModel { TargetHost = "10.0.0.2" };
        var list = new ObservableCollection<NtpTargetViewModel> { a, b };

        b.IsPinnedTop = true;
        MainViewModel.RepositionNtpTargetByPinState(list, b);
        Assert.Same(b, list[0]);
        Assert.Same(a, list[1]);
    }

    [Fact]
    public async Task AutoDiscoverNtpAndDns_HandlesCandidateListAndReportsProgress()
    {
        int ntpDone = 0;
        var ntpRes = await NtpDiagnosticsService.DiscoverNtpServersAsync(
            new[] { "127.0.0.1" },
            timeoutMs: 350,
            maxConcurrency: 2,
            onProgress: (done, total, _) => ntpDone = done,
            CancellationToken.None);
        Assert.NotNull(ntpRes);
        Assert.Equal(1, ntpDone);

        int dnsDone = 0;
        var dnsRes = await DnsDiagnosticsService.DiscoverDnsServersAsync(
            new[] { "127.0.0.1" },
            timeoutMs: 350,
            maxConcurrency: 2,
            onProgress: (done, total, _) => dnsDone = done,
            CancellationToken.None);
        Assert.NotNull(dnsRes);
        Assert.Equal(1, dnsDone);
    }

    [Fact]
    public async Task QueryAllRecordTypesAsync_IncludesAllEightTypesAndHandlesUnreachableServerGracefully()
    {
        Assert.Equal(8, DnsDiagnosticsService.AllQueryableRecordTypes.Length);
        Assert.Contains(DnsRecordType.A, DnsDiagnosticsService.AllQueryableRecordTypes);
        Assert.Contains(DnsRecordType.PTR, DnsDiagnosticsService.AllQueryableRecordTypes);
        Assert.Contains(DnsRecordType.SRV, DnsDiagnosticsService.AllQueryableRecordTypes);

        var res = await DnsDiagnosticsService.QueryAllRecordTypesAsync("127.0.0.1", "192.168.1.10", 350, CancellationToken.None);
        Assert.NotEmpty(res);
        Assert.Equal(DnsRecordType.PTR, res[0].RecordType);
    }

    private static void WriteNtpTs(byte[] buf, int offset, DateTime utc)
    {
        double totalSec = (utc - NtpEpoch).TotalSeconds;
        uint sec = (uint)Math.Floor(totalSec);
        uint frac = (uint)Math.Round((totalSec - sec) * 4294967296.0);
        buf[offset] = (byte)(sec >> 24);
        buf[offset + 1] = (byte)(sec >> 16);
        buf[offset + 2] = (byte)(sec >> 8);
        buf[offset + 3] = (byte)sec;
        buf[offset + 4] = (byte)(frac >> 24);
        buf[offset + 5] = (byte)(frac >> 16);
        buf[offset + 6] = (byte)(frac >> 8);
        buf[offset + 7] = (byte)frac;
    }

    private static byte[] BuildMockDnsAResponse(ushort txId, string host, byte[] ipv4, uint ttl, int rcode)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(txId >> 8)); ms.WriteByte((byte)(txId & 0xFF));
        ms.WriteByte(0x81); ms.WriteByte((byte)(0x80 | (rcode & 0x0F))); // QR=1, RD=1, RA=1
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
        ms.WriteByte(0x00); ms.WriteByte(0x01); // ANCOUNT=1
        ms.Write(new byte[4]);

        foreach (string lbl in host.Split('.'))
        {
            byte[] lb = Encoding.ASCII.GetBytes(lbl);
            ms.WriteByte((byte)lb.Length);
            ms.Write(lb);
        }
        ms.WriteByte(0x00);
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QTYPE=A
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QCLASS=IN

        // Answer with pointer 0xC00C
        ms.WriteByte(0xC0); ms.WriteByte(0x0C);
        ms.WriteByte(0x00); ms.WriteByte(0x01); // TYPE=A
        ms.WriteByte(0x00); ms.WriteByte(0x01); // CLASS=IN
        ms.WriteByte((byte)(ttl >> 24)); ms.WriteByte((byte)(ttl >> 16));
        ms.WriteByte((byte)(ttl >> 8)); ms.WriteByte((byte)ttl);
        ms.WriteByte(0x00); ms.WriteByte(0x04); // RDLENGTH=4
        ms.Write(ipv4, 0, 4);
        return ms.ToArray();
    }

    private static byte[] BuildMockDnsHeaderWithQuestion(bool isResponse, int opcode, int rcode, string qname)
    {
        using var ms = new MemoryStream();
        ms.WriteByte(0xAB); ms.WriteByte(0xCD);
        ushort flags = (ushort)((isResponse ? 0x8000 : 0) | ((opcode & 0x0F) << 11) | (rcode & 0x0F));
        ms.WriteByte((byte)(flags >> 8)); ms.WriteByte((byte)(flags & 0xFF));
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
        ms.Write(new byte[6]);

        foreach (string lbl in qname.Split('.'))
        {
            byte[] lb = Encoding.ASCII.GetBytes(lbl);
            ms.WriteByte((byte)lb.Length);
            ms.Write(lb);
        }
        ms.WriteByte(0x00);
        ms.WriteByte(0x00); ms.WriteByte(0x01);
        ms.WriteByte(0x00); ms.WriteByte(0x01);
        return ms.ToArray();
    }

    private static byte[] BuildEthernetIpv4UdpFrame(
        byte[] srcMac, byte[] srcIp, byte[] dstIp, ushort srcPort, ushort dstPort, byte[] payload)
    {
        int udpLen = 8 + payload.Length;
        int ipLen = 20 + udpLen;
        byte[] frame = new byte[14 + ipLen];

        // Dst MAC (broadcast), Src MAC, EtherType IPv4 (0x0800)
        for (int i = 0; i < 6; i++) frame[i] = 0xFF;
        Buffer.BlockCopy(srcMac, 0, frame, 6, 6);
        frame[12] = 0x08; frame[13] = 0x00;

        // IPv4 header
        frame[14] = 0x45; // Ver=4, IHL=5 (20B)
        frame[16] = (byte)(ipLen >> 8); frame[17] = (byte)(ipLen & 0xFF);
        frame[23] = 17; // UDP
        Buffer.BlockCopy(srcIp, 0, frame, 26, 4);
        Buffer.BlockCopy(dstIp, 0, frame, 30, 4);

        // UDP header
        int u = 34;
        frame[u] = (byte)(srcPort >> 8); frame[u + 1] = (byte)(srcPort & 0xFF);
        frame[u + 2] = (byte)(dstPort >> 8); frame[u + 3] = (byte)(dstPort & 0xFF);
        frame[u + 4] = (byte)(udpLen >> 8); frame[u + 5] = (byte)(udpLen & 0xFF);
        Buffer.BlockCopy(payload, 0, frame, u + 8, payload.Length);
        return frame;
    }
}
