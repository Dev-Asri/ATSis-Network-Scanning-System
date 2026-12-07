using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// Çoklu (5 örnekli) medyan ICMP Echo (RTT + paket kaybı + TTL -&gt; OS tahmini) (G10)
/// ve Ters DNS (PTR + Unicast mDNS 5353 + LLMNR 5355) modülü (G11).
/// .local mDNS adları DNS PTR sütununa yazılmaz; yalnızca ham mDNS bulgusuna eklenir.
/// </summary>
public sealed class IcmpDnsProbe : IProtocolProbe
{
    public const int DefaultPingCount = 5;

    public string ProtocolName => "ICMP & Reverse DNS";
    public IReadOnlyList<int> DefinedPorts => Array.Empty<int>();

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        return config.EnableIcmpAndDns &&
               !string.IsNullOrWhiteSpace(device.IpAddress) &&
               device.IpAddress != "0.0.0.0";
    }

    /// <summary>
    /// Hedef başına izole 5 ICMP echo göndererek medyan RTT ve paket kaybı hesaplar (G10).
    /// Ağır TCP port taramasından ayrı, ARP sonrası hafif fazda çalıştırılır.
    /// </summary>
    public static async Task<bool> MeasureIcmpPhaseAsync(
        DiscoveredDevice device,
        int timeoutMs,
        CancellationToken cancellationToken,
        int echoCount = DefaultPingCount)
    {
        if (!IPAddress.TryParse(device.IpAddress, out var ip))
            return false;

        int perProbeTimeout = Math.Clamp(timeoutMs, 400, 900);
        int sent = 0;
        var rttSamples = new List<long>(echoCount);
        int? observedTtl = null;

        try
        {
            using var ping = new Ping();
            for (int i = 0; i < echoCount; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                sent++;

                try
                {
                    var reply = await ping.SendPingAsync(ip, perProbeTimeout);
                    if (reply.Status == IPStatus.Success)
                    {
                        rttSamples.Add(reply.RoundtripTime);
                        if (reply.Options is not null && reply.Options.Ttl > 0)
                            observedTtl = reply.Options.Ttl;
                    }
                }
                catch
                {
                    // Tekil paket hatasında devam et
                }

                // Hedef ilk 2 denemede hiç ICMP yanıtı vermediyse (ICMP engelli) kalan 3'ü kısa timeout ile tamamla
                if (i == 1 && rttSamples.Count == 0)
                    perProbeTimeout = Math.Min(perProbeTimeout, 350);

                if (i + 1 < echoCount)
                    await Task.Delay(35, cancellationToken);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Yoksay
        }

        int lost = sent - rttSamples.Count;
        int lossPct = sent > 0 ? (int)Math.Round(lost * 100.0 / sent) : 100;

        if (rttSamples.Count > 0)
        {
            long medianRtt = ComputeMedianRtt(rttSamples);
            long minRtt = rttSamples.Min();
            long maxRtt = rttSamples.Max();

            device.PingRttMs = medianRtt;
            device.AddProtocol("ICMP");
            device.SetFinding("ICMP & DNS", "Ping Yanıt Süresi (RTT)", $"{medianRtt} ms (medyan, min={minRtt} ms, max={maxRtt} ms)");
            device.SetFinding("ICMP & DNS", "ICMP Örnekleri", string.Join(", ", rttSamples.Select(r => $"{r}ms")));
            device.SetFinding("ICMP & DNS", "ICMP Paket Kaybı", $"{lost}/{sent} (%{lossPct})");

            if (observedTtl is > 0)
            {
                device.IcmpTtl = observedTtl.Value;
                device.EstimatedOsByTtl = EstimateOsFromTtl(observedTtl.Value);
                device.SetFinding("ICMP & DNS", "ICMP TTL", observedTtl.Value.ToString());
                device.SetFinding("ICMP & DNS", "TTL Tabanlı OS Tahmini", device.EstimatedOsByTtl);
            }

            return true;
        }

        if (sent > 0)
        {
            device.SetFinding("ICMP & DNS", "ICMP Paket Kaybı", $"{lost}/{sent} (%100 - Yanıt Yok)");
        }

        return false;
    }

    /// <summary>
    /// Verilen RTT örneklerinin medyanını döndürür (ör. [200, 4, 5, 6, 5] -&gt; 5) (G10).
    /// </summary>
    public static long ComputeMedianRtt(IReadOnlyList<long> samples)
    {
        if (samples is null || samples.Count == 0)
            return 0;

        var sorted = samples.OrderBy(x => x).ToArray();
        int mid = sorted.Length / 2;
        if ((sorted.Length & 1) == 1)
            return sorted[mid];

        return (long)Math.Round((sorted[mid - 1] + sorted[mid]) / 2.0, MidpointRounding.AwayFromZero);
    }

    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(device.IpAddress, out var ip))
            return;

        // Eğer ayrı ICMP fazı henüz bu hedefi ölçmediyse burada da ölç
        if (device.PingRttMs is null &&
            !device.SnapshotFindings().TryGetValue("ICMP & DNS", out var existingIcmp) &&
            !(existingIcmp?.ContainsKey("ICMP Paket Kaybı") ?? false))
        {
            await MeasureIcmpPhaseAsync(device, config.SocketTimeoutMs, cancellationToken);
        }

        cancellationToken.ThrowIfCancellationRequested();

        // 1) Standart DNS PTR Kaydı Sorgusu (FQDN yalnızca DnsPtrName sütununa yazılır; .local hariç!) (G11)
        string? ptrHost = await TryLookupSystemDnsPtrAsync(ip, Math.Min(config.SocketTimeoutMs, 900), cancellationToken);
        if (!string.IsNullOrWhiteSpace(ptrHost) &&
            !ptrHost.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            device.DnsPtrName = ptrHost;
            device.AddProtocol("DNS PTR");
            device.SetFinding("ICMP & DNS", "DNS PTR Adı", ptrHost);
        }

        // 2) Unicast mDNS (5353/UDP) & LLMNR (5355/UDP) Reverse IP (.in-addr.arpa) PTR Sorgusu
        // G11: .local adı ASLA DnsPtrName sütununa yazılmaz; yalnızca mDNS ham bulgusuna yazılır
        string reverseDomain = BuildReverseArpaDomain(ip);
        string? mdnsHost = await TryUnicastDnsPtrAsync(ip, 5353, reverseDomain, isLlmnr: false, 450, cancellationToken);
        if (!string.IsNullOrWhiteSpace(mdnsHost))
        {
            device.AddProtocol("mDNS");
            device.SetFinding("mDNS / SSDP", "mDNS Hostname", mdnsHost);
        }
        else if (string.IsNullOrWhiteSpace(device.DnsPtrName))
        {
            string? llmnrHost = await TryUnicastDnsPtrAsync(ip, 5355, reverseDomain, isLlmnr: true, 450, cancellationToken);
            if (!string.IsNullOrWhiteSpace(llmnrHost))
            {
                device.AddProtocol("LLMNR");
                device.SetFinding("WS-Discovery", "LLMNR Hostname", llmnrHost);
            }
        }
    }

    public static string EstimateOsFromTtl(int ttl)
    {
        return ttl switch
        {
            <= 64 => $"Linux / Embedded / HMI / Mobil (~64, TTL={ttl})",
            <= 128 => $"Windows PC / Sunucu (~128, TTL={ttl})",
            _ => $"Switch / Router / RTOS PLC (~255, TTL={ttl})"
        };
    }

    private static async Task<string?> TryLookupSystemDnsPtrAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        try
        {
            var lookupTask = Dns.GetHostEntryAsync(ip.ToString());
            var completed = await Task.WhenAny(lookupTask, Task.Delay(timeoutMs, ct));
            if (completed == lookupTask)
            {
                var entry = await lookupTask;
                if (!string.IsNullOrWhiteSpace(entry.HostName) &&
                    !string.Equals(entry.HostName, ip.ToString(), StringComparison.OrdinalIgnoreCase))
                {
                    return entry.HostName.Trim().TrimEnd('.');
                }
            }
        }
        catch
        {
            // PTR kaydı yoksa sessizce geç
        }
        return null;
    }

    private static string BuildReverseArpaDomain(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return $"{b[3]}.{b[2]}.{b[1]}.{b[0]}.in-addr.arpa";
    }

    private static async Task<string?> TryUnicastDnsPtrAsync(
        IPAddress targetIp,
        int port,
        string reverseDomain,
        bool isLlmnr,
        int timeoutMs,
        CancellationToken ct)
    {
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            ushort txId = (ushort)Random.Shared.Next(1, 65530);
            byte[] packet = BuildPtrQueryPacket(txId, reverseDomain, isLlmnr);

            await udp.SendAsync(packet, new IPEndPoint(targetIp, port), ct);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);

            var res = await udp.ReceiveAsync(timeoutCts.Token);
            return ParseFirstPtrAnswer(res.Buffer);
        }
        catch
        {
            return null;
        }
    }

    private static byte[] BuildPtrQueryPacket(ushort txId, string domainName, bool isLlmnr)
    {
        using var ms = new MemoryStream();
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], txId);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 0x0001);
        ms.Write(header);

        foreach (var label in domainName.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0x00);

        Span<byte> qTail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qTail[0..2], 0x000C);
        BinaryPrimitives.WriteUInt16BigEndian(qTail[2..4], isLlmnr ? (ushort)0x0001 : (ushort)0x8001);
        ms.Write(qTail);

        return ms.ToArray();
    }

    private static string? ParseFirstPtrAnswer(byte[] packet)
    {
        if (packet.Length < 12)
            return null;

        int qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2));
        int anCount = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(6, 2));
        if (anCount <= 0)
            return null;

        int offset = 12;
        for (int q = 0; q < qdCount && offset < packet.Length; q++)
        {
            if (!TrySkipOrReadName(packet, ref offset, out _))
                return null;
            offset += 4;
        }

        for (int a = 0; a < anCount && offset < packet.Length; a++)
        {
            if (!TrySkipOrReadName(packet, ref offset, out _))
                break;
            if (offset + 10 > packet.Length)
                break;

            ushort rType = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(offset, 2));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(offset + 8, 2));
            offset += 10;

            if (offset + rdLen > packet.Length)
                break;

            if (rType == 12)
            {
                int rdataOffset = offset;
                if (TrySkipOrReadName(packet, ref rdataOffset, out var target) && !string.IsNullOrWhiteSpace(target))
                    return target.TrimEnd('.');
            }

            offset += rdLen;
        }

        return null;
    }

    private static bool TrySkipOrReadName(byte[] packet, ref int offset, out string name)
    {
        var labels = new List<string>();
        int cur = offset;
        bool jumped = false;
        int guard = 0;

        while (cur < packet.Length && guard++ < 32)
        {
            byte len = packet[cur];
            if (len == 0)
            {
                if (!jumped)
                    offset = cur + 1;
                name = string.Join(".", labels);
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (cur + 1 >= packet.Length)
                    break;
                int ptr = ((len & 0x3F) << 8) | packet[cur + 1];
                if (!jumped)
                    offset = cur + 2;
                cur = ptr;
                jumped = true;
                continue;
            }

            cur++;
            if (cur + len > packet.Length)
                break;

            labels.Add(Encoding.UTF8.GetString(packet, cur, len));
            cur += len;
        }

        name = string.Empty;
        return false;
    }
}
