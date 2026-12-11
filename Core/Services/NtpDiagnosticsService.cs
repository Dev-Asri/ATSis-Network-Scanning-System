using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ATSisNetworkScanningSystem.Core.Services;

public sealed record NtpQueryResult(
    DateTime TimestampLocal,
    bool Success,
    int Stratum,
    int Version,
    int LeapIndicator,
    string ReferenceId,
    DateTime? ServerUtcTime,
    double? OffsetMs,
    double? DelayMs,
    double? RootDispersionMs,
    bool IsSynchronized,
    string StatusText);

public sealed class NtpTargetStatistics
{
    private readonly object _sync = new();
    private readonly List<double> _offsets = new();
    private readonly Queue<NtpQueryResult> _recent = new();
    private double? _prevOffset;
    private double _jitterSum;
    private int _jitterPairs;

    public const int MaxRecentSamples = 180;

    public int SentCount { get; private set; }
    public int SuccessCount { get; private set; }
    public int LostCount { get; private set; }
    public double? LastOffsetMs { get; private set; }
    public double? AvgOffsetMs { get; private set; }
    public double? MinOffsetMs { get; private set; }
    public double? MaxOffsetMs { get; private set; }
    public double? LastDelayMs { get; private set; }
    public double? JitterMs { get; private set; }
    public int? LastStratum { get; private set; }
    public string LastReferenceId { get; private set; } = "—";
    public DateTime? LastServerUtc { get; private set; }
    public double? LastRootDispersionMs { get; private set; }
    public int? LastLeapIndicator { get; private set; }
    public bool LastIsSynchronized { get; private set; }

    public double LossPercent => SentCount > 0 ? LostCount * 100.0 / SentCount : 0.0;

    public void RecordSample(NtpQueryResult sample)
    {
        lock (_sync)
        {
            SentCount++;
            _recent.Enqueue(sample);
            while (_recent.Count > MaxRecentSamples)
                _recent.Dequeue();

            if (sample.Success && sample.OffsetMs.HasValue)
            {
                SuccessCount++;
                double off = sample.OffsetMs.Value;
                LastOffsetMs = off;
                LastDelayMs = sample.DelayMs;
                LastStratum = sample.Stratum;
                LastReferenceId = sample.ReferenceId;
                LastServerUtc = sample.ServerUtcTime;
                LastRootDispersionMs = sample.RootDispersionMs;
                LastLeapIndicator = sample.LeapIndicator;
                LastIsSynchronized = sample.IsSynchronized;

                _offsets.Add(off);
                AvgOffsetMs = _offsets.Average();
                MinOffsetMs = MinOffsetMs.HasValue ? Math.Min(MinOffsetMs.Value, off) : off;
                MaxOffsetMs = MaxOffsetMs.HasValue ? Math.Max(MaxOffsetMs.Value, off) : off;

                if (_prevOffset.HasValue)
                {
                    _jitterSum += Math.Abs(off - _prevOffset.Value);
                    _jitterPairs++;
                    JitterMs = _jitterSum / _jitterPairs;
                }
                else
                {
                    JitterMs = 0.0;
                }
                _prevOffset = off;
            }
            else
            {
                LostCount++;
                LastOffsetMs = null;
                LastDelayMs = null;
                LastIsSynchronized = false;
            }
        }
    }

    public IReadOnlyList<NtpQueryResult> SnapshotRecentSamples()
    {
        lock (_sync)
            return _recent.ToList();
    }

    public void Reset()
    {
        lock (_sync)
        {
            _offsets.Clear();
            _recent.Clear();
            _prevOffset = null;
            _jitterSum = 0;
            _jitterPairs = 0;
            SentCount = 0;
            SuccessCount = 0;
            LostCount = 0;
            LastOffsetMs = null;
            AvgOffsetMs = null;
            MinOffsetMs = null;
            MaxOffsetMs = null;
            LastDelayMs = null;
            JitterMs = null;
            LastStratum = null;
            LastReferenceId = "—";
            LastServerUtc = null;
            LastRootDispersionMs = null;
            LastLeapIndicator = null;
            LastIsSynchronized = false;
        }
    }
}

/// <summary>
/// RFC 5905 %100 salt-okunur NTPv4 (Mode 3 Client) sorgu ve paket ayrıştırma servisi.
/// Hiçbir hedef cihaza ayar veya yazma paketi göndermez.
/// </summary>
public static class NtpDiagnosticsService
{
    private static readonly DateTime NtpEpochUtc = new(1900, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    public static byte[] BuildClientQueryPacket(DateTime transmitUtc)
    {
        byte[] packet = new byte[48];
        // LI = 0 (no warning), VN = 4 (NTPv4), Mode = 3 (Client) -> 0x23
        packet[0] = 0x23;
        WriteNtpTimestamp(packet, 40, transmitUtc);
        return packet;
    }

    public static async Task<NtpQueryResult> QueryNtpAsync(
        string targetHost,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        int safeTimeout = Math.Clamp(timeoutMs, 300, 5000);
        DateTime nowLocal = DateTime.Now;

        if (string.IsNullOrWhiteSpace(targetHost))
        {
            return Failed(nowLocal, "Hedef boş");
        }

        try
        {
            IPAddress? targetIp;
            if (!IPAddress.TryParse(targetHost.Trim(), out targetIp))
            {
                using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                dnsCts.CancelAfter(Math.Min(safeTimeout, 1500));
                var addrs = await Dns.GetHostAddressesAsync(targetHost.Trim(), dnsCts.Token);
                targetIp = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
            }

            if (targetIp is null)
                return Failed(nowLocal, "Host çözülemedi");

            using var udp = new UdpClient(targetIp.AddressFamily);
            udp.Connect(targetIp, 123);

            DateTime t1Utc = DateTime.UtcNow;
            byte[] req = BuildClientQueryPacket(t1Utc);
            await udp.SendAsync(req, cancellationToken);

            using var recvCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            recvCts.CancelAfter(safeTimeout);
            var recv = await udp.ReceiveAsync(recvCts.Token);
            DateTime t4Utc = DateTime.UtcNow;

            return ParseNtpResponse(recv.Buffer, t1Utc, t4Utc, DateTime.Now);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return Failed(nowLocal, "Zaman Aşımı (123/UDP)");
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.ConnectionReset)
        {
            return Failed(nowLocal, "Port Kapalı (ICMP Unreachable)");
        }
        catch (Exception ex)
        {
            return Failed(nowLocal, $"Hata: {ex.Message}");
        }
    }

    public static NtpQueryResult ParseNtpResponse(
        byte[] buffer,
        DateTime t1Utc,
        DateTime t4Utc,
        DateTime? sampleLocalTime = null)
    {
        DateTime tsLocal = sampleLocalTime ?? DateTime.Now;
        if (buffer is null || buffer.Length < 48)
            return Failed(tsLocal, "Geçersiz NTP yanıtı (<48 bayt)");

        int li = (buffer[0] >> 6) & 0x03;
        int vn = (buffer[0] >> 3) & 0x07;
        int mode = buffer[0] & 0x07;
        int stratum = buffer[1];

        // Server Mode (4) veya Broadcast Mode (5) kabul edilir
        if (mode is not (4 or 5))
            return Failed(tsLocal, $"Beklenmeyen NTP modu ({mode})");

        double rootDispersionMs = ReadShortFormatSeconds(buffer, 8) * 1000.0;
        string refId = ParseReferenceId(buffer, 12, stratum);

        DateTime? t2Utc = ReadNtpTimestamp(buffer, 32);
        DateTime? t3Utc = ReadNtpTimestamp(buffer, 40);

        if (t3Utc is null)
            return Failed(tsLocal, "NTP zaman damgası boş");

        DateTime effectiveT2 = t2Utc ?? t3Utc.Value;
        double offsetMs = (((effectiveT2 - t1Utc).TotalMilliseconds) + ((t3Utc.Value - t4Utc).TotalMilliseconds)) / 2.0;
        double delayMs = Math.Max(0.0, (t4Utc - t1Utc).TotalMilliseconds - (t3Utc.Value - effectiveT2).TotalMilliseconds);

        bool isSync = li != 3 && stratum is >= 1 and <= 15;
        string status = isSync
            ? $"OK (Stratum {stratum})"
            : (stratum == 0 ? $"Kiss-o'-Death ({refId})" : $"Senkron Değil (LI={li}, Stratum={stratum})");

        return new NtpQueryResult(
            TimestampLocal: tsLocal,
            Success: true,
            Stratum: stratum,
            Version: vn,
            LeapIndicator: li,
            ReferenceId: refId,
            ServerUtcTime: t3Utc.Value,
            OffsetMs: Math.Round(offsetMs, 2),
            DelayMs: Math.Round(delayMs, 2),
            RootDispersionMs: Math.Round(rootDispersionMs, 2),
            IsSynchronized: isSync,
            StatusText: status);
    }

    public static string DescribeLeapIndicator(int li) => li switch
    {
        0 => "Normal (0)",
        1 => "+1 sn Artık Saniye (1)",
        2 => "-1 sn Artık Saniye (2)",
        3 => "Senkron Değil (3)",
        _ => li.ToString()
    };

    private static string ParseReferenceId(byte[] buffer, int offset, int stratum)
    {
        if (stratum <= 1)
        {
            var sb = new StringBuilder(4);
            for (int i = 0; i < 4; i++)
            {
                byte b = buffer[offset + i];
                if (b is >= 32 and <= 126)
                    sb.Append((char)b);
            }
            string ascii = sb.ToString().Trim();
            return string.IsNullOrEmpty(ascii) ? "LOCL" : ascii;
        }

        return $"{buffer[offset]}.{buffer[offset + 1]}.{buffer[offset + 2]}.{buffer[offset + 3]}";
    }

    private static void WriteNtpTimestamp(byte[] buffer, int offset, DateTime utc)
    {
        double totalSeconds = (utc - NtpEpochUtc).TotalSeconds;
        if (totalSeconds < 0) totalSeconds = 0;

        uint sec = (uint)Math.Floor(totalSeconds);
        uint frac = (uint)Math.Round((totalSeconds - sec) * 4294967296.0);

        buffer[offset] = (byte)(sec >> 24);
        buffer[offset + 1] = (byte)(sec >> 16);
        buffer[offset + 2] = (byte)(sec >> 8);
        buffer[offset + 3] = (byte)sec;

        buffer[offset + 4] = (byte)(frac >> 24);
        buffer[offset + 5] = (byte)(frac >> 16);
        buffer[offset + 6] = (byte)(frac >> 8);
        buffer[offset + 7] = (byte)frac;
    }

    private static DateTime? ReadNtpTimestamp(byte[] buffer, int offset)
    {
        uint sec = ((uint)buffer[offset] << 24)
                 | ((uint)buffer[offset + 1] << 16)
                 | ((uint)buffer[offset + 2] << 8)
                 | buffer[offset + 3];

        uint frac = ((uint)buffer[offset + 4] << 24)
                  | ((uint)buffer[offset + 5] << 16)
                  | ((uint)buffer[offset + 6] << 8)
                  | buffer[offset + 7];

        if (sec == 0 && frac == 0)
            return null;

        double ms = (sec * 1000.0) + (frac * 1000.0 / 4294967296.0);
        return NtpEpochUtc.AddMilliseconds(ms);
    }

    private static double ReadShortFormatSeconds(byte[] buffer, int offset)
    {
        ushort whole = (ushort)((buffer[offset] << 8) | buffer[offset + 1]);
        ushort frac = (ushort)((buffer[offset + 2] << 8) | buffer[offset + 3]);
        return whole + (frac / 65536.0);
    }

    private static NtpQueryResult Failed(DateTime tsLocal, string status) =>
        new(tsLocal, false, 0, 4, 3, "—", null, null, null, null, false, status);

    /// <summary>
    /// Verilen IP listesinde %100 salt-okunur NTPv4 (Mode 3, 123/UDP) sorgusuyla aktif yerel NTP sunucularını otomatik keşfeder.
    /// </summary>
    public static async Task<IReadOnlyList<(string IpAddress, NtpQueryResult Result)>> DiscoverNtpServersAsync(
        IEnumerable<string> candidateIps,
        int timeoutMs,
        int maxConcurrency,
        Action<int, int, int>? onProgress,
        CancellationToken cancellationToken)
    {
        var targets = candidateIps
            .Where(ip => !string.IsNullOrWhiteSpace(ip) && ip != "0.0.0.0")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var found = new System.Collections.Concurrent.ConcurrentBag<(string IpAddress, NtpQueryResult Result)>();
        int total = targets.Count;
        int completed = 0;
        int safeConc = Math.Clamp(maxConcurrency, 1, 24);
        int safeTimeout = Math.Clamp(timeoutMs, 350, 1500);

        using var sem = new SemaphoreSlim(safeConc, safeConc);
        var tasks = targets.Select(async ip =>
        {
            await sem.WaitAsync(cancellationToken);
            try
            {
                var res = await QueryNtpAsync(ip, safeTimeout, cancellationToken);
                if (res.Success)
                    found.Add((ip, res));

                int done = Interlocked.Increment(ref completed);
                if (done == total || done % 8 == 0 || res.Success)
                    onProgress?.Invoke(done, total, found.Count);
            }
            finally
            {
                sem.Release();
            }
        }).ToList();

        await Task.WhenAll(tasks);
        return found.OrderBy(x => x.IpAddress, StringComparer.OrdinalIgnoreCase).ToList();
    }
}
