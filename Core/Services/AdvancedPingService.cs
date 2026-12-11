using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using PdfSharp;
using PdfSharp.Drawing;
using PdfSharp.Fonts;
using PdfSharp.Pdf;

namespace ATSisNetworkScanningSystem.Core.Services;

public enum PingProbeMode
{
    Icmp = 0,
    TcpPort = 1
}

public readonly record struct PingSampleResult(
    DateTime TimestampLocal,
    bool Success,
    long? RttMs,
    int? Ttl,
    string StatusText,
    bool IsFragmentationError = false);

public sealed record TracerouteHopResult(
    int HopNumber,
    string IpAddress,
    string Hostname,
    long? RttMs,
    string StatusText);

public sealed record PingExportTargetRow(
    string TargetHost,
    string Label,
    string ModeDisplay,
    string StatusBadge,
    string LastRtt,
    string MinRtt,
    string AvgRtt,
    string MedianRtt,
    string MaxRtt,
    string Jitter,
    int Sent,
    int Success,
    int Lost,
    string LossPercent,
    string UptimePercent,
    string Ttl,
    int OutageCount,
    string LastOutage);

public sealed record PingExportEventRow(
    string Time,
    string Target,
    string EventType,
    string Details);

/// <summary>
/// Tek bir ping hedefinin istatistiklerini (Min/Ort/Medyan/Max RTT, Jitter, Kayıp %, Uptime %, kesinti takibi)
/// ve canlı grafik geçmişini iş parçacığı güvenli biçimde hesaplar.
/// </summary>
public sealed class PingTargetStatistics
{
    private readonly object _sync = new();
    private readonly List<long> _allSuccessRtts = new();
    private readonly Queue<PingSampleResult> _recentSamples = new();
    private long? _previousSuccessRtt;
    private double _jitterSum;
    private int _jitterPairs;

    public const int MaxRecentSamples = 180;

    public int SentCount { get; private set; }
    public int SuccessCount { get; private set; }
    public int LostCount { get; private set; }
    public long? LastRttMs { get; private set; }
    public long? MinRttMs { get; private set; }
    public long? MaxRttMs { get; private set; }
    public double? AvgRttMs { get; private set; }
    public double? MedianRttMs { get; private set; }
    public double? JitterMs { get; private set; }
    public int? LastTtl { get; private set; }

    public int ConsecutiveLosses { get; private set; }
    public bool IsCurrentlyDown { get; private set; }
    public int TotalOutages { get; private set; }
    public DateTime? CurrentOutageStartLocal { get; private set; }
    public string LastOutageSummary { get; private set; } = "—";

    public double LossPercent => SentCount > 0 ? (LostCount * 100.0 / SentCount) : 0.0;
    public double UptimePercent => SentCount > 0 ? (SuccessCount * 100.0 / SentCount) : 0.0;

    public (bool TransitionedToDown, bool RecoveredFromDown, TimeSpan? OutageDuration) RecordSample(
        PingSampleResult sample,
        int outageThresholdConsecutiveLosses = 2)
    {
        lock (_sync)
        {
            SentCount++;
            _recentSamples.Enqueue(sample);
            while (_recentSamples.Count > MaxRecentSamples)
                _recentSamples.Dequeue();

            bool wentDown = false;
            bool recovered = false;
            TimeSpan? outageDuration = null;

            if (sample.Success && sample.RttMs.HasValue)
            {
                long rtt = Math.Max(0, sample.RttMs.Value);
                SuccessCount++;
                LastRttMs = rtt;
                if (sample.Ttl.HasValue)
                    LastTtl = sample.Ttl.Value;

                _allSuccessRtts.Add(rtt);
                MinRttMs = MinRttMs.HasValue ? Math.Min(MinRttMs.Value, rtt) : rtt;
                MaxRttMs = MaxRttMs.HasValue ? Math.Max(MaxRttMs.Value, rtt) : rtt;
                AvgRttMs = _allSuccessRtts.Average();
                MedianRttMs = ComputeMedian(_allSuccessRtts);

                if (_previousSuccessRtt.HasValue)
                {
                    _jitterSum += Math.Abs(rtt - _previousSuccessRtt.Value);
                    _jitterPairs++;
                    JitterMs = _jitterSum / _jitterPairs;
                }
                else
                {
                    JitterMs = 0.0;
                }
                _previousSuccessRtt = rtt;

                if (IsCurrentlyDown)
                {
                    recovered = true;
                    if (CurrentOutageStartLocal.HasValue)
                    {
                        outageDuration = sample.TimestampLocal - CurrentOutageStartLocal.Value;
                        LastOutageSummary = $"{CurrentOutageStartLocal.Value:HH:mm:ss} ({Math.Max(1, (int)Math.Round(outageDuration.Value.TotalSeconds))} sn)";
                    }
                    IsCurrentlyDown = false;
                    CurrentOutageStartLocal = null;
                }

                ConsecutiveLosses = 0;
            }
            else
            {
                LostCount++;
                LastRttMs = null;
                ConsecutiveLosses++;

                if (!IsCurrentlyDown && ConsecutiveLosses >= Math.Max(1, outageThresholdConsecutiveLosses))
                {
                    IsCurrentlyDown = true;
                    TotalOutages++;
                    CurrentOutageStartLocal = sample.TimestampLocal;
                    LastOutageSummary = $"{sample.TimestampLocal:HH:mm:ss} (Devam ediyor)";
                    wentDown = true;
                }
            }

            return (wentDown, recovered, outageDuration);
        }
    }

    public IReadOnlyList<PingSampleResult> SnapshotRecentSamples()
    {
        lock (_sync)
            return _recentSamples.ToList();
    }

    public void Reset()
    {
        lock (_sync)
        {
            _allSuccessRtts.Clear();
            _recentSamples.Clear();
            _previousSuccessRtt = null;
            _jitterSum = 0;
            _jitterPairs = 0;
            SentCount = 0;
            SuccessCount = 0;
            LostCount = 0;
            LastRttMs = null;
            MinRttMs = null;
            MaxRttMs = null;
            AvgRttMs = null;
            MedianRttMs = null;
            JitterMs = null;
            LastTtl = null;
            ConsecutiveLosses = 0;
            IsCurrentlyDown = false;
            TotalOutages = 0;
            CurrentOutageStartLocal = null;
            LastOutageSummary = "—";
        }
    }

    private static double ComputeMedian(List<long> values)
    {
        if (values.Count == 0)
            return 0;

        var sorted = values.OrderBy(v => v).ToArray();
        int mid = sorted.Length / 2;
        return sorted.Length % 2 == 1
            ? sorted[mid]
            : (sorted[mid - 1] + sorted[mid]) / 2.0;
    }
}

/// <summary>
/// %100 salt-okunur ve çevrimdışı Gelişmiş Ping (ICMP + TCP Port), Traceroute ve CSV/Yatay PDF raporlama servisi.
/// </summary>
public static class AdvancedPingService
{
    public static async Task<PingSampleResult> SendIcmpPingAsync(
        string targetHost,
        int timeoutMs,
        int payloadBytes,
        bool dontFragment,
        CancellationToken cancellationToken)
    {
        int safeTimeout = Math.Clamp(timeoutMs, 300, 5000);
        int safeSize = Math.Clamp(payloadBytes, 32, 1472);
        byte[] buffer = new byte[safeSize];
        for (int i = 0; i < safeSize; i++)
            buffer[i] = (byte)('a' + (i % 26));

        var options = new PingOptions(128, dontFragment);
        DateTime now = DateTime.Now;

        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(targetHost, TimeSpan.FromMilliseconds(safeTimeout), buffer, options, cancellationToken);

            if (reply.Status == IPStatus.Success)
            {
                return new PingSampleResult(
                    now,
                    Success: true,
                    RttMs: reply.RoundtripTime,
                    Ttl: reply.Options?.Ttl,
                    StatusText: "OK");
            }

            bool isFrag = reply.Status == IPStatus.PacketTooBig;
            string statusLabel = reply.Status switch
            {
                IPStatus.TimedOut => "Zaman Aşımı (Timeout)",
                IPStatus.PacketTooBig => "Paket Çok Büyük (DF / MTU Aşıldı)",
                IPStatus.DestinationHostUnreachable => "Hedef Ulaşılamaz",
                IPStatus.DestinationNetworkUnreachable => "Ağ Ulaşılamaz",
                _ => reply.Status.ToString()
            };

            return new PingSampleResult(now, Success: false, RttMs: null, Ttl: null, StatusText: statusLabel, IsFragmentationError: isFrag);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (PingException ex)
        {
            string msg = ex.InnerException?.Message ?? ex.Message;
            return new PingSampleResult(now, Success: false, RttMs: null, Ttl: null, StatusText: $"Hata: {msg}");
        }
        catch (Exception ex)
        {
            return new PingSampleResult(now, Success: false, RttMs: null, Ttl: null, StatusText: $"Hata: {ex.Message}");
        }
    }

    /// <summary>
    /// Firewall nedeniyle ICMP yanıt vermeyen cihazlar için salt-okunur TCP Port Ping (SYN → SYN/ACK gecikmesi, veri gönderilmez).
    /// </summary>
    public static async Task<PingSampleResult> SendTcpPingAsync(
        string targetHost,
        int port,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        int safePort = Math.Clamp(port, 1, 65535);
        int safeTimeout = Math.Clamp(timeoutMs, 300, 5000);
        DateTime now = DateTime.Now;
        var sw = Stopwatch.StartNew();

        using var tcp = new TcpClient();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linked.CancelAfter(safeTimeout);

        try
        {
            await tcp.ConnectAsync(targetHost, safePort, linked.Token);
            sw.Stop();
            return new PingSampleResult(
                now,
                Success: true,
                RttMs: Math.Max(0, sw.ElapsedMilliseconds),
                Ttl: null,
                StatusText: $"TCP:{safePort} Açık");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return new PingSampleResult(now, Success: false, RttMs: null, Ttl: null, StatusText: $"TCP:{safePort} Zaman Aşımı");
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            // RST döndü — cihaz ağda erişilebilir ancak ilgili TCP port kapalı
            return new PingSampleResult(now, Success: false, RttMs: null, Ttl: null, StatusText: $"TCP:{safePort} Kapalı (RST)");
        }
        catch (Exception ex)
        {
            return new PingSampleResult(now, Success: false, RttMs: null, Ttl: null, StatusText: $"TCP:{safePort} Hata ({ex.GetType().Name})");
        }
    }

    /// <summary>
    /// Salt-okunur ICMP Traceroute (TTL = 1..maxHops) — hedefe giderken geçilen router/switch atlamalarını listeler.
    /// </summary>
    public static async Task<IReadOnlyList<TracerouteHopResult>> RunTracerouteAsync(
        string targetHost,
        int maxHops,
        int timeoutMs,
        Action<TracerouteHopResult>? onHopDiscovered,
        CancellationToken cancellationToken)
    {
        var results = new List<TracerouteHopResult>();
        int safeMaxHops = Math.Clamp(maxHops, 1, 30);
        int safeTimeout = Math.Clamp(timeoutMs, 400, 3000);

        IPAddress? resolvedTarget;
        if (!IPAddress.TryParse(targetHost.Trim(), out resolvedTarget))
        {
            var addrs = await Dns.GetHostAddressesAsync(targetHost.Trim(), cancellationToken);
            resolvedTarget = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
        }

        if (resolvedTarget is null)
            return results;

        byte[] payload = Encoding.ASCII.GetBytes("ATSis-Traceroute-ReadOnly-Probe!");

        using var ping = new Ping();
        for (int ttl = 1; ttl <= safeMaxHops; ttl++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var opts = new PingOptions(ttl, dontFragment: true);
            PingReply reply;
            try
            {
                reply = await ping.SendPingAsync(resolvedTarget, TimeSpan.FromMilliseconds(safeTimeout), payload, opts, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                var errHop = new TracerouteHopResult(ttl, "*", "—", null, "Yanıt Yok");
                results.Add(errHop);
                onHopDiscovered?.Invoke(errHop);
                continue;
            }

            if (reply.Status is IPStatus.Success or IPStatus.TtlExpired or IPStatus.TimeExceeded)
            {
                string hopIp = reply.Address?.ToString() ?? "*";
                string hostName = "—";

                if (reply.Address is not null)
                {
                    try
                    {
                        using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        dnsCts.CancelAfter(350);
                        var entry = await Dns.GetHostEntryAsync(reply.Address.ToString(), dnsCts.Token);
                        if (!string.IsNullOrWhiteSpace(entry.HostName) &&
                            !string.Equals(entry.HostName, hopIp, StringComparison.OrdinalIgnoreCase))
                        {
                            hostName = entry.HostName;
                        }
                    }
                    catch
                    {
                        // Reverse PTR yoksa sessizce geç
                    }
                }

                string status = reply.Status == IPStatus.Success ? "Hedefe Ulaşıldı" : "Geçiş (Hop)";
                var hop = new TracerouteHopResult(ttl, hopIp, hostName, reply.RoundtripTime, status);
                results.Add(hop);
                onHopDiscovered?.Invoke(hop);

                if (reply.Status == IPStatus.Success ||
                    (reply.Address is not null && reply.Address.Equals(resolvedTarget)))
                {
                    break;
                }
            }
            else
            {
                string status = reply.Status == IPStatus.TimedOut ? "Zaman Aşımı (*)" : reply.Status.ToString();
                var hop = new TracerouteHopResult(ttl, "*", "—", null, status);
                results.Add(hop);
                onHopDiscovered?.Invoke(hop);
            }
        }

        return results;
    }

    public static async Task ExportPingReportCsvAsync(
        string filePath,
        IEnumerable<PingExportTargetRow> targets,
        IEnumerable<PingExportEventRow> events)
    {
        var sb = new StringBuilder();
        sb.Append("Hedef;Etiket;Mod;Durum;Son RTT;Min RTT;Ort RTT;Medyan RTT;Max RTT;Jitter;Gönderilen;Başarılı;Kayıp;Kayıp %;Uptime %;TTL;Kesinti Sayısı;Son Kesinti\r\n");

        foreach (var t in targets)
        {
            string[] cols =
            {
                t.TargetHost, t.Label, t.ModeDisplay, t.StatusBadge, t.LastRtt, t.MinRtt, t.AvgRtt,
                t.MedianRtt, t.MaxRtt, t.Jitter, t.Sent.ToString(), t.Success.ToString(), t.Lost.ToString(),
                t.LossPercent, t.UptimePercent, t.Ttl, t.OutageCount.ToString(), t.LastOutage
            };
            sb.Append(string.Join(";", cols.Select(EscapeCsv))).Append("\r\n");
        }

        var eventList = events.ToList();
        if (eventList.Count > 0)
        {
            sb.Append("\r\nSaat;Hedef;Olay;Detay\r\n");
            foreach (var ev in eventList)
            {
                sb.Append(string.Join(";", new[] { ev.Time, ev.Target, ev.EventType, ev.Details }.Select(EscapeCsv))).Append("\r\n");
            }
        }

        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        await File.WriteAllTextAsync(filePath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
    }

    public static Task ExportPingReportPdfAsync(
        string filePath,
        IEnumerable<PingExportTargetRow> targets,
        IEnumerable<PingExportEventRow> events,
        bool isEnglish = false)
    {
        var targetList = targets.ToList();
        var eventList = events.Take(40).ToList();
        return Task.Run(() => GenerateLandscapePingPdf(filePath, targetList, eventList, isEnglish));
    }

    private static void GenerateLandscapePingPdf(
        string filePath,
        IReadOnlyList<PingExportTargetRow> targets,
        IReadOnlyList<PingExportEventRow> events,
        bool isEnglish)
    {
        PdfReportExporter.EnsureFontResolverInitialized();

        using var doc = new PdfDocument();
        doc.Info.Title = isEnglish
            ? "ATSis Network Scanning System — Advanced Ping Stability Report"
            : "ATSis Ağ Tarama Sistemi — Gelişmiş Ping Kararlılık Raporu";
        doc.Info.Author = "ATSis Network Scanning System (asriakdeniz@gmail.com - www.asriakdeniz.com)";

        var fontTitle = new XFont("ReportFont", 13, XFontStyleEx.Bold);
        var fontSub = new XFont("ReportFont", 8.2, XFontStyleEx.Regular);
        var fontSection = new XFont("ReportFont", 9.5, XFontStyleEx.Bold);
        var fontHeader = new XFont("ReportFont", 7.2, XFontStyleEx.Bold);
        var fontCell = new XFont("ReportFont", 7.0, XFontStyleEx.Regular);
        var fontFooter = new XFont("ReportFont", 7.2, XFontStyleEx.Regular);

        var brushNavy = new XSolidBrush(XColor.FromArgb(15, 23, 42));
        var brushAccent = new XSolidBrush(XColor.FromArgb(2, 132, 199));
        var brushTh = new XSolidBrush(XColor.FromArgb(30, 41, 59));
        var brushAlt = new XSolidBrush(XColor.FromArgb(244, 247, 251));
        var brushText = new XSolidBrush(XColor.FromArgb(15, 23, 42));
        var brushMuted = new XSolidBrush(XColor.FromArgb(71, 85, 105));
        var penBorder = new XPen(XColor.FromArgb(203, 213, 225), 0.5);

        const double marginL = 20, marginR = 20, marginT = 22, marginB = 26;

        (string Tr, string En, double W)[] cols =
        {
            ("Hedef", "Target", 0.105),
            ("Etiket", "Label", 0.095),
            ("Mod", "Mode", 0.055),
            ("Durum", "Status", 0.085),
            ("Son", "Last", 0.048),
            ("Min", "Min", 0.046),
            ("Ort", "Avg", 0.048),
            ("Medyan", "Med", 0.050),
            ("Max", "Max", 0.048),
            ("Jitter", "Jitter", 0.052),
            ("Gnd", "Sent", 0.042),
            ("Kyp", "Lost", 0.042),
            ("Kayıp%", "Loss%", 0.050),
            ("Uptime", "Uptime", 0.054),
            ("TTL", "TTL", 0.036),
            ("Kesinti", "Outages", 0.044),
            ("Son Kesinti", "Last Outage", 0.100)
        };

        var pages = new List<PdfPage>();
        var gfxs = new List<XGraphics>();

        try
        {
            PdfPage AddPage(out XGraphics gfx, out double tableW, out double[] colW)
            {
                var p = doc.AddPage();
                p.Size = PageSize.A4;
                p.Orientation = PageOrientation.Landscape;
                gfx = XGraphics.FromPdfPage(p);
                pages.Add(p);
                gfxs.Add(gfx);
                double w = p.Width.Point - marginL - marginR;
                tableW = w;
                colW = cols.Select(c => w * c.W).ToArray();
                return p;
            }

            var page = AddPage(out var gfx, out double tableW, out double[] colW);
            double y = marginT;

            // Başlık şeridi
            gfx.DrawRectangle(brushNavy, new XRect(marginL, y, tableW, 38));
            gfx.DrawRectangle(brushAccent, new XRect(marginL, y + 35.5, tableW, 2.5));
            string title = isEnglish
                ? "ATSis Network Scanning System — Advanced Ping & Stability Report (100% Read-Only)"
                : "ATSis Ağ Tarama Sistemi — Gelişmiş Ping & Hat Kararlılık Raporu (%100 Salt-Okunur)";
            gfx.DrawString(title, fontTitle, XBrushes.White, new XPoint(marginL + 10, y + 16));
            string meta = isEnglish
                ? $"Generated: {DateTime.Now:yyyy-MM-dd HH:mm:ss} | Targets: {targets.Count} | Alert Events: {events.Count}"
                : $"Rapor Tarihi: {DateTime.Now:yyyy-MM-dd HH:mm:ss} | Hedef Sayısı: {targets.Count} | Kesinti/Alarm Olayı: {events.Count}";
            gfx.DrawString(meta, fontSub, new XSolidBrush(XColor.FromArgb(203, 213, 225)), new XPoint(marginL + 10, y + 30));
            y += 46;

            double DrawTargetHeader(XGraphics g, double topY, double[] cw)
            {
                double x = marginL;
                for (int i = 0; i < cols.Length; i++)
                {
                    var r = new XRect(x, topY, cw[i], 18);
                    g.DrawRectangle(brushTh, r);
                    g.DrawRectangle(penBorder, r);
                    g.DrawString(isEnglish ? cols[i].En : cols[i].Tr, fontHeader, XBrushes.White, new XPoint(x + 2.5, topY + 12));
                    x += cw[i];
                }
                return topY + 18;
            }

            y = DrawTargetHeader(gfx, y, colW);

            for (int rIdx = 0; rIdx < targets.Count; rIdx++)
            {
                if (y + 16 > page.Height.Point - marginB)
                {
                    page = AddPage(out gfx, out tableW, out colW);
                    y = DrawTargetHeader(gfx, marginT, colW);
                }

                var t = targets[rIdx];
                string[] vals =
                {
                    t.TargetHost, t.Label, t.ModeDisplay, StripEmoji(t.StatusBadge), t.LastRtt, t.MinRtt, t.AvgRtt,
                    t.MedianRtt, t.MaxRtt, t.Jitter, t.Sent.ToString(), t.Lost.ToString(), t.LossPercent,
                    t.UptimePercent, t.Ttl, t.OutageCount.ToString(), t.LastOutage
                };

                var bg = rIdx % 2 == 1 ? brushAlt : XBrushes.White;
                double x = marginL;
                for (int c = 0; c < vals.Length; c++)
                {
                    var rect = new XRect(x, y, colW[c], 15.5);
                    gfx.DrawRectangle(bg, rect);
                    gfx.DrawRectangle(penBorder, rect);
                    string text = FitCell(gfx, vals[c], fontCell, colW[c] - 4);
                    gfx.DrawString(text, fontCell, brushText, new XPoint(x + 2.2, y + 10.8));
                    x += colW[c];
                }
                y += 15.5;
            }

            // Kesinti / Alarm Günlüğü Bölümü
            if (events.Count > 0)
            {
                y += 12;
                if (y + 40 > page.Height.Point - marginB)
                {
                    page = AddPage(out gfx, out tableW, out colW);
                    y = marginT;
                }

                gfx.DrawString(isEnglish ? "Outage & Latency Alert Log" : "Kesinti ve Gecikme Alarm Günlüğü", fontSection, brushText, new XPoint(marginL, y + 10));
                y += 16;

                double[] evW = { tableW * 0.11, tableW * 0.16, tableW * 0.18, tableW * 0.55 };
                string[] evHeaders = isEnglish
                    ? new[] { "Time", "Target", "Event", "Details" }
                    : new[] { "Saat", "Hedef", "Olay", "Detay" };

                double DrawEvHeader(XGraphics g, double topY)
                {
                    double ex = marginL;
                    for (int i = 0; i < 4; i++)
                    {
                        var r = new XRect(ex, topY, evW[i], 16);
                        g.DrawRectangle(brushTh, r);
                        g.DrawRectangle(penBorder, r);
                        g.DrawString(evHeaders[i], fontHeader, XBrushes.White, new XPoint(ex + 3, topY + 11));
                        ex += evW[i];
                    }
                    return topY + 16;
                }

                y = DrawEvHeader(gfx, y);
                for (int i = 0; i < events.Count; i++)
                {
                    if (y + 15 > page.Height.Point - marginB)
                    {
                        page = AddPage(out gfx, out tableW, out colW);
                        y = DrawEvHeader(gfx, marginT);
                    }

                    var ev = events[i];
                    string[] evVals = { ev.Time, ev.Target, StripEmoji(ev.EventType), ev.Details };
                    var bg = i % 2 == 1 ? brushAlt : XBrushes.White;
                    double ex = marginL;
                    for (int c = 0; c < 4; c++)
                    {
                        var r = new XRect(ex, y, evW[c], 14.5);
                        gfx.DrawRectangle(bg, r);
                        gfx.DrawRectangle(penBorder, r);
                        gfx.DrawString(FitCell(gfx, evVals[c], fontCell, evW[c] - 5), fontCell, brushText, new XPoint(ex + 2.5, y + 10));
                        ex += evW[c];
                    }
                    y += 14.5;
                }
            }

            // Altbilgi
            for (int pi = 0; pi < pages.Count; pi++)
            {
                var p = pages[pi];
                var g = gfxs[pi];
                double fy = p.Height.Point - 12;
                double w = p.Width.Point - marginL - marginR;
                g.DrawLine(penBorder, marginL, fy - 9, marginL + w, fy - 9);
                string fl = isEnglish
                    ? "ATSis Network Scanning System — Advanced Ping Report • asriakdeniz@gmail.com - www.asriakdeniz.com"
                    : "ATSis Ağ Tarama Sistemi — Gelişmiş Ping Raporu • asriakdeniz@gmail.com - www.asriakdeniz.com";
                string fr = isEnglish ? $"Page {pi + 1} / {pages.Count}" : $"Sayfa {pi + 1} / {pages.Count}";
                g.DrawString(fl, fontFooter, brushMuted, new XPoint(marginL, fy));
                var sz = g.MeasureString(fr, fontFooter);
                g.DrawString(fr, fontFooter, brushMuted, new XPoint(marginL + w - sz.Width, fy));
            }
        }
        finally
        {
            foreach (var g in gfxs)
                g.Dispose();
        }

        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        doc.Save(filePath);
    }

    private static string FitCell(XGraphics gfx, string? text, XFont font, double maxWidth)
    {
        if (string.IsNullOrWhiteSpace(text))
            return "—";
        string s = text.Trim();
        if (gfx.MeasureString(s, font).Width <= maxWidth)
            return s;

        int lo = 0, hi = s.Length;
        while (lo < hi)
        {
            int mid = (lo + hi + 1) / 2;
            if (gfx.MeasureString(s[..mid] + "…", font).Width <= maxWidth)
                lo = mid;
            else
                hi = mid - 1;
        }
        return lo > 0 ? s[..lo] + "…" : "…";
    }

    private static string StripEmoji(string s)
        => s.Replace("🟢", "").Replace("🟡", "").Replace("🔴", "").Replace("⏸", "").Replace("⚠", "").Trim();

    private static string EscapeCsv(string? v)
    {
        if (string.IsNullOrEmpty(v)) return string.Empty;
        string c = v.Replace("\r", " ").Replace("\n", " ");
        return (c.Contains(';') || c.Contains('"')) ? $"\"{c.Replace("\"", "\"\"")}\"" : c;
    }
}
