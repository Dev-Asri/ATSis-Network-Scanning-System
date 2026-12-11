using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ATSisNetworkScanningSystem.Core.Services;

public enum DnsRecordType : ushort
{
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    TXT = 16,
    AAAA = 28,
    SRV = 33
}

public sealed record DnsAnswerRecord(
    string Name,
    DnsRecordType Type,
    uint TtlSeconds,
    string Value,
    int? SrvPriority = null,
    int? SrvWeight = null,
    int? SrvPort = null,
    string? SrvTarget = null);

public sealed record DnsQueryResponse(
    string DnsServer,
    string QueryName,
    DnsRecordType RecordType,
    bool Success,
    int RCode,
    string RCodeName,
    long ElapsedMs,
    IReadOnlyList<DnsAnswerRecord> Answers,
    string ErrorMessage = "");

public sealed record FcrDnsCheckResult(
    string IpAddress,
    string PtrName,
    IReadOnlyList<string> ForwardIps,
    bool IsConsistent,
    string Summary);

/// <summary>
/// RFC 1035 %100 salt-okunur yerel DNS / DDNS sorgulama, PTR↔A (FCrDNS) bayat kayıt doğrulama,
/// çoklu DNS sunucu replikasyon karşılaştırma ve Active Directory SRV keşif servisi.
/// </summary>
public static class DnsDiagnosticsService
{
    public static byte[] BuildDnsQueryPacket(ushort transactionId, string queryName, DnsRecordType recordType, ushort qClass = 1)
    {
        using var ms = new MemoryStream(64);
        // Header (12 bytes): ID, Flags=0x0100 (Standard query + Recursion Desired), QDCOUNT=1
        ms.WriteByte((byte)(transactionId >> 8));
        ms.WriteByte((byte)(transactionId & 0xFF));
        ms.WriteByte(0x01);
        ms.WriteByte(0x00);
        ms.WriteByte(0x00);
        ms.WriteByte(0x01);
        for (int i = 0; i < 6; i++)
            ms.WriteByte(0x00);

        string normalized = NormalizeQueryName(queryName, recordType);
        foreach (string label in normalized.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] labelBytes = Encoding.ASCII.GetBytes(label);
            if (labelBytes.Length > 63)
                labelBytes = labelBytes[..63];
            ms.WriteByte((byte)labelBytes.Length);
            ms.Write(labelBytes, 0, labelBytes.Length);
        }
        ms.WriteByte(0x00); // Root label

        ushort qtype = (ushort)recordType;
        ms.WriteByte((byte)(qtype >> 8));
        ms.WriteByte((byte)(qtype & 0xFF));
        ms.WriteByte((byte)(qClass >> 8));
        ms.WriteByte((byte)(qClass & 0xFF));

        return ms.ToArray();
    }

    public static string NormalizeQueryName(string queryName, DnsRecordType recordType)
    {
        string trimmed = queryName.Trim().TrimEnd('.');
        if (recordType == DnsRecordType.PTR &&
            IPAddress.TryParse(trimmed, out var ip) &&
            ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            return $"{b[3]}.{b[2]}.{b[1]}.{b[0]}.in-addr.arpa";
        }
        return trimmed;
    }

    public static async Task<DnsQueryResponse> QueryDnsAsync(
        string dnsServerIp,
        string queryName,
        DnsRecordType recordType,
        int timeoutMs,
        CancellationToken cancellationToken,
        ushort qClass = 1)
    {
        int safeTimeout = Math.Clamp(timeoutMs, 300, 5000);
        string cleanServer = dnsServerIp.Trim();
        string cleanQuery = queryName.Trim();

        if (!IPAddress.TryParse(cleanServer, out var serverAddr))
        {
            return new DnsQueryResponse(cleanServer, cleanQuery, recordType, false, -1, "INVALID_SERVER", 0, Array.Empty<DnsAnswerRecord>(), "Geçersiz DNS sunucu IP adresi");
        }

        ushort txId = (ushort)Random.Shared.Next(1, 65535);
        byte[] packet = BuildDnsQueryPacket(txId, cleanQuery, recordType, qClass);
        var sw = Stopwatch.StartNew();

        try
        {
            using var udp = new UdpClient(serverAddr.AddressFamily);
            udp.Connect(serverAddr, 53);
            await udp.SendAsync(packet, cancellationToken);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(safeTimeout);
            var result = await udp.ReceiveAsync(cts.Token);
            sw.Stop();

            return ParseDnsResponse(result.Buffer, cleanServer, cleanQuery, recordType, sw.ElapsedMilliseconds, txId);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            return new DnsQueryResponse(cleanServer, cleanQuery, recordType, false, -1, "TIMEOUT", sw.ElapsedMilliseconds, Array.Empty<DnsAnswerRecord>(), "Zaman aşımı (53/UDP)");
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.ConnectionReset)
        {
            sw.Stop();
            return new DnsQueryResponse(cleanServer, cleanQuery, recordType, false, -1, "CLOSED", sw.ElapsedMilliseconds, Array.Empty<DnsAnswerRecord>(), "Port kapalı (53/UDP)");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new DnsQueryResponse(cleanServer, cleanQuery, recordType, false, -1, "ERROR", sw.ElapsedMilliseconds, Array.Empty<DnsAnswerRecord>(), ex.Message);
        }
    }

    /// <summary>
    /// Hedef IP'nin 53/UDP üzerinde aktif DNS sunucusu olarak yanıt verip vermediğini salt-okunur doğrular.
    /// </summary>
    public static async Task<(bool IsDnsServer, long ElapsedMs, string BannerOrRCode)> ProbeDnsServerAsync(
        string targetIp,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        // CHAOS TXT version.bind sorgusu (standart salt-okunur DNS sunucu doğrulaması; yanıt REFUSED/NOERROR/NXDOMAIN olsa bile geçerli DNS sunucusudur)
        var resp = await QueryDnsAsync(targetIp, "version.bind", DnsRecordType.TXT, timeoutMs, cancellationToken, qClass: 3);
        if (resp.RCode >= 0)
        {
            string ver = resp.Answers.FirstOrDefault()?.Value ?? resp.RCodeName;
            return (true, resp.ElapsedMs, ver);
        }

        // Bazı gömülü router DNS'leri CHAOS sınıfına yanıt vermez; standart IN PTR 127.0.0.1 dene
        var fallback = await QueryDnsAsync(targetIp, "127.0.0.1", DnsRecordType.PTR, timeoutMs, cancellationToken, qClass: 1);
        if (fallback.RCode >= 0)
            return (true, fallback.ElapsedMs, fallback.RCodeName);

        return (false, 0, string.Empty);
    }

    /// <summary>
    /// PTR → Forward A (FCrDNS) tutarlılığını kontrol ederek bayat/çakışan DDNS kayıtlarını tespit eder.
    /// </summary>
    public static async Task<FcrDnsCheckResult> VerifyForwardReverseDnsAsync(
        string ipAddress,
        string? knownPtrName,
        string? dnsServerIp,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        string ptrName = string.Empty;
        bool ptrCameFromDnsServer = false;

        // 1) Öncelikle seçili yerel DNS sunucusundan gerçek PTR kaydını sorgula
        if (!string.IsNullOrWhiteSpace(dnsServerIp))
        {
            var ptrResp = await QueryDnsAsync(dnsServerIp, ipAddress, DnsRecordType.PTR, timeoutMs, cancellationToken);
            string dnsPtr = ptrResp.Answers
                .Where(a => a.Type == DnsRecordType.PTR && !string.IsNullOrWhiteSpace(a.Value))
                .Select(a => a.Value.Trim().TrimEnd('.'))
                .FirstOrDefault() ?? string.Empty;

            if (!string.IsNullOrWhiteSpace(dnsPtr))
            {
                ptrName = dnsPtr;
                ptrCameFromDnsServer = true;
            }
        }

        // 2) DNS sunucusu PTR döndürmediyse, envanterden bilinen PTR / Hostname adını fallback olarak dene
        if (string.IsNullOrWhiteSpace(ptrName))
        {
            string fallback = (knownPtrName ?? string.Empty).Trim().TrimEnd('.');
            if (!string.IsNullOrWhiteSpace(fallback) && !fallback.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
                ptrName = fallback;
        }

        if (string.IsNullOrWhiteSpace(ptrName) || ptrName.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            string srvNote = string.IsNullOrWhiteSpace(dnsServerIp) ? "Sistem DNS" : dnsServerIp;
            return new FcrDnsCheckResult(ipAddress, string.Empty, Array.Empty<string>(), true, $"{srvNote} üzerinde PTR kaydı tanımlı değil");
        }

        var forwardIps = new List<string>();
        if (!string.IsNullOrWhiteSpace(dnsServerIp))
        {
            var aResp = await QueryDnsAsync(dnsServerIp, ptrName, DnsRecordType.A, timeoutMs, cancellationToken);
            foreach (var ans in aResp.Answers)
            {
                if (ans.Type == DnsRecordType.A && !string.IsNullOrWhiteSpace(ans.Value))
                    forwardIps.Add(ans.Value);
            }
        }
        else
        {
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(Math.Clamp(timeoutMs, 400, 2000));
                var addrs = await Dns.GetHostAddressesAsync(ptrName, cts.Token);
                foreach (var a in addrs.Where(x => x.AddressFamily == AddressFamily.InterNetwork))
                    forwardIps.Add(a.ToString());
            }
            catch
            {
                // Çözülemedi
            }
        }

        if (forwardIps.Count == 0)
        {
            string originNote = ptrCameFromDnsServer
                ? $"Bayat DDNS / PTR-A Eksik: DNS PTR={ptrName} için ileri A kaydı bulunamadı"
                : $"DNS PTR Yok (Bilinen Ad={ptrName} için DNS A kaydı bulunamadı)";
            return new FcrDnsCheckResult(
                ipAddress,
                ptrName,
                forwardIps,
                IsConsistent: !ptrCameFromDnsServer, // DNS PTR yoksa yanlış pozitif Bayat DDNS üretme
                Summary: originNote);
        }

        bool match = forwardIps.Any(ip => string.Equals(ip, ipAddress, StringComparison.OrdinalIgnoreCase));
        if (match)
        {
            string okNote = ptrCameFromDnsServer
                ? $"Tutarlı (PTR={ptrName} ↔ A={ipAddress})"
                : $"İleri A Eşleşti ({ptrName} → {ipAddress}, ancak DNS PTR kaydı eksik)";
            return new FcrDnsCheckResult(
                ipAddress,
                ptrName,
                forwardIps,
                IsConsistent: true,
                Summary: okNote);
        }

        return new FcrDnsCheckResult(
            ipAddress,
            ptrName,
            forwardIps,
            IsConsistent: false,
            Summary: $"Bayat DDNS / PTR-A Uyuşmazlığı: {ptrName} → A={string.Join(", ", forwardIps)} (Beklenen: {ipAddress})");
    }

    public static readonly DnsRecordType[] AllQueryableRecordTypes =
    {
        DnsRecordType.A,
        DnsRecordType.AAAA,
        DnsRecordType.PTR,
        DnsRecordType.CNAME,
        DnsRecordType.SRV,
        DnsRecordType.TXT,
        DnsRecordType.SOA,
        DnsRecordType.NS
    };

    /// <summary>
    /// Tek bir hedef için tüm olası DNS kayıt tiplerini (A, AAAA, PTR, CNAME, SRV, TXT, SOA, NS) salt-okunur sorgular.
    /// Hedef IPv4 ise önce PTR alır, PTR döndüyse o hostname için tüm ileri kayıt ihtimallerini de sorgular.
    /// </summary>
    public static async Task<IReadOnlyList<DnsQueryResponse>> QueryAllRecordTypesAsync(
        string dnsServerIp,
        string queryNameOrIp,
        int timeoutMs,
        CancellationToken cancellationToken,
        bool includeEmptyResponses = true)
    {
        var results = new List<DnsQueryResponse>();
        string clean = queryNameOrIp.Trim();

        if (IPAddress.TryParse(clean, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var ptrResp = await QueryDnsAsync(dnsServerIp, clean, DnsRecordType.PTR, timeoutMs, cancellationToken);
            if (includeEmptyResponses || ptrResp.Answers.Count > 0)
                results.Add(ptrResp);

            var ptrHosts = ptrResp.Answers
                .Where(a => a.Type == DnsRecordType.PTR && !string.IsNullOrWhiteSpace(a.Value))
                .Select(a => a.Value.Trim().TrimEnd('.'))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (string host in ptrHosts)
            {
                DnsRecordType[] forwardTypes = { DnsRecordType.A, DnsRecordType.AAAA, DnsRecordType.CNAME, DnsRecordType.SRV, DnsRecordType.TXT, DnsRecordType.SOA, DnsRecordType.NS };
                var fwdTasks = forwardTypes.Select(t => QueryDnsAsync(dnsServerIp, host, t, timeoutMs, cancellationToken)).ToList();
                var fwdResponses = await Task.WhenAll(fwdTasks);
                foreach (var r in fwdResponses)
                {
                    if (includeEmptyResponses || r.Answers.Count > 0)
                        results.Add(r);
                }
            }

            return results;
        }

        // Hostname / Domain: tüm 8 kayıt tipini (A, AAAA, PTR, CNAME, SRV, TXT, SOA, NS) paralel salt-okunur sorgula
        var tasks = AllQueryableRecordTypes.Select(t => QueryDnsAsync(dnsServerIp, clean, t, timeoutMs, cancellationToken)).ToList();
        var allResponses = await Task.WhenAll(tasks);

        foreach (var resp in allResponses)
        {
            if (includeEmptyResponses || resp.Answers.Count > 0)
                results.Add(resp);
        }

        if (results.Count == 0 && allResponses.Length > 0)
            results.Add(allResponses[0]);

        return results;
    }

    /// <summary>
    /// Birden fazla yerel DNS sunucusundan dönen yanıtların tutarlı olup olmadığını değerlendirir (replikasyon farkı tespiti).
    /// </summary>
    public static (bool HasMismatch, string Summary) EvaluateReplicationConsistency(IReadOnlyList<DnsQueryResponse> responses)
    {
        var successful = responses.Where(r => r.Success && r.RCode == 0).ToList();
        if (successful.Count <= 1)
            return (false, successful.Count == 1 ? "Tek sunucu yanıtladı" : "Yanıt yok");

        var signatureSets = successful
            .Select(r => string.Join("|", r.Answers.Select(a => a.Value.Trim().ToLowerInvariant()).OrderBy(x => x)))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (signatureSets.Count > 1)
            return (true, "DNS Replikasyon Farkı! Sunucular farklı kayıt döndürüyor");

        return (false, $"Tutarlı ({successful.Count} sunucu aynı kaydı döndürdü)");
    }

    public static async Task<IReadOnlyList<(string ServiceName, DnsAnswerRecord Record, string ResolvedIp)>> DiscoverActiveDirectorySrvAsync(
        string dnsServerIp,
        string domain,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        string cleanDomain = domain.Trim().TrimStart('.').TrimEnd('.');
        string[] srvPrefixes =
        {
            "_ldap._tcp",
            "_kerberos._tcp",
            "_gc._tcp",
            "_kpasswd._tcp",
            "_ntp._udp"
        };

        var results = new List<(string ServiceName, DnsAnswerRecord Record, string ResolvedIp)>();
        foreach (string prefix in srvPrefixes)
        {
            string fqdn = string.IsNullOrWhiteSpace(cleanDomain) ? prefix : $"{prefix}.{cleanDomain}";
            var resp = await QueryDnsAsync(dnsServerIp, fqdn, DnsRecordType.SRV, timeoutMs, cancellationToken);
            if (!resp.Success || resp.Answers.Count == 0)
                continue;

            foreach (var rec in resp.Answers.Where(a => a.Type == DnsRecordType.SRV))
            {
                string resolvedIp = "—";
                if (!string.IsNullOrWhiteSpace(rec.SrvTarget))
                {
                    var aResp = await QueryDnsAsync(dnsServerIp, rec.SrvTarget, DnsRecordType.A, Math.Min(timeoutMs, 1000), cancellationToken);
                    var ips = aResp.Answers.Where(a => a.Type == DnsRecordType.A).Select(a => a.Value).ToList();
                    if (ips.Count > 0)
                        resolvedIp = string.Join(", ", ips);
                }

                results.Add((prefix, rec, resolvedIp));
            }
        }

        return results;
    }

    public static DnsQueryResponse ParseDnsResponse(
        byte[] packet,
        string dnsServer,
        string queryName,
        DnsRecordType recordType,
        long elapsedMs,
        ushort? expectedTxId = null)
    {
        if (packet is null || packet.Length < 12)
        {
            return new DnsQueryResponse(dnsServer, queryName, recordType, false, -1, "MALFORMED", elapsedMs, Array.Empty<DnsAnswerRecord>(), "Eksik DNS yanıt paketi");
        }

        ushort txId = (ushort)((packet[0] << 8) | packet[1]);
        if (expectedTxId.HasValue && txId != expectedTxId.Value)
        {
            return new DnsQueryResponse(dnsServer, queryName, recordType, false, -1, "TX_MISMATCH", elapsedMs, Array.Empty<DnsAnswerRecord>(), "Transaction ID uyuşmazlığı");
        }

        int flags = (packet[2] << 8) | packet[3];
        int rcode = flags & 0x000F;
        string rcodeName = DescribeRCode(rcode);

        int qdCount = (packet[4] << 8) | packet[5];
        int anCount = (packet[6] << 8) | packet[7];

        int pos = 12;
        for (int i = 0; i < qdCount; i++)
        {
            if (!SkipDnsName(packet, ref pos) || pos + 4 > packet.Length)
                return new DnsQueryResponse(dnsServer, queryName, recordType, rcode == 0, rcode, rcodeName, elapsedMs, Array.Empty<DnsAnswerRecord>());
            pos += 4; // QTYPE + QCLASS
        }

        var answers = new List<DnsAnswerRecord>();
        for (int i = 0; i < anCount; i++)
        {
            if (pos >= packet.Length)
                break;

            string rrName = ReadDnsName(packet, ref pos);
            if (pos + 10 > packet.Length)
                break;

            ushort rrTypeRaw = (ushort)((packet[pos] << 8) | packet[pos + 1]);
            pos += 4; // TYPE + CLASS
            uint ttl = ((uint)packet[pos] << 24)
                     | ((uint)packet[pos + 1] << 16)
                     | ((uint)packet[pos + 2] << 8)
                     | packet[pos + 3];
            pos += 4;
            ushort rdLen = (ushort)((packet[pos] << 8) | packet[pos + 1]);
            pos += 2;

            if (pos + rdLen > packet.Length)
                break;

            int rdataStart = pos;
            var rrType = Enum.IsDefined(typeof(DnsRecordType), rrTypeRaw)
                ? (DnsRecordType)rrTypeRaw
                : recordType;

            int? srvPrio = null, srvWeight = null, srvPort = null;
            string? srvTarget = null;
            string value = ParseRData(packet, rdataStart, rdLen, rrTypeRaw, ref srvPrio, ref srvWeight, ref srvPort, ref srvTarget);

            answers.Add(new DnsAnswerRecord(rrName, rrType, ttl, value, srvPrio, srvWeight, srvPort, srvTarget));
            pos = rdataStart + rdLen;
        }

        return new DnsQueryResponse(dnsServer, queryName, recordType, rcode == 0, rcode, rcodeName, elapsedMs, answers);
    }

    /// <summary>
    /// Pasif yakalanan UDP 53 (DNS / RFC 2136 DDNS Update) çerçevesinin üstbilgisini ve ilk soru adını ayrıştırır.
    /// </summary>
    public static (bool IsValid, bool IsResponse, int Opcode, int RCode, string RCodeName, string QuestionName) TryParsePassiveDnsHeader(
        byte[] payload, int offset, int length)
    {
        if (length < 12 || offset + length > payload.Length)
            return (false, false, 0, 0, string.Empty, string.Empty);

        byte[] slice = new byte[length];
        Buffer.BlockCopy(payload, offset, slice, 0, length);

        int flags = (slice[2] << 8) | slice[3];
        bool isResponse = (flags & 0x8000) != 0;
        int opcode = (flags >> 11) & 0x0F; // 0 = Query, 5 = RFC 2136 Dynamic Update
        int rcode = flags & 0x0F;
        int qdCount = (slice[4] << 8) | slice[5];

        string qName = string.Empty;
        if (qdCount > 0)
        {
            int pos = 12;
            qName = ReadDnsName(slice, ref pos);
        }

        return (true, isResponse, opcode, rcode, DescribeRCode(rcode), qName);
    }

    public static string DescribeRCode(int rcode) => rcode switch
    {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => $"RCODE({rcode})"
    };

    /// <summary>
    /// Verilen IP listesinde %100 salt-okunur DNS (53/UDP) sorgusuyla aktif yerel DNS sunucularını otomatik keşfeder.
    /// </summary>
    public static async Task<IReadOnlyList<(string IpAddress, long ElapsedMs, string BannerOrRCode)>> DiscoverDnsServersAsync(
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

        var found = new System.Collections.Concurrent.ConcurrentBag<(string IpAddress, long ElapsedMs, string BannerOrRCode)>();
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
                var (isDns, elapsedMs, banner) = await ProbeDnsServerAsync(ip, safeTimeout, cancellationToken);
                if (isDns)
                    found.Add((ip, elapsedMs, banner));

                int done = Interlocked.Increment(ref completed);
                if (done == total || done % 8 == 0 || isDns)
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

    private static string ParseRData(
        byte[] packet,
        int start,
        int len,
        ushort rrType,
        ref int? srvPrio,
        ref int? srvWeight,
        ref int? srvPort,
        ref string? srvTarget)
    {
        switch (rrType)
        {
            case (ushort)DnsRecordType.A when len == 4:
                return $"{packet[start]}.{packet[start + 1]}.{packet[start + 2]}.{packet[start + 3]}";

            case (ushort)DnsRecordType.AAAA when len == 16:
                return new IPAddress(packet.AsSpan(start, 16)).ToString();

            case (ushort)DnsRecordType.PTR:
            case (ushort)DnsRecordType.CNAME:
            case (ushort)DnsRecordType.NS:
            {
                int p = start;
                return ReadDnsName(packet, ref p);
            }

            case (ushort)DnsRecordType.TXT:
            {
                var sb = new StringBuilder();
                int p = start;
                int end = start + len;
                while (p < end)
                {
                    int txtLen = packet[p++];
                    if (p + txtLen > end)
                        txtLen = end - p;
                    if (txtLen > 0)
                    {
                        if (sb.Length > 0) sb.Append(' ');
                        sb.Append(Encoding.UTF8.GetString(packet, p, txtLen));
                        p += txtLen;
                    }
                }
                return sb.ToString();
            }

            case (ushort)DnsRecordType.SRV when len >= 7:
            {
                srvPrio = (packet[start] << 8) | packet[start + 1];
                srvWeight = (packet[start + 2] << 8) | packet[start + 3];
                srvPort = (packet[start + 4] << 8) | packet[start + 5];
                int p = start + 6;
                srvTarget = ReadDnsName(packet, ref p);
                return $"{srvTarget}:{srvPort} (Prio={srvPrio}, W={srvWeight})";
            }

            case (ushort)DnsRecordType.SOA when len >= 22:
            {
                int p = start;
                string mname = ReadDnsName(packet, ref p);
                string rname = ReadDnsName(packet, ref p);
                uint serial = p + 4 <= start + len
                    ? ((uint)packet[p] << 24) | ((uint)packet[p + 1] << 16) | ((uint)packet[p + 2] << 8) | packet[p + 3]
                    : 0;
                return $"MNAME={mname}, RNAME={rname}, Serial={serial}";
            }

            default:
                return BitConverter.ToString(packet, start, Math.Min(len, 16));
        }
    }

    private static bool SkipDnsName(byte[] packet, ref int pos)
    {
        int safety = 0;
        while (pos < packet.Length && safety++ < 128)
        {
            byte len = packet[pos];
            if (len == 0)
            {
                pos++;
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                pos += 2;
                return pos <= packet.Length;
            }
            pos += 1 + len;
        }
        return false;
    }

    private static string ReadDnsName(byte[] packet, ref int pos)
    {
        var labels = new List<string>();
        int current = pos;
        bool jumped = false;
        int safety = 0;

        while (current < packet.Length && safety++ < 128)
        {
            byte len = packet[current];
            if (len == 0)
            {
                if (!jumped)
                    pos = current + 1;
                break;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (current + 1 >= packet.Length)
                    break;
                int ptr = ((len & 0x3F) << 8) | packet[current + 1];
                if (!jumped)
                    pos = current + 2;
                jumped = true;
                current = ptr;
                continue;
            }

            current++;
            if (current + len > packet.Length)
                break;
            labels.Add(Encoding.ASCII.GetString(packet, current, len));
            current += len;
            if (!jumped)
                pos = current;
        }

        return string.Join(".", labels);
    }
}
