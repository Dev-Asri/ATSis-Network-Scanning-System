using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using ATSisNetworkScanningSystem.Core.Fingerprinting;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// HTTP/HTTPS (80, 443, 8080, 8443, 8000/TCP) salt-okunur başlık, HTML &lt;title&gt; ve X.509 sertifika kimlik okuma modülü.
/// Yalnızca aynı IP/host içinde kalmak şartıyla en fazla 3 adet 3xx yönlendirmesini izler (G2).
/// Geçici başlıklar (Opening..., Loading... vb.) ham özette tutulur ancak WebTitle sütununa yazılmaz.
/// </summary>
public sealed partial class HttpTlsProbe : IProtocolProbe
{
    private static readonly (int Port, bool IsHttps)[] WebEndpoints =
    {
        (80, false),
        (443, true),
        (8080, false),
        (8443, true),
        (8000, false)
    };

    private static readonly int[] Ports = { 80, 443, 8080, 8443, 8000 };

    public string ProtocolName => "HTTP/HTTPS";
    public IReadOnlyList<int> DefinedPorts => Ports;

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        return config.EnableHttpTls &&
               !string.IsNullOrWhiteSpace(device.IpAddress) &&
               device.IpAddress != "0.0.0.0";
    }

    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        foreach (var (port, isHttps) in WebEndpoints)
        {
            cancellationToken.ThrowIfCancellationRequested();
            bool open = await SocketProbeHelper.ProbeAndRecordTcpPortAsync(
                device,
                port,
                Math.Min(config.SocketTimeoutMs, 850),
                cancellationToken);

            if (!open)
                continue;

            device.AddProtocol(isHttps ? $"HTTPS ({port})" : $"HTTP ({port})");
            await ProbeWebEndpointAsync(device, port, isHttps, config.SocketTimeoutMs, onLog, cancellationToken);
        }
    }

    private static async Task ProbeWebEndpointAsync(
        DiscoveredDevice device,
        int port,
        bool isHttps,
        int timeoutMs,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        string scheme = isHttps ? "https" : "http";
        string prefixLabel = isHttps ? $"HTTPS ({port})" : $"HTTP ({port})";

        string? certSubjectCn = null;
        string? certSubjectFull = null;
        string? certIssuer = null;
        string? certValidUntil = null;

        using var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            CheckCertificateRevocationList = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
            {
                if (cert is not null && string.IsNullOrWhiteSpace(certSubjectCn))
                {
                    using var cert2 = new X509Certificate2(cert);
                    certSubjectFull = cert2.Subject;
                    certSubjectCn = ExtractCommonName(cert2.Subject);
                    certIssuer = ExtractCommonName(cert2.Issuer);
                    certValidUntil = cert2.NotAfter.ToString("yyyy-MM-dd");
                }
                return true;
            }
        };

        using var httpClient = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMilliseconds(Math.Clamp(timeoutMs * 2, 1200, 2600))
        };
        httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("ATSis-Network-Scanning-System-ReadOnly/1.0");

        try
        {
            var currentUri = new Uri($"{scheme}://{device.IpAddress}:{port}/");
            HttpResponseMessage? response = null;

            // En fazla 3 adet 3xx yönlendirmesini yalnızca aynı IP/host içinde izle (HTTPS->HTTP 307 dahil)
            for (int hop = 0; hop <= 3; hop++)
            {
                response?.Dispose();
                using var request = new HttpRequestMessage(HttpMethod.Get, currentUri);
                response = await httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);

                int status = (int)response.StatusCode;
                if (status is 301 or 302 or 303 or 307 or 308 &&
                    hop < 3 &&
                    response.Headers.Location is not null)
                {
                    var nextUri = response.Headers.Location.IsAbsoluteUri
                        ? response.Headers.Location
                        : new Uri(currentUri, response.Headers.Location);

                    // Yönlendirme bilgisini her durumda kaydet (HTTPS -> HTTP downgrade uyarısı için kritik)
                    if (nextUri.Scheme == Uri.UriSchemeHttp || nextUri.Scheme == Uri.UriSchemeHttps)
                    {
                        device.SetFinding("HTTP / TLS", $"{prefixLabel} Yönlendirme ({status})", nextUri.ToString());

                        // Güvenlik: Yalnızca aynı hedef IP/host üzerindeki yönlendirmeleri takip et
                        if (string.Equals(nextUri.Host, device.IpAddress, StringComparison.OrdinalIgnoreCase))
                        {
                            currentUri = nextUri;
                            continue;
                        }
                    }
                }

                break;
            }

            if (response is null)
                return;

            using (response)
            {
                device.SetFinding("HTTP / TLS", $"{prefixLabel} Durum Kodu", $"{(int)response.StatusCode} {response.ReasonPhrase}");

                if (response.Headers.Server is { Count: > 0 })
                {
                    string serverHeader = string.Join(" ", response.Headers.Server.Select(s => s.ToString())).Trim();
                    device.SetFinding("HTTP / TLS", $"{prefixLabel} Server Başlığı", serverHeader);
                }
                else if (response.Headers.TryGetValues("Server", out var rawServer))
                {
                    device.SetFinding("HTTP / TLS", $"{prefixLabel} Server Başlığı", string.Join(", ", rawServer));
                }

                if (response.Headers.Date.HasValue)
                {
                    double driftSec = (response.Headers.Date.Value.UtcDateTime - DateTime.UtcNow).TotalSeconds;
                    if (Math.Abs(driftSec) >= 10.0)
                    {
                        device.SetFinding("HTTP / TLS", "HTTP Date Saat Sapması", $"{driftSec:+0.0;-0.0} sn");
                        device.AddWarning($"Saat Sapması (HTTP Date: {driftSec:+0.0;-0.0} sn)");
                    }
                }

                if (isHttps && !string.IsNullOrWhiteSpace(certSubjectCn))
                {
                    if (string.IsNullOrWhiteSpace(device.TlsCommonName))
                        device.TlsCommonName = certSubjectCn;

                    device.SetFinding("HTTP / TLS", "TLS Sertifika CN", certSubjectCn);
                    device.SetFinding("HTTP / TLS", "TLS Sertifika Subject", certSubjectFull);
                    device.SetFinding("HTTP / TLS", "TLS Sertifika Issuer", certIssuer);
                    device.SetFinding("HTTP / TLS", "TLS Geçerlilik Bitişi", certValidUntil);
                }

                await using var bodyStream = await response.Content.ReadAsStreamAsync(cancellationToken);
                byte[] buffer = new byte[24 * 1024];
                int totalRead = 0;
                while (totalRead < buffer.Length)
                {
                    int n = await bodyStream.ReadAsync(buffer.AsMemory(totalRead, buffer.Length - totalRead), cancellationToken);
                    if (n <= 0)
                        break;
                    totalRead += n;
                }

                if (totalRead > 0)
                {
                    string html = Encoding.UTF8.GetString(buffer, 0, totalRead);
                    var titleMatch = HtmlTitleRegex().Match(html);
                    if (titleMatch.Success)
                    {
                        string title = WebUtility.HtmlDecode(titleMatch.Groups[1].Value)
                            .Replace("\r", " ")
                            .Replace("\n", " ")
                            .Trim();

                        if (!string.IsNullOrWhiteSpace(title))
                        {
                            device.SetFinding("HTTP / TLS", $"{prefixLabel} HTML <title>", title);
                            // Geçici/jenerik başlıklar (Opening..., IIS Windows vb.) WebTitle sütununa yazılmaz (G2)
                            if (!ClassificationRules.IsTransientWebTitle(title) &&
                                (string.IsNullOrWhiteSpace(device.WebTitle) || isHttps))
                            {
                                device.WebTitle = title;
                            }
                        }
                    }
                }
            }

            onLog(new LogEntry
            {
                Severity = LogSeverity.Info,
                Module = "HTTP/TLS",
                Message = $"{device.IpAddress}:{port} web arayüzü okundu{(isHttps && !string.IsNullOrWhiteSpace(certSubjectCn) ? $" (TLS CN: {certSubjectCn})" : "")}."
            });
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            if (isHttps && !string.IsNullOrWhiteSpace(certSubjectCn))
            {
                if (string.IsNullOrWhiteSpace(device.TlsCommonName))
                    device.TlsCommonName = certSubjectCn;
                device.SetFinding("HTTP / TLS", "TLS Sertifika CN", certSubjectCn);
                device.SetFinding("HTTP / TLS", "TLS Sertifika Subject", certSubjectFull);
                device.SetFinding("HTTP / TLS", "TLS Sertifika Issuer", certIssuer);
            }
        }
    }

    private static string ExtractCommonName(string distinguishedName)
    {
        if (string.IsNullOrWhiteSpace(distinguishedName))
            return string.Empty;

        var match = CnRegex().Match(distinguishedName);
        return match.Success ? match.Groups[1].Value.Trim() : distinguishedName.Trim();
    }

    [GeneratedRegex(@"<title[^>]*>(.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex HtmlTitleRegex();

    [GeneratedRegex(@"CN\s*=\s*([^,;]+)", RegexOptions.IgnoreCase)]
    private static partial Regex CnRegex();
}
