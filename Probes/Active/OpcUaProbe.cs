using Opc.Ua;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// OPC UA (4840/TCP) salt-okunur GetEndpoints ve (DiscoveryServer için) FindServers keşif modülü (G13).
/// KESİN OT KURALI: Hiçbir OPC UA oturumu (Session) açılmaz, yazma yapılmaz; yalnızca DiscoveryClient kullanılır.
/// </summary>
public sealed class OpcUaProbe : IProtocolProbe
{
    private static readonly int[] Ports = { 4840 };

    public string ProtocolName => "OPC UA";
    public IReadOnlyList<int> DefinedPorts => Ports;

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        return config.EnableOpcUa &&
               !string.IsNullOrWhiteSpace(device.IpAddress) &&
               device.IpAddress != "0.0.0.0";
    }

    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        bool portOpen = await SocketProbeHelper.ProbeAndRecordTcpPortAsync(
            device,
            4840,
            config.SocketTimeoutMs,
            cancellationToken);

        if (!portOpen)
            return;

        device.AddProtocol("OPC UA (4840)");

        DiscoveryClient? discoveryClient = null;
        try
        {
            var discoveryUri = new Uri($"opc.tcp://{device.IpAddress}:4840");
            var endpointConfig = EndpointConfiguration.Create();
            endpointConfig.OperationTimeout = Math.Clamp(config.SocketTimeoutMs * 2, 1600, 3000);

            discoveryClient = DiscoveryClient.Create(discoveryUri, endpointConfig);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(endpointConfig.OperationTimeout + 300);

            var endpoints = await discoveryClient.GetEndpointsAsync(null, cts.Token);
            if (endpoints is null || endpoints.Count == 0)
            {
                device.SetFinding("OPC UA", "Servis Durumu", "OPC UA Port 4840 Açık (Endpoint listesi boş)");
                return;
            }

            var primary = endpoints[0];
            string appName = primary.Server?.ApplicationName?.Text ?? string.Empty;
            string productUri = primary.Server?.ProductUri ?? string.Empty;
            string serverUri = primary.Server?.ApplicationUri ?? string.Empty;
            var appTypeEnum = primary.Server?.ApplicationType ?? ApplicationType.Server;
            string appType = appTypeEnum.ToString();

            var rawPolicyUris = endpoints.Select(ep => ep.SecurityPolicyUri).ToList();
            var securityPolicies = endpoints
                .Select(ep => $"{ShortPolicyName(ep.SecurityPolicyUri)} ({ep.SecurityMode})")
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            device.SetFinding("OPC UA", "Endpoint URL", primary.EndpointUrl);
            device.SetFinding("OPC UA", "ApplicationName", appName);
            device.SetFinding("OPC UA", "ProductUri", productUri);
            device.SetFinding("OPC UA", "ServerUri (ApplicationUri)", serverUri);
            device.SetFinding("OPC UA", "ApplicationType", appType);
            device.SetFinding("OPC UA", "Security Policies", string.Join(", ", securityPolicies));
            device.SetFinding("OPC UA", "Endpoint Sayısı", endpoints.Count.ToString());

            // G13: Eski güvenlik politikaları (Basic128Rsa15 veya Basic256) etkinse Uyarılar sütununa ekle
            if (HasDeprecatedSecurityPolicies(rawPolicyUris))
            {
                device.AddWarning("Eski OPC UA güvenlik politikaları etkin");
            }

            // G13: ApplicationType == DiscoveryServer (LDS) ise oturum açmadan FindServers çağır
            if (appTypeEnum == ApplicationType.DiscoveryServer)
            {
                try
                {
                    var servers = await discoveryClient.FindServersAsync(null, cts.Token);
                    if (servers is { Count: > 0 })
                    {
                        var serverSummaries = servers
                            .Select(s =>
                            {
                                string name = s.ApplicationName?.Text ?? s.ApplicationUri ?? "Bilinmeyen Sunucu";
                                string urls = s.DiscoveryUrls is { Count: > 0 } ? string.Join(", ", s.DiscoveryUrls) : "—";
                                return $"{name} [{urls}]";
                            })
                            .Distinct(StringComparer.OrdinalIgnoreCase)
                            .ToList();

                        device.SetFinding("OPC UA", "FindServers Sayısı", serverSummaries.Count.ToString());
                        device.SetFinding("OPC UA", "Kayıtlı Sunucular (FindServers)", string.Join(", ", serverSummaries));
                    }
                }
                catch
                {
                    // FindServers kısıtlıysa sessizce geç
                }
            }

            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "OPC UA",
                Message = $"{device.IpAddress}:4840 GetEndpoints okundu ({appName}, {endpoints.Count} endpoint)."
            });
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            device.SetFinding("OPC UA", "Servis Durumu", $"Port 4840 Açık (GetEndpoints yanıt vermedi: {ex.GetType().Name})");
            onLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "OPC UA",
                Message = $"{device.IpAddress}:4840 GetEndpoints uyarısı: {ex.Message}"
            });
        }
        finally
        {
            if (discoveryClient is not null)
            {
                try { discoveryClient.Close(); } catch { }
                try { discoveryClient.Dispose(); } catch { }
            }
        }
    }

    /// <summary>
    /// Verilen OPC UA SecurityPolicyUri veya kısa politika adları içinde kullanımdan kaldırılmış
    /// Basic128Rsa15 veya Basic256 politikası bulunup bulunmadığını denetler (Basic256Sha256 hariç) (G13).
    /// </summary>
    public static bool HasDeprecatedSecurityPolicies(IEnumerable<string?> policyUris)
    {
        foreach (var raw in policyUris)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            string shortName = ShortPolicyName(raw).Trim();
            // "Basic256 (Sign)" gibi formatlanmış dizgelerde ilk token'ı al
            int spaceIdx = shortName.IndexOf(' ');
            if (spaceIdx > 0)
                shortName = shortName[..spaceIdx];

            if (string.Equals(shortName, "Basic128Rsa15", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(shortName, "Basic256", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string ShortPolicyName(string? uri)
    {
        if (string.IsNullOrWhiteSpace(uri))
            return "Unknown";

        int hashIdx = uri.LastIndexOf('#');
        return hashIdx >= 0 && hashIdx + 1 < uri.Length ? uri[(hashIdx + 1)..] : uri;
    }
}
