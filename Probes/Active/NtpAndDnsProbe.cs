using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// %100 salt-okunur NTP (123/UDP — Stratum, RefID, Saat Sapması/Clock Drift) ve
/// Yerel DNS / DDNS (53/UDP sunucu tespiti, yetkisiz DNS uyarısı ve FCrDNS PTR↔A bayat DDNS denetimi) yoklama modülü.
/// </summary>
public sealed class NtpAndDnsProbe : IProtocolProbe
{
    public string ProtocolName => "NTP & DNS/DDNS";
    public IReadOnlyList<int> DefinedPorts => new[] { 53, 123 };

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        return (config.EnableNtp || config.EnableDnsAudit) &&
               !string.IsNullOrWhiteSpace(device.IpAddress) &&
               device.IpAddress != "0.0.0.0";
    }

    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> log,
        CancellationToken cancellationToken)
    {
        int udpTimeout = Math.Clamp(config.SocketTimeoutMs, 600, 1200);

        // 1. Salt-Okunur NTP (123/UDP) Zaman Sunucusu ve Clock Drift Denetimi
        if (config.EnableNtp)
        {
            var ntp = await NtpDiagnosticsService.QueryNtpAsync(device.IpAddress, udpTimeout, cancellationToken);
            if (ntp.Success)
            {
                device.AddProtocol("NTP (123)");
                device.AddRole("NTP Zaman Sunucusu");
                device.SetFinding("NTP", "Stratum", ntp.Stratum.ToString());
                device.SetFinding("NTP", "Reference ID", ntp.ReferenceId);
                device.SetFinding("NTP", "Leap Durumu", NtpDiagnosticsService.DescribeLeapIndicator(ntp.LeapIndicator));
                if (ntp.ServerUtcTime.HasValue)
                    device.SetFinding("NTP", "Sunucu Saati (UTC)", ntp.ServerUtcTime.Value.ToString("yyyy-MM-dd HH:mm:ss"));
                if (ntp.OffsetMs.HasValue)
                    device.SetFinding("NTP", "Saat Sapması (Offset)", $"{ntp.OffsetMs.Value:+0.0;-0.0;0.0} ms");
                if (ntp.DelayMs.HasValue)
                    device.SetFinding("NTP", "Ağ Gecikmesi (Delay)", $"{ntp.DelayMs.Value:0.0} ms");
                if (ntp.RootDispersionMs.HasValue)
                    device.SetFinding("NTP", "Root Dispersion", $"{ntp.RootDispersionMs.Value:0.0} ms");

                if (!ntp.IsSynchronized)
                {
                    device.AddWarning($"NTP Senkron Değil (Stratum={ntp.Stratum}, Leap={ntp.LeapIndicator})");
                }
                else if (ntp.OffsetMs.HasValue && Math.Abs(ntp.OffsetMs.Value) >= 1000.0)
                {
                    double driftSec = ntp.OffsetMs.Value / 1000.0;
                    device.AddWarning($"Saat Sapması (Clock Drift: {driftSec:+0.0;-0.0} sn)");
                }
            }
        }

        // 2. Salt-Okunur Yerel DNS (53/UDP) Sunucu Keşfi & Bayat DDNS (PTR↔A) Doğrulaması
        if (config.EnableDnsAudit)
        {
            var (isDns, dnsMs, bannerOrRcode) = await DnsDiagnosticsService.ProbeDnsServerAsync(
                device.IpAddress, udpTimeout, cancellationToken);

            if (isDns)
            {
                device.AddProtocol("DNS (53)");
                device.AddRole("Yerel DNS Sunucusu");
                device.SetFinding("DNS", "Yanıt Süresi", $"{dnsMs} ms");
                if (!string.IsNullOrWhiteSpace(bannerOrRcode))
                    device.SetFinding("DNS", "Sunucu Yanıtı / Sürüm", bannerOrRcode);

                var knownDns = config.SelectedAdapter?.DnsServerAddresses ?? Array.Empty<string>();
                var knownGws = config.SelectedAdapter?.GatewayIpAddresses ?? Array.Empty<string>();
                bool isKnownExpected =
                    knownDns.Any(ip => string.Equals(ip, device.IpAddress, StringComparison.OrdinalIgnoreCase)) ||
                    knownGws.Any(ip => string.Equals(ip, device.IpAddress, StringComparison.OrdinalIgnoreCase));

                if (knownDns.Count > 0 && !isKnownExpected)
                {
                    device.AddWarning("Yetkisiz / Bilinmeyen DNS Sunucusu (53/UDP)");
                }
            }

            // Bayat DDNS (FCrDNS: PTR → Forward A) Tutarlılık Kontrolü
            if (!string.IsNullOrWhiteSpace(device.DnsPtrName) &&
                !device.DnsPtrName.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
            {
                string? primaryDns = config.SelectedAdapter?.DnsServerAddresses.FirstOrDefault();
                var fcr = await DnsDiagnosticsService.VerifyForwardReverseDnsAsync(
                    device.IpAddress,
                    device.DnsPtrName,
                    primaryDns,
                    udpTimeout,
                    cancellationToken);

                device.SetFinding("DNS / DDNS", "FCrDNS (PTR↔A) Kontrolü", fcr.Summary);
                if (!fcr.IsConsistent)
                {
                    device.AddWarning(fcr.Summary);
                }
            }
        }
    }
}
