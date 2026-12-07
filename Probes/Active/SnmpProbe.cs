using System.Net;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// SNMPv2c (161/UDP) salt-okunur GET modülü.
/// Yalnızca sysDescr, sysObjectID, sysUpTime ve sysName OID'lerini okur; SNMP SET kesinlikle gönderilmez.
/// </summary>
public sealed class SnmpProbe : IProtocolProbe
{
    private static readonly int[] Ports = { 161 };

    private const string OidSysDescr = "1.3.6.1.2.1.1.1.0";
    private const string OidSysObjectId = "1.3.6.1.2.1.1.2.0";
    private const string OidSysUpTime = "1.3.6.1.2.1.1.3.0";
    private const string OidSysName = "1.3.6.1.2.1.1.5.0";

    private readonly OfflineLookupService _lookupService;

    public SnmpProbe(OfflineLookupService lookupService)
    {
        _lookupService = lookupService;
    }

    public string ProtocolName => "SNMPv2c";
    public IReadOnlyList<int> DefinedPorts => Ports;

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        return config.EnableSnmp &&
               !string.IsNullOrWhiteSpace(device.IpAddress) &&
               device.IpAddress != "0.0.0.0";
    }

    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(device.IpAddress, out var ip))
            return;

        var variables = new List<Variable>
        {
            new(new ObjectIdentifier(OidSysDescr)),
            new(new ObjectIdentifier(OidSysObjectId)),
            new(new ObjectIdentifier(OidSysUpTime)),
            new(new ObjectIdentifier(OidSysName))
        };

        try
        {
            var community = new OctetString(string.IsNullOrWhiteSpace(config.SnmpCommunity) ? "public" : config.SnmpCommunity);
            var endpoint = new IPEndPoint(ip, 161);

            IList<Variable>? response = null;
            // UDP güvenilirliği: ilk pakete yanıt gelmezse 1 kez tekrar dene (salt-okunur SNMPv2c GET)
            for (int attempt = 0; attempt < 2; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                attemptCts.CancelAfter(attempt == 0 ? config.SocketTimeoutMs : Math.Min(config.SocketTimeoutMs, 650));

                try
                {
                    response = await Messenger.GetAsync(
                        VersionCode.V2,
                        endpoint,
                        community,
                        variables,
                        attemptCts.Token);

                    if (response is { Count: > 0 })
                        break;
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && attempt == 0)
                {
                    // İlk deneme zaman aşımı -> 1 kez tekrar dene
                }
                catch (System.Net.Sockets.SocketException)
                {
                    // ICMP Port Unreachable -> tekrar denemeye gerek yok
                    return;
                }
            }

            if (response is null || response.Count == 0)
                return;

            device.AddOpenPort(161);
            device.AddProtocol("SNMPv2c");

            string sysDescr = string.Empty;
            string sysObjectId = string.Empty;
            string sysUpTime = string.Empty;
            string sysName = string.Empty;

            foreach (var v in response)
            {
                if (v.Data is null || v.Data.TypeCode is SnmpType.NoSuchObject or SnmpType.NoSuchInstance)
                    continue;

                string oid = v.Id.ToString().TrimStart('.');
                string val = v.Data.ToString() ?? string.Empty;

                switch (oid)
                {
                    case OidSysDescr:
                        sysDescr = val;
                        break;
                    case OidSysObjectId:
                        sysObjectId = val;
                        break;
                    case OidSysUpTime:
                        sysUpTime = val;
                        break;
                    case OidSysName:
                        sysName = val;
                        break;
                }
            }

            device.SetFinding("SNMP", "sysDescr (1.3.6.1.2.1.1.1.0)", sysDescr);
            device.SetFinding("SNMP", "sysObjectID (1.3.6.1.2.1.1.2.0)", sysObjectId);
            device.SetFinding("SNMP", "sysUpTime (1.3.6.1.2.1.1.3.0)", sysUpTime);
            device.SetFinding("SNMP", "sysName (1.3.6.1.2.1.1.5.0)", sysName);

            if (!string.IsNullOrWhiteSpace(sysName) && string.IsNullOrWhiteSpace(device.Hostname))
                device.Hostname = sysName;

            var (pen, enterpriseVendor, catHint) = _lookupService.LookupSnmpObjectId(sysObjectId);
            if (pen > 0)
            {
                device.SetFinding("SNMP", "IANA Enterprise No", $"{pen} ({enterpriseVendor})");
                if (!enterpriseVendor.StartsWith("IANA Enterprise", StringComparison.OrdinalIgnoreCase))
                    device.Manufacturer = enterpriseVendor;

                if (device.Category == DeviceCategory.Unknown && catHint != DeviceCategory.Unknown)
                    device.Category = catHint;
            }

            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "SNMP",
                Message = $"{device.IpAddress}:161/UDP SNMPv2c okundu (sysName: {sysName}, Enterprise: {enterpriseVendor})."
            });
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // SNMP kapalı veya farklı community kullanan cihazlarda sessizce geç
        }
    }
}
