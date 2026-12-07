using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Xml.Linq;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// WS-Discovery (3702/UDP - 239.255.255.250) salt-okunur SOAP Probe multicast keşif modülü.
/// Ağdaki Windows PC'leri, ağ yazıcılarını, ONVIF kameraları ve modern Edge/IPC cihazlarını tespit eder.
/// </summary>
public sealed class WsDiscoveryLlmnrProvider : ILayer2DiscoveryProvider
{
    private static readonly IPAddress WsDiscoveryMulticastIp = IPAddress.Parse("239.255.255.250");

    public string ProtocolName => "WS-Discovery";
    public bool RequiresNpcap => false;

    public bool IsEnabled(ScanConfig config) => config.EnableWsDiscoveryAndLlmnr;

    public async Task DiscoverAsync(
        ScanConfig config,
        bool isNpcapAvailable,
        Action<DiscoveredDevice> onDeviceDiscovered,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (config.SelectedAdapter is null || !IPAddress.TryParse(config.SelectedAdapter.IpAddress, out var localIp))
            return;

        int count = 0;
        try
        {
            using var udp = new UdpClient(new IPEndPoint(localIp, 0));

            string msgId = $"urn:uuid:{Guid.NewGuid():D}";
            string soapProbe =
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>" +
                "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" " +
                "xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" " +
                "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">" +
                "<s:Header>" +
                "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>" +
                $"<a:MessageID>{msgId}</a:MessageID>" +
                "<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>" +
                "</s:Header>" +
                "<s:Body><d:Probe/></s:Body>" +
                "</s:Envelope>";

            byte[] payload = Encoding.UTF8.GetBytes(soapProbe);
            await udp.SendAsync(payload, new IPEndPoint(WsDiscoveryMulticastIp, 3702), cancellationToken);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(Math.Clamp(config.SocketTimeoutMs + 250, 950, 1650));

            var seenIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await udp.ReceiveAsync(cts.Token);
                    string senderIp = res.RemoteEndPoint.Address.ToString();
                    if (!seenIps.Add(senderIp))
                        continue;

                    string xml = Encoding.UTF8.GetString(res.Buffer);
                    if (TryParseProbeMatch(xml, out var types, out var scopes, out var xaddrs))
                    {
                        var dev = new DiscoveredDevice
                        {
                            IpAddress = senderIp
                        };
                        dev.AddProtocol("WS-Discovery");
                        dev.SetFinding("WS-Discovery", "Cihaz Tipleri (Types)", types);
                        dev.SetFinding("WS-Discovery", "Kapsam (Scopes)", scopes);
                        dev.SetFinding("WS-Discovery", "Servis Adresi (XAddrs)", xaddrs);

                        onDeviceDiscovered(dev);
                        count++;
                    }
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }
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

        onLog(new LogEntry
        {
            Severity = LogSeverity.Info,
            Module = "WS-Discovery",
            Message = $"WS-Discovery (3702/UDP) tamamlandı ({count} yanıt)."
        });
    }

    private static bool TryParseProbeMatch(string xml, out string types, out string scopes, out string xaddrs)
    {
        types = string.Empty;
        scopes = string.Empty;
        xaddrs = string.Empty;

        try
        {
            var doc = XDocument.Parse(xml);
            var match = doc.Descendants().FirstOrDefault(e => string.Equals(e.Name.LocalName, "ProbeMatch", StringComparison.OrdinalIgnoreCase));
            if (match is null)
                return false;

            types = match.Descendants().FirstOrDefault(e => string.Equals(e.Name.LocalName, "Types", StringComparison.OrdinalIgnoreCase))?.Value?.Trim() ?? string.Empty;
            scopes = match.Descendants().FirstOrDefault(e => string.Equals(e.Name.LocalName, "Scopes", StringComparison.OrdinalIgnoreCase))?.Value?.Trim() ?? string.Empty;
            xaddrs = match.Descendants().FirstOrDefault(e => string.Equals(e.Name.LocalName, "XAddrs", StringComparison.OrdinalIgnoreCase))?.Value?.Trim() ?? string.Empty;

            return !string.IsNullOrWhiteSpace(types) || !string.IsNullOrWhiteSpace(xaddrs);
        }
        catch
        {
            return false;
        }
    }
}
