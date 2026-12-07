using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Xml.Linq;
using ATSisNetworkScanningSystem.Core.Fingerprinting;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// mDNS (5353/UDP - 224.0.0.251) ve SSDP (1900/UDP - 239.255.255.250) salt-okunur multicast keşif modülü (G12).
/// Bir cihazdan dönen tüm benzersiz SSDP Location XML adreslerini (ör. port 5000 ve 49152) salt-okunur HTTP GET ile indirir,
/// başarıyla bağlanılan her TCP portunu Açık Portlar'a ekler ve kök &lt;device&gt; ile iç içe alt cihaz tiplerini ayrı ayrıştırır.
/// </summary>
public sealed class MdnsSsdpDiscoveryProvider : ILayer2DiscoveryProvider
{
    private static readonly IPAddress MdnsMulticastIp = IPAddress.Parse("224.0.0.251");
    private static readonly IPAddress SsdpMulticastIp = IPAddress.Parse("239.255.255.250");

    public string ProtocolName => "mDNS / SSDP";
    public bool RequiresNpcap => false;

    public bool IsEnabled(ScanConfig config) => config.EnableMdnsSsdp;

    public async Task DiscoverAsync(
        ScanConfig config,
        bool isNpcapAvailable,
        Action<DiscoveredDevice> onDeviceDiscovered,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (config.SelectedAdapter is null || !IPAddress.TryParse(config.SelectedAdapter.IpAddress, out var localIp))
            return;

        onLog(new LogEntry
        {
            Severity = LogSeverity.Info,
            Module = "mDNS/SSDP",
            Message = "mDNS (5353/UDP) ve SSDP + UPnP XML (1900/UDP) keşfi başlatıldı..."
        });

        var mdnsTask = RunMdnsQueryAsync(localIp, config.SocketTimeoutMs, onDeviceDiscovered, cancellationToken);
        var ssdpTask = RunSsdpQueryAsync(localIp, config.SocketTimeoutMs, onDeviceDiscovered, onLog, cancellationToken);

        var results = await Task.WhenAll(mdnsTask, ssdpTask);

        onLog(new LogEntry
        {
            Severity = LogSeverity.Info,
            Module = "mDNS/SSDP",
            Message = $"mDNS/SSDP keşfi tamamlandı (mDNS: {results[0]}, SSDP/UPnP: {results[1]} yanıt)."
        });
    }

    private static async Task<int> RunMdnsQueryAsync(
        IPAddress localIp,
        int timeoutMs,
        Action<DiscoveredDevice> onDeviceDiscovered,
        CancellationToken cancellationToken)
    {
        int count = 0;
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.Client.Bind(new IPEndPoint(localIp, 0));

            byte[] queryServices = BuildMdnsPtrQuery("_services._dns-sd._udp.local");
            byte[] queryHttp = BuildMdnsPtrQuery("_http._tcp.local");
            byte[] queryWorkstation = BuildMdnsPtrQuery("_workstation._tcp.local");
            byte[] querySmb = BuildMdnsPtrQuery("_smb._tcp.local");

            var targetEp = new IPEndPoint(MdnsMulticastIp, 5353);
            await udp.SendAsync(queryServices, targetEp, cancellationToken);
            await udp.SendAsync(queryHttp, targetEp, cancellationToken);
            await udp.SendAsync(queryWorkstation, targetEp, cancellationToken);
            await udp.SendAsync(querySmb, targetEp, cancellationToken);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(Math.Clamp(timeoutMs + 300, 1000, 1800));

            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await udp.ReceiveAsync(cts.Token);
                    if (TryParseMdnsPacket(res.Buffer, out var names) && names.Count > 0)
                    {
                        string senderIp = res.RemoteEndPoint.Address.ToString();
                        string? localHost = names.FirstOrDefault(n =>
                            n.EndsWith(".local", StringComparison.OrdinalIgnoreCase) &&
                            !n.Contains("._tcp", StringComparison.OrdinalIgnoreCase) &&
                            !n.Contains("._udp", StringComparison.OrdinalIgnoreCase));

                        var services = names
                            .Where(n => n.Contains("._tcp", StringComparison.OrdinalIgnoreCase) ||
                                        n.Contains("._udp", StringComparison.OrdinalIgnoreCase))
                            .Distinct(StringComparer.OrdinalIgnoreCase)
                            .Take(8)
                            .ToList();

                        var dev = new DiscoveredDevice
                        {
                            IpAddress = senderIp
                        };
                        dev.AddProtocol("mDNS");
                        if (!string.IsNullOrWhiteSpace(localHost))
                            dev.SetFinding("mDNS / SSDP", "mDNS Hostname", localHost);
                        if (services.Count > 0)
                            dev.SetFinding("mDNS / SSDP", "mDNS Servisleri", string.Join(", ", services));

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
            // Multicast kısıtlıysa sessizce devam et
        }

        return count;
    }

    private static async Task<int> RunSsdpQueryAsync(
        IPAddress localIp,
        int timeoutMs,
        Action<DiscoveredDevice> onDeviceDiscovered,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        int count = 0;
        // G12b: Aynı IP'den gelen TÜM benzersiz Location URL'lerini (ör. :5000 ve :49152) takip et
        var pendingXmlLocations = new Dictionary<string, (string SenderIp, string LocationUrl)>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var udp = new UdpClient(new IPEndPoint(localIp, 0));

            const string mSearch =
                "M-SEARCH * HTTP/1.1\r\n" +
                "HOST: 239.255.255.250:1900\r\n" +
                "MAN: \"ssdp:discover\"\r\n" +
                "MX: 1\r\n" +
                "ST: ssdp:all\r\n\r\n";

            byte[] reqBytes = Encoding.ASCII.GetBytes(mSearch);
            await udp.SendAsync(reqBytes, new IPEndPoint(SsdpMulticastIp, 1900), cancellationToken);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(Math.Clamp(timeoutMs + 400, 1100, 1900));

            var seenPairs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var res = await udp.ReceiveAsync(cts.Token);
                    string senderIp = res.RemoteEndPoint.Address.ToString();
                    string text = Encoding.UTF8.GetString(res.Buffer);

                    if (!text.StartsWith("HTTP/1.1 200", StringComparison.OrdinalIgnoreCase) &&
                        !text.StartsWith("NOTIFY", StringComparison.OrdinalIgnoreCase))
                        continue;

                    var headers = ParseHttpLikeHeaders(text);
                    headers.TryGetValue("SERVER", out var server);
                    headers.TryGetValue("ST", out var st);
                    headers.TryGetValue("LOCATION", out var location);
                    headers.TryGetValue("USN", out var usn);

                    if (!seenPairs.Add($"{senderIp}|{st}|{location}"))
                        continue;

                    var dev = new DiscoveredDevice
                    {
                        IpAddress = senderIp
                    };
                    dev.AddProtocol("SSDP");
                    dev.SetFinding("mDNS / SSDP", "SSDP Server", server);
                    dev.SetFinding("mDNS / SSDP", "SSDP Service Type (ST)", st);
                    dev.SetFinding("mDNS / SSDP", "SSDP Location", location);
                    dev.SetFinding("mDNS / SSDP", "SSDP USN", usn);

                    onDeviceDiscovered(dev);
                    count++;

                    if (!string.IsNullOrWhiteSpace(location))
                    {
                        string locKey = $"{senderIp}|{location.Trim()}";
                        pendingXmlLocations.TryAdd(locKey, (senderIp, location.Trim()));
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

            // Tüm benzersiz SSDP Location XML dosyalarını IP bazında gruplayıp indir, tek konsolide UPnP kaydında birleştir
            if (pendingXmlLocations.Count > 0)
            {
                using var httpHandler = new HttpClientHandler
                {
                    AllowAutoRedirect = false,
                    CheckCertificateRevocationList = false
                };
                using var httpClient = new HttpClient(httpHandler)
                {
                    Timeout = TimeSpan.FromMilliseconds(Math.Clamp(timeoutMs + 400, 1100, 2200))
                };

                foreach (var ipGroup in pendingXmlLocations.Values.GroupBy(x => x.SenderIp, StringComparer.OrdinalIgnoreCase))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string senderIp = ipGroup.Key;
                    var parsedDocs = new List<ParsedUpnpDocument>();
                    var openPorts = new HashSet<int>();

                    foreach (var (_, locUrl) in ipGroup)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        var (doc, port) = await FetchUpnpDocumentAsync(httpClient, senderIp, locUrl, cancellationToken);
                        if (port > 0)
                            openPorts.Add(port);
                        if (doc is not null)
                            parsedDocs.Add(doc);
                    }

                    if (openPorts.Count == 0 && parsedDocs.Count == 0)
                        continue;

                    var dev = new DiscoveredDevice { IpAddress = senderIp };
                    foreach (var p in openPorts)
                        dev.AddOpenPort(p);

                    var consolidated = ConsolidateUpnpDocuments(parsedDocs);
                    if (consolidated is not null)
                    {
                        ApplyConsolidatedUpnpToDevice(dev, consolidated);
                        onLog(new LogEntry
                        {
                            Severity = LogSeverity.Success,
                            Module = "SSDP/UPnP",
                            Message = $"{senderIp} UPnP XML konsolide edildi ({parsedDocs.Count} belge): {consolidated.Manufacturer} {consolidated.ModelName} (Kök Tip: {consolidated.RootDeviceType})."
                        });
                    }

                    onDeviceDiscovered(dev);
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

        return count;
    }

    private static async Task<(ParsedUpnpDocument? Document, int OpenPort)> FetchUpnpDocumentAsync(
        HttpClient httpClient,
        string expectedDeviceIp,
        string locationUrl,
        CancellationToken cancellationToken)
    {
        try
        {
            if (!Uri.TryCreate(locationUrl, UriKind.Absolute, out var uri))
                return (null, 0);

            if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
                return (null, 0);

            // Güvenlik: Yalnızca yanıt veren yerel IP adresine ait XML açıklamasını oku (dış internete çıkma)
            if (!string.Equals(uri.Host, expectedDeviceIp, StringComparison.OrdinalIgnoreCase))
                return (null, 0);

            using var resp = await httpClient.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (!resp.IsSuccessStatusCode)
                return (null, 0);

            int openPort = uri.Port > 0 ? uri.Port : 0;

            await using var stream = await resp.Content.ReadAsStreamAsync(cancellationToken);
            byte[] buf = new byte[48 * 1024];
            int total = 0;
            while (total < buf.Length)
            {
                int n = await stream.ReadAsync(buf.AsMemory(total, buf.Length - total), cancellationToken);
                if (n <= 0)
                    break;
                total += n;
            }

            if (total <= 0)
                return (null, openPort);

            string xmlText = Encoding.UTF8.GetString(buf, 0, total);
            return (ParseUpnpXml(xmlText), openPort);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return (null, 0);
        }
    }

    /// <summary>
    /// Aynı cihazdan dönen birden fazla UPnP XML belgesini tek konsolide UPnP nesnesinde birleştirir.
    /// InternetGatewayDevice (root device) ve gerçek cihaz üreticisi birincildir;
    /// alt servislerden dönen SoC/çip üreticileri (Econet, MediaTek, Broadcom, Realtek) root üreticiyi ezmez.
    /// </summary>
    public static ParsedUpnpDocument? ConsolidateUpnpDocuments(IReadOnlyList<ParsedUpnpDocument> docs)
    {
        if (docs is null || docs.Count == 0)
            return null;

        if (docs.Count == 1)
            return docs[0];

        static int ScoreDocument(ParsedUpnpDocument d)
        {
            int score = 0;
            if (d.RootDeviceType.Contains("InternetGatewayDevice", StringComparison.OrdinalIgnoreCase))
                score += 120;
            else if (d.RootDeviceType.Contains("WANDevice", StringComparison.OrdinalIgnoreCase) ||
                     d.RootDeviceType.Contains("WANConnectionDevice", StringComparison.OrdinalIgnoreCase))
                score += 70;

            bool isChipset = ClassificationRules.IsChipsetSdkVendor(d.Manufacturer);
            if (!string.IsNullOrWhiteSpace(d.Manufacturer))
                score += isChipset ? -50 : 60;

            if (!ClassificationRules.IsPlaceholderModel(d.ModelName))
                score += 25;

            if (!ClassificationRules.IsPlaceholderModel(d.ModelNumber))
                score += 10;

            return score;
        }

        var ordered = docs.OrderByDescending(ScoreDocument).ToList();
        var primary = ordered[0];

        var allNestedTypes = new List<string>(primary.NestedDeviceTypes);
        var secondaryManufacturers = new List<string>();

        foreach (var sec in ordered.Skip(1))
        {
            if (!string.IsNullOrWhiteSpace(sec.RootDeviceType) &&
                !sec.RootDeviceType.Equals(primary.RootDeviceType, StringComparison.OrdinalIgnoreCase) &&
                !allNestedTypes.Contains(sec.RootDeviceType, StringComparer.OrdinalIgnoreCase))
            {
                allNestedTypes.Add(sec.RootDeviceType);
            }

            foreach (var nt in sec.NestedDeviceTypes)
            {
                if (!allNestedTypes.Contains(nt, StringComparer.OrdinalIgnoreCase))
                    allNestedTypes.Add(nt);
            }

            if (!string.IsNullOrWhiteSpace(sec.Manufacturer) &&
                !ClassificationRules.AreSameVendorBrand(sec.Manufacturer, primary.Manufacturer) &&
                !secondaryManufacturers.Contains(sec.Manufacturer, StringComparer.OrdinalIgnoreCase))
            {
                secondaryManufacturers.Add(sec.Manufacturer);
            }
        }

        // Birincil belgenin boş alanlarını yalnızca çip/SDK olmayan yedek belgelerden tamamla
        string manufacturer = primary.Manufacturer;
        string modelName = primary.ModelName;
        string modelNumber = primary.ModelNumber;
        string friendlyName = primary.FriendlyName;
        string serialNumber = primary.SerialNumber;

        foreach (var sec in ordered.Skip(1))
        {
            bool secIsChipset = ClassificationRules.IsChipsetSdkVendor(sec.Manufacturer);
            if (string.IsNullOrWhiteSpace(manufacturer) && !secIsChipset)
                manufacturer = sec.Manufacturer;
            if (ClassificationRules.IsPlaceholderModel(modelName) && !secIsChipset && !ClassificationRules.IsPlaceholderModel(sec.ModelName))
                modelName = sec.ModelName;
            if (ClassificationRules.IsPlaceholderModel(modelNumber) && !secIsChipset && !ClassificationRules.IsPlaceholderModel(sec.ModelNumber))
                modelNumber = sec.ModelNumber;
            if (string.IsNullOrWhiteSpace(friendlyName) && !secIsChipset)
                friendlyName = sec.FriendlyName;
            if (ClassificationRules.IsPlaceholderSerial(serialNumber) && !ClassificationRules.IsPlaceholderSerial(sec.SerialNumber))
                serialNumber = sec.SerialNumber;
        }

        return new ParsedUpnpDocument
        {
            RootDeviceType = primary.RootDeviceType,
            FriendlyName = friendlyName,
            Manufacturer = manufacturer,
            ModelName = modelName,
            ModelNumber = modelNumber,
            SerialNumber = serialNumber,
            NestedDeviceTypes = allNestedTypes,
            SecondaryManufacturers = secondaryManufacturers
        };
    }

    public static void ApplyConsolidatedUpnpToDevice(DiscoveredDevice dev, ParsedUpnpDocument parsed)
    {
        dev.AddProtocol("UPnP");
        dev.SetFinding("mDNS / SSDP", "UPnP Adı (friendlyName)", parsed.FriendlyName);
        dev.SetFinding("mDNS / SSDP", "UPnP Üretici", parsed.Manufacturer);
        dev.SetFinding("mDNS / SSDP", "UPnP Model Adı", parsed.ModelName);
        dev.SetFinding("mDNS / SSDP", "UPnP Model No", parsed.ModelNumber);
        dev.SetFinding("mDNS / SSDP", "UPnP Seri No", parsed.SerialNumber);
        dev.SetFinding("mDNS / SSDP", "UPnP Kök Cihaz Tipi", parsed.RootDeviceType);
        dev.SetFinding("mDNS / SSDP", "UPnP Cihaz Tipi", parsed.RootDeviceType);
        if (parsed.NestedDeviceTypes.Count > 0)
            dev.SetFinding("mDNS / SSDP", "UPnP Alt Cihaz Tipleri", string.Join(", ", parsed.NestedDeviceTypes));
        if (parsed.SecondaryManufacturers.Count > 0)
            dev.SetFinding("mDNS / SSDP", "UPnP Alt Servis Üreticisi", string.Join(", ", parsed.SecondaryManufacturers));
    }

    /// <summary>
    /// UPnP rootDesc.xml belgesinden kök &lt;root&gt;&lt;device&gt;&lt;deviceType&gt; bilgisini ve iç içe alt cihazları ayrı ayrıştırır (G12a).
    /// </summary>
    public static ParsedUpnpDocument? ParseUpnpXml(string xmlText)
    {
        if (string.IsNullOrWhiteSpace(xmlText))
            return null;

        try
        {
            var doc = XDocument.Parse(xmlText);
            var rootDevice = doc.Root?
                .Elements()
                .FirstOrDefault(e => string.Equals(e.Name.LocalName, "device", StringComparison.OrdinalIgnoreCase))
                ?? doc.Descendants().FirstOrDefault(e => string.Equals(e.Name.LocalName, "device", StringComparison.OrdinalIgnoreCase));

            if (rootDevice is null)
                return null;

            string GetDirectChild(XElement el, string localName) =>
                el.Elements()
                    .FirstOrDefault(x => string.Equals(x.Name.LocalName, localName, StringComparison.OrdinalIgnoreCase))?
                    .Value?.Trim() ?? string.Empty;

            var nestedTypes = rootDevice
                .Descendants()
                .Where(e => string.Equals(e.Name.LocalName, "device", StringComparison.OrdinalIgnoreCase))
                .Select(d => GetDirectChild(d, "deviceType"))
                .Where(t => !string.IsNullOrWhiteSpace(t))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            return new ParsedUpnpDocument
            {
                RootDeviceType = GetDirectChild(rootDevice, "deviceType"),
                FriendlyName = GetDirectChild(rootDevice, "friendlyName"),
                Manufacturer = GetDirectChild(rootDevice, "manufacturer"),
                ModelName = GetDirectChild(rootDevice, "modelName"),
                ModelNumber = GetDirectChild(rootDevice, "modelNumber"),
                SerialNumber = GetDirectChild(rootDevice, "serialNumber"),
                NestedDeviceTypes = nestedTypes
            };
        }
        catch
        {
            return null;
        }
    }

    public sealed class ParsedUpnpDocument
    {
        public string RootDeviceType { get; init; } = string.Empty;
        public string FriendlyName { get; init; } = string.Empty;
        public string Manufacturer { get; init; } = string.Empty;
        public string ModelName { get; init; } = string.Empty;
        public string ModelNumber { get; init; } = string.Empty;
        public string SerialNumber { get; init; } = string.Empty;
        public IReadOnlyList<string> NestedDeviceTypes { get; init; } = Array.Empty<string>();
        public IReadOnlyList<string> SecondaryManufacturers { get; init; } = Array.Empty<string>();
    }

    private static byte[] BuildMdnsPtrQuery(string domainName)
    {
        using var ms = new MemoryStream();
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 0x0001);
        ms.Write(header);

        foreach (var label in domainName.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0x00);

        Span<byte> qTail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qTail[0..2], 0x000C);
        BinaryPrimitives.WriteUInt16BigEndian(qTail[2..4], 0x8001);
        ms.Write(qTail);

        return ms.ToArray();
    }

    private static bool TryParseMdnsPacket(byte[] packet, out List<string> extractedNames)
    {
        extractedNames = new List<string>();
        if (packet.Length < 12)
            return false;

        int qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2));
        int anCount = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(6, 2));
        int nsCount = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(8, 2));
        int arCount = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(10, 2));

        int totalRecords = anCount + nsCount + arCount;
        if (totalRecords == 0)
            return false;

        int offset = 12;
        for (int q = 0; q < qdCount && offset < packet.Length; q++)
        {
            if (!TryReadDnsName(packet, ref offset, out _))
                return false;
            offset += 4;
        }

        for (int r = 0; r < totalRecords && offset < packet.Length; r++)
        {
            if (!TryReadDnsName(packet, ref offset, out var rrName))
                break;

            if (!string.IsNullOrWhiteSpace(rrName))
                extractedNames.Add(rrName);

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
                if (TryReadDnsName(packet, ref rdataOffset, out var ptrTarget) && !string.IsNullOrWhiteSpace(ptrTarget))
                    extractedNames.Add(ptrTarget);
            }
            else if (rType == 33 && rdLen > 6)
            {
                int rdataOffset = offset + 6;
                if (TryReadDnsName(packet, ref rdataOffset, out var srvTarget) && !string.IsNullOrWhiteSpace(srvTarget))
                    extractedNames.Add(srvTarget);
            }

            offset += rdLen;
        }

        return extractedNames.Count > 0;
    }

    private static bool TryReadDnsName(byte[] packet, ref int offset, out string name)
    {
        var labels = new List<string>();
        int current = offset;
        bool jumped = false;
        int safety = 0;

        while (current < packet.Length && safety++ < 32)
        {
            byte len = packet[current];
            if (len == 0)
            {
                if (!jumped)
                    offset = current + 1;
                name = string.Join(".", labels);
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (current + 1 >= packet.Length)
                    break;

                int ptr = ((len & 0x3F) << 8) | packet[current + 1];
                if (!jumped)
                    offset = current + 2;
                current = ptr;
                jumped = true;
                continue;
            }

            current++;
            if (current + len > packet.Length)
                break;

            labels.Add(Encoding.UTF8.GetString(packet, current, len));
            current += len;
        }

        name = string.Empty;
        return false;
    }

    private static Dictionary<string, string> ParseHttpLikeHeaders(string raw)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var lines = raw.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
        foreach (var line in lines.Skip(1))
        {
            int idx = line.IndexOf(':');
            if (idx > 0)
            {
                string key = line[..idx].Trim();
                string val = line[(idx + 1)..].Trim();
                dict[key] = val;
            }
        }
        return dict;
    }
}
