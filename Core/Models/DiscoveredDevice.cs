using ATSisNetworkScanningSystem.Core.Interfaces;

namespace ATSisNetworkScanningSystem.Core.Models;

public sealed class DiscoveredDevice
{
    private readonly object _syncRoot = new();

    public string IpAddress { get; set; } = "0.0.0.0";
    public string MacAddress { get; set; } = string.Empty;
    public string OuiVendor { get; set; } = string.Empty;
    public bool IsRandomizedMac { get; set; }
    public bool IsVirtualProxyMac { get; set; }
    public string DerivedOuiPrefix { get; set; } = string.Empty;
    public string DerivedOuiVendor { get; set; } = string.Empty;
    public bool IsVirtualMachine { get; set; }

    public string Hostname { get; set; } = string.Empty;
    public string DnsPtrName { get; set; } = string.Empty;
    public string NetBiosName { get; set; } = string.Empty;
    public string WorkgroupOrDomain { get; set; } = string.Empty;
    public string WebTitle { get; set; } = string.Empty;
    public string TlsCommonName { get; set; } = string.Empty;

    public string ProfinetStationName { get; set; } = string.Empty;
    public string ProfinetVendorId { get; set; } = string.Empty;
    public string ProfinetDeviceId { get; set; } = string.Empty;
    public string ProfinetRole { get; set; } = string.Empty;

    public DeviceCategory Category { get; set; } = DeviceCategory.Unknown;
    public int ConfidenceScoreValue { get; set; }
    public string ConfidenceLevel { get; set; } = string.Empty;
    public string ConfidenceScore { get; set; } = string.Empty;
    public string ClassificationReason { get; set; } = string.Empty;

    public string Manufacturer { get; set; } = string.Empty;
    public string ModelOrOrderCode { get; set; } = string.Empty;
    public string OperatingSystem { get; set; } = string.Empty;
    public string SerialNumber { get; set; } = string.Empty;
    public string FirmwareVersion { get; set; } = string.Empty;
    public string OperatingState { get; set; } = string.Empty;
    public string PresenceEvidence { get; set; } = string.Empty;
    public string S7SecurityMode { get; set; } = string.Empty;
    public string ConnectedSwitchPort { get; set; } = string.Empty;

    public long? PingRttMs { get; set; }
    public int? IcmpTtl { get; set; }
    public string EstimatedOsByTtl { get; set; } = string.Empty;

    public DateTime FirstSeenUtc { get; init; } = DateTime.UtcNow;
    public DateTime LastUpdatedUtc { get; set; } = DateTime.UtcNow;

    public HashSet<int> OpenPorts { get; } = new();
    public HashSet<int> ClosedRstPorts { get; } = new();
    public HashSet<int> FilteredTimeoutPorts { get; } = new();
    public HashSet<string> ActiveProtocols { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<ProfibusStationInfo> ProfibusStations { get; } = new();
    public List<string> SubModulesOrRackInfo { get; } = new();
    public List<string> Roles { get; } = new();
    public List<string> Warnings { get; } = new();
    public List<string> ObservedIpAddresses { get; } = new();

    /// <summary>
    /// Ham protokol bulguları: Kategori/Protokol Adı -> (Anahtar -> Değer)
    /// </summary>
    public Dictionary<string, Dictionary<string, string>> RawProtocolFindings { get; } =
        new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// IP 0.0.0.0 olan (henüz IP atanmamış PROFINET/LLDP/Motion) cihazları tekilleştirmek için birleşik anahtar.
    /// </summary>
    public string UniqueKey
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(IpAddress) && IpAddress != "0.0.0.0")
                return $"IP:{IpAddress}";
            if (!string.IsNullOrWhiteSpace(MacAddress))
                return $"MAC:{NormalizeMac(MacAddress)}";
            return $"ID:{Guid.NewGuid():N}";
        }
    }

    public string RolesText => string.Join("; ", SnapshotRoles());
    public string WarningsText => string.Join("; ", SnapshotWarnings());

    public void SetFinding(string protocolCategory, string key, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return;

        lock (_syncRoot)
        {
            if (!RawProtocolFindings.TryGetValue(protocolCategory, out var bucket))
            {
                bucket = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                RawProtocolFindings[protocolCategory] = bucket;
            }

            bucket[key] = value.Trim();
            LastUpdatedUtc = DateTime.UtcNow;
        }
    }

    public void RemoveFinding(string protocolCategory, string? key = null)
    {
        if (string.IsNullOrWhiteSpace(protocolCategory))
            return;

        lock (_syncRoot)
        {
            if (key is null)
            {
                RawProtocolFindings.Remove(protocolCategory);
            }
            else if (RawProtocolFindings.TryGetValue(protocolCategory, out var bucket))
            {
                bucket.Remove(key);
                if (bucket.Count == 0)
                    RawProtocolFindings.Remove(protocolCategory);
            }
        }
    }

    public void AddOpenPort(int port)
    {
        if (port <= 0 || port > 65535)
            return;

        lock (_syncRoot)
        {
            OpenPorts.Add(port);
            ClosedRstPorts.Remove(port);
            FilteredTimeoutPorts.Remove(port);
            LastUpdatedUtc = DateTime.UtcNow;
        }
    }

    public void AddClosedPort(int port)
    {
        if (port <= 0 || port > 65535)
            return;

        lock (_syncRoot)
        {
            if (!OpenPorts.Contains(port))
            {
                ClosedRstPorts.Add(port);
                FilteredTimeoutPorts.Remove(port);
                LastUpdatedUtc = DateTime.UtcNow;
            }
        }
    }

    public void AddFilteredPort(int port)
    {
        if (port <= 0 || port > 65535)
            return;

        lock (_syncRoot)
        {
            if (!OpenPorts.Contains(port) && !ClosedRstPorts.Contains(port))
            {
                FilteredTimeoutPorts.Add(port);
            }
        }
    }

    public void AddProtocol(string protocol)
    {
        if (string.IsNullOrWhiteSpace(protocol))
            return;

        lock (_syncRoot)
        {
            ActiveProtocols.Add(protocol.Trim());
            LastUpdatedUtc = DateTime.UtcNow;
        }
    }

    public void RemoveProtocol(string protocol)
    {
        if (string.IsNullOrWhiteSpace(protocol))
            return;

        lock (_syncRoot)
        {
            ActiveProtocols.Remove(protocol.Trim());
        }
    }

    public void AddRole(string role)
    {
        if (string.IsNullOrWhiteSpace(role))
            return;

        string cleaned = role.Trim();
        lock (_syncRoot)
        {
            if (!Roles.Contains(cleaned, StringComparer.OrdinalIgnoreCase))
            {
                Roles.Add(cleaned);
                LastUpdatedUtc = DateTime.UtcNow;
            }
        }
    }

    public void SetRoles(IEnumerable<string> roles)
    {
        lock (_syncRoot)
        {
            Roles.Clear();
            foreach (var r in roles)
            {
                if (!string.IsNullOrWhiteSpace(r))
                {
                    string cleaned = r.Trim();
                    if (!Roles.Contains(cleaned, StringComparer.OrdinalIgnoreCase))
                        Roles.Add(cleaned);
                }
            }
            LastUpdatedUtc = DateTime.UtcNow;
        }
    }

    public IReadOnlyList<string> SnapshotRoles()
    {
        lock (_syncRoot)
        {
            return Roles.ToList();
        }
    }

    public void AddWarning(string warning)
    {
        if (string.IsNullOrWhiteSpace(warning))
            return;

        string cleaned = warning.Trim();
        lock (_syncRoot)
        {
            if (!Warnings.Contains(cleaned, StringComparer.OrdinalIgnoreCase))
            {
                Warnings.Add(cleaned);
                LastUpdatedUtc = DateTime.UtcNow;
            }
        }
    }

    public void RemoveWarningsWhere(Predicate<string> predicate)
    {
        lock (_syncRoot)
        {
            Warnings.RemoveAll(predicate);
        }
    }

    public IReadOnlyList<string> SnapshotWarnings()
    {
        lock (_syncRoot)
        {
            return Warnings.ToList();
        }
    }

    public void RecordObservedIp(string? ipAddress)
    {
        if (string.IsNullOrWhiteSpace(ipAddress) || ipAddress == "0.0.0.0")
            return;

        string cleaned = ipAddress.Trim();
        lock (_syncRoot)
        {
            if (!ObservedIpAddresses.Contains(cleaned, StringComparer.OrdinalIgnoreCase))
            {
                ObservedIpAddresses.Add(cleaned);
                LastUpdatedUtc = DateTime.UtcNow;
            }
        }
    }

    public IReadOnlyList<string> SnapshotObservedIps()
    {
        lock (_syncRoot)
        {
            return ObservedIpAddresses.ToList();
        }
    }

    public void AddSubModule(string moduleDescription)
    {
        if (string.IsNullOrWhiteSpace(moduleDescription))
            return;

        string cleaned = moduleDescription.Trim();
        lock (_syncRoot)
        {
            if (!SubModulesOrRackInfo.Contains(cleaned, StringComparer.OrdinalIgnoreCase))
            {
                SubModulesOrRackInfo.Add(cleaned);
                LastUpdatedUtc = DateTime.UtcNow;
            }
        }
    }

    public IReadOnlyList<string> SnapshotSubModules()
    {
        lock (_syncRoot)
        {
            return SubModulesOrRackInfo.ToList();
        }
    }

    public Dictionary<string, Dictionary<string, string>> SnapshotFindings()
    {
        lock (_syncRoot)
        {
            var copy = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var (category, kvps) in RawProtocolFindings)
            {
                copy[category] = new Dictionary<string, string>(kvps, StringComparer.OrdinalIgnoreCase);
            }
            return copy;
        }
    }

    public IReadOnlyList<int> SnapshotOpenPorts()
    {
        lock (_syncRoot)
        {
            return OpenPorts.OrderBy(p => p).ToList();
        }
    }

    public IReadOnlyList<int> SnapshotClosedPorts()
    {
        lock (_syncRoot)
        {
            return ClosedRstPorts.OrderBy(p => p).ToList();
        }
    }

    public IReadOnlyList<int> SnapshotFilteredPorts()
    {
        lock (_syncRoot)
        {
            return FilteredTimeoutPorts.OrderBy(p => p).ToList();
        }
    }

    public IReadOnlyList<string> SnapshotProtocols()
    {
        lock (_syncRoot)
        {
            return ActiveProtocols.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
        }
    }

    public void SetProfibusStations(IEnumerable<ProfibusStationInfo> stations)
    {
        lock (_syncRoot)
        {
            ProfibusStations.Clear();
            ProfibusStations.AddRange(stations.OrderBy(s => s.MasterSystemId).ThenBy(s => s.StationAddress));
            LastUpdatedUtc = DateTime.UtcNow;
        }
    }

    public IReadOnlyList<ProfibusStationInfo> SnapshotProfibusStations()
    {
        lock (_syncRoot)
        {
            return ProfibusStations.ToList();
        }
    }

    public static string NormalizeMac(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac))
            return string.Empty;

        var hex = new string(mac.Where(Uri.IsHexDigit).Select(char.ToUpperInvariant).ToArray());
        if (hex.Length != 12)
            return mac.Trim().ToUpperInvariant();

        return string.Join(":", Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2)));
    }
}
