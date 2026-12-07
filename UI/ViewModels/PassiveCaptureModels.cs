namespace ATSisNetworkScanningSystem.UI.ViewModels;

public sealed class PassiveCapturedDeviceViewModel : ObservableObject
{
    private readonly HashSet<string> _protocols = new(StringComparer.OrdinalIgnoreCase);

    public string MacAddress { get; init; } = string.Empty;

    private string _detectedIp = "—";
    public string DetectedIp { get => _detectedIp; set => SetProperty(ref _detectedIp, value); }

    private string _subnetStatus = "—";
    public string SubnetStatus { get => _subnetStatus; set => SetProperty(ref _subnetStatus, value); }

    private bool _isDifferentSubnet;
    public bool IsDifferentSubnet { get => _isDifferentSubnet; set => SetProperty(ref _isDifferentSubnet, value); }

    private string _ouiVendor = "—";
    public string OuiVendor { get => _ouiVendor; set => SetProperty(ref _ouiVendor, value); }

    private string _stationOrHostName = "—";
    public string StationOrHostName { get => _stationOrHostName; set => SetProperty(ref _stationOrHostName, value); }

    private string _statusBadge = "Pasif Trafik";
    public string StatusBadge { get => _statusBadge; set => SetProperty(ref _statusBadge, value); }

    /// <summary>İzleme durdurulmadan önceki aktif durum rozeti (tekrar açıldığında geri yüklenir).</summary>
    public string ActiveStatusBadge { get; set; } = "Pasif Trafik";

    private bool _isSelectedForImport;
    /// <summary>Ana envantere aktarılacak satır seçimi.</summary>
    public bool IsSelectedForImport
    {
        get => _isSelectedForImport;
        set => SetProperty(ref _isSelectedForImport, value);
    }

    private bool _isMonitoringStopped;
    /// <summary>İşaretli ise bu IP / cihazın pasif izlemesi durdurulur ve listenin en altında listelenir.</summary>
    public bool IsMonitoringStopped
    {
        get => _isMonitoringStopped;
        set => SetProperty(ref _isMonitoringStopped, value);
    }

    private bool _isBaseline;
    public bool IsBaseline { get => _isBaseline; set => SetProperty(ref _isBaseline, value); }

    private bool _isCableSwapMatch;
    public bool IsCableSwapMatch { get => _isCableSwapMatch; set => SetProperty(ref _isCableSwapMatch, value); }

    private string _protocolsText = string.Empty;
    public string ProtocolsText { get => _protocolsText; private set => SetProperty(ref _protocolsText, value); }

    private int _packetCount;
    public int PacketCount { get => _packetCount; set => SetProperty(ref _packetCount, value); }

    private string _vlanText = "—";
    public string VlanText { get => _vlanText; set => SetProperty(ref _vlanText, value); }

    public string FirstSeenTime { get; init; } = DateTime.Now.ToString("HH:mm:ss");

    private string _lastSeenTime = DateTime.Now.ToString("HH:mm:ss");
    public string LastSeenTime { get => _lastSeenTime; set => SetProperty(ref _lastSeenTime, value); }

    private string _lastPacketSummary = string.Empty;
    public string LastPacketSummary { get => _lastPacketSummary; set => SetProperty(ref _lastPacketSummary, value); }

    public void AddProtocolTag(string tag)
    {
        if (string.IsNullOrWhiteSpace(tag))
            return;

        if (_protocols.Add(tag.Trim()))
        {
            ProtocolsText = string.Join(", ", _protocols.OrderBy(p => p, StringComparer.OrdinalIgnoreCase));
        }
    }

    public IReadOnlyList<string> SnapshotProtocols() => _protocols.ToList();
}

public sealed class PassivePacketEventRow
{
    public string Time { get; init; } = DateTime.Now.ToString("HH:mm:ss.fff");
    public string EventType { get; init; } = string.Empty;
    public string SourceMac { get; init; } = string.Empty;
    public string DetectedIp { get; init; } = "—";
    public string Details { get; init; } = string.Empty;
}
