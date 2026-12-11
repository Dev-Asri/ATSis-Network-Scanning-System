using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.UI.ViewModels;

public sealed class PingTargetViewModel : ObservableObject
{
    public PingTargetStatistics Stats { get; } = new();

    private bool _isSelectedForPing = true;
    public bool IsSelectedForPing
    {
        get => _isSelectedForPing;
        set => SetProperty(ref _isSelectedForPing, value);
    }

    private bool _isPinnedTop;
    public bool IsPinnedTop
    {
        get => _isPinnedTop;
        set => SetProperty(ref _isPinnedTop, value);
    }

    public string TargetHost { get; init; } = string.Empty;

    private string _label = "—";
    public string Label { get => _label; set => SetProperty(ref _label, value); }

    public PingProbeMode Mode { get; init; } = PingProbeMode.Icmp;
    public int TcpPort { get; init; } = 102;
    public string ModeDisplay => Mode == PingProbeMode.Icmp ? "ICMP" : $"TCP:{TcpPort}";

    private string _statusBadge = "⏸ Hazır";
    public string StatusBadge { get => _statusBadge; set => SetProperty(ref _statusBadge, value); }

    private bool _isDown;
    public bool IsDown { get => _isDown; set => SetProperty(ref _isDown, value); }

    private bool _isHighLatency;
    public bool IsHighLatency { get => _isHighLatency; set => SetProperty(ref _isHighLatency, value); }

    private string _lastRttText = "—";
    public string LastRttText { get => _lastRttText; set => SetProperty(ref _lastRttText, value); }

    private string _minRttText = "—";
    public string MinRttText { get => _minRttText; set => SetProperty(ref _minRttText, value); }

    private string _avgRttText = "—";
    public string AvgRttText { get => _avgRttText; set => SetProperty(ref _avgRttText, value); }

    private string _medianRttText = "—";
    public string MedianRttText { get => _medianRttText; set => SetProperty(ref _medianRttText, value); }

    private string _maxRttText = "—";
    public string MaxRttText { get => _maxRttText; set => SetProperty(ref _maxRttText, value); }

    private string _jitterText = "—";
    public string JitterText { get => _jitterText; set => SetProperty(ref _jitterText, value); }

    private int _sentCount;
    public int SentCount { get => _sentCount; set => SetProperty(ref _sentCount, value); }

    private int _successCount;
    public int SuccessCount { get => _successCount; set => SetProperty(ref _successCount, value); }

    private int _lostCount;
    public int LostCount { get => _lostCount; set => SetProperty(ref _lostCount, value); }

    private string _lossPercentText = "0.0%";
    public string LossPercentText { get => _lossPercentText; set => SetProperty(ref _lossPercentText, value); }

    private string _uptimePercentText = "—";
    public string UptimePercentText { get => _uptimePercentText; set => SetProperty(ref _uptimePercentText, value); }

    private string _ttlText = "—";
    public string TtlText { get => _ttlText; set => SetProperty(ref _ttlText, value); }

    private int _outageCount;
    public int OutageCount { get => _outageCount; set => SetProperty(ref _outageCount, value); }

    private string _lastOutageText = "—";
    public string LastOutageText { get => _lastOutageText; set => SetProperty(ref _lastOutageText, value); }

    public string UniqueKey => $"{TargetHost.Trim().ToLowerInvariant()}|{Mode}|{(Mode == PingProbeMode.TcpPort ? TcpPort : 0)}";

    public void RefreshFromStats(PingSampleResult latest, int highLatencyThresholdMs)
    {
        SentCount = Stats.SentCount;
        SuccessCount = Stats.SuccessCount;
        LostCount = Stats.LostCount;
        LossPercentText = $"{Stats.LossPercent:0.0}%";
        UptimePercentText = Stats.SentCount > 0 ? $"{Stats.UptimePercent:0.0}%" : "—";
        TtlText = Stats.LastTtl.HasValue ? Stats.LastTtl.Value.ToString() : "—";
        OutageCount = Stats.TotalOutages;
        LastOutageText = Stats.LastOutageSummary;

        LastRttText = latest.Success && latest.RttMs.HasValue ? $"{latest.RttMs.Value} ms" : latest.StatusText;
        MinRttText = Stats.MinRttMs.HasValue ? $"{Stats.MinRttMs.Value} ms" : "—";
        AvgRttText = Stats.AvgRttMs.HasValue ? $"{Stats.AvgRttMs.Value:0.0} ms" : "—";
        MedianRttText = Stats.MedianRttMs.HasValue ? $"{Stats.MedianRttMs.Value:0.0} ms" : "—";
        MaxRttText = Stats.MaxRttMs.HasValue ? $"{Stats.MaxRttMs.Value} ms" : "—";
        JitterText = Stats.JitterMs.HasValue ? $"{Stats.JitterMs.Value:0.0} ms" : "—";

        IsDown = Stats.IsCurrentlyDown || !latest.Success;
        IsHighLatency = latest.Success && latest.RttMs.HasValue && latest.RttMs.Value > highLatencyThresholdMs;

        if (Stats.IsCurrentlyDown)
            StatusBadge = "🔴 Kopuk";
        else if (!latest.Success)
            StatusBadge = latest.IsFragmentationError ? "⚠ MTU / DF Aşıldı" : "🔴 Paket Kayıp";
        else if (IsHighLatency)
            StatusBadge = "🟡 Yüksek Gecikme";
        else
            StatusBadge = "🟢 Çevrimiçi";
    }

    public void ResetDisplay()
    {
        Stats.Reset();
        StatusBadge = "⏸ Hazır";
        IsDown = false;
        IsHighLatency = false;
        LastRttText = "—";
        MinRttText = "—";
        AvgRttText = "—";
        MedianRttText = "—";
        MaxRttText = "—";
        JitterText = "—";
        SentCount = 0;
        SuccessCount = 0;
        LostCount = 0;
        LossPercentText = "0.0%";
        UptimePercentText = "—";
        TtlText = "—";
        OutageCount = 0;
        LastOutageText = "—";
    }

    public PingExportTargetRow ToExportRow() => new(
        TargetHost,
        Label,
        ModeDisplay,
        StatusBadge,
        LastRttText,
        MinRttText,
        AvgRttText,
        MedianRttText,
        MaxRttText,
        JitterText,
        SentCount,
        SuccessCount,
        LostCount,
        LossPercentText,
        UptimePercentText,
        TtlText,
        OutageCount,
        LastOutageText);
}

public sealed class PingEventRow
{
    public string Time { get; init; } = DateTime.Now.ToString("HH:mm:ss");
    public string Target { get; init; } = string.Empty;
    public string EventType { get; init; } = string.Empty;
    public string Details { get; init; } = string.Empty;

    public PingExportEventRow ToExportRow() => new(Time, Target, EventType, Details);
}

public sealed class TracerouteHopRow
{
    public int Hop { get; init; }
    public string IpAddress { get; init; } = "*";
    public string Hostname { get; init; } = "—";
    public string RttText { get; init; } = "—";
    public string Status { get; init; } = string.Empty;
}

public sealed class PingSampleLogRow
{
    public int Sequence { get; init; }
    public string Time { get; init; } = string.Empty;
    public string Target { get; init; } = string.Empty;
    public string Mode { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public string RttText { get; init; } = "—";
    public string TtlText { get; init; } = "—";
    public string Details { get; init; } = string.Empty;
    public bool IsFailure { get; init; }
    public bool IsHighLatency { get; init; }
}

public sealed class PingInventoryCandidateItem : ObservableObject
{
    private bool _isSelected = true;
    public bool IsSelected
    {
        get => _isSelected;
        set => SetProperty(ref _isSelected, value);
    }

    public DeviceItemViewModel SourceDevice { get; init; } = null!;
    public string IpAddress { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public string Manufacturer { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public string Model { get; init; } = string.Empty;
}
