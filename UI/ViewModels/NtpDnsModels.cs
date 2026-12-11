using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.UI.ViewModels;

public sealed class NtpTargetViewModel : ObservableObject
{
    public NtpTargetStatistics Stats { get; } = new();

    private bool _isSelectedForTest = true;
    public bool IsSelectedForTest
    {
        get => _isSelectedForTest;
        set => SetProperty(ref _isSelectedForTest, value);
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

    private string _statusBadge = "⏸ Hazır";
    public string StatusBadge { get => _statusBadge; set => SetProperty(ref _statusBadge, value); }

    private bool _isAlert;
    public bool IsAlert { get => _isAlert; set => SetProperty(ref _isAlert, value); }

    private bool _isError;
    public bool IsError { get => _isError; set => SetProperty(ref _isError, value); }

    private string _stratumText = "—";
    public string StratumText { get => _stratumText; set => SetProperty(ref _stratumText, value); }

    private string _referenceId = "—";
    public string ReferenceId { get => _referenceId; set => SetProperty(ref _referenceId, value); }

    private string _serverTimeText = "—";
    public string ServerTimeText { get => _serverTimeText; set => SetProperty(ref _serverTimeText, value); }

    private string _offsetText = "—";
    public string OffsetText { get => _offsetText; set => SetProperty(ref _offsetText, value); }

    private string _avgOffsetText = "—";
    public string AvgOffsetText { get => _avgOffsetText; set => SetProperty(ref _avgOffsetText, value); }

    private string _delayText = "—";
    public string DelayText { get => _delayText; set => SetProperty(ref _delayText, value); }

    private string _jitterText = "—";
    public string JitterText { get => _jitterText; set => SetProperty(ref _jitterText, value); }

    private string _dispersionText = "—";
    public string DispersionText { get => _dispersionText; set => SetProperty(ref _dispersionText, value); }

    private string _leapText = "—";
    public string LeapText { get => _leapText; set => SetProperty(ref _leapText, value); }

    private int _sentCount;
    public int SentCount { get => _sentCount; set => SetProperty(ref _sentCount, value); }

    private string _lossPercentText = "0.0%";
    public string LossPercentText { get => _lossPercentText; set => SetProperty(ref _lossPercentText, value); }

    public string UniqueKey => TargetHost.Trim().ToLowerInvariant();

    public void RefreshFromStats(NtpQueryResult latest, int offsetAlertThresholdMs)
    {
        SentCount = Stats.SentCount;
        LossPercentText = $"{Stats.LossPercent:0.0}%";

        if (latest.Success && latest.OffsetMs.HasValue)
        {
            StratumText = latest.Stratum.ToString();
            ReferenceId = latest.ReferenceId;
            ServerTimeText = latest.ServerUtcTime.HasValue
                ? latest.ServerUtcTime.Value.ToLocalTime().ToString("HH:mm:ss.fff")
                : "—";
            OffsetText = $"{latest.OffsetMs.Value:+0.0;-0.0;0.0} ms";
            AvgOffsetText = Stats.AvgOffsetMs.HasValue ? $"{Stats.AvgOffsetMs.Value:+0.0;-0.0;0.0} ms" : "—";
            DelayText = latest.DelayMs.HasValue ? $"{latest.DelayMs.Value:0.0} ms" : "—";
            JitterText = Stats.JitterMs.HasValue ? $"{Stats.JitterMs.Value:0.0} ms" : "—";
            DispersionText = latest.RootDispersionMs.HasValue ? $"{latest.RootDispersionMs.Value:0.0} ms" : "—";
            LeapText = NtpDiagnosticsService.DescribeLeapIndicator(latest.LeapIndicator);

            bool driftExceeded = Math.Abs(latest.OffsetMs.Value) > offsetAlertThresholdMs;
            IsError = !latest.IsSynchronized;
            IsAlert = latest.IsSynchronized && driftExceeded;

            StatusBadge = !latest.IsSynchronized
                ? "🔴 Senkron Değil"
                : (driftExceeded ? "🟡 Sapma Yüksek" : "🟢 Senkron");
        }
        else
        {
            OffsetText = latest.StatusText;
            IsError = true;
            IsAlert = false;
            StatusBadge = "🔴 Yanıt Yok";
        }
    }

    public void ResetDisplay()
    {
        Stats.Reset();
        StatusBadge = "⏸ Hazır";
        IsAlert = false;
        IsError = false;
        StratumText = "—";
        ReferenceId = "—";
        ServerTimeText = "—";
        OffsetText = "—";
        AvgOffsetText = "—";
        DelayText = "—";
        JitterText = "—";
        DispersionText = "—";
        LeapText = "—";
        SentCount = 0;
        LossPercentText = "0.0%";
    }
}

public sealed class NtpSampleLogRow
{
    public int Sequence { get; init; }
    public string Time { get; init; } = string.Empty;
    public string Target { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public string Stratum { get; init; } = "—";
    public string RefId { get; init; } = "—";
    public string OffsetText { get; init; } = "—";
    public string DelayText { get; init; } = "—";
    public string ServerTimeText { get; init; } = "—";
    public bool IsAlert { get; init; }
    public bool IsError { get; init; }
}

public sealed class NtpEventRow
{
    public string Time { get; init; } = DateTime.Now.ToString("HH:mm:ss");
    public string Target { get; init; } = string.Empty;
    public string EventType { get; init; } = string.Empty;
    public string Details { get; init; } = string.Empty;
}

public sealed class DnsResultRow
{
    public string DnsServer { get; init; } = string.Empty;
    public string QueryName { get; init; } = string.Empty;
    public string RecordType { get; init; } = string.Empty;
    public string RCode { get; init; } = string.Empty;
    public string Value { get; init; } = string.Empty;
    public string TtlText { get; init; } = "—";
    public string ElapsedMsText { get; init; } = "—";
    public string ConsistencyBadge { get; init; } = "—";
    public bool HasAnswer { get; init; }
    public bool IsMismatch { get; init; }
    public bool IsError { get; init; }
}

public sealed class DnsSrvResultRow
{
    public string ServiceName { get; init; } = string.Empty;
    public int Priority { get; init; }
    public int Weight { get; init; }
    public int Port { get; init; }
    public string TargetHost { get; init; } = string.Empty;
    public string ResolvedIp { get; init; } = "—";
    public string TtlText { get; init; } = "—";
}

public sealed class DdnsWatchTargetViewModel : ObservableObject
{
    private bool _isSelected = true;
    public bool IsSelected { get => _isSelected; set => SetProperty(ref _isSelected, value); }

    public string Hostname { get; init; } = string.Empty;
    public string DnsServer { get; init; } = string.Empty;

    private string _statusBadge = "⏸ Hazır";
    public string StatusBadge { get => _statusBadge; set => SetProperty(ref _statusBadge, value); }

    private string _firstIp = "—";
    public string FirstIp { get => _firstIp; set => SetProperty(ref _firstIp, value); }

    private string _currentIp = "—";
    public string CurrentIp { get => _currentIp; set => SetProperty(ref _currentIp, value); }

    private int _changeCount;
    public int ChangeCount { get => _changeCount; set => SetProperty(ref _changeCount, value); }

    private string _lastCheckedText = "—";
    public string LastCheckedText { get => _lastCheckedText; set => SetProperty(ref _lastCheckedText, value); }

    private string _lastChangedText = "—";
    public string LastChangedText { get => _lastChangedText; set => SetProperty(ref _lastChangedText, value); }

    private bool _hasChanged;
    public bool HasChanged { get => _hasChanged; set => SetProperty(ref _hasChanged, value); }

    public string UniqueKey => $"{Hostname.Trim().ToLowerInvariant()}|{DnsServer.Trim().ToLowerInvariant()}";
}

public sealed class DdnsChangeEventRow
{
    public string Time { get; init; } = DateTime.Now.ToString("HH:mm:ss");
    public string Hostname { get; init; } = string.Empty;
    public string DnsServer { get; init; } = string.Empty;
    public string OldIp { get; init; } = "—";
    public string NewIp { get; init; } = "—";
    public string Details { get; init; } = string.Empty;
}
