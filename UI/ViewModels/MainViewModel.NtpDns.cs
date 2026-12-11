using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.UI.ViewModels;

public sealed partial class MainViewModel
{
    private CancellationTokenSource? _ntpCts;
    private CancellationTokenSource? _ntpDiscoverCts;
    private CancellationTokenSource? _dnsDiscoverCts;
    private CancellationTokenSource? _ddnsCts;
    private int _ntpRawSampleSeq;

    // ==================== NTP SAAT & SENKRONİZASYON TESTİ ====================

    public ObservableCollection<NtpTargetViewModel> NtpTargets { get; private set; } = null!;
    public ObservableCollection<NtpSampleLogRow> NtpRawSamples { get; private set; } = null!;
    public ICollectionView SelectedTargetNtpRawSamplesView { get; private set; } = null!;
    public ObservableCollection<NtpEventRow> NtpEvents { get; private set; } = null!;

    public RelayCommand AddNtpTargetCommand { get; private set; } = null!;
    public RelayCommand AutoDiscoverNtpServersCommand { get; private set; } = null!;
    public RelayCommand RemoveSelectedNtpTargetCommand { get; private set; } = null!;
    public RelayCommand ClearNtpTargetsCommand { get; private set; } = null!;
    public RelayCommand SelectAllNtpTargetsCommand { get; private set; } = null!;
    public RelayCommand DeselectAllNtpTargetsCommand { get; private set; } = null!;
    public RelayCommand StartNtpTestCommand { get; private set; } = null!;
    public RelayCommand StopNtpTestCommand { get; private set; } = null!;
    public RelayCommand ResetNtpStatsCommand { get; private set; } = null!;
    public RelayCommand ClearSelectedNtpDataCommand { get; private set; } = null!;
    public RelayCommand ClearNtpEventsCommand { get; private set; } = null!;

    public event Action? NtpChartUpdated;
    public event Action? NtpTestStopped;

    private NtpTargetViewModel? _selectedNtpTarget;
    public NtpTargetViewModel? SelectedNtpTarget
    {
        get => _selectedNtpTarget;
        set
        {
            if (SetProperty(ref _selectedNtpTarget, value))
            {
                RemoveSelectedNtpTargetCommand.RaiseCanExecuteChanged();
                ClearSelectedNtpDataCommand.RaiseCanExecuteChanged();
                UpdateSelectedNtpChartSummary();
                SelectedTargetNtpRawSamplesView.Refresh();
                NtpChartUpdated?.Invoke();
            }
        }
    }

    private string _newNtpTargetInput = string.Empty;
    public string NewNtpTargetInput { get => _newNtpTargetInput; set => SetProperty(ref _newNtpTargetInput, value); }

    private int _ntpIntervalMs = 2000;
    public int NtpIntervalMs { get => _ntpIntervalMs; set => SetProperty(ref _ntpIntervalMs, Math.Clamp(value, 1000, 30000)); }

    private int _ntpTimeoutMs = 1500;
    public int NtpTimeoutMs { get => _ntpTimeoutMs; set => SetProperty(ref _ntpTimeoutMs, Math.Clamp(value, 400, 5000)); }

    private int _ntpOffsetAlertThresholdMs = 500;
    public int NtpOffsetAlertThresholdMs
    {
        get => _ntpOffsetAlertThresholdMs;
        set
        {
            if (SetProperty(ref _ntpOffsetAlertThresholdMs, Math.Clamp(value, 10, 60000)))
                NtpChartUpdated?.Invoke();
        }
    }

    private bool _ntpContinuous = true;
    public bool NtpContinuous
    {
        get => _ntpContinuous;
        set
        {
            if (SetProperty(ref _ntpContinuous, value))
                OnPropertyChanged(nameof(IsNtpCountEditable));
        }
    }

    public bool IsNtpCountEditable => !NtpContinuous;

    private int _ntpMaxCount = 20;
    public int NtpMaxCount { get => _ntpMaxCount; set => SetProperty(ref _ntpMaxCount, Math.Clamp(value, 1, 5000)); }

    private bool _isNtpDiscovering;
    public bool IsNtpDiscovering
    {
        get => _isNtpDiscovering;
        private set
        {
            if (SetProperty(ref _isNtpDiscovering, value))
            {
                AutoDiscoverNtpServersCommand.RaiseCanExecuteChanged();
                StartNtpTestCommand.RaiseCanExecuteChanged();
                StopNtpTestCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private bool _isNtpRunning;
    public bool IsNtpRunning
    {
        get => _isNtpRunning;
        private set
        {
            if (SetProperty(ref _isNtpRunning, value))
            {
                AutoDiscoverNtpServersCommand.RaiseCanExecuteChanged();
                StartNtpTestCommand.RaiseCanExecuteChanged();
                StopNtpTestCommand.RaiseCanExecuteChanged();
                RemoveSelectedNtpTargetCommand.RaiseCanExecuteChanged();
                ClearNtpTargetsCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private string _ntpStatusText = "Hazır — Yerel NTP sunucusu / PLC / Switch IP'si ekleyin veya Envanterden aktarın.";
    public string NtpStatusText { get => _ntpStatusText; private set => SetProperty(ref _ntpStatusText, value); }

    private string _selectedNtpChartSummary = "Canlı Saat Sapması (Offset) Grafiği — Listeden bir NTP hedefi seçin";
    public string SelectedNtpChartSummary { get => _selectedNtpChartSummary; private set => SetProperty(ref _selectedNtpChartSummary, value); }

    private string _localPcClockComparisonText = "Mühendislik PC Saat Karşılaştırması: Bir NTP hedefi sorgulandığında yerel PC saat sapması burada görünür.";
    public string LocalPcClockComparisonText { get => _localPcClockComparisonText; private set => SetProperty(ref _localPcClockComparisonText, value); }

    public string SelectedNtpTargetsSummary =>
        string.Equals(_uiLanguage, "en", StringComparison.OrdinalIgnoreCase)
            ? $"Selected: {NtpTargets.Count(t => t.IsSelectedForTest)} / {NtpTargets.Count}"
            : $"Seçili: {NtpTargets.Count(t => t.IsSelectedForTest)} / {NtpTargets.Count}";

    // ==================== DNS & DDNS TANILAMA ====================

    public ObservableCollection<string> DnsRecordTypeOptions { get; private set; } = null!;
    public ObservableCollection<DnsResultRow> DnsQueryResults { get; private set; } = null!;
    public ObservableCollection<DnsSrvResultRow> DnsSrvResults { get; private set; } = null!;
    public ObservableCollection<DdnsWatchTargetViewModel> DdnsWatchTargets { get; private set; } = null!;
    public ObservableCollection<DdnsChangeEventRow> DdnsChangeEvents { get; private set; } = null!;

    public RelayCommand LoadAdapterDnsCommand { get; private set; } = null!;
    public RelayCommand AutoDiscoverDnsServersCommand { get; private set; } = null!;
    public RelayCommand RunDnsQueryCompareCommand { get; private set; } = null!;
    public RelayCommand RunDnsSrvDiscoveryCommand { get; private set; } = null!;
    public RelayCommand RunFcrDnsVerifyCommand { get; private set; } = null!;
    public RelayCommand ClearDnsResultsCommand { get; private set; } = null!;
    public RelayCommand ClearDnsSrvResultsCommand { get; private set; } = null!;
    public RelayCommand AddDdnsWatchTargetCommand { get; private set; } = null!;
    public RelayCommand RemoveSelectedDdnsWatchCommand { get; private set; } = null!;
    public RelayCommand ClearDdnsWatchCommand { get; private set; } = null!;
    public RelayCommand ClearDdnsEventsCommand { get; private set; } = null!;
    public RelayCommand StartDdnsWatchCommand { get; private set; } = null!;
    public RelayCommand StopDdnsWatchCommand { get; private set; } = null!;

    private string _dnsServersInput = string.Empty;
    public string DnsServersInput { get => _dnsServersInput; set => SetProperty(ref _dnsServersInput, value); }

    private string _dnsQueryName = string.Empty;
    public string DnsQueryName { get => _dnsQueryName; set => SetProperty(ref _dnsQueryName, value); }

    private int _selectedDnsRecordTypeIndex;
    public int SelectedDnsRecordTypeIndex { get => _selectedDnsRecordTypeIndex; set => SetProperty(ref _selectedDnsRecordTypeIndex, Math.Clamp(value, 0, 7)); }

    private string _dnsSrvDomain = string.Empty;
    public string DnsSrvDomain { get => _dnsSrvDomain; set => SetProperty(ref _dnsSrvDomain, value); }

    private bool _isDnsQueryBusy;
    public bool IsDnsQueryBusy
    {
        get => _isDnsQueryBusy;
        private set
        {
            if (SetProperty(ref _isDnsQueryBusy, value))
            {
                AutoDiscoverDnsServersCommand.RaiseCanExecuteChanged();
                RunDnsQueryCompareCommand.RaiseCanExecuteChanged();
                RunDnsSrvDiscoveryCommand.RaiseCanExecuteChanged();
                RunFcrDnsVerifyCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private string _dnsStatusText = "Hazır — Yerel DNS sunucusu(ları) ve sorgulanacak ad veya IP girin.";
    public string DnsStatusText { get => _dnsStatusText; private set => SetProperty(ref _dnsStatusText, value); }

    private string _newDdnsWatchInput = string.Empty;
    public string NewDdnsWatchInput { get => _newDdnsWatchInput; set => SetProperty(ref _newDdnsWatchInput, value); }

    private DdnsWatchTargetViewModel? _selectedDdnsWatchTarget;
    public DdnsWatchTargetViewModel? SelectedDdnsWatchTarget
    {
        get => _selectedDdnsWatchTarget;
        set
        {
            if (SetProperty(ref _selectedDdnsWatchTarget, value))
                RemoveSelectedDdnsWatchCommand.RaiseCanExecuteChanged();
        }
    }

    private int _ddnsIntervalSec = 15;
    public int DdnsIntervalSec { get => _ddnsIntervalSec; set => SetProperty(ref _ddnsIntervalSec, Math.Clamp(value, 5, 300)); }

    private bool _isDdnsWatching;
    public bool IsDdnsWatching
    {
        get => _isDdnsWatching;
        private set
        {
            if (SetProperty(ref _isDdnsWatching, value))
            {
                StartDdnsWatchCommand.RaiseCanExecuteChanged();
                StopDdnsWatchCommand.RaiseCanExecuteChanged();
                RemoveSelectedDdnsWatchCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private void InitializeNtpDnsModule()
    {
        NtpTargets = new ObservableCollection<NtpTargetViewModel>();
        NtpRawSamples = new ObservableCollection<NtpSampleLogRow>();
        SelectedTargetNtpRawSamplesView = new ListCollectionView(NtpRawSamples);
        SelectedTargetNtpRawSamplesView.Filter = FilterSelectedNtpRawSample;
        NtpEvents = new ObservableCollection<NtpEventRow>();

        DnsRecordTypeOptions = new ObservableCollection<string>
        {
            "A", "AAAA", "PTR", "CNAME", "SRV", "TXT", "SOA", "NS"
        };
        DnsQueryResults = new ObservableCollection<DnsResultRow>();
        DnsSrvResults = new ObservableCollection<DnsSrvResultRow>();
        DdnsWatchTargets = new ObservableCollection<DdnsWatchTargetViewModel>();
        DdnsChangeEvents = new ObservableCollection<DdnsChangeEventRow>();

        AddNtpTargetCommand = new RelayCommand(AddNtpTargetsFromInput);
        AutoDiscoverNtpServersCommand = new RelayCommand(async () => await AutoDiscoverNtpServersAsync(), () => !IsNtpRunning && !IsNtpDiscovering);
        RemoveSelectedNtpTargetCommand = new RelayCommand(RemoveSelectedNtpTarget, () => !IsNtpRunning && SelectedNtpTarget is not null);
        ClearNtpTargetsCommand = new RelayCommand(ClearNtpTargets, () => !IsNtpRunning && (NtpTargets.Count > 0 || NtpRawSamples.Count > 0 || NtpEvents.Count > 0));
        SelectAllNtpTargetsCommand = new RelayCommand(() => SetAllNtpTargetsSelection(true), () => NtpTargets.Count > 0);
        DeselectAllNtpTargetsCommand = new RelayCommand(() => SetAllNtpTargetsSelection(false), () => NtpTargets.Count > 0);
        StartNtpTestCommand = new RelayCommand(async () => await StartNtpTestAsync(), () => !IsNtpRunning && !IsNtpDiscovering && NtpTargets.Any(t => t.IsSelectedForTest));
        StopNtpTestCommand = new RelayCommand(StopNtpTest, () => IsNtpRunning || IsNtpDiscovering);
        ResetNtpStatsCommand = new RelayCommand(ResetNtpStatistics, () => NtpTargets.Count > 0 || NtpRawSamples.Count > 0);
        ClearSelectedNtpDataCommand = new RelayCommand(ClearSelectedNtpTargetData, () => SelectedNtpTarget is not null);
        ClearNtpEventsCommand = new RelayCommand(() => NtpEvents.Clear(), () => NtpEvents.Count > 0);

        LoadAdapterDnsCommand = new RelayCommand(LoadAdapterDnsDefaultsForce);
        AutoDiscoverDnsServersCommand = new RelayCommand(async () => await AutoDiscoverDnsServersAsync(), () => !IsDnsQueryBusy);
        RunDnsQueryCompareCommand = new RelayCommand(async () => await RunDnsQueryCompareAsync(), () => !IsDnsQueryBusy);
        RunDnsSrvDiscoveryCommand = new RelayCommand(async () => await RunDnsSrvDiscoveryAsync(), () => !IsDnsQueryBusy);
        RunFcrDnsVerifyCommand = new RelayCommand(async () => await RunFcrDnsVerifyAsync(), () => !IsDnsQueryBusy);
        ClearDnsResultsCommand = new RelayCommand(() => DnsQueryResults.Clear(), () => DnsQueryResults.Count > 0);
        ClearDnsSrvResultsCommand = new RelayCommand(() => DnsSrvResults.Clear(), () => DnsSrvResults.Count > 0);

        AddDdnsWatchTargetCommand = new RelayCommand(AddDdnsWatchTargetsFromInput);
        RemoveSelectedDdnsWatchCommand = new RelayCommand(RemoveSelectedDdnsWatchTarget, () => !IsDdnsWatching && SelectedDdnsWatchTarget is not null);
        ClearDdnsWatchCommand = new RelayCommand(ClearDdnsWatchTargets, () => !IsDdnsWatching && DdnsWatchTargets.Count > 0);
        ClearDdnsEventsCommand = new RelayCommand(() => DdnsChangeEvents.Clear(), () => DdnsChangeEvents.Count > 0);
        StartDdnsWatchCommand = new RelayCommand(async () => await StartDdnsWatchAsync(), () => !IsDdnsWatching && DdnsWatchTargets.Count > 0);
        StopDdnsWatchCommand = new RelayCommand(StopDdnsWatch, () => IsDdnsWatching);

        NtpTargets.CollectionChanged += (_, _) =>
        {
            SelectAllNtpTargetsCommand.RaiseCanExecuteChanged();
            DeselectAllNtpTargetsCommand.RaiseCanExecuteChanged();
            StartNtpTestCommand.RaiseCanExecuteChanged();
            ResetNtpStatsCommand.RaiseCanExecuteChanged();
            ClearNtpTargetsCommand.RaiseCanExecuteChanged();
            OnPropertyChanged(nameof(SelectedNtpTargetsSummary));
        };
        NtpEvents.CollectionChanged += (_, _) => ClearNtpEventsCommand.RaiseCanExecuteChanged();
        DnsQueryResults.CollectionChanged += (_, _) => ClearDnsResultsCommand.RaiseCanExecuteChanged();
        DnsSrvResults.CollectionChanged += (_, _) => ClearDnsSrvResultsCommand.RaiseCanExecuteChanged();
        DdnsWatchTargets.CollectionChanged += (_, _) =>
        {
            StartDdnsWatchCommand.RaiseCanExecuteChanged();
            ClearDdnsWatchCommand.RaiseCanExecuteChanged();
        };
        DdnsChangeEvents.CollectionChanged += (_, _) => ClearDdnsEventsCommand.RaiseCanExecuteChanged();
    }

    private void LoadAdapterDnsDefaultsIfEmpty()
    {
        if (string.IsNullOrWhiteSpace(DnsServersInput))
            LoadAdapterDnsDefaultsForce();
    }

    private void LoadAdapterDnsDefaultsForce()
    {
        var dnsList = SelectedAdapter?.DnsServerAddresses?.ToList() ?? new List<string>();
        if (dnsList.Count == 0 && SelectedAdapter?.GatewayIpAddresses is { Count: > 0 } gws)
            dnsList.AddRange(gws);

        if (dnsList.Count > 0)
        {
            DnsServersInput = string.Join(", ", dnsList.Distinct(StringComparer.OrdinalIgnoreCase));
            DnsStatusText = $"Adaptör DNS sunucuları yüklendi: {DnsServersInput}";
        }

        if (string.IsNullOrWhiteSpace(DnsSrvDomain))
        {
            string suffix = SelectedAdapter?.DnsSuffix?.Trim() ?? string.Empty;
            if (string.IsNullOrWhiteSpace(suffix))
            {
                try { suffix = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().DomainName ?? string.Empty; } catch { }
            }
            if (!string.IsNullOrWhiteSpace(suffix))
                DnsSrvDomain = suffix;
        }
    }

    private List<string> BuildLocalSubnetDiscoveryCandidates(out string scopeLabel)
    {
        var candidates = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddIfValid(string? ip)
        {
            if (!string.IsNullOrWhiteSpace(ip) && ip != "0.0.0.0" && seen.Add(ip.Trim()))
                candidates.Add(ip.Trim());
        }

        if (SelectedAdapter is not null)
        {
            foreach (var gw in SelectedAdapter.GatewayIpAddresses) AddIfValid(gw);
            foreach (var dns in SelectedAdapter.DnsServerAddresses) AddIfValid(dns);
            AddIfValid(SelectedAdapter.IpAddress);
        }

        foreach (var d in Devices)
            AddIfValid(d.IpAddress);

        string cidrToScan = !string.IsNullOrWhiteSpace(TargetCidr)
            ? TargetCidr.Trim()
            : (SelectedAdapter?.DefaultCidr ?? string.Empty);

        scopeLabel = string.IsNullOrWhiteSpace(cidrToScan) ? "Bilinen Cihazlar" : cidrToScan;

        if (!string.IsNullOrWhiteSpace(cidrToScan) &&
            CidrHelper.TryExpandTargets(cidrToScan, out var expanded, out _) &&
            expanded.Count > 0)
        {
            // Otomatik hızlı keşif için OT güvenliği adına en fazla 512 IP ile sınırla (ör. /24 veya /23)
            foreach (var ip in expanded.Take(512))
                AddIfValid(ip.ToString());
        }

        return candidates;
    }

    private async Task AutoDiscoverNtpServersAsync()
    {
        if (IsNtpRunning || IsNtpDiscovering)
            return;

        var candidates = BuildLocalSubnetDiscoveryCandidates(out string scopeLabel);
        if (candidates.Count == 0)
        {
            NtpStatusText = "⚠ Otomatik NTP araması için geçerli bir ağ adaptörü veya CIDR alt ağı seçin.";
            return;
        }

        _ntpDiscoverCts?.Dispose();
        _ntpDiscoverCts = new CancellationTokenSource();
        var ct = _ntpDiscoverCts.Token;

        IsNtpDiscovering = true;
        NtpStatusText = $"🔍 Ağda NTP (123/UDP) sunucuları aranıyor ({scopeLabel} — {candidates.Count} IP)...";

        try
        {
            var found = await NtpDiagnosticsService.DiscoverNtpServersAsync(
                candidates,
                timeoutMs: 650,
                maxConcurrency: 24,
                onProgress: (done, total, hitCount) =>
                {
                    RunOnUiThread(() =>
                    {
                        NtpStatusText = $"🔍 Ağda NTP (123/UDP) aranıyor: {done} / {total} IP tarandı ({hitCount} sunucu bulundu)...";
                    });
                },
                cancellationToken: ct);

            int addedOrUpdated = 0;
            int alertMs = NtpOffsetAlertThresholdMs;
            RunOnUiThread(() =>
            {
                foreach (var (ip, sample) in found)
                {
                    var matchedDev = Devices.FirstOrDefault(d => string.Equals(d.IpAddress, ip, StringComparison.OrdinalIgnoreCase));
                    string label = matchedDev is not null
                        ? BuildDevicePingLabel(matchedDev.CategoryLabel, matchedDev.Manufacturer, matchedDev.Hostname)
                        : $"Otomatik Keşif (Stratum {sample.Stratum})";

                    var target = NtpTargets.FirstOrDefault(t => string.Equals(t.TargetHost, ip, StringComparison.OrdinalIgnoreCase));
                    if (target is null)
                    {
                        AddSingleNtpTarget(ip, label);
                        target = NtpTargets.FirstOrDefault(t => string.Equals(t.TargetHost, ip, StringComparison.OrdinalIgnoreCase));
                    }

                    if (target is not null)
                    {
                        target.Stats.RecordSample(sample);
                        target.RefreshFromStats(sample, alertMs);
                        AppendNtpRawSample(target, sample, alertMs);
                        addedOrUpdated++;
                    }
                }

                if (SelectedNtpTarget is null && NtpTargets.Count > 0)
                    SelectedNtpTarget = NtpTargets[0];

                UpdateSelectedNtpChartSummary();
                NtpChartUpdated?.Invoke();
                NtpTestStopped?.Invoke();
            });

            NtpStatusText = addedOrUpdated > 0
                ? $"✔ Otomatik NTP taraması tamamlandı ({scopeLabel}): {addedOrUpdated} yerel NTP sunucusu bulundu ve listeye eklendi."
                : $"ℹ {scopeLabel} alt ağında (123/UDP) yanıt veren NTP sunucusu bulunamadı.";

            AppendLog(new LogEntry
            {
                Severity = addedOrUpdated > 0 ? LogSeverity.Success : LogSeverity.Info,
                Module = "NTP Keşif",
                Message = NtpStatusText
            });
        }
        catch (OperationCanceledException)
        {
            NtpStatusText = "■ Otomatik NTP araması iptal edildi.";
        }
        finally
        {
            IsNtpDiscovering = false;
        }
    }

    private async Task AutoDiscoverDnsServersAsync()
    {
        if (IsDnsQueryBusy)
            return;

        var candidates = BuildLocalSubnetDiscoveryCandidates(out string scopeLabel);
        if (candidates.Count == 0)
        {
            DnsStatusText = "⚠ Otomatik DNS araması için geçerli bir ağ adaptörü veya CIDR alt ağı seçin.";
            return;
        }

        _dnsDiscoverCts?.Dispose();
        _dnsDiscoverCts = new CancellationTokenSource();
        var ct = _dnsDiscoverCts.Token;

        IsDnsQueryBusy = true;
        DnsStatusText = $"🔍 Ağda yerel DNS (53/UDP) sunucuları aranıyor ({scopeLabel} — {candidates.Count} IP)...";

        try
        {
            var found = await DnsDiagnosticsService.DiscoverDnsServersAsync(
                candidates,
                timeoutMs: 650,
                maxConcurrency: 24,
                onProgress: (done, total, hitCount) =>
                {
                    RunOnUiThread(() =>
                    {
                        DnsStatusText = $"🔍 Ağda DNS (53/UDP) aranıyor: {done} / {total} IP tarandı ({hitCount} sunucu bulundu)...";
                    });
                },
                cancellationToken: ct);

            var adapterDns = SelectedAdapter?.DnsServerAddresses ?? Array.Empty<string>();
            var adapterGws = SelectedAdapter?.GatewayIpAddresses ?? Array.Empty<string>();

            // Adaptörde tanımlı DNS'leri başa, ağda yeni bulunan diğer DNS'leri arkasına sırala
            var orderedFound = found
                .OrderByDescending(f => adapterDns.Any(a => string.Equals(a, f.IpAddress, StringComparison.OrdinalIgnoreCase)))
                .ThenBy(f => f.ElapsedMs)
                .ToList();

            RunOnUiThread(() =>
            {
                if (orderedFound.Count > 0)
                    DnsServersInput = string.Join(", ", orderedFound.Select(f => f.IpAddress));

                DnsQueryResults.Clear();
                foreach (var (ip, ms, banner) in orderedFound)
                {
                    bool isConfigured =
                        adapterDns.Any(a => string.Equals(a, ip, StringComparison.OrdinalIgnoreCase)) ||
                        adapterGws.Any(g => string.Equals(g, ip, StringComparison.OrdinalIgnoreCase));

                    DnsQueryResults.Add(new DnsResultRow
                    {
                        DnsServer = ip,
                        QueryName = "Otomatik DNS Keşfi",
                        RecordType = "53/UDP",
                        RCode = "OK",
                        Value = string.IsNullOrWhiteSpace(banner) ? "Aktif Yerel DNS Sunucusu" : $"Aktif DNS ({banner})",
                        TtlText = "—",
                        ElapsedMsText = $"{ms} ms",
                        ConsistencyBadge = isConfigured ? "🟢 Tanımlı DNS" : "🟡 Ek / Bilinmeyen DNS",
                        IsMismatch = !isConfigured
                    });
                }

                if (string.IsNullOrWhiteSpace(DnsSrvDomain))
                    LoadAdapterDnsDefaultsIfEmpty();
            });

            DnsStatusText = orderedFound.Count > 0
                ? $"✔ Otomatik DNS taraması tamamlandı ({scopeLabel}): {orderedFound.Count} yerel DNS sunucusu bulundu ({string.Join(", ", orderedFound.Select(f => f.IpAddress))})."
                : $"ℹ {scopeLabel} alt ağında (53/UDP) yanıt veren yerel DNS sunucusu bulunamadı.";

            AppendLog(new LogEntry
            {
                Severity = orderedFound.Count > 0 ? LogSeverity.Success : LogSeverity.Info,
                Module = "DNS Keşif",
                Message = DnsStatusText
            });
        }
        catch (OperationCanceledException)
        {
            DnsStatusText = "■ Otomatik DNS araması iptal edildi.";
        }
        finally
        {
            IsDnsQueryBusy = false;
        }
    }

    // ---------- NTP Metotları ----------

    private void AddNtpTargetsFromInput()
    {
        if (string.IsNullOrWhiteSpace(NewNtpTargetInput))
            return;

        var tokens = NewNtpTargetInput.Split(new[] { ',', ';', ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        int added = 0;
        foreach (var host in tokens)
        {
            if (AddSingleNtpTarget(host, "Elle Eklendi"))
                added++;
        }

        if (added > 0)
        {
            NewNtpTargetInput = string.Empty;
            NtpStatusText = $"{added} NTP hedefi eklendi (Toplam: {NtpTargets.Count}).";
        }
    }

    public int ImportSelectedInventoryToNtp(IEnumerable<DeviceItemViewModel> selectedDevices)
    {
        int added = 0;
        foreach (var dev in selectedDevices)
        {
            if (string.IsNullOrWhiteSpace(dev.IpAddress) || dev.IpAddress == "0.0.0.0")
                continue;
            string label = BuildDevicePingLabel(dev.CategoryLabel, dev.Manufacturer, dev.Hostname);
            if (AddSingleNtpTarget(dev.IpAddress, label))
                added++;
        }

        NtpStatusText = added > 0
            ? $"Ana envanterden {added} hedef NTP listesine aktarıldı (Toplam: {NtpTargets.Count})."
            : "Aktarılacak yeni NTP hedefi bulunamadı.";
        return added;
    }

    private bool AddSingleNtpTarget(string host, string label)
    {
        string clean = host.Trim();
        if (string.IsNullOrWhiteSpace(clean) || clean == "0.0.0.0" || clean == "—")
            return false;

        var item = new NtpTargetViewModel { TargetHost = clean, Label = string.IsNullOrWhiteSpace(label) ? "—" : label.Trim() };
        if (NtpTargets.Any(t => string.Equals(t.UniqueKey, item.UniqueKey, StringComparison.OrdinalIgnoreCase)))
            return false;

        item.PropertyChanged += OnNtpTargetPropertyChanged;
        NtpTargets.Add(item);
        SelectedNtpTarget ??= item;
        return true;
    }

    private void OnNtpTargetPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(NtpTargetViewModel.IsSelectedForTest))
        {
            StartNtpTestCommand.RaiseCanExecuteChanged();
            OnPropertyChanged(nameof(SelectedNtpTargetsSummary));
        }
        else if (e.PropertyName == nameof(NtpTargetViewModel.IsPinnedTop) && sender is NtpTargetViewModel item)
        {
            RepositionNtpTargetByPinState(NtpTargets, item);
        }
    }

    public static void RepositionNtpTargetByPinState(ObservableCollection<NtpTargetViewModel> list, NtpTargetViewModel item)
    {
        int idx = list.IndexOf(item);
        if (idx < 0)
            return;

        if (item.IsPinnedTop)
        {
            if (idx != 0)
                list.Move(idx, 0);
        }
        else
        {
            int targetIdx = 0;
            for (int i = 0; i < list.Count; i++)
            {
                if (!ReferenceEquals(list[i], item) && list[i].IsPinnedTop)
                    targetIdx++;
            }
            targetIdx = Math.Clamp(targetIdx, 0, list.Count - 1);
            if (idx != targetIdx)
                list.Move(idx, targetIdx);
        }
    }

    private void SetAllNtpTargetsSelection(bool isSelected)
    {
        foreach (var t in NtpTargets)
            t.IsSelectedForTest = isSelected;
        StartNtpTestCommand.RaiseCanExecuteChanged();
        OnPropertyChanged(nameof(SelectedNtpTargetsSummary));
    }

    private void RemoveSelectedNtpTarget()
    {
        if (IsNtpRunning || SelectedNtpTarget is null)
            return;
        SelectedNtpTarget.PropertyChanged -= OnNtpTargetPropertyChanged;
        NtpTargets.Remove(SelectedNtpTarget);
        SelectedNtpTarget = NtpTargets.FirstOrDefault();
    }

    private void ResetNtpStatistics()
    {
        foreach (var t in NtpTargets)
            t.ResetDisplay();
        NtpRawSamples.Clear();
        NtpEvents.Clear();
        _ntpRawSampleSeq = 0;
        SelectedTargetNtpRawSamplesView.Refresh();
        UpdateSelectedNtpChartSummary();
        NtpChartUpdated?.Invoke();
        NtpStatusText = "Tüm NTP istatistikleri sıfırlandı.";
    }

    private void ClearNtpTargets()
    {
        if (IsNtpRunning)
            return;
        foreach (var t in NtpTargets)
            t.PropertyChanged -= OnNtpTargetPropertyChanged;
        NtpTargets.Clear();
        NtpRawSamples.Clear();
        NtpEvents.Clear();
        _ntpRawSampleSeq = 0;
        SelectedNtpTarget = null;
        NtpChartUpdated?.Invoke();
        NtpStatusText = "NTP listesi temizlendi.";
    }

    private void ClearSelectedNtpTargetData()
    {
        if (SelectedNtpTarget is null)
            return;

        var target = SelectedNtpTarget;
        target.ResetDisplay();
        for (int i = NtpRawSamples.Count - 1; i >= 0; i--)
        {
            if (string.Equals(NtpRawSamples[i].Target, target.TargetHost, StringComparison.OrdinalIgnoreCase))
                NtpRawSamples.RemoveAt(i);
        }
        SelectedTargetNtpRawSamplesView.Refresh();
        UpdateSelectedNtpChartSummary();
        NtpChartUpdated?.Invoke();
        NtpStatusText = $"{target.TargetHost} için NTP grafik ve verileri temizlendi.";
    }

    private bool FilterSelectedNtpRawSample(object obj)
    {
        if (SelectedNtpTarget is null || obj is not NtpSampleLogRow row)
            return false;
        return string.Equals(row.Target, SelectedNtpTarget.TargetHost, StringComparison.OrdinalIgnoreCase);
    }

    private async Task StartNtpTestAsync()
    {
        if (IsNtpRunning || !NtpTargets.Any(t => t.IsSelectedForTest))
            return;

        _ntpCts?.Dispose();
        _ntpCts = new CancellationTokenSource();
        var ct = _ntpCts.Token;

        IsNtpRunning = true;
        int round = 0;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var snapshot = NtpTargets.Where(t => t.IsSelectedForTest).ToList();
                if (snapshot.Count == 0)
                    break;

                round++;
                int timeoutMs = NtpTimeoutMs;
                int alertMs = NtpOffsetAlertThresholdMs;
                NtpStatusText = NtpContinuous
                    ? $"▶ NTP sorgulama çalışıyor — Tur #{round} ({snapshot.Count} hedef)"
                    : $"▶ NTP sorgulama çalışıyor — Tur {round} / {NtpMaxCount}";

                using var throttle = new SemaphoreSlim(6, 6);
                var tasks = snapshot.Select(async target =>
                {
                    await throttle.WaitAsync(ct);
                    try
                    {
                        var sample = await NtpDiagnosticsService.QueryNtpAsync(target.TargetHost, timeoutMs, ct);
                        target.Stats.RecordSample(sample);

                        RunOnUiThread(() =>
                        {
                            target.RefreshFromStats(sample, alertMs);
                            AppendNtpRawSample(target, sample, alertMs);

                            if (!sample.Success)
                            {
                                AddNtpEvent(target.TargetHost, "🔴 YANIT YOK", sample.StatusText);
                            }
                            else if (!sample.IsSynchronized)
                            {
                                AddNtpEvent(target.TargetHost, "🔴 SENKRON DEĞİL", $"Stratum={sample.Stratum}, Leap={sample.LeapIndicator}, RefID={sample.ReferenceId}");
                            }
                            else if (sample.OffsetMs.HasValue && Math.Abs(sample.OffsetMs.Value) > alertMs)
                            {
                                AddNtpEvent(target.TargetHost, "🟡 SAAT SAPMASI", $"Offset={sample.OffsetMs.Value:+0.0;-0.0} ms (Eşik: ±{alertMs} ms, Stratum={sample.Stratum})");
                            }
                        });
                    }
                    finally
                    {
                        throttle.Release();
                    }
                }).ToList();

                await Task.WhenAll(tasks);

                RunOnUiThread(() =>
                {
                    UpdateSelectedNtpChartSummary();
                    NtpChartUpdated?.Invoke();
                });

                if (!NtpContinuous && round >= NtpMaxCount)
                    break;

                await Task.Delay(NtpIntervalMs, ct);
            }

            NtpStatusText = $"✔ NTP testi tamamlandı ({round} tur).";
        }
        catch (OperationCanceledException)
        {
            NtpStatusText = $"■ NTP testi durduruldu ({round} tur).";
        }
        finally
        {
            IsNtpRunning = false;
            RunOnUiThread(() =>
            {
                UpdateSelectedNtpChartSummary();
                NtpChartUpdated?.Invoke();
                NtpTestStopped?.Invoke();
            });
        }
    }

    public void StopNtpTest()
    {
        try { _ntpCts?.Cancel(); } catch { }
        try { _ntpDiscoverCts?.Cancel(); } catch { }
    }

    public void StopDnsAutoDiscover()
    {
        try { _dnsDiscoverCts?.Cancel(); } catch { }
    }

    private void AppendNtpRawSample(NtpTargetViewModel target, NtpQueryResult sample, int alertMs)
    {
        _ntpRawSampleSeq++;
        bool isAlert = sample.Success && sample.IsSynchronized && sample.OffsetMs.HasValue && Math.Abs(sample.OffsetMs.Value) > alertMs;
        bool isErr = !sample.Success || !sample.IsSynchronized;

        NtpRawSamples.Add(new NtpSampleLogRow
        {
            Sequence = _ntpRawSampleSeq,
            Time = sample.TimestampLocal.ToString("HH:mm:ss.fff"),
            Target = target.TargetHost,
            Status = !sample.Success ? "🔴 Yanıt Yok" : (!sample.IsSynchronized ? "🔴 Senkron Değil" : (isAlert ? "🟡 Sapma Yüksek" : "🟢 Senkron")),
            Stratum = sample.Success ? sample.Stratum.ToString() : "—",
            RefId = sample.Success ? sample.ReferenceId : "—",
            OffsetText = sample.OffsetMs.HasValue ? $"{sample.OffsetMs.Value:+0.0;-0.0;0.0} ms" : sample.StatusText,
            DelayText = sample.DelayMs.HasValue ? $"{sample.DelayMs.Value:0.0} ms" : "—",
            ServerTimeText = sample.ServerUtcTime.HasValue ? sample.ServerUtcTime.Value.ToLocalTime().ToString("HH:mm:ss.fff") : "—",
            IsAlert = isAlert,
            IsError = isErr
        });

        while (NtpRawSamples.Count > 1500)
            NtpRawSamples.RemoveAt(0);
    }

    private void AddNtpEvent(string target, string type, string details)
    {
        NtpEvents.Insert(0, new NtpEventRow
        {
            Time = DateTime.Now.ToString("HH:mm:ss"),
            Target = target,
            EventType = type,
            Details = details
        });
        while (NtpEvents.Count > 300)
            NtpEvents.RemoveAt(NtpEvents.Count - 1);
    }

    private void UpdateSelectedNtpChartSummary()
    {
        if (SelectedNtpTarget is null)
        {
            SelectedNtpChartSummary = "Canlı Saat Sapması (Offset) Grafiği — Listeden bir NTP hedefi seçin";
            LocalPcClockComparisonText = "Mühendislik PC Saat Karşılaştırması: Bir NTP hedefi seçip sorgulayın.";
            return;
        }

        var t = SelectedNtpTarget;
        SelectedNtpChartSummary =
            $"🕒 {t.TargetHost} | Stratum: {t.StratumText} | RefID: {t.ReferenceId} | Sapma: {t.OffsetText} | Ort: {t.AvgOffsetText} | Delay: {t.DelayText} | Eşik: ±{NtpOffsetAlertThresholdMs} ms";

        if (t.Stats.LastOffsetMs.HasValue)
        {
            double off = t.Stats.LastOffsetMs.Value;
            string dir = off > 0 ? "ileri (PC geri)" : (off < 0 ? "geri (PC ileri)" : "tam eşzamanlı");
            LocalPcClockComparisonText =
                $"💻 Bu Bilgisayar vs {t.TargetHost} ({t.ReferenceId}, Stratum {t.StratumText}): Sunucu saati {t.ServerTimeText} | Fark: {off:+0.0;-0.0;0.0} ms ({dir}) | Durum: {t.StatusBadge}";
        }
        else
        {
            LocalPcClockComparisonText = $"💻 Bu Bilgisayar vs {t.TargetHost}: Henüz geçerli NTP yanıtı alınmadı ({t.StatusBadge}).";
        }
    }

    // ---------- DNS & DDNS Metotları ----------

    private List<string> ParseDnsServerList()
    {
        var list = DnsServersInput
            .Split(new[] { ',', ';', ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (list.Count == 0 && SelectedAdapter?.DnsServerAddresses is { Count: > 0 } nicDns)
            list.AddRange(nicDns);
        if (list.Count == 0 && SelectedAdapter?.GatewayIpAddresses is { Count: > 0 } gws)
            list.AddRange(gws);

        return list;
    }

    private DnsRecordType GetSelectedDnsRecordType()
    {
        string text = SelectedDnsRecordTypeIndex >= 0 && SelectedDnsRecordTypeIndex < DnsRecordTypeOptions.Count
            ? DnsRecordTypeOptions[SelectedDnsRecordTypeIndex]
            : "A";
        return Enum.TryParse<DnsRecordType>(text, true, out var parsed) ? parsed : DnsRecordType.A;
    }

    private async Task RunDnsQueryCompareAsync()
    {
        if (IsDnsQueryBusy)
            return;

        var servers = ParseDnsServerList();
        if (servers.Count == 0)
        {
            DnsStatusText = "⚠ En az bir yerel DNS sunucu IP'si girin.";
            return;
        }

        if (string.IsNullOrWhiteSpace(DnsQueryName))
        {
            DnsStatusText = "⚠ Sorgulanacak hostname veya IP girin.";
            return;
        }

        IsDnsQueryBusy = true;
        DnsRecordType rtype = GetSelectedDnsRecordType();
        DnsStatusText = $"🔍 {servers.Count} yerel DNS sunucusunda {DnsQueryName.Trim()} ({rtype}) sorgulanıyor...";

        try
        {
            var tasks = servers.Select(s =>
                DnsDiagnosticsService.QueryDnsAsync(s, DnsQueryName.Trim(), rtype, 2000, CancellationToken.None)).ToList();
            var responses = await Task.WhenAll(tasks);

            var (hasMismatch, consistencySummary) = DnsDiagnosticsService.EvaluateReplicationConsistency(responses);

            RunOnUiThread(() =>
            {
                DnsQueryResults.Clear();
                foreach (var resp in responses)
                {
                    if (resp.Answers.Count == 0)
                    {
                        DnsQueryResults.Add(new DnsResultRow
                        {
                            DnsServer = resp.DnsServer,
                            QueryName = resp.QueryName,
                            RecordType = resp.RecordType.ToString(),
                            RCode = resp.RCodeName,
                            Value = string.IsNullOrWhiteSpace(resp.ErrorMessage) ? "(Kayıt yok)" : resp.ErrorMessage,
                            TtlText = "—",
                            ElapsedMsText = $"{resp.ElapsedMs} ms",
                            ConsistencyBadge = resp.Success ? "ℹ Boş" : "🔴 Hata",
                            IsError = !resp.Success
                        });
                    }
                    else
                    {
                        foreach (var ans in resp.Answers)
                        {
                            DnsQueryResults.Add(new DnsResultRow
                            {
                                DnsServer = resp.DnsServer,
                                QueryName = string.IsNullOrWhiteSpace(ans.Name) ? resp.QueryName : ans.Name,
                                RecordType = ans.Type.ToString(),
                                RCode = resp.RCodeName,
                                Value = ans.Value,
                                TtlText = $"{ans.TtlSeconds} sn",
                                ElapsedMsText = $"{resp.ElapsedMs} ms",
                                ConsistencyBadge = hasMismatch ? "🟡 Replikasyon Farkı!" : "🟢 Tutarlı",
                                IsMismatch = hasMismatch,
                                IsError = false
                            });
                        }
                    }
                }
            });

            DnsStatusText = $"✔ DNS sorgusu tamamlandı ({servers.Count} sunucu) — {consistencySummary}";
        }
        finally
        {
            IsDnsQueryBusy = false;
        }
    }

    private async Task RunDnsSrvDiscoveryAsync()
    {
        if (IsDnsQueryBusy)
            return;

        var servers = ParseDnsServerList();
        if (servers.Count == 0)
        {
            DnsStatusText = "⚠ AD / SRV keşfi için yerel DNS sunucu IP'si girin.";
            return;
        }

        string domain = DnsSrvDomain.Trim();
        if (string.IsNullOrWhiteSpace(domain))
            domain = DnsQueryName.Trim();

        if (string.IsNullOrWhiteSpace(domain))
        {
            DnsStatusText = "⚠ SRV keşfi için yerel domain adı girin (ör. fabrika.local).";
            return;
        }

        IsDnsQueryBusy = true;
        DnsStatusText = $"🏢 {servers[0]} üzerinde {domain} için AD / Kurumsal SRV servisleri taranıyor...";

        try
        {
            var found = await DnsDiagnosticsService.DiscoverActiveDirectorySrvAsync(servers[0], domain, 2000, CancellationToken.None);
            RunOnUiThread(() =>
            {
                DnsSrvResults.Clear();
                foreach (var item in found)
                {
                    DnsSrvResults.Add(new DnsSrvResultRow
                    {
                        ServiceName = item.ServiceName,
                        Priority = item.Record.SrvPriority ?? 0,
                        Weight = item.Record.SrvWeight ?? 0,
                        Port = item.Record.SrvPort ?? 0,
                        TargetHost = item.Record.SrvTarget ?? item.Record.Value,
                        ResolvedIp = item.ResolvedIp,
                        TtlText = $"{item.Record.TtlSeconds} sn"
                    });
                }
            });

            DnsStatusText = found.Count > 0
                ? $"✔ {found.Count} adet kurumsal SRV servisi bulundu ({domain})."
                : $"ℹ {domain} için SRV kaydı dönmedi (yerel domain adını kontrol edin).";
        }
        finally
        {
            IsDnsQueryBusy = false;
        }
    }

    private async Task RunFcrDnsVerifyAsync()
    {
        if (IsDnsQueryBusy)
            return;

        var servers = ParseDnsServerList();
        string? primaryDns = servers.FirstOrDefault();

        // Kullanıcı IP girdiyse onu, boşsa ana envanterdeki tüm IP'li cihazları FCrDNS (PTR↔A) kontrolünden geçir!
        var ipsToCheck = new List<(string Ip, string? Ptr)>();
        if (System.Net.IPAddress.TryParse(DnsQueryName.Trim(), out _))
        {
            ipsToCheck.Add((DnsQueryName.Trim(), null));
        }
        else if (Devices.Count > 0)
        {
            foreach (var d in Devices.Where(x => !string.IsNullOrWhiteSpace(x.IpAddress) && x.IpAddress != "0.0.0.0"))
                ipsToCheck.Add((d.IpAddress, d.Model.DnsPtrName));
        }
        else
        {
            DnsStatusText = "⚠ PTR↔A (Bayat DDNS) doğrulaması için bir IP girin veya önce ağ taraması yapın.";
            return;
        }

        IsDnsQueryBusy = true;
        DnsStatusText = $"🔄 {ipsToCheck.Count} IP için Bayat DDNS (PTR ↔ Forward A) doğrulaması çalışıyor...";

        try
        {
            int mismatchCount = 0;
            var rows = new List<DnsResultRow>();
            foreach (var (ip, ptr) in ipsToCheck)
            {
                var res = await DnsDiagnosticsService.VerifyForwardReverseDnsAsync(ip, ptr, primaryDns, 1500, CancellationToken.None);
                if (!res.IsConsistent)
                    mismatchCount++;

                rows.Add(new DnsResultRow
                {
                    DnsServer = primaryDns ?? "Sistem DNS",
                    QueryName = ip,
                    RecordType = "PTR↔A",
                    RCode = res.IsConsistent ? "OK" : "MISMATCH",
                    Value = res.Summary,
                    TtlText = "—",
                    ElapsedMsText = "—",
                    ConsistencyBadge = res.IsConsistent ? "🟢 Tutarlı" : "🟡 Bayat DDNS!",
                    IsMismatch = !res.IsConsistent
                });
            }

            RunOnUiThread(() =>
            {
                DnsQueryResults.Clear();
                foreach (var r in rows)
                    DnsQueryResults.Add(r);
            });

            DnsStatusText = $"✔ PTR↔A doğrulaması tamamlandı ({ipsToCheck.Count} IP, {mismatchCount} bayat/uyuşmayan DDNS kaydı).";
        }
        finally
        {
            IsDnsQueryBusy = false;
        }
    }

    private void AddDdnsWatchTargetsFromInput()
    {
        if (string.IsNullOrWhiteSpace(NewDdnsWatchInput))
            return;

        string dnsServer = ParseDnsServerList().FirstOrDefault() ?? string.Empty;
        var hosts = NewDdnsWatchInput.Split(new[] { ',', ';', ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        int added = 0;

        foreach (string h in hosts)
        {
            var candidate = new DdnsWatchTargetViewModel
            {
                Hostname = h.Trim(),
                DnsServer = string.IsNullOrWhiteSpace(dnsServer) ? "Sistem DNS" : dnsServer
            };
            if (!DdnsWatchTargets.Any(x => string.Equals(x.UniqueKey, candidate.UniqueKey, StringComparison.OrdinalIgnoreCase)))
            {
                DdnsWatchTargets.Add(candidate);
                SelectedDdnsWatchTarget ??= candidate;
                added++;
            }
        }

        if (added > 0)
        {
            NewDdnsWatchInput = string.Empty;
            DnsStatusText = $"{added} hostname DDNS izleme listesine eklendi.";
        }
    }

    private void RemoveSelectedDdnsWatchTarget()
    {
        if (IsDdnsWatching || SelectedDdnsWatchTarget is null)
            return;
        DdnsWatchTargets.Remove(SelectedDdnsWatchTarget);
        SelectedDdnsWatchTarget = DdnsWatchTargets.FirstOrDefault();
    }

    private void ClearDdnsWatchTargets()
    {
        if (IsDdnsWatching)
            return;
        DdnsWatchTargets.Clear();
        SelectedDdnsWatchTarget = null;
    }

    private async Task StartDdnsWatchAsync()
    {
        if (IsDdnsWatching || DdnsWatchTargets.Count == 0)
            return;

        _ddnsCts?.Dispose();
        _ddnsCts = new CancellationTokenSource();
        var ct = _ddnsCts.Token;
        IsDdnsWatching = true;
        int round = 0;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                round++;
                var activeTargets = DdnsWatchTargets.Where(t => t.IsSelected).ToList();
                if (activeTargets.Count == 0)
                    break;

                DnsStatusText = $"🔄 DDNS IP değişim izleyici çalışıyor — Tur #{round} ({activeTargets.Count} host, Aralık: {DdnsIntervalSec} sn)";

                foreach (var target in activeTargets)
                {
                    ct.ThrowIfCancellationRequested();
                    string resolvedIps = "—";
                    bool ok = false;

                    if (System.Net.IPAddress.TryParse(target.DnsServer, out _))
                    {
                        var resp = await DnsDiagnosticsService.QueryDnsAsync(target.DnsServer, target.Hostname, DnsRecordType.A, 1500, ct);
                        var ips = resp.Answers.Where(a => a.Type == DnsRecordType.A).Select(a => a.Value).OrderBy(x => x).ToList();
                        if (ips.Count > 0)
                        {
                            resolvedIps = string.Join(", ", ips);
                            ok = true;
                        }
                    }
                    else
                    {
                        try
                        {
                            var addrs = await System.Net.Dns.GetHostAddressesAsync(target.Hostname, ct);
                            var ips = addrs.Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                                .Select(a => a.ToString()).OrderBy(x => x).ToList();
                            if (ips.Count > 0)
                            {
                                resolvedIps = string.Join(", ", ips);
                                ok = true;
                            }
                        }
                        catch { }
                    }

                    string nowStr = DateTime.Now.ToString("HH:mm:ss");
                    RunOnUiThread(() =>
                    {
                        target.LastCheckedText = nowStr;
                        if (!ok)
                        {
                            target.StatusBadge = "🔴 Çözülemedi";
                            return;
                        }

                        if (target.FirstIp == "—")
                        {
                            target.FirstIp = resolvedIps;
                            target.CurrentIp = resolvedIps;
                            target.StatusBadge = "🟢 İzleniyor";
                        }
                        else if (!string.Equals(target.CurrentIp, resolvedIps, StringComparison.OrdinalIgnoreCase))
                        {
                            string oldIp = target.CurrentIp;
                            target.CurrentIp = resolvedIps;
                            target.ChangeCount++;
                            target.LastChangedText = nowStr;
                            target.HasChanged = true;
                            target.StatusBadge = $"🟡 IP Değişti ({target.ChangeCount})";

                            DdnsChangeEvents.Insert(0, new DdnsChangeEventRow
                            {
                                Time = nowStr,
                                Hostname = target.Hostname,
                                DnsServer = target.DnsServer,
                                OldIp = oldIp,
                                NewIp = resolvedIps,
                                Details = $"DDNS Güncellendi: {oldIp} → {resolvedIps}"
                            });
                            while (DdnsChangeEvents.Count > 300)
                                DdnsChangeEvents.RemoveAt(DdnsChangeEvents.Count - 1);
                        }
                        else
                        {
                            target.StatusBadge = target.HasChanged ? $"🟡 İzleniyor ({target.ChangeCount} değişim)" : "🟢 Sabit";
                        }
                    });
                }

                await Task.Delay(TimeSpan.FromSeconds(DdnsIntervalSec), ct);
            }
        }
        catch (OperationCanceledException)
        {
            DnsStatusText = $"■ DDNS izleyici durduruldu ({round} tur).";
        }
        finally
        {
            IsDdnsWatching = false;
        }
    }

    public void StopDdnsWatch()
    {
        try { _ddnsCts?.Cancel(); } catch { }
    }

    // ---------- Kalıcı Durum Kaydetme / Geri Yükleme ----------

    private void ExportNtpDnsState(AppStateSnapshot snapshot)
    {
        snapshot.NtpIntervalMs = NtpIntervalMs;
        snapshot.NtpTimeoutMs = NtpTimeoutMs;
        snapshot.NtpOffsetAlertThresholdMs = NtpOffsetAlertThresholdMs;
        snapshot.NtpContinuous = NtpContinuous;
        snapshot.NtpMaxCount = NtpMaxCount;
        snapshot.SelectedNtpTargetKey = SelectedNtpTarget?.UniqueKey;
        snapshot.NtpTargets = NtpTargets.Select(t => new SavedNtpTargetState
        {
            IsSelectedForTest = t.IsSelectedForTest,
            IsPinnedTop = t.IsPinnedTop,
            TargetHost = t.TargetHost,
            Label = t.Label
        }).ToList();

        snapshot.DnsServersInput = DnsServersInput;
        snapshot.DnsQueryName = DnsQueryName;
        snapshot.SelectedDnsRecordTypeIndex = SelectedDnsRecordTypeIndex;
        snapshot.DnsSrvDomain = DnsSrvDomain;
        snapshot.DdnsIntervalSec = DdnsIntervalSec;
        snapshot.DdnsWatchTargets = DdnsWatchTargets.Select(t => new SavedDdnsWatchTargetState
        {
            IsSelected = t.IsSelected,
            Hostname = t.Hostname,
            DnsServer = t.DnsServer,
            FirstIp = t.FirstIp,
            CurrentIp = t.CurrentIp,
            ChangeCount = t.ChangeCount,
            LastChangedText = t.LastChangedText
        }).ToList();
        snapshot.DdnsChangeEvents = DdnsChangeEvents.Take(200).Select(e => new SavedDdnsChangeEventState
        {
            Time = e.Time,
            Hostname = e.Hostname,
            DnsServer = e.DnsServer,
            OldIp = e.OldIp,
            NewIp = e.NewIp,
            Details = e.Details
        }).ToList();
    }

    private void RestoreNtpDnsState(AppStateSnapshot state)
    {
        NtpIntervalMs = state.NtpIntervalMs;
        NtpTimeoutMs = state.NtpTimeoutMs;
        NtpOffsetAlertThresholdMs = state.NtpOffsetAlertThresholdMs;
        NtpContinuous = state.NtpContinuous;
        NtpMaxCount = state.NtpMaxCount;

        foreach (var t in NtpTargets)
            t.PropertyChanged -= OnNtpTargetPropertyChanged;
        NtpTargets.Clear();

        if (state.NtpTargets is { Count: > 0 })
        {
            foreach (var nt in state.NtpTargets)
            {
                if (string.IsNullOrWhiteSpace(nt.TargetHost))
                    continue;
                var vm = new NtpTargetViewModel
                {
                    IsSelectedForTest = nt.IsSelectedForTest,
                    IsPinnedTop = nt.IsPinnedTop,
                    TargetHost = nt.TargetHost,
                    Label = string.IsNullOrWhiteSpace(nt.Label) ? "—" : nt.Label
                };
                vm.PropertyChanged += OnNtpTargetPropertyChanged;
                if (vm.IsPinnedTop)
                {
                    int idx = 0;
                    while (idx < NtpTargets.Count && NtpTargets[idx].IsPinnedTop) idx++;
                    NtpTargets.Insert(idx, vm);
                }
                else
                {
                    NtpTargets.Add(vm);
                }
            }

            SelectedNtpTarget = NtpTargets.FirstOrDefault(t =>
                string.Equals(t.UniqueKey, state.SelectedNtpTargetKey, StringComparison.OrdinalIgnoreCase))
                ?? NtpTargets.FirstOrDefault();
        }

        if (!string.IsNullOrWhiteSpace(state.DnsServersInput))
            DnsServersInput = state.DnsServersInput;
        if (!string.IsNullOrWhiteSpace(state.DnsQueryName))
            DnsQueryName = state.DnsQueryName;
        SelectedDnsRecordTypeIndex = state.SelectedDnsRecordTypeIndex;
        if (!string.IsNullOrWhiteSpace(state.DnsSrvDomain))
            DnsSrvDomain = state.DnsSrvDomain;
        DdnsIntervalSec = state.DdnsIntervalSec;

        DdnsWatchTargets.Clear();
        if (state.DdnsWatchTargets is { Count: > 0 })
        {
            foreach (var dw in state.DdnsWatchTargets)
            {
                if (string.IsNullOrWhiteSpace(dw.Hostname))
                    continue;
                DdnsWatchTargets.Add(new DdnsWatchTargetViewModel
                {
                    IsSelected = dw.IsSelected,
                    Hostname = dw.Hostname,
                    DnsServer = dw.DnsServer,
                    FirstIp = dw.FirstIp,
                    CurrentIp = dw.CurrentIp,
                    ChangeCount = dw.ChangeCount,
                    LastChangedText = dw.LastChangedText,
                    HasChanged = dw.ChangeCount > 0
                });
            }
            SelectedDdnsWatchTarget = DdnsWatchTargets.FirstOrDefault();
        }

        DdnsChangeEvents.Clear();
        if (state.DdnsChangeEvents is { Count: > 0 })
        {
            foreach (var ev in state.DdnsChangeEvents)
            {
                DdnsChangeEvents.Add(new DdnsChangeEventRow
                {
                    Time = ev.Time,
                    Hostname = ev.Hostname,
                    DnsServer = ev.DnsServer,
                    OldIp = ev.OldIp,
                    NewIp = ev.NewIp,
                    Details = ev.Details
                });
            }
        }

        OnPropertyChanged(nameof(SelectedNtpTargetsSummary));
        UpdateSelectedNtpChartSummary();
        NtpChartUpdated?.Invoke();
    }
}
