using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows;
using System.Windows.Data;
using ATSisNetworkScanningSystem.Core.Fingerprinting;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using ATSisNetworkScanningSystem.Probes.Active;
using ATSisNetworkScanningSystem.Probes.Fieldbus;
using ATSisNetworkScanningSystem.Probes.Layer2;

namespace ATSisNetworkScanningSystem.UI.ViewModels;

public sealed partial class MainViewModel : ObservableObject
{
    private readonly NetworkInterfaceService _nicService;
    private readonly OfflineLookupService _lookupService;
    private readonly DeviceClassifier _classifier;
    private readonly ScanOrchestrator _orchestrator;
    private readonly PassiveUnknownIpSnifferService _passiveSniffer;
    private System.Windows.Threading.DispatcherTimer? _linkMonitorTimer;
    private bool? _lastAdapterLinkUp;
    private CancellationTokenSource? _scanCts;
    private CancellationTokenSource? _pingCts;
    private CancellationTokenSource? _tracerouteCts;
    private int _pingRawSampleSequence;
    private string _uiLanguage = "tr";

    public ScanExecutionSummary? LastScanSummary { get; private set; }
    public static string AppRootDirectory => AppContext.BaseDirectory;

    public MainViewModel()
    {
        _nicService = new NetworkInterfaceService();
        _lookupService = new OfflineLookupService();
        _classifier = new DeviceClassifier(_lookupService);
        _passiveSniffer = new PassiveUnknownIpSnifferService();
        _passiveSniffer.FrameCaptured += OnPassiveFrameCaptured;
        _passiveSniffer.StatusMessage += msg => AppendLog(new LogEntry { Severity = LogSeverity.Info, Module = "Pasif Dinleyici", Message = msg });

        Devices = new ObservableCollection<DeviceItemViewModel>();
        SelectedDeviceDetails = new ObservableCollection<DeviceDetailRow>();
        PassiveDevices = new ObservableCollection<PassiveCapturedDeviceViewModel>();
        PassivePacketEvents = new ObservableCollection<PassivePacketEventRow>();
        PingTargets = new ObservableCollection<PingTargetViewModel>();
        PingEvents = new ObservableCollection<PingEventRow>();
        PingRawSamples = new ObservableCollection<PingSampleLogRow>();
        SelectedTargetPingRawSamplesView = new ListCollectionView(PingRawSamples);
        SelectedTargetPingRawSamplesView.Filter = FilterSelectedPingRawSample;
        TracerouteHops = new ObservableCollection<TracerouteHopRow>();
        PingModeOptions = new ObservableCollection<string> { "ICMP Echo", "TCP Port Ping" };
        Logs = new ObservableCollection<LogEntry>();
        Adapters = new ObservableCollection<NetworkAdapterInfo>();
        CategoryFilterOptions = new ObservableCollection<string>(
            new[] { "Tümü" }.Concat(DeviceCategoryExtensions.StandardCategoryLabels));
        SafetyProfileOptions = new ObservableCollection<string>
        {
            "Canlı Üretim Hattı (Ultra Güvenli)",
            "Bakım / Duruş Modu"
        };

        DevicesView = CollectionViewSource.GetDefaultView(Devices);
        DevicesView.SortDescriptions.Add(new SortDescription(nameof(DeviceItemViewModel.IpSortKey), ListSortDirection.Ascending));
        DevicesView.Filter = FilterDevicePredicate;

        var etherNetIpModule = new EtherNetIpProbe(_lookupService);

        var layer2Providers = new ILayer2DiscoveryProvider[]
        {
            new ArpDiscoveryProvider(_lookupService),
            new ProfinetDcpDiscoveryProvider(_lookupService),
            new LldpPassiveDiscoveryProvider(_lookupService),
            new PassiveMotionBusProvider(_lookupService),
            etherNetIpModule,
            new MdnsSsdpDiscoveryProvider(),
            new WsDiscoveryLlmnrProvider()
        };

        var protocolProbes = new IProtocolProbe[]
        {
            new IcmpDnsProbe(),
            new NetBiosSmbProbe(),
            new HttpTlsProbe(),
            new BannerAndHmiProbe(),
            new ProfinetIm0Probe(_lookupService),
            new S7CommProbe(),
            new ModbusTcpProbe(),
            etherNetIpModule,
            new OpcUaProbe(),
            new SnmpProbe(_lookupService),
            new MultiVendorPlcProbe(),
            new NtpAndDnsProbe()
        };

        var fieldbusProbes = new IFieldbusGatewayProbe[]
        {
            new S7ProfibusSzlGatewayProbe(_lookupService),
            new Cp5711ProfibusAdapterProbe(_lookupService)
        };

        _orchestrator = new ScanOrchestrator(layer2Providers, protocolProbes, fieldbusProbes, _classifier);

        RefreshAdaptersCommand = new RelayCommand(RefreshAdapters, () => !IsScanning && !IsPassiveListening);
        StartScanCommand = new RelayCommand(async () => await StartScanAsync(), () => !IsScanning && SelectedAdapter is not null);
        StopScanCommand = new RelayCommand(StopScan, () => IsScanning);
        ClearLogsCommand = new RelayCommand(() => Logs.Clear());
        SelectAllProtocolsCommand = new RelayCommand(() => SetAllProtocols(true));
        ClearAllProtocolsCommand = new RelayCommand(() => SetAllProtocols(false));

        StartPassiveListenCommand = new RelayCommand(StartPassiveListen, () => !IsPassiveListening && SelectedAdapter is not null);
        StopPassiveListenCommand = new RelayCommand(StopPassiveListen, () => IsPassiveListening);
        ArmCableSwapCommand = new RelayCommand(ArmCableSwapMode, () => SelectedAdapter is not null);
        SendSubnetIndependentProbeCommand = new RelayCommand(async () => await SendSubnetIndependentProbeAsync(), () => SelectedAdapter is not null);
        ClearPassiveListCommand = new RelayCommand(ClearPassiveCapture);
        ImportPassiveToInventoryCommand = new RelayCommand(
            ImportPassiveDevicesToInventory,
            () => PassiveDevices.Any(d => d.IsSelectedForImport));
        ApplyStaticIpCommand = new RelayCommand(
            async () => await ApplyStaticIpAsync(),
            () => !IsApplyingAdapterIp && !IsScanning && !IsPassiveListening && SelectedAdapter is not null);
        SetAdapterDhcpCommand = new RelayCommand(
            async () => await SetAdapterDhcpAsync(),
            () => !IsApplyingAdapterIp && !IsScanning && !IsPassiveListening && SelectedAdapter is not null);

        AddPingTargetCommand = new RelayCommand(AddPingTargetsFromInput);
        RemoveSelectedPingTargetCommand = new RelayCommand(RemoveSelectedPingTarget, () => !IsPingRunning && SelectedPingTarget is not null);
        ImportInventoryToPingCommand = new RelayCommand(ImportInventoryDevicesToPing, () => Devices.Count > 0);
        ImportPassiveToPingCommand = new RelayCommand(ImportPassiveDevicesToPing, () => PassiveDevices.Count > 0);
        SelectAllPingTargetsCommand = new RelayCommand(() => SetAllPingTargetsSelection(true), () => PingTargets.Count > 0);
        DeselectAllPingTargetsCommand = new RelayCommand(() => SetAllPingTargetsSelection(false), () => PingTargets.Count > 0);
        StartPingTestCommand = new RelayCommand(async () => await StartPingTestAsync(), () => !IsPingRunning && PingTargets.Any(t => t.IsSelectedForPing));
        StopPingTestCommand = new RelayCommand(StopPingTest, () => IsPingRunning);
        ResetPingStatsCommand = new RelayCommand(ResetPingStatistics, () => PingTargets.Count > 0 || PingRawSamples.Count > 0);
        ClearPingTargetsCommand = new RelayCommand(ClearPingTargets, () => !IsPingRunning && (PingTargets.Count > 0 || PingEvents.Count > 0 || PingRawSamples.Count > 0 || TracerouteHops.Count > 0));
        ClearSelectedPingTargetDataCommand = new RelayCommand(ClearSelectedPingTargetData, () => SelectedPingTarget is not null);
        ClearPingEventsCommand = new RelayCommand(ClearPingEvents, () => PingEvents.Count > 0);
        ClearAllPingRawSamplesCommand = new RelayCommand(ClearAllPingRawSamples, () => PingRawSamples.Count > 0);
        ClearTracerouteCommand = new RelayCommand(ClearTracerouteHops, () => TracerouteHops.Count > 0);
        RunTracerouteCommand = new RelayCommand(async () => await RunTracerouteAsync(), () => !IsTracerouteRunning);
        StopTracerouteCommand = new RelayCommand(StopTraceroute, () => IsTracerouteRunning);

        Devices.CollectionChanged += (_, _) => ImportInventoryToPingCommand.RaiseCanExecuteChanged();
        PassiveDevices.CollectionChanged += (_, _) => ImportPassiveToPingCommand.RaiseCanExecuteChanged();
        PingEvents.CollectionChanged += (_, _) => ClearPingEventsCommand.RaiseCanExecuteChanged();
        PingRawSamples.CollectionChanged += (_, _) => ClearAllPingRawSamplesCommand.RaiseCanExecuteChanged();
        TracerouteHops.CollectionChanged += (_, _) => ClearTracerouteCommand.RaiseCanExecuteChanged();
        PingTargets.CollectionChanged += (_, _) =>
        {
            SelectAllPingTargetsCommand.RaiseCanExecuteChanged();
            DeselectAllPingTargetsCommand.RaiseCanExecuteChanged();
            StartPingTestCommand.RaiseCanExecuteChanged();
            ResetPingStatsCommand.RaiseCanExecuteChanged();
            ClearPingTargetsCommand.RaiseCanExecuteChanged();
            OnPropertyChanged(nameof(SelectedPingTargetsSummary));
        };

        RefreshSelectedDeviceDetails();
        InitializeNtpDnsModule();
        InitializeEnvironment();
        LoadAdapterDnsDefaultsIfEmpty();
    }

    public ObservableCollection<NetworkAdapterInfo> Adapters { get; }
    public ObservableCollection<DeviceItemViewModel> Devices { get; }
    public ObservableCollection<DeviceDetailRow> SelectedDeviceDetails { get; }
    public ObservableCollection<PassiveCapturedDeviceViewModel> PassiveDevices { get; }
    public ObservableCollection<PassivePacketEventRow> PassivePacketEvents { get; }
    public ObservableCollection<PingTargetViewModel> PingTargets { get; }
    public ObservableCollection<PingEventRow> PingEvents { get; }
    public ObservableCollection<PingSampleLogRow> PingRawSamples { get; }
    public ICollectionView SelectedTargetPingRawSamplesView { get; }
    public ObservableCollection<TracerouteHopRow> TracerouteHops { get; }
    public ObservableCollection<string> PingModeOptions { get; }
    public ICollectionView DevicesView { get; }
    public ObservableCollection<LogEntry> Logs { get; }
    public ObservableCollection<string> CategoryFilterOptions { get; }
    public ObservableCollection<string> SafetyProfileOptions { get; }

    public RelayCommand RefreshAdaptersCommand { get; }
    public RelayCommand StartScanCommand { get; }
    public RelayCommand StopScanCommand { get; }
    public RelayCommand ClearLogsCommand { get; }
    public RelayCommand SelectAllProtocolsCommand { get; }
    public RelayCommand ClearAllProtocolsCommand { get; }
    public RelayCommand StartPassiveListenCommand { get; }
    public RelayCommand StopPassiveListenCommand { get; }
    public RelayCommand ArmCableSwapCommand { get; }
    public RelayCommand SendSubnetIndependentProbeCommand { get; }
    public RelayCommand ClearPassiveListCommand { get; }
    public RelayCommand ImportPassiveToInventoryCommand { get; }
    public RelayCommand ApplyStaticIpCommand { get; }
    public RelayCommand SetAdapterDhcpCommand { get; }
    public RelayCommand AddPingTargetCommand { get; }
    public RelayCommand RemoveSelectedPingTargetCommand { get; }
    public RelayCommand ImportInventoryToPingCommand { get; }
    public RelayCommand ImportPassiveToPingCommand { get; }
    public RelayCommand SelectAllPingTargetsCommand { get; }
    public RelayCommand DeselectAllPingTargetsCommand { get; }
    public RelayCommand StartPingTestCommand { get; }
    public RelayCommand StopPingTestCommand { get; }
    public RelayCommand ResetPingStatsCommand { get; }
    public RelayCommand ClearPingTargetsCommand { get; }
    public RelayCommand ClearSelectedPingTargetDataCommand { get; }
    public RelayCommand ClearPingEventsCommand { get; }
    public RelayCommand ClearAllPingRawSamplesCommand { get; }
    public RelayCommand ClearTracerouteCommand { get; }
    public RelayCommand RunTracerouteCommand { get; }
    public RelayCommand StopTracerouteCommand { get; }

    public event Action? ScanCompleted;
    public event Action? PassiveListenStopped;
    public event Action? PingChartUpdated;
    public event Action? PingTestStopped;
    public event Action<bool>? Layer2PrerequisiteRequested;

    private EnvironmentStatus _envStatus = new(false, false, "", 0, "");
    public EnvironmentStatus CurrentEnvironment => _envStatus;

    private NetworkAdapterInfo? _selectedAdapter;
    public NetworkAdapterInfo? SelectedAdapter
    {
        get => _selectedAdapter;
        set
        {
            if (SetProperty(ref _selectedAdapter, value))
            {
                if (value is not null)
                {
                    TargetCidr = value.DefaultCidr;
                    EditableAdapterIp = value.IpAddress;
                    EditableAdapterSubnetMask = string.IsNullOrWhiteSpace(value.SubnetMask) ? "255.255.255.0" : value.SubnetMask;
                    EditableAdapterGateway = value.GatewayIpAddresses.FirstOrDefault() ?? string.Empty;
                    LoadAdapterDnsDefaultsIfEmpty();
                }
                StartScanCommand.RaiseCanExecuteChanged();
                StartPassiveListenCommand.RaiseCanExecuteChanged();
                ArmCableSwapCommand.RaiseCanExecuteChanged();
                SendSubnetIndependentProbeCommand.RaiseCanExecuteChanged();
                ApplyStaticIpCommand.RaiseCanExecuteChanged();
                SetAdapterDhcpCommand.RaiseCanExecuteChanged();
                UpdateAdapterLinkStatus();
            }
        }
    }

    private string _targetCidr = string.Empty;
    public string TargetCidr
    {
        get => _targetCidr;
        set => SetProperty(ref _targetCidr, value);
    }

    // Yerel Ethernet IP Atama Alanları (Sol Panel — Ağ Adaptörünün Üstü)
    private string _editableAdapterIp = string.Empty;
    public string EditableAdapterIp
    {
        get => _editableAdapterIp;
        set => SetProperty(ref _editableAdapterIp, value);
    }

    private string _editableAdapterSubnetMask = "255.255.255.0";
    public string EditableAdapterSubnetMask
    {
        get => _editableAdapterSubnetMask;
        set => SetProperty(ref _editableAdapterSubnetMask, value);
    }

    private string _editableAdapterGateway = string.Empty;
    public string EditableAdapterGateway
    {
        get => _editableAdapterGateway;
        set => SetProperty(ref _editableAdapterGateway, value);
    }

    private bool _isApplyingAdapterIp;
    public bool IsApplyingAdapterIp
    {
        get => _isApplyingAdapterIp;
        private set
        {
            if (SetProperty(ref _isApplyingAdapterIp, value))
            {
                ApplyStaticIpCommand.RaiseCanExecuteChanged();
                SetAdapterDhcpCommand.RaiseCanExecuteChanged();
                RefreshAdaptersCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private string _adapterIpStatusText = string.Empty;
    public string AdapterIpStatusText
    {
        get => _adapterIpStatusText;
        private set
        {
            if (SetProperty(ref _adapterIpStatusText, value))
                OnPropertyChanged(nameof(HasAdapterIpStatus));
        }
    }

    public bool HasAdapterIpStatus => !string.IsNullOrWhiteSpace(AdapterIpStatusText);

    // Protokol Anahtarları
    private bool _enableArp = true;
    public bool EnableArp { get => _enableArp; set => SetProperty(ref _enableArp, value); }

    private bool _enableProfinetDcp = true;
    public bool EnableProfinetDcp { get => _enableProfinetDcp; set => SetProperty(ref _enableProfinetDcp, value); }

    private bool _enableLldp = true;
    public bool EnableLldp { get => _enableLldp; set => SetProperty(ref _enableLldp, value); }

    private bool _enableS7Comm = true;
    public bool EnableS7Comm { get => _enableS7Comm; set => SetProperty(ref _enableS7Comm, value); }

    private bool _enableModbusTcp = true;
    public bool EnableModbusTcp { get => _enableModbusTcp; set => SetProperty(ref _enableModbusTcp, value); }

    private bool _enableEtherNetIp = true;
    public bool EnableEtherNetIp { get => _enableEtherNetIp; set => SetProperty(ref _enableEtherNetIp, value); }

    private bool _enableOpcUa = true;
    public bool EnableOpcUa { get => _enableOpcUa; set => SetProperty(ref _enableOpcUa, value); }

    private bool _enableSnmp = true;
    public bool EnableSnmp { get => _enableSnmp; set => SetProperty(ref _enableSnmp, value); }

    private bool _enableHttpTls = true;
    public bool EnableHttpTls { get => _enableHttpTls; set => SetProperty(ref _enableHttpTls, value); }

    private bool _enableMdnsSsdp = true;
    public bool EnableMdnsSsdp { get => _enableMdnsSsdp; set => SetProperty(ref _enableMdnsSsdp, value); }

    private bool _enableProfibusSzl = true;
    public bool EnableProfibusSzl { get => _enableProfibusSzl; set => SetProperty(ref _enableProfibusSzl, value); }

    private bool _enableProfinetIm0 = true;
    public bool EnableProfinetIm0 { get => _enableProfinetIm0; set => SetProperty(ref _enableProfinetIm0, value); }

    private bool _enableMultiVendorPlc = true;
    public bool EnableMultiVendorPlc { get => _enableMultiVendorPlc; set => SetProperty(ref _enableMultiVendorPlc, value); }

    private bool _enablePassiveMotion = true;
    public bool EnablePassiveMotion { get => _enablePassiveMotion; set => SetProperty(ref _enablePassiveMotion, value); }

    private bool _enableIcmpAndDns = true;
    public bool EnableIcmpAndDns { get => _enableIcmpAndDns; set => SetProperty(ref _enableIcmpAndDns, value); }

    private bool _enableNetBiosSmb = true;
    public bool EnableNetBiosSmb { get => _enableNetBiosSmb; set => SetProperty(ref _enableNetBiosSmb, value); }

    private bool _enableWsDiscoveryAndLlmnr = true;
    public bool EnableWsDiscoveryAndLlmnr { get => _enableWsDiscoveryAndLlmnr; set => SetProperty(ref _enableWsDiscoveryAndLlmnr, value); }

    private bool _enableBannerAndHmiProbes = true;
    public bool EnableBannerAndHmiProbes { get => _enableBannerAndHmiProbes; set => SetProperty(ref _enableBannerAndHmiProbes, value); }

    private bool _enableNtp = true;
    public bool EnableNtp { get => _enableNtp; set => SetProperty(ref _enableNtp, value); }

    private bool _enableDnsAudit = true;
    public bool EnableDnsAudit { get => _enableDnsAudit; set => SetProperty(ref _enableDnsAudit, value); }

    // OT Otomatik Trafik & Hız Sınırlama (Kullanıcı yalnızca tahmini cihaz sayısı ve profili belirler; alt değerler kilitlidir)
    private int _estimatedDeviceCount = 25;
    public int EstimatedDeviceCount
    {
        get => _estimatedDeviceCount;
        set
        {
            int clamped = Math.Clamp(value, OtTrafficBudgetCalculator.MinEstimatedDevices, OtTrafficBudgetCalculator.MaxEstimatedDevices);
            if (SetProperty(ref _estimatedDeviceCount, clamped))
                RecalculateTrafficBudget();
        }
    }

    private int _selectedSafetyProfileIndex;
    public int SelectedSafetyProfileIndex
    {
        get => _selectedSafetyProfileIndex;
        set
        {
            int idx = value == 1 ? 1 : 0;
            if (SetProperty(ref _selectedSafetyProfileIndex, idx))
                RecalculateTrafficBudget();
        }
    }

    public OtSafetyProfile SelectedSafetyProfile =>
        _selectedSafetyProfileIndex == 1 ? OtSafetyProfile.MaintenanceWindow : OtSafetyProfile.LiveProduction;

    private int _maxConcurrency = 3;
    public int MaxConcurrency { get => _maxConcurrency; private set => SetProperty(ref _maxConcurrency, value); }

    private int _interProbeDelayMs = 150;
    public int InterProbeDelayMs { get => _interProbeDelayMs; private set => SetProperty(ref _interProbeDelayMs, value); }

    private int _socketTimeoutMs = 1100;
    public int SocketTimeoutMs { get => _socketTimeoutMs; private set => SetProperty(ref _socketTimeoutMs, value); }

    private int _arpPacketsPerSecond = 20;
    public int ArpPacketsPerSecond { get => _arpPacketsPerSecond; private set => SetProperty(ref _arpPacketsPerSecond, value); }

    private string _interProbeDelayText = "150 ms";
    public string InterProbeDelayText { get => _interProbeDelayText; private set => SetProperty(ref _interProbeDelayText, value); }

    private string _socketTimeoutText = "1100 ms";
    public string SocketTimeoutText { get => _socketTimeoutText; private set => SetProperty(ref _socketTimeoutText, value); }

    private string _arpRateText = "20 pkt/sn";
    public string ArpRateText { get => _arpRateText; private set => SetProperty(ref _arpRateText, value); }

    private string _trafficTierLabel = string.Empty;
    public string TrafficTierLabel { get => _trafficTierLabel; private set => SetProperty(ref _trafficTierLabel, value); }

    private string _trafficBudgetSummary = string.Empty;
    public string TrafficBudgetSummary { get => _trafficBudgetSummary; private set => SetProperty(ref _trafficBudgetSummary, value); }

    private void RecalculateTrafficBudget()
    {
        bool isEn = string.Equals(_uiLanguage, "en", StringComparison.OrdinalIgnoreCase);
        var plan = OtTrafficBudgetCalculator.Calculate(_estimatedDeviceCount, SelectedSafetyProfile);

        MaxConcurrency = plan.MaxConcurrency;
        InterProbeDelayMs = plan.InterProbeDelayMs;
        SocketTimeoutMs = plan.SocketTimeoutMs;
        ArpPacketsPerSecond = plan.ArpPacketsPerSecond;

        InterProbeDelayText = $"{plan.InterProbeDelayMs} ms";
        SocketTimeoutText = $"{plan.SocketTimeoutMs} ms";
        ArpRateText = isEn ? $"{plan.ArpPacketsPerSecond} pkt/s" : $"{plan.ArpPacketsPerSecond} pkt/sn";
        TrafficTierLabel = isEn ? plan.TierLabelEn : plan.TierLabelTr;
        TrafficBudgetSummary = isEn
            ? $"~{plan.EstimatedPacketsPerSecond:0.#} pkt/s (~{plan.EstimatedBandwidthKbps:0.#} KB/s)"
            : $"~{plan.EstimatedPacketsPerSecond:0.#} pkt/sn (~{plan.EstimatedBandwidthKbps:0.#} KB/sn)";
    }

    private string _snmpCommunity = "public";
    public string SnmpCommunity { get => _snmpCommunity; set => SetProperty(ref _snmpCommunity, value); }

    // Filtreleme ve Seçim
    private string _searchFilter = string.Empty;
    public string SearchFilter
    {
        get => _searchFilter;
        set
        {
            if (SetProperty(ref _searchFilter, value))
                DevicesView.Refresh();
        }
    }

    private string _selectedCategoryFilter = "Tümü";
    public string SelectedCategoryFilter
    {
        get => _selectedCategoryFilter;
        set
        {
            if (SetProperty(ref _selectedCategoryFilter, value))
                DevicesView.Refresh();
        }
    }

    private DeviceItemViewModel? _selectedDevice;
    public DeviceItemViewModel? SelectedDevice
    {
        get => _selectedDevice;
        set
        {
            if (SetProperty(ref _selectedDevice, value))
                RefreshSelectedDeviceDetails();
        }
    }

    private void SetAllProtocols(bool enabled)
    {
        EnableArp = enabled;
        EnableProfinetDcp = enabled;
        EnableLldp = enabled;
        EnablePassiveMotion = enabled;
        EnableProfinetIm0 = enabled;
        EnableS7Comm = enabled;
        EnableModbusTcp = enabled;
        EnableEtherNetIp = enabled;
        EnableOpcUa = enabled;
        EnableMultiVendorPlc = enabled;
        EnableIcmpAndDns = enabled;
        EnableNetBiosSmb = enabled;
        EnableWsDiscoveryAndLlmnr = enabled;
        EnableSnmp = enabled;
        EnableHttpTls = enabled;
        EnableMdnsSsdp = enabled;
        EnableBannerAndHmiProbes = enabled;
        EnableProfibusSzl = enabled;
        EnableNtp = enabled;
        EnableDnsAudit = enabled;
    }

    private void RefreshSelectedDeviceDetails()
    {
        bool isEn = string.Equals(_uiLanguage, "en", StringComparison.OrdinalIgnoreCase);
        var rows = DeviceItemViewModel.BuildDetailRows(_selectedDevice, isEn);
        SelectedDeviceDetails.Clear();
        foreach (var row in rows)
        {
            SelectedDeviceDetails.Add(row);
        }
    }

    // Çalışma Durumu & İlerleme
    private bool _isScanning;
    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (SetProperty(ref _isScanning, value))
            {
                StartScanCommand.RaiseCanExecuteChanged();
                StopScanCommand.RaiseCanExecuteChanged();
                RefreshAdaptersCommand.RaiseCanExecuteChanged();
                ApplyStaticIpCommand.RaiseCanExecuteChanged();
                SetAdapterDhcpCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private double _progressValue;
    public double ProgressValue
    {
        get => _progressValue;
        set => SetProperty(ref _progressValue, value);
    }

    private string _statusText = "Hazır";
    public string StatusText
    {
        get => _statusText;
        set => SetProperty(ref _statusText, value);
    }

    private string _environmentBadgeText = string.Empty;
    public string EnvironmentBadgeText
    {
        get => _environmentBadgeText;
        private set => SetProperty(ref _environmentBadgeText, value);
    }

    private string _environmentWarning = string.Empty;
    public string EnvironmentWarning
    {
        get => _environmentWarning;
        private set
        {
            if (SetProperty(ref _environmentWarning, value))
                OnPropertyChanged(nameof(HasEnvironmentWarning));
        }
    }

    public bool HasEnvironmentWarning => !string.IsNullOrWhiteSpace(EnvironmentWarning);

    private void InitializeEnvironment()
    {
        _envStatus = EnvironmentGuard.Inspect();
        UpdateEnvironmentBadge("tr");
        EnvironmentWarning = _envStatus.WarningMessage;

        if (HasEnvironmentWarning)
        {
            AppendLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "Environment",
                Message = _envStatus.WarningMessage
            });
        }
        else
        {
            AppendLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "Environment",
                Message = $"Yönetici yetkisi ve Npcap sürücüsü doğrulandı ({_envStatus.PcapVersion})."
            });
        }

        _lookupService.LoadAll(AppendLog);
        RefreshAdapters();
    }

    /// <summary>
    /// Npcap yeni kurulduğunda veya USB-Ethernet adaptörü sonradan takıldığında ortam durumunu ve adaptör listesini tazeler.
    /// </summary>
    public EnvironmentStatus ReinitializeEnvironment()
    {
        string? prevAdapterId = SelectedAdapter?.Id;
        _envStatus = EnvironmentGuard.Inspect();
        UpdateEnvironmentBadge(_uiLanguage);
        EnvironmentWarning = _envStatus.WarningMessage;

        AppendLog(new LogEntry
        {
            Severity = _envStatus.CanUseRawLayer2 ? LogSeverity.Success : LogSeverity.Warning,
            Module = "Environment",
            Message = _envStatus.CanUseRawLayer2
                ? $"Yönetici yetkisi ve Npcap sürücüsü aktif ({_envStatus.PcapVersion}, {_envStatus.DetectedPcapDevices} arayüz)."
                : _envStatus.WarningMessage
        });

        RefreshAdapters(prevAdapterId);
        return _envStatus;
    }

    public void AppendExternalLog(LogSeverity severity, string module, string message)
        => AppendLog(new LogEntry { Severity = severity, Module = module, Message = message });

    public void SetPassiveGuideMessage(string message)
        => RunOnUiThread(() => CableSwapGuideText = message);

    public void UpdateEnvironmentBadge(string lang)
    {
        _uiLanguage = string.Equals(lang, "en", StringComparison.OrdinalIgnoreCase) ? "en" : "tr";
        bool isEn = _uiLanguage == "en";
        if (_envStatus.CanUseRawLayer2)
        {
            EnvironmentBadgeText = isEn
                ? $"L2 + L3 Full Mode (Admin + Npcap: {_envStatus.DetectedPcapDevices} NICs)"
                : $"L2 + L3 Tam Mod (Admin + Npcap: {_envStatus.DetectedPcapDevices} arayüz)";
        }
        else
        {
            EnvironmentBadgeText = isEn
                ? $"Layer 3 Safe Mode (Admin: {(_envStatus.IsAdministrator ? "Yes" : "No")}, Npcap: {(_envStatus.IsNpcapAvailable ? "Active" : "Missing")})"
                : $"Layer 3 Korumalı Mod (Admin: {(_envStatus.IsAdministrator ? "Evet" : "Hayır")}, Npcap: {(_envStatus.IsNpcapAvailable ? "Aktif" : "Yok")})";
        }

        int prevProfileIdx = _selectedSafetyProfileIndex;
        SafetyProfileOptions.Clear();
        SafetyProfileOptions.Add(isEn ? "Live Production Line (Ultra Safe)" : "Canlı Üretim Hattı (Ultra Güvenli)");
        SafetyProfileOptions.Add(isEn ? "Maintenance / Downtime Mode" : "Bakım / Duruş Modu");
        _selectedSafetyProfileIndex = prevProfileIdx;
        OnPropertyChanged(nameof(SelectedSafetyProfileIndex));

        RecalculateTrafficBudget();
        RefreshSelectedDeviceDetails();
        OnPropertyChanged(nameof(SelectedPingTargetsSummary));
        OnPropertyChanged(nameof(SelectedNtpTargetsSummary));
        UpdateNtpDnsLanguageOptions(isEn);
    }

    private void RefreshAdapters() => RefreshAdapters(SelectedAdapter?.Id);

    private void RefreshAdapters(string? preferredAdapterId)
    {
        Adapters.Clear();
        var active = _nicService.GetActiveAdapters(_envStatus.IsNpcapAvailable);
        foreach (var nic in active)
        {
            Adapters.Add(nic);
        }

        SelectedAdapter = (!string.IsNullOrWhiteSpace(preferredAdapterId)
                ? Adapters.FirstOrDefault(a => string.Equals(a.Id, preferredAdapterId, StringComparison.OrdinalIgnoreCase))
                : null)
            ?? Adapters.FirstOrDefault();

        AppendLog(new LogEntry
        {
            Severity = LogSeverity.Info,
            Module = "NIC",
            Message = $"{Adapters.Count} aktif IPv4 ağ adaptörü listelendi."
        });
    }

    private async Task StartScanAsync()
    {
        if (SelectedAdapter is null)
            return;

        if (!CidrHelper.TryExpandTargets(TargetCidr, out var previewHosts, out var cidrError))
        {
            AppendLog(new LogEntry
            {
                Severity = LogSeverity.Error,
                Module = "Validation",
                Message = cidrError
            });
            StatusText = cidrError;
            return;
        }

        Devices.Clear();
        SelectedDevice = null;
        ProgressValue = 2;
        StatusText = $"Tarama başlatılıyor ({previewHosts.Count} hedef IP)...";
        IsScanning = true;
        _scanCts = new CancellationTokenSource();

        var config = new ScanConfig
        {
            SelectedAdapter = SelectedAdapter,
            TargetCidr = TargetCidr,
            EnableArp = EnableArp,
            EnableProfinetDcp = EnableProfinetDcp,
            EnableLldp = EnableLldp,
            EnablePassiveMotion = EnablePassiveMotion,
            EnableProfinetIm0 = EnableProfinetIm0,
            EnableS7Comm = EnableS7Comm,
            EnableModbusTcp = EnableModbusTcp,
            EnableEtherNetIp = EnableEtherNetIp,
            EnableOpcUa = EnableOpcUa,
            EnableMultiVendorPlc = EnableMultiVendorPlc,
            EnableIcmpAndDns = EnableIcmpAndDns,
            EnableNetBiosSmb = EnableNetBiosSmb,
            EnableWsDiscoveryAndLlmnr = EnableWsDiscoveryAndLlmnr,
            EnableSnmp = EnableSnmp,
            EnableHttpTls = EnableHttpTls,
            EnableMdnsSsdp = EnableMdnsSsdp,
            EnableBannerAndHmiProbes = EnableBannerAndHmiProbes,
            EnableProfibusSzl = EnableProfibusSzl,
            EnableNtp = EnableNtp,
            EnableDnsAudit = EnableDnsAudit,
            EstimatedDeviceCount = EstimatedDeviceCount,
            SafetyProfile = SelectedSafetyProfile,
            EnforceAutoTrafficBudget = true,
            MaxConcurrency = MaxConcurrency,
            InterProbeDelayMs = InterProbeDelayMs,
            SocketTimeoutMs = SocketTimeoutMs,
            SnmpCommunity = SnmpCommunity
        };

        try
        {
            LastScanSummary = await Task.Run(() => _orchestrator.RunScanAsync(
                config,
                _envStatus,
                UpsertDeviceOnUi,
                AppendLog,
                UpdateProgressOnUi,
                _scanCts.Token));

            // G14a: Tarama tamamlandığında uygulama dizinine özet metin raporunu otomatik kaydet
            if (LastScanSummary is not null)
            {
                try
                {
                    string autoSummaryPath = System.IO.Path.Combine(
                        AppRootDirectory,
                        $"OT_Tarama_Ozeti_{LastScanSummary.CompletedAtLocal:yyyyMMdd_HHmmss}.txt");
                    await System.IO.File.WriteAllTextAsync(
                        autoSummaryPath,
                        ExportService.BuildScanSummaryText(LastScanSummary),
                        new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
                }
                catch
                {
                    // Yazma izni yoksa CSV dışa aktarma sırasında zaten seçilen klasöre yazılır
                }
            }
        }
        catch (OperationCanceledException)
        {
            StatusText = $"Tarama durduruldu ({Devices.Count} cihaz bulundu).";
            AppendLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "Orchestrator",
                Message = "Tarama kullanıcı isteğiyle iptal edildi."
            });
        }
        catch (Exception ex)
        {
            StatusText = $"Hata: {ex.Message}";
            AppendLog(new LogEntry
            {
                Severity = LogSeverity.Error,
                Module = "Orchestrator",
                Message = $"Beklenmeyen tarama hatası: {ex.Message}"
            });
        }
        finally
        {
            _scanCts?.Dispose();
            _scanCts = null;
            IsScanning = false;
            RunOnUiThread(() => ScanCompleted?.Invoke());
        }
    }

    public void StopScan()
    {
        _scanCts?.Cancel();
    }

    // ==================== BİLİNMEYEN IP / PASİF DİNLEME & ETHERNET KABLOSU SÖK-TAK MODU ====================

    private bool _isPassiveListening;
    public bool IsPassiveListening
    {
        get => _isPassiveListening;
        private set
        {
            if (SetProperty(ref _isPassiveListening, value))
            {
                StartPassiveListenCommand.RaiseCanExecuteChanged();
                StopPassiveListenCommand.RaiseCanExecuteChanged();
                RefreshAdaptersCommand.RaiseCanExecuteChanged();
                ApplyStaticIpCommand.RaiseCanExecuteChanged();
                SetAdapterDhcpCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private bool _isCableSwapArmed;
    public bool IsCableSwapArmed
    {
        get => _isCableSwapArmed;
        private set => SetProperty(ref _isCableSwapArmed, value);
    }

    private string _cableSwapGuideText =
        "Pasif Dinleme'yi başlatıp ağdaki tüm alt ağ paketlerini izleyebilir veya 'Sök-Tak Modu' ile hedef cihazın Ethernet kablosunu söküp takarak gizli IP/MAC adresini anında yakalayabilirsiniz.";
    public string CableSwapGuideText
    {
        get => _cableSwapGuideText;
        private set => SetProperty(ref _cableSwapGuideText, value);
    }

    private string _adapterLinkBadgeText = "Link: Kontrol ediliyor...";
    public string AdapterLinkBadgeText
    {
        get => _adapterLinkBadgeText;
        private set => SetProperty(ref _adapterLinkBadgeText, value);
    }

    private int _passiveTotalPackets;
    public int PassiveTotalPackets
    {
        get => _passiveTotalPackets;
        private set => SetProperty(ref _passiveTotalPackets, value);
    }

    private int _passiveDifferentSubnetCount;
    public int PassiveDifferentSubnetCount
    {
        get => _passiveDifferentSubnetCount;
        private set => SetProperty(ref _passiveDifferentSubnetCount, value);
    }

    private int _passiveCableSwapMatches;
    public int PassiveCableSwapMatches
    {
        get => _passiveCableSwapMatches;
        private set => SetProperty(ref _passiveCableSwapMatches, value);
    }

    private bool _suppressSelectAllSync;
    private bool _selectAllPassiveForImport;
    public bool SelectAllPassiveForImport
    {
        get => _selectAllPassiveForImport;
        set
        {
            if (SetProperty(ref _selectAllPassiveForImport, value) && !_suppressSelectAllSync)
            {
                _suppressSelectAllSync = true;
                try
                {
                    foreach (var d in PassiveDevices)
                        d.IsSelectedForImport = value;
                }
                finally
                {
                    _suppressSelectAllSync = false;
                }
                ImportPassiveToInventoryCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private void AttachPassiveDeviceHandlers(PassiveCapturedDeviceViewModel item)
    {
        item.PropertyChanged += OnPassiveDevicePropertyChanged;
    }

    private void OnPassiveDevicePropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (sender is not PassiveCapturedDeviceViewModel item)
            return;

        if (e.PropertyName == nameof(PassiveCapturedDeviceViewModel.IsSelectedForImport))
        {
            ImportPassiveToInventoryCommand.RaiseCanExecuteChanged();
            if (!_suppressSelectAllSync)
            {
                _suppressSelectAllSync = true;
                try
                {
                    SelectAllPassiveForImport = PassiveDevices.Count > 0 && PassiveDevices.All(d => d.IsSelectedForImport);
                }
                finally
                {
                    _suppressSelectAllSync = false;
                }
            }
        }
        else if (e.PropertyName == nameof(PassiveCapturedDeviceViewModel.IsMonitoringStopped))
        {
            RepositionPassiveDeviceByMonitoringState(PassiveDevices, item);
        }
    }

    /// <summary>
    /// İzlemesi durdurulan (IsMonitoringStopped = true) cihazları listenin en altına taşır;
    /// izleme tekrar açıldığında aktif cihazların hemen sonuna (veya Sök-Tak ise en üste) geri alır.
    /// </summary>
    public static void RepositionPassiveDeviceByMonitoringState(
        ObservableCollection<PassiveCapturedDeviceViewModel> list,
        PassiveCapturedDeviceViewModel item)
    {
        int currentIndex = list.IndexOf(item);
        if (currentIndex < 0)
            return;

        if (item.IsMonitoringStopped)
        {
            if (item.StatusBadge != "⏸ İzleme Durduruldu")
                item.ActiveStatusBadge = item.StatusBadge;

            item.StatusBadge = "⏸ İzleme Durduruldu";

            int targetIndex = list.Count - 1;
            if (currentIndex != targetIndex)
                list.Move(currentIndex, targetIndex);
        }
        else
        {
            item.StatusBadge = string.IsNullOrWhiteSpace(item.ActiveStatusBadge)
                ? (item.IsDifferentSubnet ? "🌐 Farklı Alt Ağ" : "Pasif Trafik")
                : item.ActiveStatusBadge;

            // İlk izlemesi durdurulmuş kaydın hemen öncesine (veya Sök-Tak eşleşmesi ise en üste) taşı
            int targetIndex;
            if (item.IsCableSwapMatch)
            {
                targetIndex = 0;
            }
            else
            {
                int firstPaused = -1;
                for (int i = 0; i < list.Count; i++)
                {
                    if (!ReferenceEquals(list[i], item) && list[i].IsMonitoringStopped)
                    {
                        firstPaused = i;
                        break;
                    }
                }
                targetIndex = firstPaused < 0 ? list.Count - 1 : (currentIndex < firstPaused ? firstPaused - 1 : firstPaused);
            }

            if (targetIndex >= 0 && targetIndex < list.Count && currentIndex != targetIndex)
                list.Move(currentIndex, targetIndex);
        }
    }

    /// <summary>
    /// Gelen pasif çerçeve, izlemesi durdurulmuş bir MAC veya IP'ye aitse true döner (paket yoksayılır).
    /// </summary>
    public static bool IsFrameMonitoringStopped(
        IEnumerable<PassiveCapturedDeviceViewModel> list,
        ParsedPassiveFrame frame)
    {
        foreach (var d in list)
        {
            if (!d.IsMonitoringStopped)
                continue;

            if (!string.IsNullOrWhiteSpace(frame.SourceMac) &&
                string.Equals(d.MacAddress, frame.SourceMac, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!string.IsNullOrWhiteSpace(frame.DetectedIp) &&
                frame.DetectedIp != "0.0.0.0" &&
                !string.IsNullOrWhiteSpace(d.DetectedIp) &&
                d.DetectedIp != "—" &&
                string.Equals(d.DetectedIp, frame.DetectedIp, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Yeni aktif cihazı, izlemesi durdurulmuş satırların hemen üstüne ekler (durdurulanlar hep altta kalır).
    /// </summary>
    public static void InsertActivePassiveDevice(
        ObservableCollection<PassiveCapturedDeviceViewModel> list,
        PassiveCapturedDeviceViewModel item)
    {
        for (int i = 0; i < list.Count; i++)
        {
            if (list[i].IsMonitoringStopped)
            {
                list.Insert(i, item);
                return;
            }
        }
        list.Add(item);
    }

    public void StartPassiveListen() => StartPassiveListenInternal(fromCableSwap: false);

    private bool StartPassiveListenInternal(bool fromCableSwap)
    {
        if (SelectedAdapter is null || IsPassiveListening)
            return IsPassiveListening;

        // Npcap yeni kurulduysa veya USB-Ethernet sonradan takıldıysa önce otomatik tazele
        if (!_envStatus.CanUseRawLayer2 || string.IsNullOrWhiteSpace(SelectedAdapter.PcapDeviceName))
        {
            ReinitializeEnvironment();
        }

        if (SelectedAdapter is null)
            return false;

        if (!_envStatus.CanUseRawLayer2)
        {
            string specificErr = !_envStatus.IsNpcapAvailable && !_envStatus.IsNpcapDriverFilesPresent
                ? "Bu bilgisayarda Npcap sürücüsü yüklü değil. Pasif Dinleme ve Ethernet Sök-Tak için Npcap kurulumu gereklidir."
                : (!_envStatus.IsAdministrator
                    ? "Npcap sürücüsü yüklü ancak Pasif Dinleme ve Sök-Tak için Yönetici (Administrator) yetkisi gereklidir."
                    : "Npcap sürücüsü aktif yakalama arayüzü döndürmedi. Npcap onarımı veya Yönetici olarak yeniden başlatma gereklidir.");

            CableSwapGuideText = $"⚠ {specificErr}";
            AppendLog(new LogEntry { Severity = LogSeverity.Warning, Module = "Pasif Dinleyici", Message = specificErr });
            Layer2PrerequisiteRequested?.Invoke(fromCableSwap);
            return false;
        }

        if (!_passiveSniffer.Start(SelectedAdapter, _envStatus.CanUseRawLayer2, out var err))
        {
            CableSwapGuideText = $"⚠ {err}";
            AppendLog(new LogEntry { Severity = LogSeverity.Warning, Module = "Pasif Dinleyici", Message = err });
            return false;
        }

        IsPassiveListening = true;
        StartLinkMonitorTimer();
        CableSwapGuideText =
            $"👂 Pasif Promiscuous dinleme aktif ({SelectedAdapter.Name} — {SelectedAdapter.IpAddress}). " +
            "Farklı alt ağlardaki (ör. 10.10.10.x) tüm ARP/DHCP/IPv4/PROFINET/LLDP paketleri yakalanıyor...";
        return true;
    }

    public void StopPassiveListen()
    {
        _passiveSniffer.Stop();
        StopLinkMonitorTimer();
        IsPassiveListening = false;
        IsCableSwapArmed = false;
        CableSwapGuideText = "Pasif dinleme durduruldu. Sütunlar içeriğe göre genişletildi; yakalanan cihazları inceleyebilir veya seçip ana envantere aktarabilirsiniz.";
        RunOnUiThread(() => PassiveListenStopped?.Invoke());
    }

    private async Task ApplyStaticIpAsync()
    {
        if (SelectedAdapter is null || IsApplyingAdapterIp)
            return;

        string adapterName = SelectedAdapter.Name;
        string adapterId = SelectedAdapter.Id;
        IsApplyingAdapterIp = true;
        AdapterIpStatusText = $"⏳ '{adapterName}' IP atanıyor...";

        try
        {
            var (ok, msg) = await LocalAdapterIpService.ApplyStaticIpAsync(
                adapterName,
                EditableAdapterIp,
                EditableAdapterSubnetMask,
                EditableAdapterGateway,
                _envStatus.IsAdministrator);

            AdapterIpStatusText = ok ? $"✔ {msg}" : $"⚠ {msg}";
            AppendLog(new LogEntry
            {
                Severity = ok ? LogSeverity.Success : LogSeverity.Warning,
                Module = "NIC IP",
                Message = msg
            });

            if (ok)
            {
                ReinitializeEnvironment();
                var reselected = Adapters.FirstOrDefault(a => string.Equals(a.Id, adapterId, StringComparison.OrdinalIgnoreCase));
                if (reselected is not null)
                    SelectedAdapter = reselected;
            }
        }
        finally
        {
            IsApplyingAdapterIp = false;
        }
    }

    private async Task SetAdapterDhcpAsync()
    {
        if (SelectedAdapter is null || IsApplyingAdapterIp)
            return;

        string adapterName = SelectedAdapter.Name;
        string adapterId = SelectedAdapter.Id;
        IsApplyingAdapterIp = true;
        AdapterIpStatusText = $"⏳ '{adapterName}' DHCP'ye alınıyor...";

        try
        {
            var (ok, msg) = await LocalAdapterIpService.SetDhcpAsync(adapterName, _envStatus.IsAdministrator);
            AdapterIpStatusText = ok ? $"✔ {msg}" : $"⚠ {msg}";
            AppendLog(new LogEntry
            {
                Severity = ok ? LogSeverity.Success : LogSeverity.Warning,
                Module = "NIC IP",
                Message = msg
            });

            if (ok)
            {
                // DHCP kira alımı için ek kısa bekleme
                await Task.Delay(1500);
                ReinitializeEnvironment();
                var reselected = Adapters.FirstOrDefault(a => string.Equals(a.Id, adapterId, StringComparison.OrdinalIgnoreCase));
                if (reselected is not null)
                    SelectedAdapter = reselected;
            }
        }
        finally
        {
            IsApplyingAdapterIp = false;
        }
    }

    public void ArmCableSwapMode()
    {
        if (SelectedAdapter is null)
            return;

        if (!IsPassiveListening)
        {
            if (!StartPassiveListenInternal(fromCableSwap: true))
                return;
        }

        // Mevcut aktif cihazları "Referans (Önceki)" olarak işaretle ki kablo sök-tak sonrası gelen yeni cihaz anında ayrılsın
        foreach (var dev in PassiveDevices)
        {
            dev.IsBaseline = true;
            dev.IsCableSwapMatch = false;
            string baselineLabel = dev.IsDifferentSubnet ? "Referans (Farklı Alt Ağ)" : "Referans (Önceki)";
            dev.ActiveStatusBadge = baselineLabel;
            if (!dev.IsMonitoringStopped)
                dev.StatusBadge = baselineLabel;
        }

        PassiveCableSwapMatches = 0;
        IsCableSwapArmed = true;
        CableSwapGuideText =
            "⚡ SÖK-TAK MODU HAZIR (Referans alındı): Şimdi hedef cihazın Ethernet kablosunu sökün, 2-3 saniye bekleyip tekrar takın (veya cihaza yeniden enerji verin). " +
            "Link-Up paketini (ARP Probe 0.0.0.0->IP, Gratuitous ARP, DHCP, DCP Hello) gönderen cihaz en üstte işaretlenecektir!";

        AppendLog(new LogEntry
        {
            Severity = LogSeverity.Info,
            Module = "Sök-Tak Modu",
            Message = $"Referans alındı ({PassiveDevices.Count} mevcut MAC). Hedef cihazın Ethernet kablosunun sökülüp takılması bekleniyor..."
        });
    }

    private async Task SendSubnetIndependentProbeAsync()
    {
        if (SelectedAdapter is null)
            return;

        if (!IsPassiveListening)
        {
            StartPassiveListen();
            if (!IsPassiveListening)
                return;
        }

        await _passiveSniffer.SendSubnetIndependentReadOnlyProbesAsync(SelectedAdapter, CancellationToken.None);
        CableSwapGuideText =
            "📡 Salt-okunur alt ağ bağımsız sorgular gönderildi (PROFINET DCP Identify All 0x8892 + 255.255.255.255 EtherNet/IP / Beckhoff ADS / CODESYS). Yanıtlar dinleniyor...";
    }

    private void ClearPassiveCapture()
    {
        foreach (var d in PassiveDevices)
            d.PropertyChanged -= OnPassiveDevicePropertyChanged;

        PassiveDevices.Clear();
        PassivePacketEvents.Clear();
        PassiveTotalPackets = 0;
        PassiveDifferentSubnetCount = 0;
        PassiveCableSwapMatches = 0;
        _suppressSelectAllSync = true;
        SelectAllPassiveForImport = false;
        _suppressSelectAllSync = false;
        ImportPassiveToInventoryCommand.RaiseCanExecuteChanged();
    }

    private void ImportPassiveDevicesToInventory()
    {
        var selectedItems = PassiveDevices.Where(p => p.IsSelectedForImport).ToList();
        if (selectedItems.Count == 0)
        {
            AppendLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "Pasif Dinleyici",
                Message = "Ana envantere aktarmak için en az bir satırın seçim kutusunu işaretleyin."
            });
            return;
        }

        int imported = 0;
        var ctx = new ClassificationContext
        {
            DefaultGatewayIps = SelectedAdapter?.GatewayIpAddresses ?? Array.Empty<string>(),
            LocalMachineIps = SelectedAdapter is not null ? new[] { SelectedAdapter.IpAddress } : Array.Empty<string>(),
            LocalMachineMacs = SelectedAdapter is not null ? new[] { SelectedAdapter.MacAddress } : Array.Empty<string>()
        };

        foreach (var p in selectedItems)
        {
            string ip = (string.IsNullOrWhiteSpace(p.DetectedIp) || p.DetectedIp == "—") ? "0.0.0.0" : p.DetectedIp;
            string effectiveBadge = p.IsMonitoringStopped && !string.IsNullOrWhiteSpace(p.ActiveStatusBadge)
                ? p.ActiveStatusBadge
                : p.StatusBadge;

            var dev = new DiscoveredDevice
            {
                IpAddress = ip,
                MacAddress = p.MacAddress,
                OuiVendor = p.OuiVendor,
                OperatingState = p.IsDifferentSubnet ? $"Farklı Alt Ağ ({effectiveBadge})" : effectiveBadge
            };

            if (!string.IsNullOrWhiteSpace(p.StationOrHostName) && p.StationOrHostName != "—")
            {
                if (p.ProtocolsText.Contains("PROFINET", StringComparison.OrdinalIgnoreCase))
                    dev.ProfinetStationName = p.StationOrHostName;
                else
                    dev.Hostname = p.StationOrHostName;
            }

            foreach (var proto in p.SnapshotProtocols())
                dev.AddProtocol(proto);

            dev.SetFinding("Pasif Dinleme / Sök-Tak", "Durum", effectiveBadge);
            dev.SetFinding("Pasif Dinleme / Sök-Tak", "Alt Ağ Durumu", p.SubnetStatus);
            dev.SetFinding("Pasif Dinleme / Sök-Tak", "Paket Sayısı", p.PacketCount.ToString());
            dev.SetFinding("Pasif Dinleme / Sök-Tak", "Son Paket Özeti", p.LastPacketSummary);
            if (p.VlanText != "—")
                dev.SetFinding("Pasif Dinleme / Sök-Tak", "802.1Q VLAN", p.VlanText);

            _classifier.Classify(dev, ctx);
            UpsertDeviceOnUi(dev);
            imported++;
        }

        AppendLog(new LogEntry
        {
            Severity = LogSeverity.Success,
            Module = "Pasif Dinleyici",
            Message = $"Seçilen {imported} pasif / Sök-Tak cihazı ana envanter tablosuna aktarıldı."
        });
    }

    private void OnPassiveFrameCaptured(ParsedPassiveFrame frame)
    {
        RunOnUiThread(() =>
        {
            // İzlemesi durdurulan (checkbox işaretli) MAC veya IP'ye ait paketleri tamamen yoksay
            if (IsFrameMonitoringStopped(PassiveDevices, frame))
                return;

            PassiveTotalPackets++;

            var existing = PassiveDevices.FirstOrDefault(d =>
                string.Equals(d.MacAddress, frame.SourceMac, StringComparison.OrdinalIgnoreCase));

            bool isNewDevice = existing is null;
            if (existing is null)
            {
                var macAnalysis = _lookupService.AnalyzeMac(frame.SourceMac);
                existing = new PassiveCapturedDeviceViewModel
                {
                    MacAddress = frame.SourceMac,
                    OuiVendor = string.IsNullOrWhiteSpace(macAnalysis.Vendor) ? "Bilinmiyor" : macAnalysis.Vendor
                };
                AttachPassiveDeviceHandlers(existing);
                InsertActivePassiveDevice(PassiveDevices, existing);

                if (SelectAllPassiveForImport)
                {
                    _suppressSelectAllSync = true;
                    SelectAllPassiveForImport = false;
                    _suppressSelectAllSync = false;
                }
                ImportPassiveToInventoryCommand.RaiseCanExecuteChanged();
            }

            existing.PacketCount++;
            existing.LastSeenTime = DateTime.Now.ToString("HH:mm:ss");
            existing.LastPacketSummary = frame.Summary;
            existing.AddProtocolTag(frame.ProtocolTag);

            if (frame.VlanId is > 0)
                existing.VlanText = $"VLAN {frame.VlanId}";

            if (!string.IsNullOrWhiteSpace(frame.StationOrHostName) && existing.StationOrHostName == "—")
                existing.StationOrHostName = frame.StationOrHostName;

            if (!string.IsNullOrWhiteSpace(frame.DetectedIp) && frame.DetectedIp != "0.0.0.0")
            {
                existing.DetectedIp = frame.DetectedIp;
            }

            string effectiveIp = existing.DetectedIp == "—" ? string.Empty : existing.DetectedIp;
            var (isDiffSubnet, subnetLabel) = PassiveUnknownIpSnifferService.EvaluateSubnetRelation(
                effectiveIp,
                SelectedAdapter?.IpAddress,
                SelectedAdapter?.SubnetMask);
            existing.IsDifferentSubnet = isDiffSubnet;
            existing.SubnetStatus = subnetLabel;

            // Sök-Tak tetikleme değerlendirmesi: Referans sonrası YENİ MAC veya Link-Up sinyali (ARP Probe / Gratuitous ARP / DHCP / DCP Hello)
            bool cableSwapTriggered = IsCableSwapArmed && (isNewDevice || !existing.IsBaseline || frame.IsLinkUpTrigger);
            if (cableSwapTriggered)
            {
                if (!existing.IsCableSwapMatch)
                    PassiveCableSwapMatches++;

                existing.IsCableSwapMatch = true;
                existing.IsBaseline = false;
                string swapBadge = isDiffSubnet ? "⚡ SÖK-TAK (Farklı Alt Ağ!)" : "⚡ SÖK-TAK YAKALANDI!";
                existing.ActiveStatusBadge = swapBadge;
                existing.StatusBadge = swapBadge;

                // Yakalanan cihazı en üste taşı ki mühendis anında görsün
                int idx = PassiveDevices.IndexOf(existing);
                if (idx > 0)
                    PassiveDevices.Move(idx, 0);

                CableSwapGuideText =
                    $"✅ SÖK-TAK YAKALANDI! IP: {existing.DetectedIp} | MAC: {existing.MacAddress} | Üretici: {existing.OuiVendor} | {existing.SubnetStatus}";
            }
            else if (!existing.IsCableSwapMatch)
            {
                string normalBadge = existing.IsBaseline
                    ? (isDiffSubnet ? "Referans (Farklı Alt Ağ)" : "Referans (Önceki)")
                    : (isDiffSubnet ? "🌐 Farklı Alt Ağ" : "Pasif Trafik");
                existing.ActiveStatusBadge = normalBadge;
                existing.StatusBadge = normalBadge;
            }

            PassiveDifferentSubnetCount = PassiveDevices.Count(d => d.IsDifferentSubnet);

            // Canlı olay şeridine önemli paketleri (Link-Up, ARP, DHCP, DCP, LLDP, farklı alt ağ veya yeni cihaz) kaydet
            if (isNewDevice || frame.IsLinkUpTrigger || isDiffSubnet || PassivePacketEvents.Count < 30)
            {
                PassivePacketEvents.Insert(0, new PassivePacketEventRow
                {
                    EventType = frame.ProtocolTag,
                    SourceMac = frame.SourceMac,
                    DetectedIp = string.IsNullOrWhiteSpace(frame.DetectedIp) ? "—" : frame.DetectedIp,
                    Details = frame.Summary
                });

                if (PassivePacketEvents.Count > 250)
                    PassivePacketEvents.RemoveAt(PassivePacketEvents.Count - 1);
            }
        });
    }

    private void StartLinkMonitorTimer()
    {
        StopLinkMonitorTimer();
        UpdateAdapterLinkStatus();

        _linkMonitorTimer = new System.Windows.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(450)
        };
        _linkMonitorTimer.Tick += (_, _) => UpdateAdapterLinkStatus();
        _linkMonitorTimer.Start();
    }

    private void StopLinkMonitorTimer()
    {
        if (_linkMonitorTimer is not null)
        {
            _linkMonitorTimer.Stop();
            _linkMonitorTimer = null;
        }
        _lastAdapterLinkUp = null;
    }

    private void UpdateAdapterLinkStatus()
    {
        if (SelectedAdapter is null)
        {
            AdapterLinkBadgeText = "Link: Adaptör Seçilmedi";
            return;
        }

        try
        {
            var nic = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n => string.Equals(n.Id, SelectedAdapter.Id, StringComparison.OrdinalIgnoreCase));

            bool isUp = nic?.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up;
            AdapterLinkBadgeText = isUp ? "🟢 Link: BAĞLI (UP)" : "🔴 Link: KOPUK (Kablo Çıkarıldı)";

            if (_lastAdapterLinkUp == true && !isUp)
            {
                PassivePacketEvents.Insert(0, new PassivePacketEventRow
                {
                    EventType = "Link DOWN",
                    SourceMac = SelectedAdapter.MacAddress,
                    DetectedIp = SelectedAdapter.IpAddress,
                    Details = "Yerel Ethernet kablosu çıkarıldı (Link DOWN). Tekrar taktığınızda cihazın açılış paketleri yakalanacak."
                });
            }
            else if (_lastAdapterLinkUp == false && isUp)
            {
                PassivePacketEvents.Insert(0, new PassivePacketEventRow
                {
                    EventType = "⚡ Link UP",
                    SourceMac = SelectedAdapter.MacAddress,
                    DetectedIp = SelectedAdapter.IpAddress,
                    Details = "Ethernet kablosu takıldı (Link UP)! Cihazın ARP Probe / Gratuitous ARP / DHCP / DCP paketleri dinleniyor..."
                });

                if (IsPassiveListening && !IsCableSwapArmed)
                {
                    IsCableSwapArmed = true;
                }
            }

            _lastAdapterLinkUp = isUp;
        }
        catch
        {
            // Yoksay
        }
    }

    public async Task ExportCsvAsync(string filePath)
    {
        var snapshot = Devices.Select(vm => vm.Model).ToList();
        string? summaryPath = await ExportService.ExportToCsvAsync(filePath, snapshot, LastScanSummary);
        AppendLog(new LogEntry
        {
            Severity = LogSeverity.Success,
            Module = "Export",
            Message = summaryPath is not null
                ? $"CSV ({snapshot.Count} cihaz) ve Tarama Özeti dışa aktarıldı: {filePath} | {summaryPath}"
                : $"CSV dışa aktarma tamamlandı ({snapshot.Count} cihaz): {filePath}"
        });
    }

    public async Task ExportJsonAsync(string filePath)
    {
        var snapshot = Devices.Select(vm => vm.Model).ToList();
        await ExportService.ExportToJsonAsync(filePath, snapshot);
        AppendLog(new LogEntry
        {
            Severity = LogSeverity.Success,
            Module = "Export",
            Message = $"JSON dışa aktarma tamamlandı ({snapshot.Count} cihaz): {filePath}"
        });
    }

    public async Task ExportPdfAsync(string filePath, bool isEnglish = false)
    {
        var snapshot = Devices.Select(vm => vm.Model).ToList();
        await ExportService.ExportToPdfAsync(filePath, snapshot, LastScanSummary, isEnglish);
        AppendLog(new LogEntry
        {
            Severity = LogSeverity.Success,
            Module = "Export",
            Message = $"Yatay (A4 Landscape) PDF dışa aktarma tamamlandı ({snapshot.Count} cihaz): {filePath}"
        });
    }

    // ==================== GELİŞMİŞ PİNG TESTİ & TRACEROUTE ====================

    private PingTargetViewModel? _selectedPingTarget;
    public PingTargetViewModel? SelectedPingTarget
    {
        get => _selectedPingTarget;
        set
        {
            if (SetProperty(ref _selectedPingTarget, value))
            {
                RemoveSelectedPingTargetCommand.RaiseCanExecuteChanged();
                ClearSelectedPingTargetDataCommand.RaiseCanExecuteChanged();
                UpdateSelectedPingChartSummary();
                SelectedTargetPingRawSamplesView.Refresh();
                PingChartUpdated?.Invoke();
            }
        }
    }

    private string _newPingTargetInput = string.Empty;
    public string NewPingTargetInput
    {
        get => _newPingTargetInput;
        set => SetProperty(ref _newPingTargetInput, value);
    }

    private int _selectedPingModeIndex;
    public int SelectedPingModeIndex
    {
        get => _selectedPingModeIndex;
        set
        {
            if (SetProperty(ref _selectedPingModeIndex, Math.Clamp(value, 0, 1)))
                OnPropertyChanged(nameof(IsTcpPingMode));
        }
    }

    public bool IsTcpPingMode => SelectedPingModeIndex == 1;

    private int _pingTcpPort = 102;
    public int PingTcpPort
    {
        get => _pingTcpPort;
        set => SetProperty(ref _pingTcpPort, Math.Clamp(value, 1, 65535));
    }

    private int _pingIntervalMs = 1000;
    public int PingIntervalMs
    {
        get => _pingIntervalMs;
        set => SetProperty(ref _pingIntervalMs, Math.Clamp(value, 500, 10000));
    }

    private int _pingTimeoutMs = 1000;
    public int PingTimeoutMs
    {
        get => _pingTimeoutMs;
        set => SetProperty(ref _pingTimeoutMs, Math.Clamp(value, 300, 5000));
    }

    private int _pingPayloadBytes = 32;
    public int PingPayloadBytes
    {
        get => _pingPayloadBytes;
        set => SetProperty(ref _pingPayloadBytes, Math.Clamp(value, 32, 1472));
    }

    private bool _pingDontFragment;
    public bool PingDontFragment
    {
        get => _pingDontFragment;
        set => SetProperty(ref _pingDontFragment, value);
    }

    private bool _pingContinuous = true;
    public bool PingContinuous
    {
        get => _pingContinuous;
        set
        {
            if (SetProperty(ref _pingContinuous, value))
                OnPropertyChanged(nameof(IsPingCountEditable));
        }
    }

    public bool IsPingCountEditable => !PingContinuous;

    private int _pingMaxCount = 20;
    public int PingMaxCount
    {
        get => _pingMaxCount;
        set => SetProperty(ref _pingMaxCount, Math.Clamp(value, 1, 10000));
    }

    private int _pingHighLatencyThresholdMs = 20;
    public int PingHighLatencyThresholdMs
    {
        get => _pingHighLatencyThresholdMs;
        set
        {
            if (SetProperty(ref _pingHighLatencyThresholdMs, Math.Clamp(value, 1, 5000)))
                PingChartUpdated?.Invoke();
        }
    }

    private bool _pingBeepOnAlert;
    public bool PingBeepOnAlert
    {
        get => _pingBeepOnAlert;
        set => SetProperty(ref _pingBeepOnAlert, value);
    }

    private bool _isPingRunning;
    public bool IsPingRunning
    {
        get => _isPingRunning;
        private set
        {
            if (SetProperty(ref _isPingRunning, value))
            {
                StartPingTestCommand.RaiseCanExecuteChanged();
                StopPingTestCommand.RaiseCanExecuteChanged();
                RemoveSelectedPingTargetCommand.RaiseCanExecuteChanged();
                ClearPingTargetsCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private bool _isTracerouteRunning;
    public bool IsTracerouteRunning
    {
        get => _isTracerouteRunning;
        private set
        {
            if (SetProperty(ref _isTracerouteRunning, value))
            {
                RunTracerouteCommand.RaiseCanExecuteChanged();
                StopTracerouteCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private string _pingStatusText = "Hazır — IP/Hostname ekleyin veya Envanter / Pasif tablodan aktarın.";
    public string PingStatusText
    {
        get => _pingStatusText;
        private set => SetProperty(ref _pingStatusText, value);
    }

    private string _selectedPingChartSummary = "Canlı RTT Grafiği — Listeden bir hedef seçin";
    public string SelectedPingChartSummary
    {
        get => _selectedPingChartSummary;
        private set => SetProperty(ref _selectedPingChartSummary, value);
    }

    public string SelectedPingTargetsSummary =>
        string.Equals(_uiLanguage, "en", StringComparison.OrdinalIgnoreCase)
            ? $"Selected: {PingTargets.Count(t => t.IsSelectedForPing)} / {PingTargets.Count}"
            : $"Seçili: {PingTargets.Count(t => t.IsSelectedForPing)} / {PingTargets.Count}";

    private void OnPingTargetPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(PingTargetViewModel.IsSelectedForPing))
        {
            StartPingTestCommand.RaiseCanExecuteChanged();
            OnPropertyChanged(nameof(SelectedPingTargetsSummary));
        }
        else if (e.PropertyName == nameof(PingTargetViewModel.IsPinnedTop) && sender is PingTargetViewModel target)
        {
            RepositionPingTargetByPinState(PingTargets, target);
        }
    }

    /// <summary>
    /// 'Üstte' (IsPinnedTop) işaretlenen ping hedefini listenin en üstüne taşır;
    /// işaret kaldırıldığında üstte sabitlenen hedeflerin hemen altına alır.
    /// </summary>
    public static void RepositionPingTargetByPinState(
        ObservableCollection<PingTargetViewModel> list,
        PingTargetViewModel item)
    {
        int currentIndex = list.IndexOf(item);
        if (currentIndex < 0)
            return;

        if (item.IsPinnedTop)
        {
            if (currentIndex != 0)
                list.Move(currentIndex, 0);
        }
        else
        {
            int targetIndex = 0;
            for (int i = 0; i < list.Count; i++)
            {
                if (!ReferenceEquals(list[i], item) && list[i].IsPinnedTop)
                    targetIndex++;
            }

            targetIndex = Math.Clamp(targetIndex, 0, list.Count - 1);
            if (currentIndex != targetIndex)
                list.Move(currentIndex, targetIndex);
        }
    }

    private void ClearSelectedPingTargetData()
    {
        if (SelectedPingTarget is null)
            return;

        var target = SelectedPingTarget;
        target.ResetDisplay();

        for (int i = PingRawSamples.Count - 1; i >= 0; i--)
        {
            var row = PingRawSamples[i];
            if (string.Equals(row.Target, target.TargetHost, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(row.Mode, target.ModeDisplay, StringComparison.OrdinalIgnoreCase))
            {
                PingRawSamples.RemoveAt(i);
            }
        }

        SelectedTargetPingRawSamplesView.Refresh();
        UpdateSelectedPingChartSummary();
        PingChartUpdated?.Invoke();
        PingStatusText = $"{target.TargetHost} ({target.ModeDisplay}) için grafik ve ping verileri temizlendi.";
    }

    private void ClearPingEvents()
    {
        PingEvents.Clear();
        ClearPingTargetsCommand.RaiseCanExecuteChanged();
        PingStatusText = "Kesinti & Alarm günlüğü temizlendi.";
    }

    private void ClearAllPingRawSamples()
    {
        PingRawSamples.Clear();
        _pingRawSampleSequence = 0;
        SelectedTargetPingRawSamplesView.Refresh();
        ResetPingStatsCommand.RaiseCanExecuteChanged();
        ClearPingTargetsCommand.RaiseCanExecuteChanged();
        PingStatusText = "Tüm ping verileri temizlendi.";
    }

    private void ClearTracerouteHops()
    {
        TracerouteHops.Clear();
        ClearPingTargetsCommand.RaiseCanExecuteChanged();
        PingStatusText = "Traceroute sonuçları temizlendi.";
    }

    public void SetAllPingTargetsSelection(bool isSelected)
    {
        foreach (var target in PingTargets)
            target.IsSelectedForPing = isSelected;

        StartPingTestCommand.RaiseCanExecuteChanged();
        OnPropertyChanged(nameof(SelectedPingTargetsSummary));
    }

    public IReadOnlyList<PingInventoryCandidateItem> GetInventoryPingCandidates()
    {
        var list = new List<PingInventoryCandidateItem>();
        foreach (var dev in Devices)
        {
            if (string.IsNullOrWhiteSpace(dev.IpAddress) || dev.IpAddress == "0.0.0.0")
                continue;

            list.Add(new PingInventoryCandidateItem
            {
                IsSelected = true,
                SourceDevice = dev,
                IpAddress = dev.IpAddress,
                Category = dev.CategoryLabel,
                Manufacturer = dev.Manufacturer,
                Hostname = dev.Hostname,
                Model = dev.ModelOrOrderCode
            });
        }
        return list;
    }

    public int ImportSelectedInventoryToPing(IEnumerable<DeviceItemViewModel> selectedDevices)
    {
        var mode = SelectedPingModeIndex == 1 ? PingProbeMode.TcpPort : PingProbeMode.Icmp;
        int port = PingTcpPort;
        int added = 0;

        foreach (var dev in selectedDevices)
        {
            if (string.IsNullOrWhiteSpace(dev.IpAddress) || dev.IpAddress == "0.0.0.0")
                continue;

            string label = BuildDevicePingLabel(dev.CategoryLabel, dev.Manufacturer, dev.Hostname);
            if (AddSinglePingTarget(dev.IpAddress, label, mode, port))
                added++;
        }

        PingStatusText = added > 0
            ? $"Ana envanterden seçilen {added} cihaz ping listesine aktarıldı (Toplam: {PingTargets.Count})."
            : "Ana envanterden aktarılacak yeni IP bulunamadı.";

        return added;
    }

    private void AddPingTargetsFromInput()
    {
        if (string.IsNullOrWhiteSpace(NewPingTargetInput))
            return;

        var mode = SelectedPingModeIndex == 1 ? PingProbeMode.TcpPort : PingProbeMode.Icmp;
        int port = PingTcpPort;

        var rawTokens = NewPingTargetInput
            .Split(new[] { ',', ';', '\r', '\n', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        int added = 0;
        foreach (string token in rawTokens)
        {
            string host = token;
            PingProbeMode tokenMode = mode;
            int tokenPort = port;

            // Kullanıcı doğrudan "192.168.1.10:102" yazdıysa otomatik TCP Port Ping olarak tanı
            int colonIdx = token.LastIndexOf(':');
            if (colonIdx > 0 && colonIdx < token.Length - 1 &&
                token.IndexOf(':') == colonIdx &&
                int.TryParse(token[(colonIdx + 1)..], out int parsedPort) &&
                parsedPort is >= 1 and <= 65535)
            {
                host = token[..colonIdx].Trim();
                tokenMode = PingProbeMode.TcpPort;
                tokenPort = parsedPort;
            }

            if (AddSinglePingTarget(host, "Elle Eklendi", tokenMode, tokenPort))
                added++;
        }

        if (added > 0)
        {
            NewPingTargetInput = string.Empty;
            PingStatusText = $"{added} hedef eklendi (Toplam: {PingTargets.Count}).";
        }
        else
        {
            PingStatusText = "Girilen hedef(ler) zaten listede mevcut.";
        }
    }

    private bool AddSinglePingTarget(string host, string label, PingProbeMode mode, int tcpPort)
    {
        string cleanHost = host.Trim();
        if (string.IsNullOrWhiteSpace(cleanHost) || cleanHost == "0.0.0.0" || cleanHost == "—")
            return false;

        var candidate = new PingTargetViewModel
        {
            TargetHost = cleanHost,
            Label = string.IsNullOrWhiteSpace(label) ? "—" : label.Trim(),
            Mode = mode,
            TcpPort = Math.Clamp(tcpPort, 1, 65535)
        };

        if (PingTargets.Any(t => string.Equals(t.UniqueKey, candidate.UniqueKey, StringComparison.OrdinalIgnoreCase)))
            return false;

        candidate.PropertyChanged += OnPingTargetPropertyChanged;
        PingTargets.Add(candidate);
        SelectedPingTarget ??= candidate;
        return true;
    }

    private void RemoveSelectedPingTarget()
    {
        if (IsPingRunning || SelectedPingTarget is null)
            return;

        SelectedPingTarget.PropertyChanged -= OnPingTargetPropertyChanged;
        PingTargets.Remove(SelectedPingTarget);
        SelectedPingTarget = PingTargets.FirstOrDefault();
        UpdateSelectedPingChartSummary();
        PingChartUpdated?.Invoke();
    }

    private void ImportInventoryDevicesToPing()
    {
        ImportSelectedInventoryToPing(Devices);
    }

    private void ImportPassiveDevicesToPing()
    {
        var mode = SelectedPingModeIndex == 1 ? PingProbeMode.TcpPort : PingProbeMode.Icmp;
        int port = PingTcpPort;

        var candidates = PassiveDevices.Where(p => p.IsSelectedForImport).ToList();
        if (candidates.Count == 0)
            candidates = PassiveDevices.ToList();

        int added = 0;
        foreach (var p in candidates)
        {
            if (string.IsNullOrWhiteSpace(p.DetectedIp) || p.DetectedIp == "—" || p.DetectedIp == "0.0.0.0")
                continue;

            string label = BuildDevicePingLabel(p.SubnetStatus, p.OuiVendor, p.StationOrHostName);
            if (AddSinglePingTarget(p.DetectedIp, label, mode, port))
                added++;
        }

        PingStatusText = added > 0
            ? $"Pasif / Sök-Tak tablosundan {added} cihaz ping listesine aktarıldı (Toplam: {PingTargets.Count})."
            : "Pasif tablodan aktarılacak yeni IP bulunamadı.";
    }

    private static string BuildDevicePingLabel(string? part1, string? part2, string? part3)
    {
        var parts = new List<string>();
        foreach (string? raw in new[] { part1, part2, part3 })
        {
            if (string.IsNullOrWhiteSpace(raw) || raw == "—" || raw == "Bilinmiyor" || raw == "Unknown")
                continue;
            if (!parts.Any(x => string.Equals(x, raw.Trim(), StringComparison.OrdinalIgnoreCase)))
                parts.Add(raw.Trim());
        }
        return parts.Count > 0 ? string.Join(" · ", parts.Take(2)) : "—";
    }

    private void ResetPingStatistics()
    {
        foreach (var t in PingTargets)
            t.ResetDisplay();
        PingEvents.Clear();
        PingRawSamples.Clear();
        _pingRawSampleSequence = 0;
        UpdateSelectedPingChartSummary();
        PingChartUpdated?.Invoke();
        PingStatusText = "Tüm ping istatistikleri, ping verisi ve olay günlüğü sıfırlandı.";
    }

    private void ClearPingTargets()
    {
        if (IsPingRunning)
            return;

        foreach (var t in PingTargets)
            t.PropertyChanged -= OnPingTargetPropertyChanged;

        PingTargets.Clear();
        PingEvents.Clear();
        PingRawSamples.Clear();
        _pingRawSampleSequence = 0;
        TracerouteHops.Clear();
        SelectedPingTarget = null;
        UpdateSelectedPingChartSummary();
        PingChartUpdated?.Invoke();
        ClearPingTargetsCommand.RaiseCanExecuteChanged();
        PingStatusText = "Ping listesi temizlendi.";
    }

    private async Task StartPingTestAsync()
    {
        var initialSelected = PingTargets.Where(t => t.IsSelectedForPing).ToList();
        if (IsPingRunning || initialSelected.Count == 0)
        {
            if (!IsPingRunning)
                PingStatusText = "⚠ Ping başlatmak için listeden en az bir hedefi işaretleyin.";
            return;
        }

        _pingCts?.Dispose();
        _pingCts = new CancellationTokenSource();
        var ct = _pingCts.Token;

        IsPingRunning = true;
        int round = 0;

        AppendLog(new LogEntry
        {
            Severity = LogSeverity.Info,
            Module = "Gelişmiş Ping",
            Message = $"Ping testi başlatıldı ({initialSelected.Count}/{PingTargets.Count} seçili hedef, Aralık={PingIntervalMs} ms, Timeout={PingTimeoutMs} ms, Boyut={PingPayloadBytes} B, DF={PingDontFragment}, Mod={(PingContinuous ? "Sürekli" : $"{PingMaxCount} paket")})."
        });

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var targetsSnapshot = PingTargets.Where(t => t.IsSelectedForPing).ToList();
                if (targetsSnapshot.Count == 0)
                {
                    PingStatusText = "⚠ Tüm hedeflerin işareti kaldırıldığı için ping durduruldu.";
                    break;
                }

                round++;
                int timeoutMs = PingTimeoutMs;
                int payloadBytes = PingPayloadBytes;
                bool df = PingDontFragment;
                int thresholdMs = PingHighLatencyThresholdMs;
                bool beep = PingBeepOnAlert;

                PingStatusText = PingContinuous
                    ? $"▶ Ping çalışıyor — Tur #{round} ({targetsSnapshot.Count} seçili hedef | Aralık: {PingIntervalMs} ms)"
                    : $"▶ Ping çalışıyor — Tur {round} / {PingMaxCount} ({targetsSnapshot.Count} seçili hedef)";

                using var throttle = new SemaphoreSlim(8, 8);
                var tasks = targetsSnapshot.Select(async target =>
                {
                    await throttle.WaitAsync(ct);
                    try
                    {
                        PingSampleResult sample = target.Mode == PingProbeMode.Icmp
                            ? await AdvancedPingService.SendIcmpPingAsync(target.TargetHost, timeoutMs, payloadBytes, df, ct)
                            : await AdvancedPingService.SendTcpPingAsync(target.TargetHost, target.TcpPort, timeoutMs, ct);

                        var (wentDown, recovered, outageDuration) = target.Stats.RecordSample(sample, outageThresholdConsecutiveLosses: 2);

                        RunOnUiThread(() =>
                        {
                            target.RefreshFromStats(sample, thresholdMs);
                            AppendPingRawSample(target, sample, payloadBytes, df, thresholdMs);

                            if (wentDown)
                            {
                                AddPingEvent(target.TargetHost, "🔴 KOPTU",
                                    $"{target.ModeDisplay} ardışık {target.Stats.ConsecutiveLosses} paket kayıp ({sample.StatusText})");
                                if (beep)
                                    System.Media.SystemSounds.Beep.Play();
                            }
                            else if (recovered)
                            {
                                int sec = outageDuration.HasValue ? Math.Max(1, (int)Math.Round(outageDuration.Value.TotalSeconds)) : 1;
                                AddPingEvent(target.TargetHost, "🟢 GERİ GELDİ",
                                    $"{target.ModeDisplay} yanıt döndü ({sample.RttMs} ms) — Kesinti süresi: ~{sec} sn");
                            }
                            else if (sample.IsFragmentationError)
                            {
                                AddPingEvent(target.TargetHost, "⚠ MTU / DF",
                                    $"Paket parçalanamadı (DF=1, Boyut={payloadBytes} B). Daha düşük boyut deneyin.");
                            }
                            else if (sample.Success && sample.RttMs.HasValue && sample.RttMs.Value > thresholdMs)
                            {
                                AddPingEvent(target.TargetHost, "🟡 YÜKSEK GECİKME",
                                    $"{target.ModeDisplay} RTT={sample.RttMs.Value} ms (Eşik: {thresholdMs} ms)");
                                if (beep)
                                    System.Media.SystemSounds.Beep.Play();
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
                    UpdateSelectedPingChartSummary();
                    PingChartUpdated?.Invoke();
                });

                if (!PingContinuous && round >= PingMaxCount)
                    break;

                await Task.Delay(PingIntervalMs, ct);
            }

            if (!ct.IsCancellationRequested && PingTargets.Any(t => t.IsSelectedForPing))
                PingStatusText = $"✔ Ping tamamlandı ({round} tur, {PingTargets.Count(t => t.IsSelectedForPing)} seçili hedef).";
        }
        catch (OperationCanceledException)
        {
            PingStatusText = $"■ Ping kullanıcı tarafından durduruldu ({round} tur).";
        }
        finally
        {
            IsPingRunning = false;
            RunOnUiThread(() =>
            {
                UpdateSelectedPingChartSummary();
                PingChartUpdated?.Invoke();
                PingTestStopped?.Invoke();
            });
        }
    }

    private void AppendPingRawSample(
        PingTargetViewModel target,
        PingSampleResult sample,
        int payloadBytes,
        bool df,
        int thresholdMs)
    {
        _pingRawSampleSequence++;
        bool isHigh = sample.Success && sample.RttMs.HasValue && sample.RttMs.Value > thresholdMs;

        string statusText = !sample.Success
            ? (sample.IsFragmentationError ? "⚠ MTU/DF" : "🔴 Kayıp")
            : (isHigh ? "🟡 Yüksek" : "🟢 OK");

        string details = target.Mode == PingProbeMode.Icmp
            ? (sample.Success ? $"Boyut={payloadBytes}B, DF={(df ? "1" : "0")}" : sample.StatusText)
            : sample.StatusText;

        PingRawSamples.Add(new PingSampleLogRow
        {
            Sequence = _pingRawSampleSequence,
            Time = sample.TimestampLocal.ToString("HH:mm:ss.fff"),
            Target = target.TargetHost,
            Mode = target.ModeDisplay,
            Status = statusText,
            RttText = sample.Success && sample.RttMs.HasValue ? $"{sample.RttMs.Value} ms" : "—",
            TtlText = sample.Ttl.HasValue ? sample.Ttl.Value.ToString() : "—",
            Details = details,
            IsFailure = !sample.Success,
            IsHighLatency = isHigh
        });

        while (PingRawSamples.Count > 2000)
            PingRawSamples.RemoveAt(0);

        ResetPingStatsCommand.RaiseCanExecuteChanged();
        ClearPingTargetsCommand.RaiseCanExecuteChanged();
    }

    private bool FilterSelectedPingRawSample(object obj)
    {
        if (SelectedPingTarget is null || obj is not PingSampleLogRow row)
            return false;

        return string.Equals(row.Target, SelectedPingTarget.TargetHost, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(row.Mode, SelectedPingTarget.ModeDisplay, StringComparison.OrdinalIgnoreCase);
    }

    public IReadOnlyList<PingSampleLogRow> SnapshotSelectedTargetPingSamples()
    {
        if (SelectedPingTarget is null)
            return Array.Empty<PingSampleLogRow>();

        return PingRawSamples
            .Where(r =>
                string.Equals(r.Target, SelectedPingTarget.TargetHost, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(r.Mode, SelectedPingTarget.ModeDisplay, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    public void StopPingTest()
    {
        try
        {
            _pingCts?.Cancel();
        }
        catch
        {
            // Yoksay
        }
    }

    private void AddPingEvent(string target, string eventType, string details)
    {
        PingEvents.Insert(0, new PingEventRow
        {
            Time = DateTime.Now.ToString("HH:mm:ss"),
            Target = target,
            EventType = eventType,
            Details = details
        });

        while (PingEvents.Count > 300)
            PingEvents.RemoveAt(PingEvents.Count - 1);

        ClearPingTargetsCommand.RaiseCanExecuteChanged();
    }

    private void UpdateSelectedPingChartSummary()
    {
        if (SelectedPingTarget is null)
        {
            SelectedPingChartSummary = "Canlı RTT Grafiği — Listeden bir hedef seçin";
            return;
        }

        var t = SelectedPingTarget;
        SelectedPingChartSummary =
            $"📈 {t.TargetHost} ({t.ModeDisplay}) | Son: {t.LastRttText} | Ort: {t.AvgRttText} | Medyan: {t.MedianRttText} | Jitter: {t.JitterText} | Kayıp: {t.LossPercentText} | Alarm Eşiği: {PingHighLatencyThresholdMs} ms";
    }

    private async Task RunTracerouteAsync()
    {
        if (IsTracerouteRunning)
            return;

        string targetHost = SelectedPingTarget?.TargetHost ?? NewPingTargetInput.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(targetHost))
        {
            PingStatusText = "⚠ Traceroute için listeden bir hedef seçin veya IP/Hostname girin.";
            return;
        }

        // Eğer host:port formatındaysa sadece host kısmını al
        int colonIdx = targetHost.LastIndexOf(':');
        if (colonIdx > 0 && targetHost.IndexOf(':') == colonIdx && int.TryParse(targetHost[(colonIdx + 1)..], out _))
            targetHost = targetHost[..colonIdx];

        _tracerouteCts?.Dispose();
        _tracerouteCts = new CancellationTokenSource();
        var ct = _tracerouteCts.Token;

        IsTracerouteRunning = true;
        TracerouteHops.Clear();
        PingStatusText = $"🧭 Traceroute çalışıyor: {targetHost} (maks. 20 hop, salt-okunur)...";

        try
        {
            var hops = await AdvancedPingService.RunTracerouteAsync(
                targetHost,
                maxHops: 20,
                timeoutMs: Math.Clamp(PingTimeoutMs, 400, 2000),
                onHopDiscovered: hop =>
                {
                    RunOnUiThread(() =>
                    {
                        TracerouteHops.Add(new TracerouteHopRow
                        {
                            Hop = hop.HopNumber,
                            IpAddress = hop.IpAddress,
                            Hostname = hop.Hostname,
                            RttText = hop.RttMs.HasValue ? $"{hop.RttMs.Value} ms" : "*",
                            Status = hop.StatusText
                        });
                    });
                },
                cancellationToken: ct);

            PingStatusText = $"✔ Traceroute tamamlandı: {targetHost} ({hops.Count} hop).";
            AppendLog(new LogEntry
            {
                Severity = LogSeverity.Info,
                Module = "Traceroute",
                Message = $"Salt-okunur Traceroute tamamlandı ({targetHost} — {hops.Count} hop)."
            });
        }
        catch (OperationCanceledException)
        {
            PingStatusText = "■ Traceroute iptal edildi.";
        }
        catch (Exception ex)
        {
            PingStatusText = $"⚠ Traceroute hatası: {ex.Message}";
        }
        finally
        {
            IsTracerouteRunning = false;
            ClearPingTargetsCommand.RaiseCanExecuteChanged();
        }
    }

    public void StopTraceroute()
    {
        try
        {
            _tracerouteCts?.Cancel();
        }
        catch
        {
            // Yoksay
        }
    }

    public async Task ExportPingCsvAsync(string filePath)
    {
        var targets = PingTargets.Select(t => t.ToExportRow()).ToList();
        var events = PingEvents.Select(e => e.ToExportRow()).ToList();
        await AdvancedPingService.ExportPingReportCsvAsync(filePath, targets, events);
        AppendLog(new LogEntry
        {
            Severity = LogSeverity.Success,
            Module = "Gelişmiş Ping",
            Message = $"Ping CSV raporu dışa aktarıldı ({targets.Count} hedef, {events.Count} olay): {filePath}"
        });
    }

    public async Task ExportPingPdfAsync(string filePath, bool isEnglish = false)
    {
        var targets = PingTargets.Select(t => t.ToExportRow()).ToList();
        var events = PingEvents.Select(e => e.ToExportRow()).ToList();
        await AdvancedPingService.ExportPingReportPdfAsync(filePath, targets, events, isEnglish);
        AppendLog(new LogEntry
        {
            Severity = LogSeverity.Success,
            Module = "Gelişmiş Ping",
            Message = $"Ping Yatay PDF raporu dışa aktarıldı ({targets.Count} hedef, {events.Count} olay): {filePath}"
        });
    }

    // ==================== KALICI DURUM KAYDETME & GERİ YÜKLEME (TÜM LİSTELER & SEÇİMLER) ====================

    public AppStateSnapshot ExportStateSnapshot()
    {
        var snapshot = new AppStateSnapshot
        {
            SelectedAdapterId = SelectedAdapter?.Id,
            TargetCidr = TargetCidr,
            EditableAdapterIp = EditableAdapterIp,
            EditableAdapterSubnetMask = EditableAdapterSubnetMask,
            EditableAdapterGateway = EditableAdapterGateway,
            EstimatedDeviceCount = EstimatedDeviceCount,
            SelectedSafetyProfileIndex = SelectedSafetyProfileIndex,
            SnmpCommunity = SnmpCommunity,
            SearchFilter = SearchFilter,
            SelectedCategoryFilter = SelectedCategoryFilter,

            EnableArp = EnableArp,
            EnableProfinetDcp = EnableProfinetDcp,
            EnableProfinetIm0 = EnableProfinetIm0,
            EnableLldp = EnableLldp,
            EnablePassiveMotionBus = EnablePassiveMotion,
            EnableS7Comm = EnableS7Comm,
            EnableModbusTcp = EnableModbusTcp,
            EnableEtherNetIp = EnableEtherNetIp,
            EnableOpcUa = EnableOpcUa,
            EnableMultiVendorPlc = EnableMultiVendorPlc,
            EnableIcmpDns = EnableIcmpAndDns,
            EnableNetBiosSmb = EnableNetBiosSmb,
            EnableWsDiscovery = EnableWsDiscoveryAndLlmnr,
            EnableSnmp = EnableSnmp,
            EnableHttpTls = EnableHttpTls,
            EnableMdnsSsdp = EnableMdnsSsdp,
            EnableBannerHmi = EnableBannerAndHmiProbes,
            EnableProfibusBridge = EnableProfibusSzl,
            EnableNtp = EnableNtp,
            EnableDnsAudit = EnableDnsAudit,

            SelectedPingModeIndex = SelectedPingModeIndex,
            PingTcpPort = PingTcpPort,
            PingIntervalMs = PingIntervalMs,
            PingTimeoutMs = PingTimeoutMs,
            PingPayloadBytes = PingPayloadBytes,
            PingDontFragment = PingDontFragment,
            PingContinuous = PingContinuous,
            PingMaxCount = PingMaxCount,
            PingHighLatencyThresholdMs = PingHighLatencyThresholdMs,
            PingBeepOnAlert = PingBeepOnAlert,

            Devices = Devices.Select(d => d.Model).ToList(),
            SelectedDeviceKey = SelectedDevice?.UniqueKey,

            PassiveDevices = PassiveDevices.Select(p => new SavedPassiveDeviceState
            {
                IsSelectedForImport = p.IsSelectedForImport,
                IsMonitoringStopped = p.IsMonitoringStopped,
                StatusBadge = p.StatusBadge,
                ActiveStatusBadge = p.ActiveStatusBadge,
                DetectedIp = p.DetectedIp,
                SubnetStatus = p.SubnetStatus,
                MacAddress = p.MacAddress,
                OuiVendor = p.OuiVendor,
                StationOrHostName = p.StationOrHostName,
                Protocols = p.SnapshotProtocols().ToList(),
                VlanText = p.VlanText,
                PacketCount = p.PacketCount,
                LastSeenTime = p.LastSeenTime,
                LastPacketSummary = p.LastPacketSummary,
                IsDifferentSubnet = p.IsDifferentSubnet,
                IsCableSwapMatch = p.IsCableSwapMatch,
                IsBaseline = p.IsBaseline
            }).ToList(),

            PassivePacketEvents = PassivePacketEvents.Take(200).Select(e => new SavedPassiveEventState
            {
                Time = e.Time,
                EventType = e.EventType,
                SourceMac = e.SourceMac,
                DetectedIp = e.DetectedIp,
                Details = e.Details
            }).ToList(),

            PingTargets = PingTargets.Select(t => new SavedPingTargetState
            {
                IsSelectedForPing = t.IsSelectedForPing,
                IsPinnedTop = t.IsPinnedTop,
                TargetHost = t.TargetHost,
                Label = t.Label,
                Mode = t.Mode,
                TcpPort = t.TcpPort
            }).ToList(),
            SelectedPingTargetKey = SelectedPingTarget?.UniqueKey,

            PingEvents = PingEvents.Take(200).Select(e => new SavedPingEventState
            {
                Time = e.Time,
                Target = e.Target,
                EventType = e.EventType,
                Details = e.Details
            }).ToList(),

            PingRawSamples = PingRawSamples.TakeLast(500).Select(s => new SavedPingSampleLogState
            {
                Sequence = s.Sequence,
                Time = s.Time,
                Target = s.Target,
                Mode = s.Mode,
                Status = s.Status,
                RttText = s.RttText,
                TtlText = s.TtlText,
                Details = s.Details,
                IsFailure = s.IsFailure,
                IsHighLatency = s.IsHighLatency
            }).ToList(),

            TracerouteHops = TracerouteHops.Select(h => new SavedTracerouteHopState
            {
                Hop = h.Hop,
                IpAddress = h.IpAddress,
                Hostname = h.Hostname,
                RttText = h.RttText,
                Status = h.Status
            }).ToList()
        };

        ExportNtpDnsState(snapshot);
        return snapshot;
    }

    public void RestoreStateSnapshot(AppStateSnapshot state)
    {
        if (!string.IsNullOrWhiteSpace(state.SelectedAdapterId))
        {
            var matchedAdapter = Adapters.FirstOrDefault(a =>
                string.Equals(a.Id, state.SelectedAdapterId, StringComparison.OrdinalIgnoreCase));
            if (matchedAdapter is not null)
                SelectedAdapter = matchedAdapter;
        }

        if (!string.IsNullOrWhiteSpace(state.TargetCidr))
            TargetCidr = state.TargetCidr;
        if (!string.IsNullOrWhiteSpace(state.EditableAdapterIp))
            EditableAdapterIp = state.EditableAdapterIp;
        if (!string.IsNullOrWhiteSpace(state.EditableAdapterSubnetMask))
            EditableAdapterSubnetMask = state.EditableAdapterSubnetMask;
        if (!string.IsNullOrWhiteSpace(state.EditableAdapterGateway))
            EditableAdapterGateway = state.EditableAdapterGateway;

        EstimatedDeviceCount = state.EstimatedDeviceCount;
        SelectedSafetyProfileIndex = state.SelectedSafetyProfileIndex;
        if (!string.IsNullOrWhiteSpace(state.SnmpCommunity))
            SnmpCommunity = state.SnmpCommunity;

        EnableArp = state.EnableArp;
        EnableProfinetDcp = state.EnableProfinetDcp;
        EnableProfinetIm0 = state.EnableProfinetIm0;
        EnableLldp = state.EnableLldp;
        EnablePassiveMotion = state.EnablePassiveMotionBus;
        EnableS7Comm = state.EnableS7Comm;
        EnableModbusTcp = state.EnableModbusTcp;
        EnableEtherNetIp = state.EnableEtherNetIp;
        EnableOpcUa = state.EnableOpcUa;
        EnableMultiVendorPlc = state.EnableMultiVendorPlc;
        EnableIcmpAndDns = state.EnableIcmpDns;
        EnableNetBiosSmb = state.EnableNetBiosSmb;
        EnableWsDiscoveryAndLlmnr = state.EnableWsDiscovery;
        EnableSnmp = state.EnableSnmp;
        EnableHttpTls = state.EnableHttpTls;
        EnableMdnsSsdp = state.EnableMdnsSsdp;
        EnableBannerAndHmiProbes = state.EnableBannerHmi;
        EnableProfibusSzl = state.EnableProfibusBridge;
        EnableNtp = state.EnableNtp;
        EnableDnsAudit = state.EnableDnsAudit;

        SelectedPingModeIndex = state.SelectedPingModeIndex;
        PingTcpPort = state.PingTcpPort;
        PingIntervalMs = state.PingIntervalMs;
        PingTimeoutMs = state.PingTimeoutMs;
        PingPayloadBytes = state.PingPayloadBytes;
        PingDontFragment = state.PingDontFragment;
        PingContinuous = state.PingContinuous;
        PingMaxCount = state.PingMaxCount;
        PingHighLatencyThresholdMs = state.PingHighLatencyThresholdMs;
        PingBeepOnAlert = state.PingBeepOnAlert;

        // 1. Ana Envanter Listesi
        Devices.Clear();
        if (state.Devices is { Count: > 0 })
        {
            foreach (var model in state.Devices)
                Devices.Add(new DeviceItemViewModel(model));

            SelectedDevice = Devices.FirstOrDefault(d =>
                string.Equals(d.UniqueKey, state.SelectedDeviceKey, StringComparison.OrdinalIgnoreCase))
                ?? Devices.FirstOrDefault();
        }
        SearchFilter = state.SearchFilter ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(state.SelectedCategoryFilter) &&
            CategoryFilterOptions.Contains(state.SelectedCategoryFilter))
        {
            SelectedCategoryFilter = state.SelectedCategoryFilter;
        }
        DevicesView.Refresh();
        RefreshSelectedDeviceDetails();

        // 2. Pasif Dinleme / Bilinmeyen IP Listesi
        foreach (var d in PassiveDevices)
            d.PropertyChanged -= OnPassiveDevicePropertyChanged;
        PassiveDevices.Clear();
        PassivePacketEvents.Clear();

        if (state.PassiveDevices is { Count: > 0 })
        {
            foreach (var p in state.PassiveDevices)
            {
                var vm = new PassiveCapturedDeviceViewModel
                {
                    MacAddress = p.MacAddress ?? string.Empty,
                    DetectedIp = string.IsNullOrWhiteSpace(p.DetectedIp) ? "—" : p.DetectedIp,
                    SubnetStatus = p.SubnetStatus ?? "—",
                    IsDifferentSubnet = p.IsDifferentSubnet,
                    OuiVendor = p.OuiVendor ?? "—",
                    StationOrHostName = p.StationOrHostName ?? "—",
                    StatusBadge = p.StatusBadge ?? "Pasif Trafik",
                    ActiveStatusBadge = string.IsNullOrWhiteSpace(p.ActiveStatusBadge) ? "Pasif Trafik" : p.ActiveStatusBadge,
                    IsSelectedForImport = p.IsSelectedForImport,
                    IsMonitoringStopped = p.IsMonitoringStopped,
                    IsBaseline = p.IsBaseline,
                    IsCableSwapMatch = p.IsCableSwapMatch,
                    VlanText = p.VlanText ?? "—",
                    PacketCount = p.PacketCount,
                    LastSeenTime = p.LastSeenTime ?? string.Empty,
                    LastPacketSummary = p.LastPacketSummary ?? string.Empty
                };
                if (p.Protocols is not null)
                {
                    foreach (var proto in p.Protocols)
                        vm.AddProtocolTag(proto);
                }
                AttachPassiveDeviceHandlers(vm);
                PassiveDevices.Add(vm);
            }

            PassiveTotalPackets = PassiveDevices.Sum(d => d.PacketCount);
            PassiveDifferentSubnetCount = PassiveDevices.Count(d => d.IsDifferentSubnet);
            PassiveCableSwapMatches = PassiveDevices.Count(d => d.IsCableSwapMatch);
            _suppressSelectAllSync = true;
            SelectAllPassiveForImport = PassiveDevices.Count > 0 && PassiveDevices.All(d => d.IsSelectedForImport);
            _suppressSelectAllSync = false;
            ImportPassiveToInventoryCommand.RaiseCanExecuteChanged();
        }

        if (state.PassivePacketEvents is { Count: > 0 })
        {
            foreach (var ev in state.PassivePacketEvents)
            {
                PassivePacketEvents.Add(new PassivePacketEventRow
                {
                    Time = ev.Time,
                    EventType = ev.EventType,
                    SourceMac = ev.SourceMac,
                    DetectedIp = ev.DetectedIp,
                    Details = ev.Details
                });
            }
        }

        // 3. Gelişmiş Ping Hedefleri, Ping Verisi, Olay Günlüğü & Traceroute
        foreach (var t in PingTargets)
            t.PropertyChanged -= OnPingTargetPropertyChanged;
        PingTargets.Clear();
        PingEvents.Clear();
        PingRawSamples.Clear();
        TracerouteHops.Clear();

        if (state.PingTargets is { Count: > 0 })
        {
            foreach (var pt in state.PingTargets)
            {
                if (string.IsNullOrWhiteSpace(pt.TargetHost))
                    continue;

                var vm = new PingTargetViewModel
                {
                    IsSelectedForPing = pt.IsSelectedForPing,
                    IsPinnedTop = pt.IsPinnedTop,
                    TargetHost = pt.TargetHost,
                    Label = string.IsNullOrWhiteSpace(pt.Label) ? "—" : pt.Label,
                    Mode = pt.Mode,
                    TcpPort = Math.Clamp(pt.TcpPort, 1, 65535)
                };
                vm.PropertyChanged += OnPingTargetPropertyChanged;
                if (vm.IsPinnedTop)
                {
                    int insertIdx = 0;
                    while (insertIdx < PingTargets.Count && PingTargets[insertIdx].IsPinnedTop)
                        insertIdx++;
                    PingTargets.Insert(insertIdx, vm);
                }
                else
                {
                    PingTargets.Add(vm);
                }
            }

            SelectedPingTarget = PingTargets.FirstOrDefault(t =>
                string.Equals(t.UniqueKey, state.SelectedPingTargetKey, StringComparison.OrdinalIgnoreCase))
                ?? PingTargets.FirstOrDefault();
        }

        if (state.PingEvents is { Count: > 0 })
        {
            foreach (var ev in state.PingEvents)
            {
                PingEvents.Add(new PingEventRow
                {
                    Time = ev.Time,
                    Target = ev.Target,
                    EventType = ev.EventType,
                    Details = ev.Details
                });
            }
        }

        _pingRawSampleSequence = 0;
        if (state.PingRawSamples is { Count: > 0 })
        {
            foreach (var s in state.PingRawSamples)
            {
                PingRawSamples.Add(new PingSampleLogRow
                {
                    Sequence = s.Sequence,
                    Time = s.Time,
                    Target = s.Target,
                    Mode = s.Mode,
                    Status = s.Status,
                    RttText = s.RttText,
                    TtlText = s.TtlText,
                    Details = s.Details,
                    IsFailure = s.IsFailure,
                    IsHighLatency = s.IsHighLatency
                });
                if (s.Sequence > _pingRawSampleSequence)
                    _pingRawSampleSequence = s.Sequence;
            }
        }

        if (state.TracerouteHops is { Count: > 0 })
        {
            foreach (var h in state.TracerouteHops)
            {
                TracerouteHops.Add(new TracerouteHopRow
                {
                    Hop = h.Hop,
                    IpAddress = h.IpAddress,
                    Hostname = h.Hostname,
                    RttText = h.RttText,
                    Status = h.Status
                });
            }
        }

        StartPingTestCommand.RaiseCanExecuteChanged();
        ResetPingStatsCommand.RaiseCanExecuteChanged();
        ClearPingTargetsCommand.RaiseCanExecuteChanged();
        SelectAllPingTargetsCommand.RaiseCanExecuteChanged();
        DeselectAllPingTargetsCommand.RaiseCanExecuteChanged();
        OnPropertyChanged(nameof(SelectedPingTargetsSummary));
        UpdateSelectedPingChartSummary();
        SelectedTargetPingRawSamplesView.Refresh();
        PingChartUpdated?.Invoke();
        RestoreNtpDnsState(state);
    }

    private void UpsertDeviceOnUi(DiscoveredDevice device)
    {
        RunOnUiThread(() =>
        {
            var existing = Devices.FirstOrDefault(vm =>
                (!string.IsNullOrWhiteSpace(device.MacAddress) &&
                 string.Equals(vm.MacAddress, device.MacAddress, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrWhiteSpace(device.IpAddress) &&
                 device.IpAddress != "0.0.0.0" &&
                 string.Equals(vm.IpAddress, device.IpAddress, StringComparison.OrdinalIgnoreCase)) ||
                string.Equals(vm.UniqueKey, device.UniqueKey, StringComparison.OrdinalIgnoreCase));

            if (existing is null)
            {
                var vm = new DeviceItemViewModel(device);
                Devices.Add(vm);
                SelectedDevice ??= vm;
            }
            else
            {
                existing.RefreshFromModel(device);
                if (ReferenceEquals(SelectedDevice, existing))
                    RefreshSelectedDeviceDetails();
            }

            DevicesView.Refresh();
        });
    }

    private void AppendLog(LogEntry entry)
    {
        RunOnUiThread(() =>
        {
            Logs.Insert(0, entry);
            if (Logs.Count > 1000)
                Logs.RemoveAt(Logs.Count - 1);
        });
    }

    private void UpdateProgressOnUi(double pct, string message)
    {
        RunOnUiThread(() =>
        {
            ProgressValue = pct;
            StatusText = message;
        });
    }

    private bool FilterDevicePredicate(object obj)
    {
        if (obj is not DeviceItemViewModel vm)
            return false;

        if (!string.IsNullOrWhiteSpace(SelectedCategoryFilter) &&
            SelectedCategoryFilter != "Tümü" &&
            SelectedCategoryFilter != "All")
        {
            if (!string.Equals(vm.CategoryLabel, SelectedCategoryFilter, StringComparison.OrdinalIgnoreCase))
                return false;
        }

        if (string.IsNullOrWhiteSpace(SearchFilter))
            return true;

        var q = SearchFilter.Trim();
        return vm.IpAddress.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.MacAddress.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.OuiVendor.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.Manufacturer.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.ModelOrOrderCode.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.ProfinetStationName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.Category.ToString().Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.ClassificationReason.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.OpenProtocolsText.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.Hostname.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.NetBiosSummary.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.WebTitle.Contains(q, StringComparison.OrdinalIgnoreCase)
            || vm.TlsCommonName.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private static void RunOnUiThread(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
            action();
        else
            dispatcher.Invoke(action);
    }
}
