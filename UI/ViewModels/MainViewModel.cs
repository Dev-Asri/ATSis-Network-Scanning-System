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

public sealed class MainViewModel : ObservableObject
{
    private readonly NetworkInterfaceService _nicService;
    private readonly OfflineLookupService _lookupService;
    private readonly DeviceClassifier _classifier;
    private readonly ScanOrchestrator _orchestrator;
    private readonly PassiveUnknownIpSnifferService _passiveSniffer;
    private System.Windows.Threading.DispatcherTimer? _linkMonitorTimer;
    private bool? _lastAdapterLinkUp;
    private CancellationTokenSource? _scanCts;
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
            new MultiVendorPlcProbe()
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

        RefreshSelectedDeviceDetails();
        InitializeEnvironment();
    }

    public ObservableCollection<NetworkAdapterInfo> Adapters { get; }
    public ObservableCollection<DeviceItemViewModel> Devices { get; }
    public ObservableCollection<DeviceDetailRow> SelectedDeviceDetails { get; }
    public ObservableCollection<PassiveCapturedDeviceViewModel> PassiveDevices { get; }
    public ObservableCollection<PassivePacketEventRow> PassivePacketEvents { get; }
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

    public event Action? ScanCompleted;
    public event Action? PassiveListenStopped;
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
        ProgressValue = 0;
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
