using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Path = System.IO.Path;
using Microsoft.Win32;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using ATSisNetworkScanningSystem.UI.ViewModels;

namespace ATSisNetworkScanningSystem.UI.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private bool _isDarkTheme = false; // Varsayılan: Açık Tema
    private string _currentLanguage = "tr";
    private HelpWindow? _helpWindow;
    private bool _isNpcapSetupInProgress;
    private bool _isStateLoaded;
    private bool _isSelfTest;

    public MainWindow()
    {
        _viewModel = new MainViewModel();
        InitializeComponent();
        DataContext = _viewModel;
        _viewModel.ScanCompleted += () =>
        {
            AutoSizeDiscoveredDeviceColumns();
            SaveAppState();
        };
        _viewModel.PassiveListenStopped += () =>
        {
            AutoSizePassiveDeviceColumns();
            SaveAppState();
        };
        _viewModel.PingChartUpdated += RedrawPingChart;
        _viewModel.PingTestStopped += () =>
        {
            AutoSizePingColumns();
            SaveAppState();
        };
        _viewModel.Layer2PrerequisiteRequested += async autoArmCableSwap =>
        {
            await PromptAndSetupLayer2Async(fromStartup: false, autoStartPassive: true, autoArmCableSwap: autoArmCableSwap);
        };

        FitWindowToWorkArea();
        Loaded += MainWindow_Loaded;
        Closing += MainWindow_Closing;
    }

    private void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        _isSelfTest = Environment.GetCommandLineArgs()
            .Any(a => string.Equals(a, "--self-test", StringComparison.OrdinalIgnoreCase));

        LoadSavedPreferences();

        if (!_isSelfTest && !_viewModel.CurrentEnvironment.IsNpcapAvailable)
        {
            string skipFlagPath = Path.Combine(MainViewModel.AppRootDirectory, "skip_npcap_prompt.txt");
            if (!File.Exists(skipFlagPath))
            {
                Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, async () =>
                {
                    await PromptAndSetupLayer2Async(fromStartup: true, autoStartPassive: false, autoArmCableSwap: false);
                });
            }
        }
    }

    private void MainWindow_Closing(object? sender, CancelEventArgs e)
    {
        _viewModel.StopScan();
        _viewModel.StopPassiveListen();
        _viewModel.StopPingTest();
        _viewModel.StopTraceroute();
        SaveAppState();
        if (_helpWindow is { IsVisible: true })
        {
            try { _helpWindow.Close(); } catch { }
        }
    }

    private void FitWindowToWorkArea()
    {
        Rect workArea = SystemParameters.WorkArea;
        if (workArea.Width > 0 && workArea.Height > 0)
        {
            double maxW = Math.Max(MinWidth, workArea.Width * 0.94);
            double maxH = Math.Max(MinHeight, workArea.Height * 0.92);
            if (Width > maxW) Width = maxW;
            if (Height > maxH) Height = maxH;
        }
    }

    // ==================== KOYU/AÇIK TEMA, ÜSTTE TUT, DİL (TR/EN) VE YARDIM (MODBUSTESTTER UYUMLU) ====================

    private void LoadSavedPreferences()
    {
        string baseDir = MainViewModel.AppRootDirectory;
        bool isDark = false; // Varsayılan: Açık Tema
        string lang = "tr";
        bool topmost = false;

        try
        {
            var savedState = AppStatePersistenceService.Load(baseDir);
            if (savedState is not null)
            {
                isDark = savedState.IsDarkTheme;
                if (!string.IsNullOrWhiteSpace(savedState.Language))
                    lang = savedState.Language;
                topmost = savedState.Topmost;

                _viewModel.RestoreStateSnapshot(savedState);

                if (TcLeftSidebar is not null && savedState.SelectedLeftTabIndex >= 0 && savedState.SelectedLeftTabIndex < TcLeftSidebar.Items.Count)
                    TcLeftSidebar.SelectedIndex = savedState.SelectedLeftTabIndex;
                if (TcMainRight is not null && savedState.SelectedMainTabIndex >= 0 && savedState.SelectedMainTabIndex < TcMainRight.Items.Count)
                    TcMainRight.SelectedIndex = savedState.SelectedMainTabIndex;
                if (TcPingBottomLeft is not null && savedState.SelectedPingBottomLeftTabIndex >= 0 && savedState.SelectedPingBottomLeftTabIndex < TcPingBottomLeft.Items.Count)
                    TcPingBottomLeft.SelectedIndex = savedState.SelectedPingBottomLeftTabIndex;
                if (TcPingBottomRight is not null && savedState.SelectedPingBottomRightTabIndex >= 0 && savedState.SelectedPingBottomRightTabIndex < TcPingBottomRight.Items.Count)
                    TcPingBottomRight.SelectedIndex = savedState.SelectedPingBottomRightTabIndex;
            }
            else
            {
                string lf = Path.Combine(baseDir, "selected_language.txt");
                if (File.Exists(lf))
                    lang = File.ReadAllText(lf).Trim();

                string topf = Path.Combine(baseDir, "selected_topmost.txt");
                if (File.Exists(topf))
                    topmost = string.Equals(File.ReadAllText(topf).Trim(), "true", StringComparison.OrdinalIgnoreCase);
            }
        }
        catch
        {
            // Varsayılan ayarlarla devam et
        }

        Topmost = topmost;
        ApplyTheme(isDark, saveToDisk: false);
        ApplyLanguage(lang, saveToDisk: false);
        UpdateTopmostButton();
        _isStateLoaded = true;

        if (_viewModel.Devices.Count > 0)
            AutoSizeDiscoveredDeviceColumns();
        if (_viewModel.PassiveDevices.Count > 0)
            AutoSizePassiveDeviceColumns();
        if (_viewModel.PingTargets.Count > 0)
            AutoSizePingColumns();
    }

    private void SaveAppState()
    {
        if (_isSelfTest || !_isStateLoaded)
            return;

        try
        {
            var snapshot = _viewModel.ExportStateSnapshot();
            snapshot.IsDarkTheme = _isDarkTheme;
            snapshot.Language = _currentLanguage;
            snapshot.Topmost = Topmost;
            snapshot.SelectedLeftTabIndex = TcLeftSidebar?.SelectedIndex ?? 0;
            snapshot.SelectedMainTabIndex = TcMainRight?.SelectedIndex ?? 0;
            snapshot.SelectedPingBottomLeftTabIndex = TcPingBottomLeft?.SelectedIndex ?? 0;
            snapshot.SelectedPingBottomRightTabIndex = TcPingBottomRight?.SelectedIndex ?? 0;

            AppStatePersistenceService.Save(MainViewModel.AppRootDirectory, snapshot);
        }
        catch
        {
            // Disk salt-okunursa sessizce geç
        }
    }

    private void BtnThemeLight_Click(object sender, RoutedEventArgs e) => ApplyTheme(isDark: false, saveToDisk: true);
    private void BtnThemeDark_Click(object sender, RoutedEventArgs e) => ApplyTheme(isDark: true, saveToDisk: true);

    private void ApplyTheme(bool isDark, bool saveToDisk)
    {
        _isDarkTheme = isDark;

        if (saveToDisk)
        {
            try
            {
                File.WriteAllText(Path.Combine(MainViewModel.AppRootDirectory, "selected_theme.txt"), isDark ? "dark" : "light", Encoding.UTF8);
            }
            catch { }
            SaveAppState();
        }

        if (isDark)
        {
            Resources["BgWindow"] = new SolidColorBrush(Color.FromRgb(0x0B, 0x0F, 0x19));
            Resources["BgCard"] = new SolidColorBrush(Color.FromRgb(0x13, 0x1B, 0x2E));
            Resources["BgSubCard"] = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A));
            Resources["BorderCard"] = new SolidColorBrush(Color.FromRgb(0x23, 0x30, 0x4E));
            Resources["BorderSub"] = new SolidColorBrush(Color.FromRgb(0x1E, 0x29, 0x3B));
            Resources["TextMain"] = new SolidColorBrush(Color.FromRgb(0xF1, 0xF5, 0xF9));
            Resources["TextMuted"] = new SolidColorBrush(Color.FromRgb(0x94, 0xA3, 0xB8));
            Resources["TextAccent"] = new SolidColorBrush(Color.FromRgb(0x38, 0xBD, 0xF8));

            Resources["DgBg"] = new SolidColorBrush(Color.FromRgb(0x0B, 0x0F, 0x19));
            Resources["DgRowBg"] = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A));
            Resources["DgAltRowBg"] = new SolidColorBrush(Color.FromRgb(0x13, 0x1C, 0x31));
            Resources["DgHeaderBg"] = new SolidColorBrush(Color.FromRgb(0x1E, 0x29, 0x3B));
            Resources["DgHeaderFg"] = new SolidColorBrush(Color.FromRgb(0x38, 0xBD, 0xF8));
            Resources["DgGridLines"] = new SolidColorBrush(Color.FromRgb(0x1E, 0x29, 0x3B));

            Resources["TabBg"] = new SolidColorBrush(Color.FromRgb(0x1E, 0x29, 0x3B));
            Resources["TabHoverBg"] = new SolidColorBrush(Color.FromRgb(0x33, 0x41, 0x55));
            Resources["TabActiveBg"] = new SolidColorBrush(Color.FromRgb(0x02, 0x84, 0xC7));
            Resources["TabActiveFg"] = Brushes.White;
            Resources["TabBorder"] = new SolidColorBrush(Color.FromRgb(0x33, 0x41, 0x55));
            Resources["TabActiveBorder"] = new SolidColorBrush(Color.FromRgb(0x38, 0xBD, 0xF8));

            Resources["BtnMiniBg"] = new SolidColorBrush(Color.FromRgb(0x1E, 0x29, 0x3B));
            Resources["BtnMiniFg"] = new SolidColorBrush(Color.FromRgb(0xF1, 0xF5, 0xF9));
            Resources["BtnMiniBorder"] = new SolidColorBrush(Color.FromRgb(0x33, 0x41, 0x55));
            Resources["BtnMiniHoverBg"] = new SolidColorBrush(Color.FromRgb(0x33, 0x41, 0x55));
        }
        else
        {
            Resources["BgWindow"] = new SolidColorBrush(Color.FromRgb(0xEA, 0xEE, 0xF4));
            Resources["BgCard"] = new SolidColorBrush(Color.FromRgb(0xFF, 0xFF, 0xFF));
            Resources["BgSubCard"] = new SolidColorBrush(Color.FromRgb(0xF8, 0xFA, 0xFC));
            Resources["BorderCard"] = new SolidColorBrush(Color.FromRgb(0xCB, 0xD5, 0xE1));
            Resources["BorderSub"] = new SolidColorBrush(Color.FromRgb(0xCB, 0xD5, 0xE1));
            Resources["TextMain"] = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A));
            Resources["TextMuted"] = new SolidColorBrush(Color.FromRgb(0x47, 0x55, 0x69));
            Resources["TextAccent"] = new SolidColorBrush(Color.FromRgb(0x02, 0x84, 0xC7));

            Resources["DgBg"] = new SolidColorBrush(Color.FromRgb(0xFF, 0xFF, 0xFF));
            Resources["DgRowBg"] = new SolidColorBrush(Color.FromRgb(0xFF, 0xFF, 0xFF));
            Resources["DgAltRowBg"] = new SolidColorBrush(Color.FromRgb(0xF8, 0xFA, 0xFC));
            Resources["DgHeaderBg"] = new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0));
            Resources["DgHeaderFg"] = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A));
            Resources["DgGridLines"] = new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0));

            Resources["TabBg"] = new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0));
            Resources["TabHoverBg"] = new SolidColorBrush(Color.FromRgb(0xCB, 0xD5, 0xE1));
            Resources["TabActiveBg"] = new SolidColorBrush(Color.FromRgb(0x02, 0x84, 0xC7));
            Resources["TabActiveFg"] = Brushes.White;
            Resources["TabBorder"] = new SolidColorBrush(Color.FromRgb(0x94, 0xA3, 0xB8));
            Resources["TabActiveBorder"] = new SolidColorBrush(Color.FromRgb(0x03, 0x69, 0xA1));

            Resources["BtnMiniBg"] = new SolidColorBrush(Color.FromRgb(0xFF, 0xFF, 0xFF));
            Resources["BtnMiniFg"] = new SolidColorBrush(Color.FromRgb(0x1E, 0x29, 0x3B));
            Resources["BtnMiniBorder"] = new SolidColorBrush(Color.FromRgb(0x94, 0xA3, 0xB8));
            Resources["BtnMiniHoverBg"] = new SolidColorBrush(Color.FromRgb(0xE0, 0xF2, 0xFE));
        }

        UpdateThemeButtonHighlights();
        RedrawPingChart();
        if (_helpWindow is { IsVisible: true })
            _helpWindow.ApplyTheme(isDark);
    }

    private void UpdateThemeButtonHighlights()
    {
        var activeBg = new SolidColorBrush(Color.FromRgb(0x02, 0x84, 0xC7));
        var activeFg = Brushes.White;

        if (_isDarkTheme)
        {
            BtnTopThemeDark.Background = activeBg;
            BtnTopThemeDark.Foreground = activeFg;
            BtnTopThemeLight.ClearValue(BackgroundProperty);
            BtnTopThemeLight.ClearValue(ForegroundProperty);
        }
        else
        {
            BtnTopThemeLight.Background = activeBg;
            BtnTopThemeLight.Foreground = activeFg;
            BtnTopThemeDark.ClearValue(BackgroundProperty);
            BtnTopThemeDark.ClearValue(ForegroundProperty);
        }
    }

    private void BtnToggleTopmost_Click(object sender, RoutedEventArgs e)
    {
        Topmost = !Topmost;
        UpdateTopmostButton();

        try
        {
            File.WriteAllText(Path.Combine(MainViewModel.AppRootDirectory, "selected_topmost.txt"), Topmost ? "true" : "false", Encoding.UTF8);
        }
        catch { }
        SaveAppState();
    }

    private void UpdateTopmostButton()
    {
        bool isEn = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase);
        if (Topmost)
        {
            BtnTopTopmost.Content = isEn ? "📌 Pinned" : "📌 Üstte: Açık";
            BtnTopTopmost.Background = new SolidColorBrush(Color.FromRgb(0x05, 0x96, 0x69));
            BtnTopTopmost.Foreground = Brushes.White;
        }
        else
        {
            BtnTopTopmost.Content = isEn ? "📌 Pin" : "📌 Üstte";
            BtnTopTopmost.ClearValue(BackgroundProperty);
            BtnTopTopmost.ClearValue(ForegroundProperty);
        }
    }

    private void BtnToggleLanguage_Click(object sender, RoutedEventArgs e)
    {
        string nextLang = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase) ? "tr" : "en";
        ApplyLanguage(nextLang, saveToDisk: true);
    }

    private void ApplyLanguage(string lang, bool saveToDisk)
    {
        _currentLanguage = string.Equals(lang, "en", StringComparison.OrdinalIgnoreCase) ? "en" : "tr";
        bool isEn = _currentLanguage == "en";

        if (saveToDisk)
        {
            try
            {
                File.WriteAllText(Path.Combine(MainViewModel.AppRootDirectory, "selected_language.txt"), _currentLanguage, Encoding.UTF8);
            }
            catch { }
            SaveAppState();
        }

        Title = isEn
            ? "ATSis Network Scanning System (100% Read-Only)"
            : "ATSis Ağ Tarama Sistemi (%100 Salt-Okunur)";

        BtnTopLang.Content = isEn ? "EN" : "TR";
        BtnTopHelp.Content = isEn ? "❓ Help" : "❓ Yardım";
        TxtAppBrandTitle.Text = isEn ? "ATSis Network Scanning System" : "ATSis Ağ Tarama Sistemi";
        TxtAppBrandSub.Text = isEn
            ? "100% Read-Only OT/IT Discovery • asriakdeniz@gmail.com - www.asriakdeniz.com"
            : "%100 Salt-Okunur (Read-Only) • asriakdeniz@gmail.com - www.asriakdeniz.com";

        BtnExportCsv.Content = isEn ? "📄 Export CSV" : "📄 CSV Dışa Aktar";
        BtnExportJson.Content = isEn ? "📦 Export JSON" : "📦 JSON Dışa Aktar";
        BtnExportPdf.Content = isEn ? "📑 Export PDF" : "📑 PDF Dışa Aktar";
        UpdateFixNpcapButtonLabel();

        TxtSidebarTitle.Text = isEn ? "Scan Settings" : "Tarama Ayarları";
        TabLeftNetwork.Header = isEn ? "Network" : "Ağ Ayarları";
        TabLeftDeviceCount.Header = isEn ? "Device Count" : "Cihaz Sayısı";
        TabLeftProtocols.Header = isEn ? "Protocols" : "Protokol Ayarları";
        LblLocalIpAssignHeader.Text = isEn ? "🌐 Local Ethernet IP Assignment" : "🌐 Yerel Ethernet IP Ataması";
        LblLocalIp.Text = isEn ? "IP Address" : "IP Adresi";
        LblLocalMask.Text = isEn ? "Subnet Mask" : "Alt Ağ Maskesi";
        LblLocalGw.Text = isEn ? "Gateway (Optional)" : "Ağ Geçidi (Opsiyonel)";
        BtnApplyStaticIp.Content = isEn ? "✔ Set IP" : "✔ IP Ata";
        BtnSetAdapterDhcp.Content = "🔄 DHCP";
        LblNic.Text = isEn ? "Network Adapter (NIC)" : "Ağ Adaptörü (NIC)";
        BtnRefreshNic.Content = isEn ? "↻ Refresh" : "↻ Yenile";
        LblCidr.Text = isEn ? "Target Subnet (CIDR / IP Range)" : "Alt Ağ (CIDR / IP Aralığı)";
        LblEstimatedDevices.Text = isEn ? "Estimated Device Count (1-4094)" : "Tahmini Cihaz Sayısı (1-4094)";
        LblSafetyProfile.Text = isEn ? "OT Line Safety Profile" : "OT Hat Güvenlik Profili";
        LblAutoTrafficHeader.Text = isEn ? "🔒 Auto OT Traffic Plan (Locked)" : "🔒 Otomatik OT Trafik Planı (Kilitli)";
        LblMaxConcurrency.Text = isEn ? "Concurrent Targets:" : "Eşzamanlı Hedef:";
        LblInterProbeDelay.Text = isEn ? "Inter-Probe Delay:" : "Sorgular Arası:";
        LblSocketTimeout.Text = isEn ? "Socket Timeout:" : "Soket Timeout:";
        LblArpRate.Text = isEn ? "ARP Rate Limit:" : "ARP Hız Sınırı:";
        LblTrafficLoad.Text = isEn ? "Est. Load:" : "Tahmini Yük:";
        LblSnmpCommunity.Text = isEn ? "SNMPv2c Community (Read-Only)" : "SNMPv2c Community (Salt-Okunur)";
        BtnStartScan.Content = isEn ? "▶ Start Scan" : "▶ Taramayı Başlat";
        BtnStopScan.Content = isEn ? "■ Stop" : "■ Durdur";
        LblProtocols.Text = isEn ? "Protocols (Read-Only)" : "Protokoller (Salt-Okunur)";
        BtnProtoAll.Content = isEn ? "All" : "Tümü";
        BtnProtoNone.Content = isEn ? "None" : "Hiçbiri";

        TxtDiscoveredHeader.Text = isEn ? "Discovered Devices" : "Bulunan Cihazlar Listesi";
        RunFoundLabel.Text = isEn ? "Discovered: " : "Bulunan: ";
        ColIp.Header = isEn ? "IP Address" : "IP Adresi";
        ColMac.Header = isEn ? "MAC Address" : "MAC Adresi";
        ColVendor.Header = isEn ? "Manufacturer" : "Üretici";
        ColCat.Header = isEn ? "Category" : "Cihaz Türü";
        ColConf.Header = isEn ? "Confidence" : "Güven";
        ColModel.Header = isEn ? "Model / Order Code" : "Model / Sipariş Kodu";
        ColHost.Header = "Hostname / NetBIOS";
        ColPnName.Header = isEn ? "PROFINET Name" : "PROFINET Adı";
        ColFw.Header = "Firmware";
        ColState.Header = isEn ? "State" : "Durum";
        ColProtos.Header = isEn ? "Active Protocols" : "Açık Protokoller";

        TxtDetailHeader.Text = isEn ? "Selected Device Details" : "Seçili Cihaz Detayları Listesi";
        ColDetailField.Header = isEn ? "Property" : "Özellik";
        ColDetailValue.Header = isEn ? "Value" : "Değer";

        TxtProtocolTabsHeader.Text = isEn ? "Protocol Inspector & Category Tree" : "Protokol İnceleyici & Kategori Ağacı";
        TabCategoryTree.Header = isEn ? "🌳 Category Tree" : "🌳 Kategori Ağacı";
        TabRawTable.Header = isEn ? "📋 Raw Data" : "📋 Ham Veri";
        ColRawProto.Header = isEn ? "Protocol" : "Protokol";
        ColRawKey.Header = isEn ? "Field" : "Alan";
        ColRawVal.Header = isEn ? "Value" : "Değer";
        TabProfibus.Header = isEn ? "🔌 PROFIBUS Bus" : "🔌 PROFIBUS Alt Ağı";
        ColPbMaster.Header = "DP#";
        ColPbAddr.Header = isEn ? "Addr" : "Adres";
        ColPbIdent.Header = "Ident_No";
        ColPbModel.Header = isEn ? "Model (GSD)" : "Model (GSD)";
        ColPbStatus.Header = isEn ? "Status" : "Durum";
        TxtProfibusHint.Text = isEn
            ? "Attached PROFIBUS DP stations & GSD Ident_Number matches read via Siemens S7 SZL (0x0094/0x0294/0x00B4):"
            : "Siemens S7 SZL (0x0094/0x0294/0x00B4) üzerinden okunan bağlı PROFIBUS DP istasyonları ve GSD eşleşmeleri:";

        TxtLogHeader.Text = isEn ? "Live Log" : "Canlı Log";
        BtnClearLogs.Content = isEn ? "Clear" : "Temizle";
        ColLogTime.Header = isEn ? "Time" : "Saat";
        ColLogSev.Header = isEn ? "Level" : "Seviye";
        ColLogMod.Header = isEn ? "Module" : "Modül";
        ColLogMsg.Header = isEn ? "Message" : "Açıklama";

        TabMainDiscovery.Header = isEn ? "🌐 Network Scan & Inventory" : "🌐 Ağ Tarama & Envanter";
        TabUnknownIpPassive.Header = isEn ? "🔌 Unknown IP / Passive & Cable Swap" : "🔌 Bilinmeyen IP / Pasif Dinleme & Sök-Tak";
        TxtPassiveHeader.Text = isEn
            ? "Unknown IP / Different Subnet Discovery — Passive Sniffing & Ethernet Cable Swap"
            : "Bilinmeyen IP / Farklı Alt Ağ Keşfi — Pasif Dinleme & Ethernet Sök-Tak";
        RunPassivePktLbl.Text = isEn ? "Packets: " : "Paket: ";
        RunPassiveDiffLbl.Text = isEn ? "Diff Subnet: " : "Farklı Alt Ağ: ";
        RunPassiveSwapLbl.Text = isEn ? "Cable Swap: " : "Sök-Tak: ";
        BtnPassiveStart.Content = isEn ? "👂 Start Passive Listen" : "👂 Pasif Dinlemeyi Başlat";
        BtnPassiveStop.Content = isEn ? "■ Stop" : "■ Durdur";
        BtnCableSwapArm.Content = isEn ? "🔌 Cable-Swap Mode (Baseline)" : "🔌 Sök-Tak Modu (Referans Al)";
        BtnSubnetProbe.Content = isEn ? "📡 Subnet-Independent Probe (L2/Broadcast)" : "📡 Alt Ağ Bağımsız Dürt (L2/Broadcast)";
        BtnPassiveImport.Content = isEn ? "➕ Import Selected" : "➕ Seçilenleri Envantere Aktar";
        BtnPassiveClear.Content = isEn ? "🧹 Clear" : "🧹 Temizle";
        TxtPassiveDevicesHeader.Text = isEn
            ? "Captured Devices (Different Subnet & Cable-Swap Matches Highlighted on Top)"
            : "Yakalanan Cihazlar (Farklı Alt Ağ & Sök-Tak Eşleşmeleri Üstte, İzlemesi Durdurulanlar Altta)";
        TxtColPasSelectImport.Text = isEn ? "Import" : "Aktar";
        ColPasStopMonitor.Header = isEn ? "Pause Watch" : "İzleme Durdur";
        ColPasStatus.Header = isEn ? "Status" : "Durum";
        ColPasIp.Header = isEn ? "Detected IP" : "Tespit Edilen IP";
        ColPasSubnet.Header = isEn ? "Subnet Status" : "Alt Ağ Durumu";
        ColPasMac.Header = isEn ? "MAC Address" : "MAC Adresi";
        ColPasVendor.Header = isEn ? "OUI Vendor" : "OUI Üretici";
        ColPasHost.Header = isEn ? "Station / Host" : "İstasyon / Host";
        ColPasProto.Header = isEn ? "Captured Protocols" : "Yakalanan Protokoller";
        ColPasVlan.Header = "VLAN";
        ColPasCount.Header = isEn ? "Pkts" : "Paket";
        ColPasTime.Header = isEn ? "Last Seen" : "Son Görülme";
        ColPasSummary.Header = isEn ? "Last Packet Summary" : "Son Paket Özeti";
        TxtPassiveEventsHeader.Text = isEn
            ? "Live Packet & Link UP/DOWN Event Stream (ARP Probe, Gratuitous ARP, DHCP, PROFINET DCP Hello, LLDP)"
            : "Canlı Paket & Link UP/DOWN Olay Akışı (ARP Probe, Gratuitous ARP, DHCP, PROFINET DCP Hello, LLDP)";
        ColEvtTime.Header = isEn ? "Time" : "Saat";
        ColEvtType.Header = isEn ? "Event / Protocol" : "Olay / Protokol";
        ColEvtMac.Header = isEn ? "Source MAC" : "Kaynak MAC";
        ColEvtIp.Header = isEn ? "Detected IP" : "Tespit Edilen IP";
        ColEvtDetail.Header = isEn ? "Packet / Event Details" : "Paket / Olay Detayı";

        TabAdvancedPing.Header = isEn ? "📶 Advanced Ping Test" : "📶 Gelişmiş Ping Testi";
        LblPingTarget.Text = isEn ? "IP / Host:" : "IP / Host:";
        LblPingMode.Text = isEn ? "Mode:" : "Mod:";
        LblPingPort.Text = "Port:";
        BtnPingAdd.Content = isEn ? "➕ Add" : "➕ Ekle";
        BtnPingImportInv.Content = isEn ? "📥 From Inventory" : "📥 Envanterden Aktar";
        BtnPingImportPas.Content = isEn ? "📥 From Passive" : "📥 Pasiften Aktar";
        BtnPingRemove.Content = isEn ? "🗑 Remove" : "🗑 Sil";
        BtnPingClear.Content = isEn ? "🧹 Clear" : "🧹 Temizle";
        BtnPingSelectAll.Content = isEn ? "☑ Select All" : "☑ Tümünü Seç";
        BtnPingDeselectAll.Content = isEn ? "☐ Deselect All" : "☐ Tümünü İptal Et";
        LblPingInterval.Text = isEn ? "Interval (ms):" : "Aralık (ms):";
        LblPingTimeout.Text = isEn ? "Timeout (ms):" : "Timeout (ms):";
        LblPingSize.Text = isEn ? "Size (B):" : "Boyut (B):";
        ChkPingDf.Content = isEn ? "DF (No Fragment)" : "DF (Parçalama Yok)";
        ChkPingContinuous.Content = isEn ? "Continuous" : "Sürekli";
        LblPingCount.Text = isEn ? "Count:" : "Adet:";
        LblPingAlarm.Text = isEn ? "Alert (ms):" : "Alarm Eşiği (ms):";
        ChkPingBeep.Content = isEn ? "🔔 Audio Alert" : "🔔 Sesli Uyarı";
        BtnPingStart.Content = isEn ? "▶ Start Ping" : "▶ Ping Başlat";
        BtnPingStop.Content = isEn ? "■ Stop" : "■ Durdur";
        BtnPingReset.Content = isEn ? "↻ Reset Stats" : "↻ İstatistik Sıfırla";
        BtnPingTraceroute.Content = "🧭 Traceroute";
        BtnPingExportCsv.Content = isEn ? "📄 Ping CSV" : "📄 Ping CSV";
        BtnPingExportPdf.Content = isEn ? "📑 Ping PDF" : "📑 Ping PDF";
        TxtPingTableHeader.Text = isEn
            ? "Multi-Target Ping Monitor & Jitter / Loss Statistics"
            : "Çoklu Hedef Ping İzleme & Jitter / Kayıp İstatistikleri";
        ColPingSelect.Header = "Ping";
        ColPingStatus.Header = isEn ? "Status" : "Durum";
        ColPingHost.Header = isEn ? "Target" : "Hedef";
        ColPingLabel.Header = isEn ? "Label" : "Etiket";
        ColPingMode.Header = isEn ? "Mode" : "Mod";
        ColPingLast.Header = isEn ? "Last RTT" : "Son RTT";
        ColPingMin.Header = "Min";
        ColPingAvg.Header = isEn ? "Avg" : "Ort";
        ColPingMed.Header = isEn ? "Median" : "Medyan";
        ColPingMax.Header = "Max";
        ColPingJitter.Header = "Jitter";
        ColPingSent.Header = isEn ? "Sent" : "Gönderilen";
        ColPingLost.Header = isEn ? "Lost" : "Kayıp";
        ColPingLossPct.Header = isEn ? "Loss %" : "Kayıp %";
        ColPingUptime.Header = "Uptime %";
        ColPingTtl.Header = "TTL";
        ColPingOutages.Header = isEn ? "Outages" : "Kesinti";
        ColPingLastOutage.Header = isEn ? "Last Outage" : "Son Kesinti";
        TabPingChart.Header = isEn ? "📈 Chart" : "📈 Grafik";
        TabPingRawData.Header = isEn ? "📋 Ping Data" : "📋 Ping Verisi";
        ColPingRawSeq.Header = "#";
        ColPingRawTime.Header = isEn ? "Time" : "Saat";
        ColPingRawTarget.Header = isEn ? "Target" : "Hedef";
        ColPingRawMode.Header = isEn ? "Mode" : "Mod";
        ColPingRawStatus.Header = isEn ? "Status" : "Durum";
        ColPingRawRtt.Header = "RTT";
        ColPingRawTtl.Header = "TTL";
        ColPingRawDetail.Header = isEn ? "Details" : "Detay";
        TabPingEvents.Header = isEn ? "🔔 Outage & Alert Log" : "🔔 Kesinti & Alarm Günlüğü";
        TabPingTraceroute.Header = isEn ? "🧭 Traceroute (Hop Path)" : "🧭 Traceroute (Atlama Yolu)";
        ColPingEvtTime.Header = isEn ? "Time" : "Saat";
        ColPingEvtTarget.Header = isEn ? "Target" : "Hedef";
        ColPingEvtType.Header = isEn ? "Event" : "Olay";
        ColPingEvtDetail.Header = isEn ? "Details" : "Detay";
        ColTrHop.Header = "Hop";
        ColTrIp.Header = isEn ? "IP Address" : "IP Adresi";
        ColTrHost.Header = "Hostname (PTR)";
        ColTrRtt.Header = "RTT";
        ColTrStatus.Header = isEn ? "Status" : "Durum";

        _viewModel.UpdateEnvironmentBadge(_currentLanguage);
        UpdateTopmostButton();

        if (_viewModel.Devices.Count > 0 && !_viewModel.IsScanning)
            AutoSizeDiscoveredDeviceColumns();

        if (_viewModel.PassiveDevices.Count > 0 && !_viewModel.IsPassiveListening)
            AutoSizePassiveDeviceColumns();

        if (_helpWindow is { IsVisible: true })
            _helpWindow.SetLanguage(_currentLanguage, notifyParent: false);
    }

    private void AutoSizeDiscoveredDeviceColumns()
    {
        AutoSizeDataGridColumns(DgDevices, skipTemplateColumns: false);
    }

    private void AutoSizePassiveDeviceColumns()
    {
        AutoSizeDataGridColumns(DgPassiveDevices, skipTemplateColumns: true);
        AutoSizeDataGridColumns(DgPassiveEvents, skipTemplateColumns: false);
    }

    private void AutoSizePingColumns()
    {
        AutoSizeDataGridColumns(DgPingTargets, skipTemplateColumns: true);
        AutoSizeDataGridColumns(DgPingRawSamples, skipTemplateColumns: false);
    }

    private void BtnPingImportInv_Click(object sender, RoutedEventArgs e)
    {
        bool isEn = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase);
        var candidates = _viewModel.GetInventoryPingCandidates();
        if (candidates.Count == 0)
        {
            MessageBox.Show(
                this,
                isEn
                    ? "There are no discovered IP devices in the main inventory yet. Run a network scan first."
                    : "Ana envanter tablosunda henüz IP'li cihaz yok. Önce bir ağ taraması yapın.",
                isEn ? "Import from Inventory" : "Envanterden Aktar",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        var dlg = new PingInventoryImportWindow(candidates, _currentLanguage, _isDarkTheme)
        {
            Owner = this
        };

        if (dlg.ShowDialog() == true && dlg.SelectedDevices.Count > 0)
        {
            _viewModel.ImportSelectedInventoryToPing(dlg.SelectedDevices);
        }
    }

    private void TxtPingTargetInput_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && _viewModel.AddPingTargetCommand.CanExecute(null))
        {
            _viewModel.AddPingTargetCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void PingChartCanvas_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        RedrawPingChart();
    }

    private void RedrawPingChart()
    {
        if (TabPingRawData is { IsSelected: true } && DgPingRawSamples is not null && DgPingRawSamples.Items.Count > 0)
        {
            DgPingRawSamples.ScrollIntoView(DgPingRawSamples.Items[^1]);
        }

        if (PingChartCanvas is null)
            return;

        PingChartCanvas.Children.Clear();

        double width = PingChartCanvas.ActualWidth;
        double height = PingChartCanvas.ActualHeight;
        if (width < 40 || height < 40)
            return;

        var gridBrush = _isDarkTheme
            ? new SolidColorBrush(Color.FromRgb(0x1E, 0x29, 0x3B))
            : new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0));
        var axisTextBrush = _isDarkTheme
            ? new SolidColorBrush(Color.FromRgb(0x94, 0xA3, 0xB8))
            : new SolidColorBrush(Color.FromRgb(0x47, 0x55, 0x69));
        var lineBrush = new SolidColorBrush(Color.FromRgb(0x0E, 0xA5, 0xE9));
        var thresholdBrush = new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B));
        var spikeBrush = new SolidColorBrush(Color.FromRgb(0xEA, 0x58, 0x0C));
        var lossBrush = new SolidColorBrush(Color.FromRgb(0xEF, 0x44, 0x44));

        var selected = _viewModel.SelectedPingTarget;
        var samples = selected?.Stats.SnapshotRecentSamples();

        if (selected is null || samples is null || samples.Count == 0)
        {
            var emptyText = new TextBlock
            {
                Text = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase)
                    ? "Start Ping and select a target row to view live RTT / Loss chart."
                    : "Canlı RTT / Paket Kaybı grafiği için hedef ekleyin, Ping Başlat'a basın ve bir satır seçin.",
                Foreground = axisTextBrush,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                MaxWidth = Math.Max(120, width - 24)
            };
            Canvas.SetLeft(emptyText, 12);
            Canvas.SetTop(emptyText, Math.Max(8, (height - 20) / 2.0));
            PingChartCanvas.Children.Add(emptyText);
            return;
        }

        const double padLeft = 44;
        const double padRight = 12;
        const double padTop = 12;
        const double padBottom = 18;
        double plotW = Math.Max(10, width - padLeft - padRight);
        double plotH = Math.Max(10, height - padTop - padBottom);

        double thresholdMs = Math.Max(1, _viewModel.PingHighLatencyThresholdMs);
        double maxRtt = samples.Where(s => s.Success && s.RttMs.HasValue).Select(s => (double)s.RttMs!.Value).DefaultIfEmpty(10).Max();
        double yMax = Math.Max(Math.Max(10, maxRtt * 1.18), thresholdMs * 1.15);

        // Yatay kılavuz çizgileri ve Y ekseni (ms) etiketleri
        int gridSteps = 4;
        for (int i = 0; i <= gridSteps; i++)
        {
            double frac = i / (double)gridSteps;
            double y = padTop + plotH * frac;
            double valMs = yMax * (1.0 - frac);

            PingChartCanvas.Children.Add(new Line
            {
                X1 = padLeft,
                X2 = padLeft + plotW,
                Y1 = y,
                Y2 = y,
                Stroke = gridBrush,
                StrokeThickness = 1
            });

            var lbl = new TextBlock
            {
                Text = $"{valMs:0} ms",
                Foreground = axisTextBrush,
                FontSize = 9.5
            };
            Canvas.SetLeft(lbl, 3);
            Canvas.SetTop(lbl, y - 7);
            PingChartCanvas.Children.Add(lbl);
        }

        // Yüksek gecikme alarm eşiği (kesikli turuncu yatay çizgi)
        double thY = padTop + plotH * (1.0 - Math.Clamp(thresholdMs / yMax, 0, 1));
        PingChartCanvas.Children.Add(new Line
        {
            X1 = padLeft,
            X2 = padLeft + plotW,
            Y1 = thY,
            Y2 = thY,
            Stroke = thresholdBrush,
            StrokeThickness = 1.2,
            StrokeDashArray = new DoubleCollection { 4, 3 }
        });

        int count = samples.Count;
        double stepX = count > 1 ? plotW / (count - 1) : 0;

        // Ardışık başarılı paketleri segmentler halinde çiz; paket kaybında çizgiyi böl ve kırmızı dikey çubuk çiz
        var currentPoints = new PointCollection();

        void FlushSegment()
        {
            if (currentPoints.Count >= 2)
            {
                PingChartCanvas.Children.Add(new Polyline
                {
                    Points = currentPoints.Clone(),
                    Stroke = lineBrush,
                    StrokeThickness = 1.8,
                    StrokeLineJoin = PenLineJoin.Round
                });
            }
            else if (currentPoints.Count == 1)
            {
                var dot = new Ellipse { Width = 5, Height = 5, Fill = lineBrush };
                Canvas.SetLeft(dot, currentPoints[0].X - 2.5);
                Canvas.SetTop(dot, currentPoints[0].Y - 2.5);
                PingChartCanvas.Children.Add(dot);
            }
            currentPoints.Clear();
        }

        for (int i = 0; i < count; i++)
        {
            var s = samples[i];
            double x = count == 1 ? padLeft + plotW * 0.5 : padLeft + i * stepX;

            if (s.Success && s.RttMs.HasValue)
            {
                double val = Math.Max(0, s.RttMs.Value);
                double y = padTop + plotH * (1.0 - Math.Clamp(val / yMax, 0, 1));
                currentPoints.Add(new Point(x, y));

                if (val > thresholdMs)
                {
                    var spikeDot = new Ellipse { Width = 6, Height = 6, Fill = spikeBrush };
                    Canvas.SetLeft(spikeDot, x - 3);
                    Canvas.SetTop(spikeDot, y - 3);
                    PingChartCanvas.Children.Add(spikeDot);
                }
            }
            else
            {
                FlushSegment();
                PingChartCanvas.Children.Add(new Line
                {
                    X1 = x,
                    X2 = x,
                    Y1 = padTop,
                    Y2 = padTop + plotH,
                    Stroke = lossBrush,
                    StrokeThickness = 1.6,
                    Opacity = 0.78
                });
            }
        }
        FlushSegment();

        // Alt zaman bilgisi
        var xInfo = new TextBlock
        {
            Text = $"{samples[0].TimestampLocal:HH:mm:ss}  →  {samples[^1].TimestampLocal:HH:mm:ss}  ({count} örnek)",
            Foreground = axisTextBrush,
            FontSize = 9.5
        };
        Canvas.SetLeft(xInfo, padLeft);
        Canvas.SetTop(xInfo, padTop + plotH + 2);
        PingChartCanvas.Children.Add(xInfo);
    }

    private async void BtnPingExportCsv_Click(object sender, RoutedEventArgs e)
    {
        bool isEn = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase);
        var dlg = new SaveFileDialog
        {
            Title = isEn ? "Export Ping Report as CSV" : "Gelişmiş Ping Raporunu CSV Olarak Dışa Aktar",
            Filter = "CSV (*.csv)|*.csv",
            FileName = $"ATSis_Ping_Raporu_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };

        if (dlg.ShowDialog(this) == true)
            await _viewModel.ExportPingCsvAsync(dlg.FileName);
    }

    private async void BtnPingExportPdf_Click(object sender, RoutedEventArgs e)
    {
        bool isEn = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase);
        var dlg = new SaveFileDialog
        {
            Title = isEn ? "Export Ping Report as Landscape PDF" : "Gelişmiş Ping Raporunu Yatay PDF Olarak Dışa Aktar",
            Filter = "PDF (*.pdf)|*.pdf",
            FileName = $"ATSis_Ping_Raporu_{DateTime.Now:yyyyMMdd_HHmmss}.pdf"
        };

        if (dlg.ShowDialog(this) == true)
            await _viewModel.ExportPingPdfAsync(dlg.FileName, isEn);
    }

    private void AutoSizeDataGridColumns(DataGrid grid, bool skipTemplateColumns)
    {
        Dispatcher.BeginInvoke(DispatcherPriority.ContextIdle, () =>
        {
            if (grid is null || grid.Columns.Count == 0)
                return;

            grid.UpdateLayout();

            foreach (var column in grid.Columns)
            {
                if (skipTemplateColumns && column is DataGridTemplateColumn)
                    continue;

                column.Width = new DataGridLength(1.0, DataGridLengthUnitType.Pixel);
                column.Width = DataGridLength.Auto;
            }

            grid.UpdateLayout();

            foreach (var column in grid.Columns)
            {
                if (skipTemplateColumns && column is DataGridTemplateColumn)
                    continue;

                if (column.ActualWidth > 0)
                    column.Width = new DataGridLength(Math.Ceiling(column.ActualWidth + 12), DataGridLengthUnitType.Pixel);
            }

            grid.UpdateLayout();

            double totalWidth = grid.Columns.Sum(c => c.ActualWidth);
            double availableWidth = grid.ActualWidth - 20;
            if (availableWidth > totalWidth)
            {
                var lastCol = grid.Columns[^1];
                lastCol.Width = new DataGridLength(Math.Ceiling(lastCol.ActualWidth + (availableWidth - totalWidth)), DataGridLengthUnitType.Pixel);
            }
        });
    }

    private void BtnHeaderHelp_Click(object sender, RoutedEventArgs e)
    {
        if (_helpWindow is { IsVisible: true })
        {
            _helpWindow.ApplyTheme(_isDarkTheme);
            _helpWindow.SetLanguage(_currentLanguage, notifyParent: false);
            _helpWindow.Activate();
            return;
        }

        _helpWindow = new HelpWindow(_currentLanguage, _isDarkTheme)
        {
            Owner = this
        };
        _helpWindow.LanguageChanged += lang => ApplyLanguage(lang, saveToDisk: true);
        _helpWindow.Closed += (_, _) => _helpWindow = null;
        _helpWindow.Show();
    }

    // ==================== CSV VE JSON DIŞA AKTARMA ====================

    private async void BtnExportCsv_Click(object sender, RoutedEventArgs e)
    {
        bool isEn = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase);
        var dlg = new SaveFileDialog
        {
            Title = isEn ? "Export Inventory as CSV" : "Cihaz Envanterini CSV Olarak Dışa Aktar",
            Filter = "CSV (*.csv)|*.csv",
            FileName = $"OT_Cihaz_Envanteri_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };

        if (dlg.ShowDialog(this) == true)
        {
            await _viewModel.ExportCsvAsync(dlg.FileName);
        }
    }

    private async void BtnExportJson_Click(object sender, RoutedEventArgs e)
    {
        bool isEn = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase);
        var dlg = new SaveFileDialog
        {
            Title = isEn ? "Export Inventory as JSON" : "Cihaz Envanterini JSON Olarak Dışa Aktar",
            Filter = "JSON (*.json)|*.json",
            FileName = $"OT_Cihaz_Envanteri_{DateTime.Now:yyyyMMdd_HHmmss}.json"
        };

        if (dlg.ShowDialog(this) == true)
        {
            await _viewModel.ExportJsonAsync(dlg.FileName);
        }
    }

    private async void BtnExportPdf_Click(object sender, RoutedEventArgs e)
    {
        bool isEn = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase);
        var dlg = new SaveFileDialog
        {
            Title = isEn ? "Export Inventory as Landscape PDF" : "Cihaz Envanterini Yatay PDF Olarak Dışa Aktar",
            Filter = "PDF (*.pdf)|*.pdf",
            FileName = $"OT_Cihaz_Envanteri_{DateTime.Now:yyyyMMdd_HHmmss}.pdf"
        };

        if (dlg.ShowDialog(this) == true)
        {
            await _viewModel.ExportPdfAsync(dlg.FileName, isEn);
        }
    }

    // ==================== PORTABLE NPCAP KURULUM & YÖNETİCİ YÜKSELTME ASİSTANI ====================

    private void UpdateFixNpcapButtonLabel()
    {
        if (BtnFixNpcapOrAdmin is null)
            return;

        bool isEn = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase);
        var env = _viewModel.CurrentEnvironment;

        if (!env.IsNpcapAvailable && !env.IsNpcapDriverFilesPresent)
            BtnFixNpcapOrAdmin.Content = isEn ? "🔧 Install Npcap" : "🔧 Npcap Kur";
        else if (!env.IsAdministrator)
            BtnFixNpcapOrAdmin.Content = isEn ? "🛡 Restart as Admin" : "🛡 Yönetici Olarak Başlat";
        else
            BtnFixNpcapOrAdmin.Content = isEn ? "🔧 Repair Npcap / Refresh" : "🔧 Npcap Onar / Yenile";
    }

    private async void BtnFixNpcapOrAdmin_Click(object sender, RoutedEventArgs e)
    {
        await PromptAndSetupLayer2Async(fromStartup: false, autoStartPassive: false, autoArmCableSwap: false);
    }

    private async Task PromptAndSetupLayer2Async(bool fromStartup, bool autoStartPassive, bool autoArmCableSwap)
    {
        if (_isNpcapSetupInProgress)
            return;

        _isNpcapSetupInProgress = true;
        try
        {
            bool isEn = string.Equals(_currentLanguage, "en", StringComparison.OrdinalIgnoreCase);
            var env = _viewModel.ReinitializeEnvironment();
            UpdateFixNpcapButtonLabel();

            if (env.CanUseRawLayer2)
            {
                if (autoArmCableSwap) _viewModel.ArmCableSwapMode();
                else if (autoStartPassive) _viewModel.StartPassiveListen();
                return;
            }

            // Senaryo 1: Npcap sürücüsü zaten kurulu, yalnızca Yönetici (Administrator) yetkisi eksik
            if ((env.IsNpcapAvailable || env.IsNpcapDriverFilesPresent) && !env.IsAdministrator)
            {
                string title = isEn ? "Administrator Privileges Required" : "Yönetici Yetkisi Gerekli";
                string msg = isEn
                    ? "Npcap driver is installed, but Administrator privileges are required for Passive Listening, Ethernet Cable-Swap, PROFINET DCP, and LLDP.\n\n" +
                      "Would you like to restart ATSis Network Scanning System as Administrator now?"
                    : "Npcap sürücüsü bu bilgisayarda yüklü, ancak Pasif Dinleme, Ethernet Sök-Tak, PROFINET DCP ve LLDP özellikleri için Yönetici (Administrator) yetkisi gereklidir.\n\n" +
                      "Uygulamayı şimdi Yönetici yetkisiyle yeniden başlatmam için onay veriyor musunuz?";

                var ans = MessageBox.Show(this, msg, title, MessageBoxButton.YesNo, MessageBoxImage.Question);
                if (ans == MessageBoxResult.Yes)
                {
                    if (NpcapSetupService.TryRestartCurrentAppAsAdmin(out var err))
                    {
                        Application.Current.Shutdown();
                    }
                    else
                    {
                        MessageBox.Show(this, err, title, MessageBoxButton.OK, MessageBoxImage.Warning);
                    }
                }
                return;
            }

            // Senaryo 2: Npcap sürücüsü yüklü değil — %100 çevrimdışı (sıfır internet erişimi) onay ve yerel kurulum
            string? localInstaller = NpcapSetupService.FindLocalBundledInstaller(MainViewModel.AppRootDirectory);

            string promptTitle = isEn
                ? "Npcap Driver Not Installed (Offline Setup)"
                : "Npcap Sürücüsü Yüklü Değil (Çevrimdışı Kurulum)";

            string promptBody;
            if (localInstaller is not null)
            {
                string fileName = Path.GetFileName(localInstaller);
                promptBody = isEn
                    ? $"Npcap packet capture driver is not installed on this computer.\n\n" +
                      $"• Required for: Unknown IP / Passive Listening, Ethernet Cable-Swap, PROFINET DCP, and Passive LLDP.\n" +
                      $"• Without Npcap: Standard Layer 3 (IP/TCP/UDP) scanning still works safely.\n\n" +
                      $"Local offline installer found: {fileName}\n\n" +
                      (fromStartup
                          ? "Do you approve running this local Npcap installer now?\n\nYes = Install Npcap now (offline)\nNo = Continue in Layer 3 mode for now\nCancel = Don't ask again at startup"
                          : "Do you approve running this local Npcap installer now?")
                    : $"Bu bilgisayarda Npcap ağ yakalama sürücüsü yüklü değil.\n\n" +
                      $"• Npcap gerektiren özellikler: Bilinmeyen IP / Pasif Dinleme, Ethernet Sök-Tak, PROFINET DCP ve Pasif LLDP.\n" +
                      $"• Npcap olmadan: Standart Layer 3 (IP/TCP/UDP) taraması kurulumsuz çalışmaya devam eder.\n\n" +
                      $"Yerel çevrimdışı kurulum dosyası bulundu: {fileName}\n\n" +
                      (fromStartup
                          ? "Bu yerel Npcap kurulumunu şimdi başlatmam için onay veriyor musunuz?\n\nEvet = Npcap'ı şimdi çevrimdışı kur\nHayır = Şimdilik Layer 3 modunda devam et\nİptal = Açılışta bir daha sorma"
                          : "Bu yerel Npcap kurulumunu şimdi başlatmam için onay veriyor musunuz?");
            }
            else
            {
                promptBody = isEn
                    ? "Npcap packet capture driver is not installed on this computer.\n" +
                      "(This application is strictly offline and never connects to the internet.)\n\n" +
                      "• Required for: Unknown IP / Passive Listening, Ethernet Cable-Swap, PROFINET DCP, and Passive LLDP.\n" +
                      "• Without Npcap: Standard Layer 3 (IP/TCP/UDP) scanning still works safely.\n\n" +
                      "If you already have an offline Npcap installer (npcap-*.exe) on this PC or USB drive, click Yes to select and install it now.\n" +
                      "(Tip: Placing npcap-*.exe in the Drivers\\ folder next to this app enables automatic offline detection.)\n\n" +
                      (fromStartup
                          ? "Yes = Select local npcap-*.exe and install\nNo = Continue in Layer 3 mode for now\nCancel = Don't ask again at startup"
                          : "Yes = Select local npcap-*.exe and install\nNo = Cancel")
                    : "Bu bilgisayarda Npcap ağ yakalama sürücüsü yüklü değil.\n" +
                      "(Uygulama OT güvenliği gereği tamamen çevrimdışı çalışır ve internete kesinlikle bağlanmaz.)\n\n" +
                      "• Npcap gerektiren özellikler: Bilinmeyen IP / Pasif Dinleme, Ethernet Sök-Tak, PROFINET DCP ve Pasif LLDP.\n" +
                      "• Npcap olmadan: Standart Layer 3 (IP/TCP/UDP) taraması kurulumsuz çalışmaya devam eder.\n\n" +
                      "Bilgisayarınızda veya USB belleğinizde yerel Npcap kurulum dosyası (npcap-*.exe) varsa Evet'e basıp seçerek hemen kurabilirsiniz.\n" +
                      "(İpucu: npcap-*.exe dosyasını uygulamanın yanındaki Drivers\\ klasörüne koyarsanız açılışta otomatik algılanır.)\n\n" +
                      (fromStartup
                          ? "Evet = Yerel npcap-*.exe dosyasını seç ve kur\nHayır = Şimdilik Layer 3 modunda devam et\nİptal = Açılışta bir daha sorma"
                          : "Evet = Yerel npcap-*.exe dosyasını seç ve kur\nHayır = Vazgeç");
            }

            var buttons = fromStartup ? MessageBoxButton.YesNoCancel : MessageBoxButton.YesNo;
            var decision = MessageBox.Show(this, promptBody, promptTitle, buttons, MessageBoxImage.Question);

            if (decision == MessageBoxResult.Cancel && fromStartup)
            {
                try { File.WriteAllText(Path.Combine(MainViewModel.AppRootDirectory, "skip_npcap_prompt.txt"), "true", Encoding.UTF8); } catch { }
                return;
            }

            if (decision != MessageBoxResult.Yes)
                return;

            string? installerPath = localInstaller;
            if (string.IsNullOrWhiteSpace(installerPath))
            {
                var openDlg = new OpenFileDialog
                {
                    Title = isEn ? "Select Local Offline Npcap Installer (npcap-*.exe)" : "Yerel Çevrimdışı Npcap Kurulum Dosyasını Seç (npcap-*.exe)",
                    Filter = "Npcap Installer (npcap*.exe)|npcap*.exe|Executable (*.exe)|*.exe",
                    InitialDirectory = Directory.Exists(Path.Combine(MainViewModel.AppRootDirectory, "Drivers"))
                        ? Path.Combine(MainViewModel.AppRootDirectory, "Drivers")
                        : MainViewModel.AppRootDirectory
                };

                if (openDlg.ShowDialog(this) != true)
                    return;

                installerPath = openDlg.FileName;
            }

            _viewModel.SetPassiveGuideMessage(isEn
                ? "⏳ Local Npcap setup wizard is running... Please complete the installer."
                : "⏳ Yerel Npcap kurulum sihirbazı açık... Kurulumu tamamladığınızda uygulama otomatik algılayacaktır.");
            _viewModel.AppendExternalLog(LogSeverity.Info, "NpcapSetup", $"Yerel Npcap kurulum sihirbazı başlatılıyor: {installerPath}");

            var runResult = await NpcapSetupService.RunInstallerElevatedAsync(installerPath);
            _viewModel.AppendExternalLog(runResult.Launched ? LogSeverity.Info : LogSeverity.Warning, "NpcapSetup", runResult.Message);

            if (!runResult.Launched)
            {
                MessageBox.Show(this, runResult.Message, promptTitle, MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            // Kurulum sonrası ortamı ve ağ adaptörlerini otomatik yeniden kontrol et
            var refreshed = _viewModel.ReinitializeEnvironment();
            UpdateFixNpcapButtonLabel();

            if (refreshed.CanUseRawLayer2)
            {
                try { File.Delete(Path.Combine(MainViewModel.AppRootDirectory, "skip_npcap_prompt.txt")); } catch { }
                MessageBox.Show(
                    this,
                    isEn
                        ? "Npcap driver is installed and active! Passive Listening, Ethernet Cable-Swap, PROFINET DCP, and LLDP are now ready."
                        : "Npcap sürücüsü başarıyla kuruldu ve aktif edildi! Bilinmeyen IP / Pasif Dinleme, Ethernet Sök-Tak, PROFINET DCP ve LLDP artık hemen kullanılabilir.",
                    isEn ? "Npcap Ready" : "Npcap Hazır",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);

                if (autoArmCableSwap) _viewModel.ArmCableSwapMode();
                else if (autoStartPassive) _viewModel.StartPassiveListen();
            }
            else if ((refreshed.IsNpcapAvailable || refreshed.IsNpcapDriverFilesPresent) && !refreshed.IsAdministrator)
            {
                string restartMsg = isEn
                    ? "Npcap was installed! Restart ATSis Network Scanning System as Administrator now to activate Layer 2 & Cable-Swap mode?"
                    : "Npcap kurulumu tamamlandı! Layer 2 ve Ethernet Sök-Tak modunu etkinleştirmek için uygulamayı şimdi Yönetici olarak yeniden başlatmak ister misiniz?";
                if (MessageBox.Show(this, restartMsg, isEn ? "Restart as Administrator" : "Yönetici Olarak Yeniden Başlat", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
                {
                    if (NpcapSetupService.TryRestartCurrentAppAsAdmin(out var err))
                        Application.Current.Shutdown();
                    else
                        MessageBox.Show(this, err, promptTitle, MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }
            else
            {
                MessageBox.Show(
                    this,
                    isEn
                        ? "Npcap setup finished, but no capture interfaces are visible yet. Try restarting the application as Administrator."
                        : "Npcap kurulum penceresi kapandı ancak yakalama arayüzü henüz aktif görünmüyor. Uygulamayı Yönetici olarak yeniden başlatmayı deneyebilirsiniz.",
                    promptTitle,
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
        }
        finally
        {
            _isNpcapSetupInProgress = false;
        }
    }
}
