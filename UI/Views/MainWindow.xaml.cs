using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using ATSisNetworkScanningSystem.UI.ViewModels;

namespace ATSisNetworkScanningSystem.UI.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private bool _isDarkTheme = true;
    private string _currentLanguage = "tr";
    private HelpWindow? _helpWindow;
    private bool _isNpcapSetupInProgress;

    public MainWindow()
    {
        _viewModel = new MainViewModel();
        InitializeComponent();
        DataContext = _viewModel;
        _viewModel.ScanCompleted += AutoSizeDiscoveredDeviceColumns;
        _viewModel.PassiveListenStopped += AutoSizePassiveDeviceColumns;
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
        LoadSavedPreferences();

        bool isSelfTest = Environment.GetCommandLineArgs()
            .Any(a => string.Equals(a, "--self-test", StringComparison.OrdinalIgnoreCase));

        if (!isSelfTest && !_viewModel.CurrentEnvironment.IsNpcapAvailable)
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
        bool isDark = true;
        string lang = "tr";
        bool topmost = false;

        try
        {
            string tf = Path.Combine(baseDir, "selected_theme.txt");
            if (File.Exists(tf))
                isDark = !string.Equals(File.ReadAllText(tf).Trim(), "light", StringComparison.OrdinalIgnoreCase);

            string lf = Path.Combine(baseDir, "selected_language.txt");
            if (File.Exists(lf))
                lang = File.ReadAllText(lf).Trim();

            string topf = Path.Combine(baseDir, "selected_topmost.txt");
            if (File.Exists(topf))
                topmost = string.Equals(File.ReadAllText(topf).Trim(), "true", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            // Varsayılan ayarlarla devam et
        }

        Topmost = topmost;
        ApplyTheme(isDark, saveToDisk: false);
        ApplyLanguage(lang, saveToDisk: false);
        UpdateTopmostButton();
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
