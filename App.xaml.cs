using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.UI.ViewModels;
using ATSisNetworkScanningSystem.UI.Views;

namespace ATSisNetworkScanningSystem;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        bool isSelfTest = e.Args.Any(a => string.Equals(a, "--self-test", StringComparison.OrdinalIgnoreCase));

        DispatcherUnhandledException += (_, args) =>
        {
            LogCrash(args.Exception);
            if (isSelfTest)
            {
                File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "selftest.txt"), $"SELF_TEST_FAIL|{args.Exception}");
                args.Handled = true;
                Shutdown(2);
                return;
            }

            MessageBox.Show(
                $"Beklenmeyen arayüz hatası:\n\n{args.Exception.Message}",
                "ATSis Ağ Tarama Sistemi",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            args.Handled = true;
        };

        base.OnStartup(e);

        try
        {
            var window = new MainWindow();
            MainWindow = window;

            if (isSelfTest)
            {
                window.WindowState = WindowState.Minimized;
                window.Loaded += (_, _) =>
                {
                    Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, () =>
                    {
                        var help = new HelpWindow("en", isDarkTheme: false);
                        help.SetLanguage("tr");
                        help.ApplyTheme(true);
                        help.Close();

                        var vm = window.DataContext as MainViewModel;

                        // Yeni teşhis ve sınıflandırma motorunu gerçek saha senaryolarıyla doğrula
                        var lookup = new Core.Services.OfflineLookupService();
                        lookup.LoadAll();
                        var laaCheck = lookup.AnalyzeMac("7A:8C:B5:12:34:56");
                        var classifier = new Core.Fingerprinting.DeviceClassifier(lookup);

                        // Senaryo 1: 192.168.1.91 (Port 102 + IIS/10.0 + WinCC Unified + UA Local Discovery Server -> PC olmalı!)
                        var engPc = new Core.Models.DiscoveredDevice { IpAddress = "192.168.1.91", MacAddress = "00:1B:21:AA:BB:CC" };
                        engPc.AddOpenPort(102);
                        engPc.AddOpenPort(443);
                        engPc.AddOpenPort(4840);
                        engPc.SetFinding("HTTP / TLS", "HTTPS (443) Server Başlığı", "Microsoft-IIS/10.0");
                        engPc.SetFinding("HTTP / TLS", "HTTPS (443) HTML <title>", "WinCC Unified");
                        engPc.SetFinding("HTTP / TLS", "TLS Sertifika CN", "UZMANLAPTOP1_WINCC_250AY");
                        engPc.SetFinding("OPC UA", "ApplicationName", "UA Local Discovery Server");
                        classifier.Classify(engPc);

                        // Senaryo 2: 192.168.1.1 (TLS CN=ZyXELcert + HTML Title=Opening... + UPnP InternetGatewayDevice -> Gateway, temiz Hostname!)
                        var router = new Core.Models.DiscoveredDevice { IpAddress = "192.168.1.1" };
                        router.SetFinding("HTTP / TLS", "HTTP (80) HTML <title>", "Opening...");
                        router.SetFinding("HTTP / TLS", "TLS Sertifika CN", "ZyXELcert");
                        router.SetFinding("mDNS / SSDP", "UPnP Üretici", "Zyxel Communications Corp.");
                        router.SetFinding("mDNS / SSDP", "UPnP Model Adı", "VMG3625-T50B");
                        router.SetFinding("mDNS / SSDP", "UPnP Cihaz Tipi", "urn:schemas-upnp-org:device:InternetGatewayDevice:1");
                        classifier.Classify(router);

                        string report =
                            $"SELF_TEST_OK|OuiCount={lookup.LoadedOuiCount}|Laa7A={laaCheck.IsRandomizedLaa}|" +
                            $"EngPcCat={engPc.Category.ToStandardLabel()}|EngPcModel='{engPc.ModelOrOrderCode}'|EngPcRole='{engPc.RolesText}'|EngPcS7='{engPc.S7SecurityMode}'|" +
                            $"RouterCat={router.Category.ToStandardLabel()}|RouterModel='{router.ModelOrOrderCode}'|RouterHost='{router.Hostname}'|" +
                            $"Adapters={vm?.Adapters.Count ?? -1}";

                        File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "selftest.txt"), report);
                        Shutdown(0);
                    });
                };
            }

            window.Show();
        }
        catch (Exception ex)
        {
            LogCrash(ex);
            if (isSelfTest)
            {
                File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "selftest.txt"), $"SELF_TEST_FAIL|{ex}");
                Shutdown(3);
                return;
            }
            MessageBox.Show($"Başlangıç hatası:\n\n{ex.Message}", "Hata", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    private static void LogCrash(Exception ex)
    {
        try
        {
            string logPath = Path.Combine(AppContext.BaseDirectory, "crash.log");
            File.AppendAllText(logPath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {ex}\r\n\r\n");
        }
        catch
        {
            Debug.WriteLine(ex);
        }
    }
}
