using System.Collections.ObjectModel;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using ATSisNetworkScanningSystem.UI.ViewModels;
using PdfSharp.Pdf.IO;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

public sealed class AdvancedPingTests
{
    [Fact]
    public void PingTargetStatistics_ComputesRttJitterLossAndOutageRecoveryCorrectly()
    {
        var stats = new PingTargetStatistics();
        var t0 = new DateTime(2026, 12, 11, 14, 0, 0);

        // Başarılı örnekler: 10, 20, 14 ms -> Min=10, Max=20, Ort=14.666..., Medyan=14
        // Jitter farkları: |20-10|=10, |14-20|=6 -> Ort Jitter = 8.0 ms
        var r1 = stats.RecordSample(new PingSampleResult(t0, true, 10, 64, "OK"));
        var r2 = stats.RecordSample(new PingSampleResult(t0.AddSeconds(1), true, 20, 64, "OK"));
        var r3 = stats.RecordSample(new PingSampleResult(t0.AddSeconds(2), true, 14, 64, "OK"));

        Assert.False(r1.TransitionedToDown);
        Assert.False(r2.TransitionedToDown);
        Assert.False(r3.TransitionedToDown);
        Assert.Equal(3, stats.SentCount);
        Assert.Equal(3, stats.SuccessCount);
        Assert.Equal(0, stats.LostCount);
        Assert.Equal(10, stats.MinRttMs);
        Assert.Equal(20, stats.MaxRttMs);
        Assert.Equal(14.0, stats.MedianRttMs!.Value, precision: 2);
        Assert.Equal(8.0, stats.JitterMs!.Value, precision: 2);
        Assert.Equal(64, stats.LastTtl);

        // Ardışık 2 paket kaybı -> KOPTU (TransitionedToDown = true)
        var loss1 = stats.RecordSample(new PingSampleResult(t0.AddSeconds(3), false, null, null, "Timeout"), outageThresholdConsecutiveLosses: 2);
        Assert.False(loss1.TransitionedToDown);
        Assert.False(stats.IsCurrentlyDown);

        var loss2 = stats.RecordSample(new PingSampleResult(t0.AddSeconds(4), false, null, null, "Timeout"), outageThresholdConsecutiveLosses: 2);
        Assert.True(loss2.TransitionedToDown);
        Assert.True(stats.IsCurrentlyDown);
        Assert.Equal(1, stats.TotalOutages);

        // 5 saniye sonra geri geldi
        var rec = stats.RecordSample(new PingSampleResult(t0.AddSeconds(9), true, 12, 64, "OK"), outageThresholdConsecutiveLosses: 2);
        Assert.True(rec.RecoveredFromDown);
        Assert.False(stats.IsCurrentlyDown);
        Assert.NotNull(rec.OutageDuration);
        Assert.Equal(5.0, rec.OutageDuration!.Value.TotalSeconds, precision: 1);

        Assert.Equal(6, stats.SentCount);
        Assert.Equal(4, stats.SuccessCount);
        Assert.Equal(2, stats.LostCount);
        Assert.Equal(200.0 / 6.0, stats.LossPercent, precision: 2);
        Assert.Equal(400.0 / 6.0, stats.UptimePercent, precision: 2);
        Assert.Equal(6, stats.SnapshotRecentSamples().Count);

        stats.Reset();
        Assert.Equal(0, stats.SentCount);
        Assert.Null(stats.MinRttMs);
        Assert.Empty(stats.SnapshotRecentSamples());
    }

    [Fact]
    public async Task SendIcmpPingAsync_Loopback_ReturnsSuccessAndValidRtt()
    {
        var result = await AdvancedPingService.SendIcmpPingAsync(
            "127.0.0.1",
            timeoutMs: 1000,
            payloadBytes: 32,
            dontFragment: false,
            CancellationToken.None);

        Assert.True(result.Success, $"Loopback ICMP failed: {result.StatusText}");
        Assert.NotNull(result.RttMs);
        Assert.InRange(result.RttMs!.Value, 0, 1000);
    }

    [Fact]
    public async Task SendTcpPingAsync_LocalListener_ReturnsSuccessAndValidRtt()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var acceptTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
        });

        var result = await AdvancedPingService.SendTcpPingAsync("127.0.0.1", port, timeoutMs: 1000, CancellationToken.None);
        await acceptTask;

        Assert.True(result.Success, $"Loopback TCP ping failed: {result.StatusText}");
        Assert.NotNull(result.RttMs);
        Assert.Contains($"TCP:{port}", result.StatusText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ExportPingReportCsvAndPdf_ProducesValidUtf8CsvAndA4LandscapePdf()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"ATSis_PingTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var targets = new[]
            {
                new PingExportTargetRow(
                    "192.168.1.10", "PLC · Siemens", "ICMP", "🟢 Çevrimiçi",
                    "3 ms", "2 ms", "3.1 ms", "3.0 ms", "6 ms", "0.8 ms",
                    50, 50, 0, "0.0%", "100.0%", "64", 0, "—"),
                new PingExportTargetRow(
                    "192.168.1.20", "HMI · Panel", "TCP:102", "🟡 Yüksek Gecikme",
                    "34 ms", "4 ms", "12.5 ms", "11.0 ms", "34 ms", "4.2 ms",
                    50, 48, 2, "4.0%", "96.0%", "—", 1, "14:15:02 (5 sn)")
            };

            var events = new[]
            {
                new PingExportEventRow("14:15:02", "192.168.1.20", "🔴 KOPTU", "TCP:102 ardışık 2 paket kayıp"),
                new PingExportEventRow("14:15:07", "192.168.1.20", "🟢 GERİ GELDİ", "TCP:102 yanıt döndü (34 ms) — Kesinti süresi: ~5 sn")
            };

            string csvPath = Path.Combine(tempDir, "ping_report.csv");
            string pdfPath = Path.Combine(tempDir, "ping_report.pdf");

            await AdvancedPingService.ExportPingReportCsvAsync(csvPath, targets, events);
            await AdvancedPingService.ExportPingReportPdfAsync(pdfPath, targets, events, isEnglish: false);

            Assert.True(File.Exists(csvPath));
            byte[] csvBytes = await File.ReadAllBytesAsync(csvPath);
            Assert.True(csvBytes.Length >= 3 && csvBytes[0] == 0xEF && csvBytes[1] == 0xBB && csvBytes[2] == 0xBF, "CSV UTF-8 BOM eksik");

            string csvText = Encoding.UTF8.GetString(csvBytes, 3, csvBytes.Length - 3);
            Assert.Contains("Hedef;Etiket;Mod;Durum", csvText);
            Assert.Contains("192.168.1.10", csvText);
            Assert.Contains("192.168.1.20", csvText);
            Assert.Contains("KOPTU", csvText);

            Assert.True(File.Exists(pdfPath));
            using var pdfDoc = PdfReader.Open(pdfPath, PdfDocumentOpenMode.Import);
            Assert.True(pdfDoc.PageCount >= 1);
            var page = pdfDoc.Pages[0];
            Assert.True(page.Width.Point > page.Height.Point, "Ping PDF A4 Yatay (Landscape) olmalıdır");
            Assert.InRange(page.Width.Point, 835, 850);
            Assert.InRange(page.Height.Point, 590, 605);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void PingSelectionAndInventoryCandidates_SupportSelectAllAndDeselectAll()
    {
        var t1 = new PingTargetViewModel { TargetHost = "192.168.1.1", Mode = PingProbeMode.Icmp };
        var t2 = new PingTargetViewModel { TargetHost = "192.168.1.2", Mode = PingProbeMode.TcpPort, TcpPort = 102 };
        Assert.True(t1.IsSelectedForPing);
        Assert.True(t2.IsSelectedForPing);

        t2.IsSelectedForPing = false;
        Assert.True(t1.IsSelectedForPing);
        Assert.False(t2.IsSelectedForPing);

        var dev = new DiscoveredDevice { IpAddress = "192.168.1.10", MacAddress = "00:1B:1B:11:22:33", Category = DeviceCategory.PLC };
        var cand = new PingInventoryCandidateItem
        {
            SourceDevice = new DeviceItemViewModel(dev),
            IpAddress = dev.IpAddress,
            Category = "PLC"
        };
        Assert.True(cand.IsSelected);
        cand.IsSelected = false;
        Assert.False(cand.IsSelected);
    }

    [Fact]
    public async Task DataGridExportService_ProducesUtf8CsvAndA4LandscapePdf()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"ATSis_GridExport_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var headers = new[] { "#", "Saat", "Hedef", "Mod", "Durum", "RTT", "TTL", "Detay" };
            var rows = new IReadOnlyList<string>[]
            {
                new[] { "1", "14:50:01.100", "192.168.1.10", "ICMP", "🟢 OK", "2 ms", "64", "Boyut=32B, DF=0" },
                new[] { "2", "14:50:02.100", "192.168.1.10", "ICMP", "🔴 Kayıp", "—", "—", "Zaman Aşımı (Timeout)" }
            };

            string csvPath = Path.Combine(tempDir, "grid.csv");
            string pdfPath = Path.Combine(tempDir, "grid.pdf");

            await DataGridExportService.ExportTableToCsvAsync(csvPath, headers, rows);
            await DataGridExportService.ExportTableToPdfAsync(pdfPath, "Ping Verisi (192.168.1.10)", headers, rows, isEnglish: false);

            byte[] csvBytes = await File.ReadAllBytesAsync(csvPath);
            Assert.True(csvBytes.Length >= 3 && csvBytes[0] == 0xEF && csvBytes[1] == 0xBB && csvBytes[2] == 0xBF);
            string csvText = Encoding.UTF8.GetString(csvBytes, 3, csvBytes.Length - 3);
            Assert.Contains("#;Saat;Hedef;Mod;Durum;RTT;TTL;Detay", csvText);
            Assert.Contains("192.168.1.10", csvText);

            using var pdfDoc = PdfReader.Open(pdfPath, PdfDocumentOpenMode.Import);
            Assert.True(pdfDoc.PageCount >= 1);
            Assert.True(pdfDoc.Pages[0].Width.Point > pdfDoc.Pages[0].Height.Point);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void RepositionPingTargetByPinState_MovesPinnedTargetsToTopAndUnpinnedBelow()
    {
        var t1 = new PingTargetViewModel { TargetHost = "192.168.1.1" };
        var t2 = new PingTargetViewModel { TargetHost = "192.168.1.2" };
        var t3 = new PingTargetViewModel { TargetHost = "192.168.1.3" };
        var list = new ObservableCollection<PingTargetViewModel> { t1, t2, t3 };

        // t3 "Üstte" seçildi -> en üste (index 0) taşınmalı
        t3.IsPinnedTop = true;
        MainViewModel.RepositionPingTargetByPinState(list, t3);
        Assert.Same(t3, list[0]);

        // t2 de "Üstte" seçildi -> en üste (index 0), t3 ikinci (index 1)
        t2.IsPinnedTop = true;
        MainViewModel.RepositionPingTargetByPinState(list, t2);
        Assert.Same(t2, list[0]);
        Assert.Same(t3, list[1]);
        Assert.Same(t1, list[2]);

        // t2'nin "Üstte" seçimi kaldırıldı -> t3 hâlâ index 0'da kalmalı, t2 onun altına (index 1) inmeli
        t2.IsPinnedTop = false;
        MainViewModel.RepositionPingTargetByPinState(list, t2);
        Assert.Same(t3, list[0]);
        Assert.Same(t2, list[1]);
    }
}
