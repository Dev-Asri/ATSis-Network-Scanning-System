using System.Collections.ObjectModel;
using System.IO;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using ATSisNetworkScanningSystem.UI.ViewModels;
using PdfSharp.Pdf.IO;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

public sealed class PassiveMonitoringAndPdfTests
{
    [Fact]
    public void RepositionPassiveDevice_WhenMonitoringStopped_MovesToBottomAndKeepsNewActiveAbove()
    {
        var list = new ObservableCollection<PassiveCapturedDeviceViewModel>();
        var d1 = new PassiveCapturedDeviceViewModel { MacAddress = "AA:BB:CC:00:00:01", DetectedIp = "10.10.10.1", StatusBadge = "Pasif Trafik" };
        var d2 = new PassiveCapturedDeviceViewModel { MacAddress = "AA:BB:CC:00:00:02", DetectedIp = "10.10.10.2", StatusBadge = "🌐 Farklı Alt Ağ", IsDifferentSubnet = true };
        var d3 = new PassiveCapturedDeviceViewModel { MacAddress = "AA:BB:CC:00:00:03", DetectedIp = "10.10.10.3", StatusBadge = "Pasif Trafik" };
        list.Add(d1);
        list.Add(d2);
        list.Add(d3);

        // d1 izlemesi durdurulduğunda en alta taşınmalı
        d1.IsMonitoringStopped = true;
        MainViewModel.RepositionPassiveDeviceByMonitoringState(list, d1);

        Assert.Same(d1, list[^1]);
        Assert.Equal("⏸ İzleme Durduruldu", d1.StatusBadge);

        // Yeni aktif cihaz d4 geldiğinde durdurulmuş d1'in ÜSTÜNE eklenmeli
        var d4 = new PassiveCapturedDeviceViewModel { MacAddress = "AA:BB:CC:00:00:04", DetectedIp = "10.10.10.4", StatusBadge = "Pasif Trafik" };
        MainViewModel.InsertActivePassiveDevice(list, d4);

        Assert.Same(d1, list[^1]);
        Assert.Same(d4, list[^2]);

        // d2 de durdurulduğunda d1'in yanına (altta) gitmeli
        d2.IsMonitoringStopped = true;
        MainViewModel.RepositionPassiveDeviceByMonitoringState(list, d2);
        Assert.True(list[^1].IsMonitoringStopped);
        Assert.True(list[^2].IsMonitoringStopped);
        Assert.False(list[0].IsMonitoringStopped);
        Assert.False(list[1].IsMonitoringStopped);

        // d2 tekrar açıldığında aktiflerin sonuna (durdurulanların üstüne) dönmeli ve eski rozetini geri almalı
        d2.IsMonitoringStopped = false;
        MainViewModel.RepositionPassiveDeviceByMonitoringState(list, d2);
        Assert.Equal("🌐 Farklı Alt Ağ", d2.StatusBadge);
        Assert.Same(d1, list[^1]);
        Assert.Same(d2, list[^2]);
    }

    [Fact]
    public void IsFrameMonitoringStopped_IgnoresPausedMacOrIp_AllowsUnpausedDevices()
    {
        var list = new List<PassiveCapturedDeviceViewModel>
        {
            new() { MacAddress = "00:1B:1B:11:22:33", DetectedIp = "10.10.10.66", IsMonitoringStopped = true },
            new() { MacAddress = "00:1B:1B:44:55:66", DetectedIp = "10.10.10.77", IsMonitoringStopped = false }
        };

        var frameByPausedMac = new ParsedPassiveFrame { SourceMac = "00:1B:1B:11:22:33", DetectedIp = "10.10.10.99" };
        var frameByPausedIp = new ParsedPassiveFrame { SourceMac = "DE:AD:BE:EF:00:01", DetectedIp = "10.10.10.66" };
        var frameActive = new ParsedPassiveFrame { SourceMac = "00:1B:1B:44:55:66", DetectedIp = "10.10.10.77" };

        Assert.True(MainViewModel.IsFrameMonitoringStopped(list, frameByPausedMac));
        Assert.True(MainViewModel.IsFrameMonitoringStopped(list, frameByPausedIp));
        Assert.False(MainViewModel.IsFrameMonitoringStopped(list, frameActive));
    }

    [Fact]
    public async Task ExportToPdfAsync_CreatesValidLandscapeA4PdfWithTurkishTextAndMultiPagePagination()
    {
        string tempPdf = Path.Combine(Path.GetTempPath(), $"ot_landscape_test_{Guid.NewGuid():N}.pdf");
        try
        {
            var devices = new List<DiscoveredDevice>();
            for (int i = 1; i <= 32; i++)
            {
                var d = new DiscoveredDevice
                {
                    IpAddress = $"10.10.10.{i}",
                    MacAddress = $"00:1B:1B:00:01:{i:X2}",
                    Manufacturer = "Siemens AG (Endüstriyel Otomasyon)",
                    Category = i % 3 == 0 ? DeviceCategory.PLC : (i % 3 == 1 ? DeviceCategory.HMI : DeviceCategory.PC),
                    ConfidenceScoreValue = 95,
                    ConfidenceLevel = "Yüksek",
                    ModelOrOrderCode = $"6ES7 515-2AM02-0AB0 / Çok Uzun Sipariş Kodu ŞĞÜÖÇİ-{i}",
                    Hostname = $"HAT-PLC-İSTASYON-{i:D2}",
                    ProfinetStationName = $"pn-istasyon-{i:D2}",
                    OperatingSystem = "SIMATIC S7-1500 Firmware",
                    FirmwareVersion = "V2.9.4",
                    OperatingState = "RUN"
                };
                d.AddProtocol("PROFINET DCP");
                d.AddProtocol("S7Comm");
                d.AddProtocol("OPC UA");
                d.AddOpenPort(102);
                d.AddOpenPort(4840);
                if (i == 1)
                    d.AddWarning("Paylaşımlı MAC / Proxy ARP uyarısı (Türkçe karakter testi: ğüşiöçİĞÜŞÖÇ)");
                devices.Add(d);
            }

            var summary = new ScanExecutionSummary
            {
                AdapterName = "Ethernet",
                AdapterIp = "100.100.100.99",
                TargetCidr = "10.10.10.0/24",
                IsNpcapActive = true,
                TotalDiscoveredDevices = devices.Count
            };

            await ExportService.ExportToPdfAsync(tempPdf, devices, summary, isEnglish: false);

            Assert.True(File.Exists(tempPdf));
            var bytes = await File.ReadAllBytesAsync(tempPdf);
            Assert.True(bytes.Length > 4096);
            Assert.Equal("%PDF-", System.Text.Encoding.ASCII.GetString(bytes, 0, 5));

            // PDFsharp PdfReader ile sayfa sayısı ve Yatay (Landscape) A4 boyutlarını doğrula
            using var readDoc = PdfReader.Open(tempPdf, PdfDocumentOpenMode.Import);
            Assert.True(readDoc.PageCount >= 2, $"Expected multi-page PDF for 32 devices, got {readDoc.PageCount}");

            foreach (var page in readDoc.Pages)
            {
                // A4 Yatay: genişlik (~842 pt) > yükseklik (~595 pt)
                Assert.True(page.Width.Point > page.Height.Point,
                    $"Sayfa yatay (Landscape) olmalı! Width={page.Width.Point}, Height={page.Height.Point}");
                Assert.InRange(page.Width.Point, 835, 850);
                Assert.InRange(page.Height.Point, 590, 600);
            }
        }
        finally
        {
            if (File.Exists(tempPdf))
                File.Delete(tempPdf);
        }
    }
}
