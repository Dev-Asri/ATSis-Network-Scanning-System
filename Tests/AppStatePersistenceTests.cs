using System.IO;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

public sealed class AppStatePersistenceTests
{
    [Fact]
    public void DefaultSnapshot_UsesLightTheme()
    {
        var snapshot = new AppStateSnapshot();
        Assert.False(snapshot.IsDarkTheme);
        Assert.Equal("tr", snapshot.Language);
    }

    [Fact]
    public void SaveAndLoad_PreservesAllListsProtocolsAndSelections()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"ATSis_StateTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var plc = new DiscoveredDevice
            {
                IpAddress = "192.168.1.10",
                MacAddress = "00:1B:1B:AA:BB:CC",
                Manufacturer = "Siemens AG",
                ModelOrOrderCode = "6ES7 511-1AK02-0AB0",
                Category = DeviceCategory.PLC,
                ConfidenceScoreValue = 95
            };
            plc.AddOpenPort(102);
            plc.AddProtocol("S7comm (102)");
            plc.AddRole("PROFINET IO-Controller");
            plc.AddWarning("Test uyarısı");
            plc.SetFinding("Siemens S7comm", "MLFB", "6ES7 511-1AK02-0AB0");

            var original = new AppStateSnapshot
            {
                IsDarkTheme = false,
                Language = "tr",
                Topmost = true,
                SelectedLeftTabIndex = 2,
                SelectedMainTabIndex = 2,
                SelectedPingBottomLeftTabIndex = 1,
                SelectedPingBottomRightTabIndex = 0,
                TargetCidr = "10.10.10.0/24",
                EstimatedDeviceCount = 60,
                SelectedSafetyProfileIndex = 1,
                EnableSnmp = false,
                EnableOpcUa = false,
                SelectedPingModeIndex = 1,
                PingTcpPort = 502,
                PingIntervalMs = 1500,
                PingHighLatencyThresholdMs = 35,
                PingBeepOnAlert = true,
                SelectedDeviceKey = plc.UniqueKey,
                Devices = new List<DiscoveredDevice> { plc },
                PassiveDevices = new List<SavedPassiveDeviceState>
                {
                    new()
                    {
                        MacAddress = "00:1B:1B:11:22:33",
                        DetectedIp = "10.10.10.66",
                        IsSelectedForImport = true,
                        IsMonitoringStopped = true,
                        Protocols = new List<string> { "ARP", "PROFINET DCP" }
                    }
                },
                PingTargets = new List<SavedPingTargetState>
                {
                    new() { TargetHost = "192.168.1.10", Label = "PLC", Mode = PingProbeMode.TcpPort, TcpPort = 102, IsSelectedForPing = true },
                    new() { TargetHost = "192.168.1.20", Label = "HMI", Mode = PingProbeMode.Icmp, IsSelectedForPing = false }
                },
                PingRawSamples = new List<SavedPingSampleLogState>
                {
                    new() { Sequence = 1, Time = "14:40:01.100", Target = "192.168.1.10", Mode = "TCP:102", Status = "🟢 OK", RttText = "3 ms" }
                }
            };

            Assert.True(AppStatePersistenceService.Save(tempDir, original));

            var loaded = AppStatePersistenceService.Load(tempDir);
            Assert.NotNull(loaded);
            Assert.False(loaded!.IsDarkTheme);
            Assert.True(loaded.Topmost);
            Assert.Equal(2, loaded.SelectedLeftTabIndex);
            Assert.Equal(2, loaded.SelectedMainTabIndex);
            Assert.Equal(1, loaded.SelectedPingBottomLeftTabIndex);
            Assert.Equal("10.10.10.0/24", loaded.TargetCidr);
            Assert.Equal(60, loaded.EstimatedDeviceCount);
            Assert.False(loaded.EnableSnmp);
            Assert.False(loaded.EnableOpcUa);
            Assert.Equal(502, loaded.PingTcpPort);
            Assert.Equal(35, loaded.PingHighLatencyThresholdMs);
            Assert.True(loaded.PingBeepOnAlert);

            // Ana envanter listesi + getter-only koleksiyonlar doğrulaması
            Assert.Single(loaded.Devices);
            var restoredPlc = loaded.Devices[0];
            Assert.Equal("192.168.1.10", restoredPlc.IpAddress);
            Assert.Contains(102, restoredPlc.OpenPorts);
            Assert.Contains("S7comm (102)", restoredPlc.ActiveProtocols);
            Assert.Contains("PROFINET IO-Controller", restoredPlc.Roles);
            Assert.Contains("Test uyarısı", restoredPlc.Warnings);
            Assert.True(restoredPlc.RawProtocolFindings.ContainsKey("Siemens S7comm"));

            // Pasif liste & seçimler
            Assert.Single(loaded.PassiveDevices);
            Assert.True(loaded.PassiveDevices[0].IsSelectedForImport);
            Assert.True(loaded.PassiveDevices[0].IsMonitoringStopped);
            Assert.Contains("PROFINET DCP", loaded.PassiveDevices[0].Protocols);

            // Ping listesi, seçimleri ve ham ping verisi
            Assert.Equal(2, loaded.PingTargets.Count);
            Assert.True(loaded.PingTargets[0].IsSelectedForPing);
            Assert.False(loaded.PingTargets[1].IsSelectedForPing);
            Assert.Single(loaded.PingRawSamples);
            Assert.Equal("3 ms", loaded.PingRawSamples[0].RttText);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
