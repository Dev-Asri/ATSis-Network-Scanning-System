using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

public sealed class OtTrafficBudgetTests
{
    [Theory]
    [InlineData(10, OtSafetyProfile.LiveProduction, 4, 100, 1000, 25)]
    [InlineData(25, OtSafetyProfile.LiveProduction, 3, 150, 1100, 20)]
    [InlineData(100, OtSafetyProfile.LiveProduction, 2, 200, 1200, 15)]
    [InlineData(250, OtSafetyProfile.LiveProduction, 2, 300, 1300, 10)]
    [InlineData(10, OtSafetyProfile.MaintenanceWindow, 6, 60, 950, 40)]
    [InlineData(200, OtSafetyProfile.MaintenanceWindow, 3, 160, 1200, 20)]
    public void Calculate_ReturnsExpectedLockedTierParameters(
        int estimatedDevices,
        OtSafetyProfile profile,
        int expectedConcurrency,
        int expectedInterProbeDelayMs,
        int expectedTimeoutMs,
        int expectedArpPps)
    {
        var plan = OtTrafficBudgetCalculator.Calculate(estimatedDevices, profile);

        Assert.Equal(expectedConcurrency, plan.MaxConcurrency);
        Assert.Equal(expectedInterProbeDelayMs, plan.InterProbeDelayMs);
        Assert.Equal(expectedTimeoutMs, plan.SocketTimeoutMs);
        Assert.Equal(expectedArpPps, plan.ArpPacketsPerSecond);
        Assert.True(plan.EstimatedPacketsPerSecond > 0);
        Assert.True(plan.EstimatedBandwidthKbps > 0);
    }

    [Fact]
    public void ScanConfig_ValidateAndClamp_EnforcesAutoBudgetAndOverridesManualTampering()
    {
        var config = new ScanConfig
        {
            EstimatedDeviceCount = 80,
            SafetyProfile = OtSafetyProfile.LiveProduction,
            EnforceAutoTrafficBudget = true,
            // Elle agresif değer verilmeye çalışılsa bile otomatik bütçe bunları ezip kilitlemeli
            MaxConcurrency = 15,
            InterProbeDelayMs = 0,
            SocketTimeoutMs = 800
        };

        config.ValidateAndClamp();

        Assert.Equal(2, config.MaxConcurrency);
        Assert.Equal(200, config.InterProbeDelayMs);
        Assert.Equal(1200, config.SocketTimeoutMs);
        Assert.Equal(15, config.ArpPacketsPerSecond);
    }

    [Fact]
    public void CalibrateForObservedDevices_OnlyTightensNeverLoosens()
    {
        var initial = OtTrafficBudgetCalculator.Calculate(10, OtSafetyProfile.LiveProduction);

        // Ağda 120 cihaz görülürse daha güvenli kademeye geçmeli
        var tightened = OtTrafficBudgetCalculator.CalibrateForObservedDevices(initial, observedDeviceCount: 120);
        Assert.True(tightened.MaxConcurrency < initial.MaxConcurrency);
        Assert.True(tightened.InterProbeDelayMs > initial.InterProbeDelayMs);
        Assert.True(tightened.SocketTimeoutMs > initial.SocketTimeoutMs);

        // Ağda tahminden az cihaz görülürse asla daha agresif kademeye geçmemeli
        var largeInitial = OtTrafficBudgetCalculator.Calculate(120, OtSafetyProfile.LiveProduction);
        var unchanged = OtTrafficBudgetCalculator.CalibrateForObservedDevices(largeInitial, observedDeviceCount: 5);
        Assert.Equal(largeInitial.MaxConcurrency, unchanged.MaxConcurrency);
        Assert.Equal(largeInitial.InterProbeDelayMs, unchanged.InterProbeDelayMs);
    }
}
