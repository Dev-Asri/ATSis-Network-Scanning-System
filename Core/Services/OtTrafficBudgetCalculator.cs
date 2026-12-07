namespace ATSisNetworkScanningSystem.Core.Services;

public enum OtSafetyProfile
{
    /// <summary>
    /// Canlı üretim hattı: En düşük ağ yükü, sıkı eşzamanlılık ve geniş bekleme payı (varsayılan).
    /// </summary>
    LiveProduction = 0,

    /// <summary>
    /// Planlı bakım / duruş penceresi: Hâlâ OT güvenli üst sınırları içinde, biraz daha hızlı tarama.
    /// </summary>
    MaintenanceWindow = 1
}

public sealed record OtTrafficPlan(
    int EstimatedDeviceCount,
    OtSafetyProfile Profile,
    int MaxConcurrency,
    int InterProbeDelayMs,
    int SocketTimeoutMs,
    int ArpBatchSize,
    int ArpBatchDelayMs,
    int ArpPacketsPerSecond,
    double EstimatedPacketsPerSecond,
    double EstimatedBandwidthKbps,
    string TierLabelTr,
    string TierLabelEn);

/// <summary>
/// Taranacak sistemdeki tahmini (veya ARP sonrası gözlemlenen) cihaz sayısına göre
/// OT ağında paket fırtınası ve PLC soket kilitlenmesini engelleyen hız sınırlarını otomatik hesaplar.
/// Cihaz sayısı arttıkça ana switch / PROFINET RT ring kuyruklarını korumak için eşzamanlılık kısılır
/// ve sorgular arası bekleme süresi artırılır.
/// </summary>
public static class OtTrafficBudgetCalculator
{
    public const int MinEstimatedDevices = 1;
    public const int MaxEstimatedDevices = 4094;

    public static OtTrafficPlan Calculate(int estimatedDeviceCount, OtSafetyProfile profile = OtSafetyProfile.LiveProduction)
    {
        int devices = Math.Clamp(estimatedDeviceCount, MinEstimatedDevices, MaxEstimatedDevices);

        int maxConcurrency;
        int interProbeDelayMs;
        int socketTimeoutMs;
        int arpBatchSize;
        int arpBatchDelayMs;
        int arpPps;
        string tierTr;
        string tierEn;

        if (profile == OtSafetyProfile.LiveProduction)
        {
            if (devices <= 15)
            {
                maxConcurrency = 4;
                interProbeDelayMs = 100;
                socketTimeoutMs = 1000;
                arpBatchSize = 5;
                arpBatchDelayMs = 200;
                arpPps = 25;
                tierTr = "Küçük Hücre / Tezgâh (1–15 cihaz)";
                tierEn = "Small Cell / Bench (1–15 devices)";
            }
            else if (devices <= 50)
            {
                maxConcurrency = 3;
                interProbeDelayMs = 150;
                socketTimeoutMs = 1100;
                arpBatchSize = 4;
                arpBatchDelayMs = 200;
                arpPps = 20;
                tierTr = "Orta Üretim Hattı (16–50 cihaz)";
                tierEn = "Medium Production Line (16–50 devices)";
            }
            else if (devices <= 150)
            {
                maxConcurrency = 2;
                interProbeDelayMs = 200;
                socketTimeoutMs = 1200;
                arpBatchSize = 3;
                arpBatchDelayMs = 200;
                arpPps = 15;
                tierTr = "Büyük Üretim Ağı (51–150 cihaz)";
                tierEn = "Large Plant Network (51–150 devices)";
            }
            else
            {
                maxConcurrency = 2;
                interProbeDelayMs = 300;
                socketTimeoutMs = 1300;
                arpBatchSize = 2;
                arpBatchDelayMs = 200;
                arpPps = 10;
                tierTr = "Tesis Geneli (151+ cihaz)";
                tierEn = "Plant-Wide Network (151+ devices)";
            }
        }
        else // MaintenanceWindow
        {
            if (devices <= 15)
            {
                maxConcurrency = 6;
                interProbeDelayMs = 60;
                socketTimeoutMs = 950;
                arpBatchSize = 8;
                arpBatchDelayMs = 200;
                arpPps = 40;
                tierTr = "Bakım — Küçük Hücre (1–15 cihaz)";
                tierEn = "Maintenance — Small Cell (1–15 devices)";
            }
            else if (devices <= 50)
            {
                maxConcurrency = 5;
                interProbeDelayMs = 90;
                socketTimeoutMs = 1000;
                arpBatchSize = 6;
                arpBatchDelayMs = 200;
                arpPps = 30;
                tierTr = "Bakım — Orta Hat (16–50 cihaz)";
                tierEn = "Maintenance — Medium Line (16–50 devices)";
            }
            else if (devices <= 150)
            {
                maxConcurrency = 4;
                interProbeDelayMs = 120;
                socketTimeoutMs = 1100;
                arpBatchSize = 5;
                arpBatchDelayMs = 200;
                arpPps = 25;
                tierTr = "Bakım — Büyük Ağ (51–150 cihaz)";
                tierEn = "Maintenance — Large Network (51–150 devices)";
            }
            else
            {
                maxConcurrency = 3;
                interProbeDelayMs = 160;
                socketTimeoutMs = 1200;
                arpBatchSize = 4;
                arpBatchDelayMs = 200;
                arpPps = 20;
                tierTr = "Bakım — Tesis Geneli (151+ cihaz)";
                tierEn = "Maintenance — Plant-Wide (151+ devices)";
            }
        }

        // Tahmini aktif faz paket hızı (hedef başına sorgu ortalama ~2.5 paket, sorgu + bekleme döngüsü)
        double cycleSeconds = (interProbeDelayMs + 180.0) / 1000.0;
        double activePps = Math.Round((maxConcurrency * 2.5) / cycleSeconds, 1);
        double peakPps = Math.Max(activePps, arpPps);
        // Ortalama endüstriyel keşif paketi ~512 bayt kabul edilerek KB/sn tahmini
        double estimatedKbps = Math.Round((peakPps * 512.0) / 1024.0, 1);

        return new OtTrafficPlan(
            EstimatedDeviceCount: devices,
            Profile: profile,
            MaxConcurrency: maxConcurrency,
            InterProbeDelayMs: interProbeDelayMs,
            SocketTimeoutMs: socketTimeoutMs,
            ArpBatchSize: arpBatchSize,
            ArpBatchDelayMs: arpBatchDelayMs,
            ArpPacketsPerSecond: arpPps,
            EstimatedPacketsPerSecond: peakPps,
            EstimatedBandwidthKbps: estimatedKbps,
            TierLabelTr: tierTr,
            TierLabelEn: tierEn);
    }

    /// <summary>
    /// ARP/DCP fazı sonunda gerçekte bulunan cihaz sayısı tahmin edilenden fazlaysa
    /// yalnızca DAHA GÜVENLİ (daha düşük eşzamanlılık, daha uzun bekleme) kademeye otomatik kalibre eder;
    /// asla daha agresif kademeye geçmez.
    /// </summary>
    public static OtTrafficPlan CalibrateForObservedDevices(OtTrafficPlan initialPlan, int observedDeviceCount)
    {
        if (observedDeviceCount <= initialPlan.EstimatedDeviceCount)
            return initialPlan;

        var observedPlan = Calculate(observedDeviceCount, initialPlan.Profile);
        return observedPlan with
        {
            MaxConcurrency = Math.Min(initialPlan.MaxConcurrency, observedPlan.MaxConcurrency),
            InterProbeDelayMs = Math.Max(initialPlan.InterProbeDelayMs, observedPlan.InterProbeDelayMs),
            SocketTimeoutMs = Math.Max(initialPlan.SocketTimeoutMs, observedPlan.SocketTimeoutMs),
            ArpBatchSize = Math.Min(initialPlan.ArpBatchSize, observedPlan.ArpBatchSize),
            ArpBatchDelayMs = Math.Max(initialPlan.ArpBatchDelayMs, observedPlan.ArpBatchDelayMs),
            ArpPacketsPerSecond = Math.Min(initialPlan.ArpPacketsPerSecond, observedPlan.ArpPacketsPerSecond)
        };
    }
}
