namespace ATSisNetworkScanningSystem.Core.Models;

public sealed class ScanMethodStat
{
    public string MethodName { get; init; } = string.Empty;
    public bool Executed { get; init; }
    public int ResponderCount { get; init; }
    public string Note { get; init; } = string.Empty;
}

/// <summary>
/// Tarama sonunda OT_Tarama_Ozeti_&lt;tarih&gt;_&lt;saat&gt;.txt raporunu üretmek için tutulan özet veri yapısı (G14).
/// </summary>
public sealed class ScanExecutionSummary
{
    public DateTime StartedAtLocal { get; set; } = DateTime.Now;
    public DateTime CompletedAtLocal { get; set; } = DateTime.Now;
    public string AdapterName { get; set; } = string.Empty;
    public string AdapterDescription { get; set; } = string.Empty;
    public string AdapterIp { get; set; } = string.Empty;
    public string AdapterInterfaceType { get; set; } = "Bilinmiyor";
    public bool IsWireless { get; set; }
    public string TargetCidr { get; set; } = string.Empty;
    public bool IsNpcapActive { get; set; }
    public int TotalDiscoveredDevices { get; set; }
    public List<ScanMethodStat> MethodStats { get; } = new();
    public List<string> Warnings { get; } = new();
}
