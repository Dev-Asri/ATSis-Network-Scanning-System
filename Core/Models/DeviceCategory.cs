namespace ATSisNetworkScanningSystem.Core.Models;

public enum DeviceCategory
{
    Unknown = 0,
    PLC,
    HMI,
    Drive,
    Switch,
    PC,
    Gateway,
    RemoteIO,
    Sensor,
    Safety,
    AccessPointRepeater,
    MobileClient,
    IoT
}

public static class DeviceCategoryExtensions
{
    /// <summary>
    /// Sabit standart kategori çıktısını üretir:
    /// PC, Mobil / İstemci, Gateway, Access Point / Repeater, IoT, PLC, HMI/SCADA, Switch, Unknown.
    /// </summary>
    public static string ToStandardLabel(this DeviceCategory category) => category switch
    {
        DeviceCategory.PC => "PC",
        DeviceCategory.MobileClient => "Mobil / İstemci",
        DeviceCategory.Gateway => "Router / Gateway",
        DeviceCategory.AccessPointRepeater => "Access Point / Repeater",
        DeviceCategory.IoT => "IoT",
        DeviceCategory.PLC => "PLC",
        DeviceCategory.HMI => "HMI/SCADA",
        DeviceCategory.Switch => "Switch",
        DeviceCategory.Drive => "IoT",
        DeviceCategory.RemoteIO => "PLC",
        DeviceCategory.Sensor => "IoT",
        DeviceCategory.Safety => "PLC",
        _ => "Unknown"
    };

    public static readonly IReadOnlyList<string> StandardCategoryLabels = new[]
    {
        "PC",
        "Mobil / İstemci",
        "Router / Gateway",
        "Access Point / Repeater",
        "IoT",
        "PLC",
        "HMI/SCADA",
        "Switch",
        "Unknown"
    };
}
