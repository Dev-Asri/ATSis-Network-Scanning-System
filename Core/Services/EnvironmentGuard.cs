using System.Security.Principal;
using SharpPcap;

namespace ATSisNetworkScanningSystem.Core.Services;

public sealed record EnvironmentStatus(
    bool IsAdministrator,
    bool IsNpcapAvailable,
    string PcapVersion,
    int DetectedPcapDevices,
    string WarningMessage)
{
    public bool CanUseRawLayer2 => IsAdministrator && IsNpcapAvailable && DetectedPcapDevices > 0;
}

public static class EnvironmentGuard
{
    public static EnvironmentStatus Inspect()
    {
        bool isAdmin = CheckAdministrator();
        bool npcapOk = false;
        string pcapVer = "Yüklü Değil";
        int devCount = 0;
        var warnings = new List<string>();

        if (!isAdmin)
        {
            warnings.Add("Yönetici (Administrator) yetkisi yok: Ham Ethernet (PROFINET DCP / LLDP / Raw ARP) kısıtlanabilir.");
        }

        try
        {
            pcapVer = Pcap.SharpPcapVersion?.ToString() ?? "SharpPcap";
            var devices = CaptureDeviceList.Instance;
            devCount = devices.Count;
            npcapOk = devCount > 0;

            if (!npcapOk)
            {
                warnings.Add("Npcap sürücüsü aktif arayüz döndürmedi; uygulama Layer 3 (IP/TCP/UDP + SendARP) modunda çalışacak.");
            }
        }
        catch (Exception ex)
        {
            npcapOk = false;
            pcapVer = "Npcap Bulunamadı";
            warnings.Add($"Npcap sürücüsü algılanamadı ({ex.GetType().Name}); uygulama çökmeden Layer 3 (IP/TCP/UDP) modunda devam ediyor.");
        }

        return new EnvironmentStatus(
            IsAdministrator: isAdmin,
            IsNpcapAvailable: npcapOk,
            PcapVersion: pcapVer,
            DetectedPcapDevices: devCount,
            WarningMessage: string.Join(" ", warnings));
    }

    private static bool CheckAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }
}
