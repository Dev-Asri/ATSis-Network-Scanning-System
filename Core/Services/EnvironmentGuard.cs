using System.IO;
using System.Security.Principal;
using SharpPcap;

namespace ATSisNetworkScanningSystem.Core.Services;

public sealed record EnvironmentStatus(
    bool IsAdministrator,
    bool IsNpcapAvailable,
    string PcapVersion,
    int DetectedPcapDevices,
    string WarningMessage,
    bool IsNpcapDriverFilesPresent = false)
{
    public bool CanUseRawLayer2 => IsAdministrator && IsNpcapAvailable && DetectedPcapDevices > 0;
}

public static class EnvironmentGuard
{
    public static EnvironmentStatus Inspect()
    {
        bool isAdmin = CheckAdministrator();
        bool npcapFilesPresent = CheckNpcapDriverFilesOnDisk();
        bool npcapOk = false;
        string pcapVer = "Yüklü Değil";
        int devCount = 0;
        var warnings = new List<string>();

        if (!isAdmin)
        {
            warnings.Add("Yönetici (Administrator) yetkisi yok: Ham Ethernet (PROFINET DCP / LLDP / Sök-Tak) kısıtlanabilir.");
        }

        try
        {
            pcapVer = Pcap.SharpPcapVersion?.ToString() ?? "SharpPcap";
            // Runtime'da Npcap yeni kurulduysa veya USB-Ethernet sonradan takıldıysa cihaz listesini tazele
            CaptureDeviceList.Instance.Refresh();
            var devices = CaptureDeviceList.Instance;
            devCount = devices.Count;
            npcapOk = devCount > 0;

            if (!npcapOk)
            {
                warnings.Add(npcapFilesPresent
                    ? "Npcap kurulu görünüyor ancak aktif yakalama arayüzü döndürmedi (Yönetici yetkisi veya adaptör yenileme gerekebilir)."
                    : "Npcap sürücüsü yüklü değil; uygulama Layer 3 (IP/TCP/UDP + SendARP) modunda çalışacak.");
            }
        }
        catch (Exception ex)
        {
            npcapOk = false;
            pcapVer = "Npcap Bulunamadı";
            warnings.Add(npcapFilesPresent
                ? $"Npcap sürücüsü başlatılamadı ({ex.GetType().Name}); Yönetici yetkisiyle yeniden başlatmayı veya Npcap onarımını deneyin."
                : $"Npcap sürücüsü yüklü değil ({ex.GetType().Name}); uygulama çökmeden Layer 3 (IP/TCP/UDP) modunda devam ediyor.");
        }

        return new EnvironmentStatus(
            IsAdministrator: isAdmin,
            IsNpcapAvailable: npcapOk,
            PcapVersion: pcapVer,
            DetectedPcapDevices: devCount,
            WarningMessage: string.Join(" ", warnings),
            IsNpcapDriverFilesPresent: npcapFilesPresent);
    }

    public static bool CheckNpcapDriverFilesOnDisk()
    {
        try
        {
            string sysDir = Environment.SystemDirectory;
            return File.Exists(Path.Combine(sysDir, "Npcap", "wpcap.dll")) ||
                   File.Exists(Path.Combine(sysDir, "drivers", "npcap.sys"));
        }
        catch
        {
            return false;
        }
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
