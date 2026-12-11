using System.ComponentModel;
using System.Diagnostics;
using System.IO;

namespace ATSisNetworkScanningSystem.Core.Services;

/// <summary>
/// %100 çevrimdışı (sıfır internet erişimi) Npcap kurulum ve Yönetici yükseltme yardımcısı.
/// Portable klasördeki yerel Drivers\npcap*.exe dosyasını veya kullanıcının seçtiği yerel
/// kurulum dosyasını UAC onayıyla çalıştırır; internetten hiçbir indirme veya bağlantı yapmaz.
/// </summary>
public static class NpcapSetupService
{
    /// <summary>
    /// Portable klasörde (Drivers\npcap*.exe veya kök dizinde npcap*.exe) çevrimdışı Npcap kurulum dosyası arar.
    /// </summary>
    public static string? FindLocalBundledInstaller(string appRootDirectory)
    {
        if (string.IsNullOrWhiteSpace(appRootDirectory))
            return null;

        var searchDirs = new[]
        {
            Path.Combine(appRootDirectory, "Drivers"),
            appRootDirectory
        };

        foreach (var dir in searchDirs)
        {
            if (!Directory.Exists(dir))
                continue;

            try
            {
                var match = Directory.EnumerateFiles(dir, "npcap*.exe", SearchOption.TopDirectoryOnly)
                    .OrderByDescending(f => Path.GetFileName(f), StringComparer.OrdinalIgnoreCase)
                    .FirstOrDefault();

                if (!string.IsNullOrWhiteSpace(match) && IsValidLocalExecutable(match))
                    return match;
            }
            catch
            {
                // Yoksay
            }
        }

        return null;
    }

    public static bool IsValidLocalExecutable(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return false;

        try
        {
            var fi = new FileInfo(filePath);
            if (fi.Length < 100_000)
                return false;

            byte[] header = new byte[2];
            using var fs = File.OpenRead(filePath);
            return fs.Read(header, 0, 2) == 2 && header[0] == (byte)'M' && header[1] == (byte)'Z';
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Yerel Npcap kurulum sihirbazını Yönetici (UAC) onayıyla başlatır ve tamamlanmasını bekler.
    /// </summary>
    public static async Task<(bool Launched, int ExitCode, string Message)> RunInstallerElevatedAsync(
        string installerExePath,
        CancellationToken cancellationToken = default)
    {
        if (!IsValidLocalExecutable(installerExePath))
            return (false, -1, "Geçerli bir yerel Npcap kurulum dosyası (.exe) bulunamadı.");

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = installerExePath,
                UseShellExecute = true,
                Verb = "runas"
            };

            using var proc = Process.Start(psi);
            if (proc is null)
                return (false, -1, "Npcap kurulum sihirbazı başlatılamadı.");

            await proc.WaitForExitAsync(cancellationToken);
            return (true, proc.ExitCode, $"Npcap kurulum sihirbazı tamamlandı (Çıkış kodu: {proc.ExitCode}).");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return (false, 1223, "Yönetici (UAC) onayı kullanıcı tarafından iptal edildi.");
        }
        catch (Exception ex)
        {
            return (false, -1, $"Npcap kurulumu başlatılırken hata: {ex.Message}");
        }
    }

    /// <summary>
    /// Mevcut Portable uygulamayı Yönetici (Administrator) yetkisiyle yeniden başlatır.
    /// </summary>
    public static bool TryRestartCurrentAppAsAdmin(out string error)
    {
        error = string.Empty;
        try
        {
            string? exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            {
                error = "Çalışan uygulama yolu bulunamadı.";
                return false;
            }

            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                WorkingDirectory = Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory,
                UseShellExecute = true,
                Verb = "runas"
            };

            Process.Start(psi);
            return true;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            error = "Yönetici (UAC) yükseltme onayı iptal edildi.";
            return false;
        }
        catch (Exception ex)
        {
            error = $"Yönetici olarak yeniden başlatılamadı: {ex.Message}";
            return false;
        }
    }
}
