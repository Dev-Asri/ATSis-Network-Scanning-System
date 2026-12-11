using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.RegularExpressions;

namespace ATSisNetworkScanningSystem.Core.Services;

/// <summary>
/// Portable modda Npcap sürücüsü eksikse yerel (Drivers\npcap*.exe) veya resmi npcap.com adresinden
/// kullanıcı onayıyla Npcap kurulum sihirbazını başlatan ve gerektiğinde Yönetici yetkisiyle yeniden başlatan yardımcı servis.
/// Not: Npcap çekirdek sürücüsü (npcap.sys) Windows NDIS sürücüsü olduğundan tek başına taşınabilir çalışamaz;
/// resmi kurulum sihirbazıyla kurulmalıdır.
/// </summary>
public static partial class NpcapSetupService
{
    public const string OfficialDownloadPageUrl = "https://npcap.com/#download";
    private const string OfficialDistBaseUrl = "https://npcap.com/dist/";

    /// <summary>
    /// Portable klasörde (Drivers\npcap*.exe veya kök dizinde npcap*.exe) çevrimdışı Npcap kurulum dosyası arar.
    /// İnternet olmayan fabrika sahalarında mühendisler resmi kurulum dosyasını Drivers\ klasörüne koyarak çevrimdışı kurabilir.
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

                if (!string.IsNullOrWhiteSpace(match) && new FileInfo(match).Length > 100_000)
                    return match;
            }
            catch
            {
                // Yoksay
            }
        }

        return null;
    }

    /// <summary>
    /// Resmi npcap.com indirme sayfasının HTML içeriğinden en güncel npcap-X.YY.exe kurulum dosyasının URL'sini ayrıştırır.
    /// </summary>
    public static string? ParseOfficialInstallerUrlFromHtml(string html)
    {
        if (string.IsNullOrWhiteSpace(html))
            return null;

        // Ör: href="dist/npcap-1.80.exe" veya href="https://npcap.com/dist/npcap-1.80.exe"
        var fullMatch = FullDistUrlRegex().Match(html);
        if (fullMatch.Success)
            return fullMatch.Value;

        var relMatch = RelativeDistRegex().Match(html);
        if (relMatch.Success)
            return OfficialDistBaseUrl + relMatch.Groups[1].Value;

        return null;
    }

    /// <summary>
    /// Resmi npcap.com adresinden en güncel Npcap kurulum dosyasını geçici klasöre indirir.
    /// </summary>
    public static async Task<(bool Success, string? InstallerPath, string Message)> DownloadOfficialInstallerAsync(
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var http = new HttpClient
            {
                Timeout = TimeSpan.FromSeconds(25)
            };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("ATSis-Network-Scanning-System-ReadOnly/1.0");

            progress?.Report("Resmi npcap.com üzerinden en güncel Npcap sürümü kontrol ediliyor...");
            string html = await http.GetStringAsync("https://npcap.com/", cancellationToken);
            string? downloadUrl = ParseOfficialInstallerUrlFromHtml(html);

            if (string.IsNullOrWhiteSpace(downloadUrl))
            {
                return (false, null, "Resmi npcap.com sayfasından indirme bağlantısı çözümlenemedi.");
            }

            string fileName = Path.GetFileName(new Uri(downloadUrl).AbsolutePath);
            if (string.IsNullOrWhiteSpace(fileName) || !fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                fileName = "npcap-setup.exe";

            string tempDir = Path.Combine(Path.GetTempPath(), "ATSis_NpcapSetup");
            Directory.CreateDirectory(tempDir);
            string targetPath = Path.Combine(tempDir, fileName);

            progress?.Report($"Resmi Npcap kurulumu indiriliyor ({fileName})...");
            using var resp = await http.GetAsync(downloadUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            resp.EnsureSuccessStatusCode();

            await using (var remoteStream = await resp.Content.ReadAsStreamAsync(cancellationToken))
            await using (var localStream = new FileStream(targetPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                await remoteStream.CopyToAsync(localStream, cancellationToken);
            }

            // Temel PE başlığı ('MZ') ve boyut doğrulaması
            var fi = new FileInfo(targetPath);
            if (!fi.Exists || fi.Length < 200_000)
                return (false, null, "İndirilen Npcap kurulum dosyası geçersiz veya eksik görünüyor.");

            byte[] header = new byte[2];
            using (var fs = File.OpenRead(targetPath))
            {
                int read = fs.Read(header, 0, 2);
                if (read < 2 || header[0] != (byte)'M' || header[1] != (byte)'Z')
                    return (false, null, "İndirilen dosya geçerli bir Windows kurulum dosyası (EXE) değil.");
            }

            return (true, targetPath, $"Resmi Npcap kurulum dosyası indirildi: {fileName}");
        }
        catch (OperationCanceledException)
        {
            return (false, null, "Npcap indirme işlemi iptal edildi.");
        }
        catch (Exception ex)
        {
            return (false, null, $"Npcap indirilemedi (internet erişimi yok veya güvenlik duvarı engelliyor): {ex.Message}");
        }
    }

    /// <summary>
    /// Resmi Npcap kurulum sihirbazını Yönetici (UAC) onayıyla başlatır ve tamamlanmasını bekler.
    /// </summary>
    public static async Task<(bool Launched, int ExitCode, string Message)> RunInstallerElevatedAsync(
        string installerExePath,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(installerExePath) || !File.Exists(installerExePath))
            return (false, -1, "Npcap kurulum dosyası bulunamadı.");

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

    public static void OpenOfficialDownloadPage()
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = OfficialDownloadPageUrl,
                UseShellExecute = true
            });
        }
        catch
        {
            // Tarayıcı açılamazsa yoksay
        }
    }

    [GeneratedRegex(@"https?://npcap\.com/dist/npcap-\d+\.\d+(?:\.\d+)?\.exe", RegexOptions.IgnoreCase)]
    private static partial Regex FullDistUrlRegex();

    [GeneratedRegex(@"(?:dist/)(npcap-\d+\.\d+(?:\.\d+)?\.exe)", RegexOptions.IgnoreCase)]
    private static partial Regex RelativeDistRegex();
}
