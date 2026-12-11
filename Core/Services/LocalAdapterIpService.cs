using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ATSisNetworkScanningSystem.Core.Services;

/// <summary>
/// Seçili yerel Windows ağ adaptörüne statik IPv4 (IP + Alt Ağ Maskesi + opsiyonel Ağ Geçidi) atayan
/// veya DHCP'ye döndüren %100 yerel servis. Ağdaki hiçbir harici cihaza paket/yazma göndermez;
/// yalnızca yerel bilgisayarın kendi Windows ağ kartını netsh üzerinden yapılandırır.
/// </summary>
public static class LocalAdapterIpService
{
    public static bool ValidateStaticIpConfig(
        string? ipText,
        string? subnetMaskText,
        string? gatewayText,
        out string error)
    {
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(ipText) ||
            !IPAddress.TryParse(ipText.Trim(), out var ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork)
        {
            error = "Geçerli bir IPv4 adresi girin (ör. 10.10.10.99).";
            return false;
        }

        byte[] ipBytes = ip.GetAddressBytes();
        if (ipBytes[0] == 0 || ipBytes[0] == 127 || ipBytes[0] >= 224)
        {
            error = "IP adresi 0.x, 127.x (loopback) veya multicast/rezerve aralıkta olamaz.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(subnetMaskText) ||
            !IPAddress.TryParse(subnetMaskText.Trim(), out var mask) ||
            mask.AddressFamily != AddressFamily.InterNetwork ||
            !IsValidContiguousSubnetMask(mask))
        {
            error = "Geçerli bir alt ağ maskesi girin (ör. 255.255.255.0).";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(gatewayText))
        {
            if (!IPAddress.TryParse(gatewayText.Trim(), out var gw) ||
                gw.AddressFamily != AddressFamily.InterNetwork)
            {
                error = "Geçerli bir ağ geçidi IPv4 adresi girin veya boş bırakın.";
                return false;
            }

            if (gw.Equals(IPAddress.Any))
            {
                error = "Ağ geçidi 0.0.0.0 olamaz; kullanmayacaksanız boş bırakın.";
                return false;
            }
        }

        return true;
    }

    public static bool IsValidContiguousSubnetMask(IPAddress mask)
    {
        uint val = CidrHelper.ToUint32(mask);
        if (val == 0 || val == uint.MaxValue)
            return false;

        // Geçerli alt ağ maskesi soldan kesintisiz 1'ler ve sağdan kesintisiz 0'lardan oluşur
        uint inverted = ~val;
        return (inverted & (inverted + 1)) == 0;
    }

    public static string BuildNetshStaticArguments(string adapterName, string ip, string subnetMask, string? gateway)
    {
        string safeName = SanitizeAdapterName(adapterName);
        string ipClean = ip.Trim();
        string maskClean = subnetMask.Trim();
        string gwClean = gateway?.Trim() ?? string.Empty;

        return string.IsNullOrWhiteSpace(gwClean)
            ? $"interface ipv4 set address name=\"{safeName}\" source=static address={ipClean} mask={maskClean} gateway=none"
            : $"interface ipv4 set address name=\"{safeName}\" source=static address={ipClean} mask={maskClean} gateway={gwClean} gwmetric=1";
    }

    public static string BuildNetshDhcpArguments(string adapterName)
    {
        string safeName = SanitizeAdapterName(adapterName);
        return $"interface ipv4 set address name=\"{safeName}\" source=dhcp";
    }

    public static Task<(bool Success, string Message)> ApplyStaticIpAsync(
        string adapterName,
        string ip,
        string subnetMask,
        string? gateway,
        bool isAlreadyAdmin,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(adapterName))
            return Task.FromResult((false, "Önce bir ağ adaptörü seçin."));

        if (!ValidateStaticIpConfig(ip, subnetMask, gateway, out var validationError))
            return Task.FromResult((false, validationError));

        string args = BuildNetshStaticArguments(adapterName, ip, subnetMask, gateway);
        string okMsg = string.IsNullOrWhiteSpace(gateway)
            ? $"'{adapterName}' adaptörüne {ip.Trim()} / {subnetMask.Trim()} atandı."
            : $"'{adapterName}' adaptörüne {ip.Trim()} / {subnetMask.Trim()} (GW: {gateway.Trim()}) atandı.";

        return ExecuteNetshAsync(args, okMsg, isAlreadyAdmin, cancellationToken);
    }

    public static Task<(bool Success, string Message)> SetDhcpAsync(
        string adapterName,
        bool isAlreadyAdmin,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(adapterName))
            return Task.FromResult((false, "Önce bir ağ adaptörü seçin."));

        string args = BuildNetshDhcpArguments(adapterName);
        return ExecuteNetshAsync(args, $"'{adapterName}' adaptörü DHCP (Otomatik IP) moduna alındı.", isAlreadyAdmin, cancellationToken);
    }

    private static async Task<(bool Success, string Message)> ExecuteNetshAsync(
        string arguments,
        string successMessage,
        bool isAlreadyAdmin,
        CancellationToken cancellationToken)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "netsh.exe"),
                Arguments = arguments
            };

            if (isAlreadyAdmin)
            {
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.StandardOutputEncoding = Encoding.UTF8;
                psi.StandardErrorEncoding = Encoding.UTF8;
            }
            else
            {
                // Uygulama Yönetici değilse yalnızca bu netsh komutu için UAC onayı ister
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                psi.WindowStyle = ProcessWindowStyle.Hidden;
            }

            using var proc = Process.Start(psi);
            if (proc is null)
                return (false, "netsh.exe başlatılamadı.");

            string stdout = string.Empty;
            string stderr = string.Empty;
            if (isAlreadyAdmin)
            {
                stdout = await proc.StandardOutput.ReadToEndAsync(cancellationToken);
                stderr = await proc.StandardError.ReadToEndAsync(cancellationToken);
            }

            await proc.WaitForExitAsync(cancellationToken);

            if (proc.ExitCode == 0)
            {
                // Windows TCP/IP yığınının yeni IP'yi bağlaması için kısa bekleme
                await Task.Delay(1200, cancellationToken);
                return (true, successMessage);
            }

            string detail = !string.IsNullOrWhiteSpace(stderr) ? stderr.Trim() : stdout.Trim();
            return (false, string.IsNullOrWhiteSpace(detail)
                ? $"IP değiştirme başarısız oldu (netsh çıkış kodu: {proc.ExitCode})."
                : $"IP değiştirme hatası: {detail}");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return (false, "Yönetici (UAC) onayı iptal edildi; IP değiştirilmedi.");
        }
        catch (Exception ex)
        {
            return (false, $"IP atama sırasında hata: {ex.Message}");
        }
    }

    private static string SanitizeAdapterName(string name)
        => name.Replace("\"", string.Empty).Replace("\r", string.Empty).Replace("\n", string.Empty).Trim();
}
