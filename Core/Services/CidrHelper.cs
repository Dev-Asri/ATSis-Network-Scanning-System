using System.Net;
using System.Net.Sockets;

namespace ATSisNetworkScanningSystem.Core.Services;

public static class CidrHelper
{
    /// <summary>
    /// OT sahasında yanlışlıkla dev ağların (/8 vb.) taranmasını önlemek için üst sınır (/20 = 4094 host).
    /// </summary>
    public const int MaxAllowedHosts = 4094;

    public static string CalculateCidr(IPAddress ip, IPAddress subnetMask)
    {
        var ipBytes = ip.GetAddressBytes();
        var maskBytes = subnetMask.GetAddressBytes();
        var netBytes = new byte[4];
        int prefixLength = 0;

        for (int i = 0; i < 4; i++)
        {
            netBytes[i] = (byte)(ipBytes[i] & maskBytes[i]);
            prefixLength += CountBits(maskBytes[i]);
        }

        return $"{new IPAddress(netBytes)}/{prefixLength}";
    }

    public static bool TryExpandTargets(string input, out List<IPAddress> hosts, out string error)
    {
        hosts = new List<IPAddress>();
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(input))
        {
            error = "Hedef CIDR veya IP aralığı boş olamaz.";
            return false;
        }

        var trimmed = input.Trim();

        // 1) Başlangıç-Bitiş IP aralığı (ör. 192.168.1.1-192.168.1.50)
        if (trimmed.Contains('-'))
        {
            var parts = trimmed.Split('-', 2, StringSplitOptions.TrimEntries);
            if (parts.Length == 2 &&
                IPAddress.TryParse(parts[0], out var startIp) &&
                IPAddress.TryParse(parts[1], out var endIp) &&
                startIp.AddressFamily == AddressFamily.InterNetwork &&
                endIp.AddressFamily == AddressFamily.InterNetwork)
            {
                uint start = ToUint32(startIp);
                uint end = ToUint32(endIp);
                if (end < start)
                {
                    error = "Bitiş IP adresi başlangıç IP adresinden küçük olamaz.";
                    return false;
                }

                ulong count = (ulong)end - start + 1;
                if (count > MaxAllowedHosts)
                {
                    error = $"OT güvenlik sınırı: Tek seferde en fazla {MaxAllowedHosts} IP taranabilir (İstenen: {count}).";
                    return false;
                }

                for (uint curr = start; curr <= end; curr++)
                {
                    hosts.Add(FromUint32(curr));
                }
                return true;
            }

            error = "Geçersiz IP aralığı formatı. Örnek: 192.168.1.1-192.168.1.100";
            return false;
        }

        // 2) CIDR formatı (ör. 192.168.0.0/24)
        if (trimmed.Contains('/'))
        {
            var parts = trimmed.Split('/', 2, StringSplitOptions.TrimEntries);
            if (parts.Length == 2 &&
                IPAddress.TryParse(parts[0], out var baseIp) &&
                baseIp.AddressFamily == AddressFamily.InterNetwork &&
                int.TryParse(parts[1], out int prefix) &&
                prefix is >= 0 and <= 32)
            {
                if (prefix < 20)
                {
                    error = $"OT güvenlik sınırı: /{prefix} alt ağı çok geniş. En geniş /20 ({MaxAllowedHosts} cihaz) seçilebilir.";
                    return false;
                }

                if (prefix == 32)
                {
                    hosts.Add(baseIp);
                    return true;
                }

                uint ipVal = ToUint32(baseIp);
                uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
                uint network = ipVal & mask;
                uint broadcast = network | ~mask;

                if (prefix == 31)
                {
                    hosts.Add(FromUint32(network));
                    hosts.Add(FromUint32(broadcast));
                    return true;
                }

                for (uint curr = network + 1; curr < broadcast; curr++)
                {
                    hosts.Add(FromUint32(curr));
                }
                return true;
            }

            error = "Geçersiz CIDR formatı. Örnek: 192.168.0.0/24";
            return false;
        }

        // 3) Tekil IPv4 adresi
        if (IPAddress.TryParse(trimmed, out var singleIp) && singleIp.AddressFamily == AddressFamily.InterNetwork)
        {
            hosts.Add(singleIp);
            return true;
        }

        error = "Geçersiz hedef adres. Örnek CIDR: 192.168.0.0/24 veya tekil IP: 192.168.0.10";
        return false;
    }

    public static uint ToUint32(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    public static IPAddress FromUint32(uint value)
    {
        return new IPAddress(new[]
        {
            (byte)((value >> 24) & 0xFF),
            (byte)((value >> 16) & 0xFF),
            (byte)((value >> 8) & 0xFF),
            (byte)(value & 0xFF)
        });
    }

    private static int CountBits(byte b)
    {
        int count = 0;
        while (b != 0)
        {
            count += b & 1;
            b >>= 1;
        }
        return count;
    }
}
