using System.Net;
using System.Net.Sockets;
using System.Text;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// SSH (22/TCP), RDP (3389/TCP), VNC / Siemens Sm@rtServer (5900, 5800/TCP) ve HMI servis portları
/// için salt-okunur banner / el sıkışma parmak izi modülü. Hiçbir kimlik doğrulama veya şifre denemesi yapılmaz.
/// </summary>
public sealed class BannerAndHmiProbe : IProtocolProbe
{
    private static readonly int[] Ports = { 22, 3389, 5900, 5800, 2308, 20248 };

    // Standart ISO X.224 Connection Request (TPKT + COTP CR + RDP Negotiation Request) - 19 bayt, sıfır giriş denemesi
    private static readonly byte[] RdpX224ProbePacket =
    {
        0x03, 0x00, 0x00, 0x13, // TPKT v3, Length = 19
        0x0E,                   // X.224 Length = 14
        0xE0,                   // X.224 Connection Request (CR)
        0x00, 0x00,             // DST-REF
        0x00, 0x00,             // SRC-REF
        0x00,                   // Class 0
        0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00 // RDP_NEG_REQ (SSL | HYBRID)
    };

    public string ProtocolName => "SSH / RDP / VNC & HMI";
    public IReadOnlyList<int> DefinedPorts => Ports;

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        return config.EnableBannerAndHmiProbes &&
               !string.IsNullOrWhiteSpace(device.IpAddress) &&
               device.IpAddress != "0.0.0.0";
    }

    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(device.IpAddress, out var ip))
            return;

        int fastTimeout = Math.Min(config.SocketTimeoutMs, 800);

        // 1) SSH Banner (22/TCP)
        string? sshBanner = await ReadGreetingBannerAsync(device, ip, 22, 128, fastTimeout, cancellationToken);
        if (!string.IsNullOrWhiteSpace(sshBanner))
        {
            device.AddOpenPort(22);
            device.AddProtocol("SSH (22)");
            device.SetFinding("Banner / Uzak Erişim", "SSH Banner (22/TCP)", sshBanner);
        }

        // 2) RDP X.224 Ön El Sıkışma Kontrolü (3389/TCP)
        if (await CheckRdpX224Async(device, ip, fastTimeout, cancellationToken))
        {
            device.AddOpenPort(3389);
            device.AddProtocol("RDP (3389)");
            device.SetFinding("Banner / Uzak Erişim", "RDP Servisi (3389/TCP)", "Aktif (X.224 Connection Confirm Doğrulandı)");
        }

        // 3) VNC / Siemens Sm@rtServer RFB Banner (5900/TCP ve 5800/TCP)
        string? vncBanner = await ReadGreetingBannerAsync(device, ip, 5900, 24, fastTimeout, cancellationToken);
        if (!string.IsNullOrWhiteSpace(vncBanner))
        {
            device.AddOpenPort(5900);
            device.AddProtocol("VNC (5900)");
            device.SetFinding("Banner / Uzak Erişim", "VNC / Sm@rtServer Banner", vncBanner);
        }
        else if (await SocketProbeHelper.ProbeAndRecordTcpPortAsync(device, 5800, fastTimeout, cancellationToken))
        {
            device.AddProtocol("VNC-Web (5800)");
            device.SetFinding("Banner / Uzak Erişim", "VNC / Sm@rtServer Banner", "HTTP VNC Applet Portu (5800/TCP)");
        }

        // 4) Bilinen Operatör Paneli (HMI) Transfer Portu İzi (Salt TCP Bağlantı Kontrolü — Veri Gönderilmez)
        if (await SocketProbeHelper.ProbeAndRecordTcpPortAsync(device, 2308, 450, cancellationToken))
        {
            device.AddProtocol("HMI-Transfer (2308)");
            device.SetFinding("Banner / Uzak Erişim", "HMI Servis Portu", "Siemens WinCC / Comfort Panel Transfer Portu (2308/TCP)");
        }
        else if (await SocketProbeHelper.ProbeAndRecordTcpPortAsync(device, 20248, 450, cancellationToken))
        {
            device.AddProtocol("Weintek-HMI (20248)");
            device.SetFinding("Banner / Uzak Erişim", "HMI Servis Portu", "Weintek EasyBuilder HMI Servis Portu (20248/TCP)");
        }
    }

    private static async Task<string?> ReadGreetingBannerAsync(
        DiscoveredDevice device,
        IPAddress ip,
        int port,
        int maxBytes,
        int timeoutMs,
        CancellationToken ct)
    {
        using var tcp = new TcpClient(AddressFamily.InterNetwork);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);

        try
        {
            await tcp.ConnectAsync(ip, port, cts.Token);
            device.AddOpenPort(port);
            var stream = tcp.GetStream();
            byte[] buf = new byte[maxBytes];
            int n = await stream.ReadAsync(buf, cts.Token);
            if (n <= 0)
                return $"Port {port} Açık";

            string text = Encoding.ASCII.GetString(buf, 0, n)
                .Split(new[] { '\r', '\n', '\0' }, StringSplitOptions.RemoveEmptyEntries)
                .FirstOrDefault()?.Trim() ?? string.Empty;

            return string.IsNullOrWhiteSpace(text) ? $"Port {port} Açık" : text;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            device.AddFilteredPort(port);
            return null;
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            device.AddClosedPort(port);
            return null;
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.TimedOut)
        {
            device.AddFilteredPort(port);
            return null;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<bool> CheckRdpX224Async(DiscoveredDevice device, IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        using var tcp = new TcpClient(AddressFamily.InterNetwork);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);

        try
        {
            await tcp.ConnectAsync(ip, 3389, cts.Token);
            var stream = tcp.GetStream();
            await stream.WriteAsync(RdpX224ProbePacket, cts.Token);

            byte[] resp = new byte[19];
            int n = await stream.ReadAsync(resp, cts.Token);
            // TPKT 0x03 ve X.224 Connection Confirm (0xD0)
            return n >= 6 && resp[0] == 0x03 && (resp[5] & 0xF0) == 0xD0;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            device.AddFilteredPort(3389);
            return false;
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            device.AddClosedPort(3389);
            return false;
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.TimedOut)
        {
            device.AddFilteredPort(3389);
            return false;
        }
        catch
        {
            return false;
        }
    }
}
