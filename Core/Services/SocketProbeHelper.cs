using System.IO;
using System.Net;
using System.Net.Sockets;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Core.Services;

public enum TcpPortProbeState
{
    Open,
    ClosedRst,
    FilteredTimeout,
    Unreachable
}

public static class SocketProbeHelper
{
    public static async Task<TcpPortProbeState> ProbeTcpPortAsync(
        string ipAddress,
        int port,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(ipAddress, out var ip))
            return TcpPortProbeState.Unreachable;

        using var tcpClient = new TcpClient(AddressFamily.InterNetwork);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeoutMs);

        try
        {
            await tcpClient.ConnectAsync(ip, port, cts.Token);
            return tcpClient.Connected ? TcpPortProbeState.Open : TcpPortProbeState.FilteredTimeout;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return TcpPortProbeState.FilteredTimeout;
        }
        catch (SocketException sex)
        {
            return sex.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => TcpPortProbeState.ClosedRst,
                SocketError.TimedOut => TcpPortProbeState.FilteredTimeout,
                _ => TcpPortProbeState.Unreachable
            };
        }
        catch (IOException)
        {
            return TcpPortProbeState.FilteredTimeout;
        }
    }

    public static async Task<bool> ProbeAndRecordTcpPortAsync(
        DiscoveredDevice device,
        int port,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        var state = await ProbeTcpPortAsync(device.IpAddress, port, timeoutMs, cancellationToken);
        switch (state)
        {
            case TcpPortProbeState.Open:
                device.AddOpenPort(port);
                return true;
            case TcpPortProbeState.ClosedRst:
                device.AddClosedPort(port);
                return false;
            case TcpPortProbeState.FilteredTimeout:
                device.AddFilteredPort(port);
                return false;
            default:
                return false;
        }
    }

    public static async Task<bool> IsTcpPortOpenAsync(
        string ipAddress,
        int port,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        return await ProbeTcpPortAsync(ipAddress, port, timeoutMs, cancellationToken) == TcpPortProbeState.Open;
    }
}
