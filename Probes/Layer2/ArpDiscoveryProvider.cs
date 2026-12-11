using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using PacketDotNet;
using SharpPcap;

namespace ATSisNetworkScanningSystem.Probes.Layer2;

/// <summary>
/// Alt ağdaki aktif IP-MAC eşleşmelerini salt-okunur ARP (0x0806) ile keşfeder.
/// Npcap mevcutsa ham Ethernet çerçevesi (SharpPcap + PacketDotNet), mevcut değilse
/// hız sınırlamalı Windows IP Helper SendARP yedek mekanizmasını kullanır.
/// </summary>
public sealed class ArpDiscoveryProvider : ILayer2DiscoveryProvider
{
    private readonly OfflineLookupService _lookupService;

    public ArpDiscoveryProvider(OfflineLookupService lookupService)
    {
        _lookupService = lookupService;
    }

    public string ProtocolName => "ARP";
    public bool RequiresNpcap => false;

    public bool IsEnabled(ScanConfig config) => config.EnableArp;

    public async Task DiscoverAsync(
        ScanConfig config,
        bool isNpcapAvailable,
        Action<DiscoveredDevice> onDeviceDiscovered,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (config.SelectedAdapter is null)
        {
            onLog(new LogEntry
            {
                Severity = LogSeverity.Error,
                Module = "ARP",
                Message = "Seçili ağ adaptörü bulunamadı."
            });
            return;
        }

        if (!CidrHelper.TryExpandTargets(config.TargetCidr, out var targetIps, out var cidrError))
        {
            onLog(new LogEntry
            {
                Severity = LogSeverity.Error,
                Module = "ARP",
                Message = cidrError
            });
            return;
        }

        var targetSet = new HashSet<string>(targetIps.Select(ip => ip.ToString()), StringComparer.OrdinalIgnoreCase);

        bool canUseRawPcap = isNpcapAvailable && !string.IsNullOrWhiteSpace(config.SelectedAdapter.PcapDeviceName);
        if (canUseRawPcap)
        {
            var rawSucceeded = await DiscoverViaRawEthernetArpAsync(
                config,
                targetIps,
                targetSet,
                onDeviceDiscovered,
                onLog,
                cancellationToken);

            if (rawSucceeded)
                return;
        }

        await DiscoverViaWindowsSendArpAsync(
            config,
            targetIps,
            onDeviceDiscovered,
            onLog,
            cancellationToken);
    }

    private async Task<bool> DiscoverViaRawEthernetArpAsync(
        ScanConfig config,
        IReadOnlyList<IPAddress> targetIps,
        HashSet<string> targetSet,
        Action<DiscoveredDevice> onDeviceDiscovered,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        var adapter = config.SelectedAdapter!;
        ILiveDevice? liveDevice = null;

        try
        {
            liveDevice = CaptureDeviceList.Instance
                .FirstOrDefault(d => string.Equals(d.Name, adapter.PcapDeviceName, StringComparison.OrdinalIgnoreCase));

            if (liveDevice is null)
                return false;

            var localIp = IPAddress.Parse(adapter.IpAddress);
            var localMac = PhysicalAddress.Parse(adapter.MacAddress.Replace(":", "-"));
            var broadcastMac = PhysicalAddress.Parse("FF-FF-FF-FF-FF-FF");
            var zeroMac = PhysicalAddress.Parse("00-00-00-00-00-00");
            var seenIps = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

            onLog(new LogEntry
            {
                Severity = LogSeverity.Info,
                Module = "ARP (L2)",
                Message = $"Npcap ham Ethernet ARP taraması başlatıldı ({targetIps.Count} hedef IP, EtherType 0x0806)."
            });

            liveDevice.Open(DeviceModes.Promiscuous | DeviceModes.MaxResponsiveness, 250);
            liveDevice.Filter = "arp";

            PacketArrivalEventHandler handler = (_, e) =>
            {
                try
                {
                    var rawCapture = e.GetPacket();
                    var packet = Packet.ParsePacket(rawCapture.LinkLayerType, rawCapture.Data);
                    var arpPacket = packet.Extract<ArpPacket>();
                    if (arpPacket is null)
                        return;

                    var senderIp = arpPacket.SenderProtocolAddress?.ToString();
                    var senderMacBytes = arpPacket.SenderHardwareAddress?.GetAddressBytes();
                    if (string.IsNullOrWhiteSpace(senderIp) || senderMacBytes is null || senderMacBytes.Length < 6)
                        return;

                    if (senderIp == "0.0.0.0" || !targetSet.Contains(senderIp))
                        return;

                    if (!seenIps.TryAdd(senderIp, 1))
                        return;

                    var formattedMac = string.Join(":", senderMacBytes.Take(6).Select(b => b.ToString("X2")));
                    EmitArpDevice(senderIp, formattedMac, "Npcap Ethernet 0x0806", onDeviceDiscovered);
                }
                catch
                {
                    // Bozuk çerçeveleri sessizce yoksay
                }
            };

            liveDevice.OnPacketArrival += handler;
            liveDevice.StartCapture();

            try
            {
                // Yerel adaptörün kendisini de envantere ekle (targetSet içindeyse)
                if (targetSet.Contains(adapter.IpAddress) && seenIps.TryAdd(adapter.IpAddress, 1))
                {
                    EmitArpDevice(adapter.IpAddress, adapter.MacAddress, "Yerel Ağ Adaptörü", onDeviceDiscovered);
                }

                // OT otomatik trafik bütçesine göre hız sınırlamalı ARP Request gönderimi
                int batchSize = Math.Clamp(config.ArpBatchSize, 1, 24);
                int batchDelayMs = Math.Clamp(config.ArpBatchDelayMs, 20, 1000);
                int count = 0;

                foreach (var targetIp in targetIps)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    if (targetIp.Equals(localIp))
                        continue;

                    var arpRequest = new ArpPacket(
                        ArpOperation.Request,
                        targetHardwareAddress: zeroMac,
                        targetProtocolAddress: targetIp,
                        senderHardwareAddress: localMac,
                        senderProtocolAddress: localIp);

                    var ethernetFrame = new EthernetPacket(
                        sourceHardwareAddress: localMac,
                        destinationHardwareAddress: broadcastMac,
                        ethernetType: EthernetType.Arp)
                    {
                        PayloadPacket = arpRequest
                    };

                    if (liveDevice is IInjectionDevice injectionDevice)
                    {
                        injectionDevice.SendPacket(ethernetFrame);
                    }

                    count++;
                    if (count % batchSize == 0 || count == targetIps.Count)
                    {
                        double frac = Math.Clamp((double)count / Math.Max(1, targetIps.Count), 0.0, 0.94);
                        config.OnPhaseSubProgress?.Invoke(frac, $"ARP Keşfi ({count}/{targetIps.Count} IP, bulunan: {seenIps.Count})...");
                        if (count < targetIps.Count)
                            await Task.Delay(batchDelayMs, cancellationToken);
                    }
                }

                config.OnPhaseSubProgress?.Invoke(0.95, $"ARP geç yanıtları dinleniyor (bulunan: {seenIps.Count})...");
                // Geç gelen ARP yanıtlarını toplamak için soket timeout süresi kadar dinle
                await Task.Delay(config.SocketTimeoutMs, cancellationToken);
                config.OnPhaseSubProgress?.Invoke(1.0, $"ARP tamamlandı ({seenIps.Count} cihaz).");
            }
            finally
            {
                try
                {
                    liveDevice.StopCapture();
                }
                catch
                {
                    // Kapatma sırasındaki kesintileri yoksay
                }
                liveDevice.OnPacketArrival -= handler;
            }

            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "ARP (L2)",
                Message = $"Ham ARP taraması tamamlandı: {seenIps.Count} aktif cihaz bulundu."
            });

            return true;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            onLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "ARP (L2)",
                Message = $"Npcap ham ARP açılamadı ({ex.Message}); Layer 3 SendARP moduna geçiliyor."
            });
            return false;
        }
        finally
        {
            try
            {
                liveDevice?.Close();
            }
            catch
            {
                // Yoksay
            }
        }
    }

    private async Task DiscoverViaWindowsSendArpAsync(
        ScanConfig config,
        IReadOnlyList<IPAddress> targetIps,
        Action<DiscoveredDevice> onDeviceDiscovered,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        onLog(new LogEntry
        {
            Severity = LogSeverity.Info,
            Module = "ARP (L3 Fallback)",
            Message = $"Windows IP Helper SendARP taraması başlatıldı ({targetIps.Count} hedef, Eşzamanlılık: {config.MaxConcurrency})."
        });

        int discoveredCount = 0;
        int completedIps = 0;
        int totalIps = Math.Max(1, targetIps.Count);
        uint srcIpUint = 0;
        if (config.SelectedAdapter is not null && IPAddress.TryParse(config.SelectedAdapter.IpAddress, out var srcIp))
        {
            srcIpUint = BitConverter.ToUInt32(srcIp.GetAddressBytes(), 0);
        }

        using var semaphore = new SemaphoreSlim(config.MaxConcurrency, config.MaxConcurrency);
        var tasks = targetIps.Select(async targetIp =>
        {
            await semaphore.WaitAsync(cancellationToken);
            try
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (config.SelectedAdapter is not null &&
                    string.Equals(targetIp.ToString(), config.SelectedAdapter.IpAddress, StringComparison.OrdinalIgnoreCase))
                {
                    Interlocked.Increment(ref discoveredCount);
                    EmitArpDevice(config.SelectedAdapter.IpAddress, config.SelectedAdapter.MacAddress, "Yerel Ağ Adaptörü", onDeviceDiscovered);
                    return;
                }

                uint destIpUint = BitConverter.ToUInt32(targetIp.GetAddressBytes(), 0);
                var macBuffer = new byte[6];
                int macLen = macBuffer.Length;

                int hr = await Task.Run(() => NativeMethods.SendARP(destIpUint, srcIpUint, macBuffer, ref macLen), cancellationToken);
                if (hr == 0 && macLen >= 6)
                {
                    var formattedMac = string.Join(":", macBuffer.Take(6).Select(b => b.ToString("X2")));
                    if (formattedMac != "00:00:00:00:00:00")
                    {
                        Interlocked.Increment(ref discoveredCount);
                        EmitArpDevice(targetIp.ToString(), formattedMac, "Windows SendARP (iphlpapi)", onDeviceDiscovered);
                    }
                }
            }
            finally
            {
                int done = Interlocked.Increment(ref completedIps);
                if (done % 4 == 0 || done == totalIps)
                {
                    config.OnPhaseSubProgress?.Invoke(
                        (double)done / totalIps,
                        $"ARP (SendARP) ({done}/{totalIps} IP, bulunan: {Volatile.Read(ref discoveredCount)})...");
                }
                semaphore.Release();
            }
        });

        await Task.WhenAll(tasks);

        onLog(new LogEntry
        {
            Severity = LogSeverity.Success,
            Module = "ARP (L3 Fallback)",
            Message = $"SendARP taraması tamamlandı: {discoveredCount} aktif cihaz bulundu."
        });
    }

    private void EmitArpDevice(
        string ipAddress,
        string macAddress,
        string sourceMethod,
        Action<DiscoveredDevice> onDeviceDiscovered)
    {
        var normalizedMac = DiscoveredDevice.NormalizeMac(macAddress);
        var macAnalysis = _lookupService.AnalyzeMac(normalizedMac);

        var device = new DiscoveredDevice
        {
            IpAddress = ipAddress,
            MacAddress = normalizedMac,
            OuiVendor = macAnalysis.Vendor,
            IsRandomizedMac = macAnalysis.IsRandomizedLaa,
            IsVirtualMachine = macAnalysis.IsVirtualMachine,
            Manufacturer = Core.Fingerprinting.ClassificationRules.IsValidManufacturerValue(macAnalysis.Vendor)
                ? macAnalysis.Vendor
                : string.Empty,
            Category = macAnalysis.CategoryHint,
            OperatingState = "Online"
        };

        device.RecordObservedIp(ipAddress);
        device.AddProtocol("ARP");
        device.SetFinding("Layer 2 / ARP", "IP Adresi", ipAddress);
        device.SetFinding("Layer 2 / ARP", "MAC Adresi", normalizedMac);
        device.SetFinding("Layer 2 / ARP", "Keşif Yöntemi", sourceMethod);
        if (!string.IsNullOrWhiteSpace(macAnalysis.Vendor))
        {
            device.SetFinding("Layer 2 / ARP", "OUI Üretici", macAnalysis.Vendor);
        }

        onDeviceDiscovered(device);
    }

    private static class NativeMethods
    {
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        public static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref int phyAddrLen);
    }
}
