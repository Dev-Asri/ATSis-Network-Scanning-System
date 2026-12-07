using System.Buffers.Binary;
using System.Collections.Concurrent;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using SharpPcap;

namespace ATSisNetworkScanningSystem.Probes.Layer2;

/// <summary>
/// Gerçek zamanlı hareket kontrol (Motion) ağları için %100 PASİF Layer 2 dinleme modülü:
///   - EtherCAT (EtherType 0x88A4)
///   - SERCOS III (EtherType 0x88CD)
///   - Ethernet POWERLINK (EtherType 0x88AB)
///
/// KRİTİK OT GÜVENLİK KURALI:
/// Canlı bir EtherCAT/SERCOS/POWERLINK hattına dışarıdan aktif sorgu çerçevesi (BRD / SII EEPROM)
/// ASLA basılmaz; Distributed Clocks senkronizasyonunu bozmamak için yalnızca pasif çerçeve yakalama yapılır.
/// </summary>
public sealed class PassiveMotionBusProvider : ILayer2DiscoveryProvider
{
    private const ushort EtherTypeEtherCat = 0x88A4;
    private const ushort EtherTypeSercosIii = 0x88CD;
    private const ushort EtherTypePowerlink = 0x88AB;
    private const ushort EtherTypeVlan8021Q = 0x8100;

    private readonly OfflineLookupService _lookupService;

    public PassiveMotionBusProvider(OfflineLookupService lookupService)
    {
        _lookupService = lookupService;
    }

    public string ProtocolName => "Pasif Motion Bus (EtherCAT/SERCOS/POWERLINK)";
    public bool RequiresNpcap => true;

    public bool IsEnabled(ScanConfig config) => config.EnablePassiveMotion;

    public async Task DiscoverAsync(
        ScanConfig config,
        bool isNpcapAvailable,
        Action<DiscoveredDevice> onDeviceDiscovered,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (!isNpcapAvailable || config.SelectedAdapter is null || string.IsNullOrWhiteSpace(config.SelectedAdapter.PcapDeviceName))
            return;

        ILiveDevice? liveDevice = null;
        try
        {
            liveDevice = CaptureDeviceList.Instance
                .FirstOrDefault(d => string.Equals(d.Name, config.SelectedAdapter.PcapDeviceName, StringComparison.OrdinalIgnoreCase));

            if (liveDevice is null)
                return;

            var seenMotionNodes = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            liveDevice.Open(DeviceModes.Promiscuous | DeviceModes.MaxResponsiveness, 200);
            liveDevice.Filter =
                "ether proto 0x88a4 or ether proto 0x88cd or ether proto 0x88ab or " +
                "(vlan and (ether proto 0x88a4 or ether proto 0x88cd or ether proto 0x88ab))";

            PacketArrivalEventHandler handler = (_, e) =>
            {
                try
                {
                    var raw = e.GetPacket().Data;
                    if (raw.Length < 18)
                        return;

                    string srcMac = string.Join(":", raw.Skip(6).Take(6).Select(b => b.ToString("X2")));
                    if ((raw[6] & 0x01) != 0) // Multicast/Broadcast kaynak MAC ise geç
                        return;

                    ushort etherType = BinaryPrimitives.ReadUInt16BigEndian(raw.AsSpan(12, 2));
                    if (etherType is EtherTypeVlan8021Q or 0x88A8)
                        etherType = BinaryPrimitives.ReadUInt16BigEndian(raw.AsSpan(16, 2));

                    string? protoLabel = etherType switch
                    {
                        EtherTypeEtherCat => "EtherCAT (0x88A4)",
                        EtherTypeSercosIii => "SERCOS III (0x88CD)",
                        EtherTypePowerlink => "Ethernet POWERLINK (0x88AB)",
                        _ => null
                    };

                    if (protoLabel is null || !seenMotionNodes.TryAdd(srcMac, protoLabel))
                        return;

                    var macAnalysis = _lookupService.AnalyzeMac(srcMac);
                    var dev = new DiscoveredDevice
                    {
                        IpAddress = "0.0.0.0",
                        MacAddress = srcMac,
                        OuiVendor = macAnalysis.Vendor,
                        Manufacturer = macAnalysis.Vendor,
                        Category = DeviceCategory.Drive,
                        OperatingState = $"{protoLabel} Gerçek Zamanlı Trafik"
                    };

                    dev.AddProtocol(protoLabel);
                    dev.SetFinding("Motion Bus (Pasif)", "Hareket Kontrol Protokolü", protoLabel);
                    dev.SetFinding("Motion Bus (Pasif)", "Kaynak MAC", srcMac);
                    dev.SetFinding("Motion Bus (Pasif)", "Güvenlik Modu", "%100 Pasif Dinleme (Canlı Hatta Paket Enjekte Edilmedi)");

                    onDeviceDiscovered(dev);
                }
                catch
                {
                    // Yoksay
                }
            };

            liveDevice.OnPacketArrival += handler;
            liveDevice.StartCapture();

            try
            {
                await Task.Delay(1400, cancellationToken);
            }
            finally
            {
                try { liveDevice.StopCapture(); } catch { }
                liveDevice.OnPacketArrival -= handler;
            }

            if (seenMotionNodes.Count > 0)
            {
                onLog(new LogEntry
                {
                    Severity = LogSeverity.Success,
                    Module = "Motion Bus",
                    Message = $"Pasif Motion dinleyici {seenMotionNodes.Count} gerçek zamanlı EtherCAT/SERCOS/POWERLINK düğümü tespit etti."
                });
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            // Yoksay
        }
        finally
        {
            try { liveDevice?.Close(); } catch { }
        }
    }
}
