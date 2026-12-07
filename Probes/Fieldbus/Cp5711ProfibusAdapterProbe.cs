using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Probes.Fieldbus;

/// <summary>
/// Fiziksel USB / PCI PROFIBUS RS-485 saha adaptörleri (Siemens CP5711, PC Adapter USB A2, Softing PROFIusb)
/// için sürücü soyutlama eklenti sözleşmesi.
/// </summary>
public interface IProfibusHardwareAdapterDriver
{
    string AdapterModel { get; }
    bool IsAdapterPresent();

    /// <summary>
    /// 0..126 PROFIBUS FDL adres aralığında salt-okunur LiveList ve Slave Diagnostik (Ident_Number) taraması yapar.
    /// </summary>
    Task<IReadOnlyList<(int Address, ushort IdentNumber, bool IsMaster)>> ScanBusAddressesAsync(
        int baudRateKbps,
        CancellationToken cancellationToken);
}

/// <summary>
/// CP5711 / Softing / PC Adapter USB donanım adaptörü üzerinden doğrudan RS-485 PROFIBUS (0..126)
/// taraması yapacak eklenti noktası. Üretici SDK DLL'i (SIMATIC NET S7online / Softing PAP API)
/// yüklendiğinde IProfibusHardwareAdapterDriver uygulanarak etkinleştirilir.
/// </summary>
public sealed class Cp5711ProfibusAdapterProbe : IFieldbusGatewayProbe
{
    private readonly OfflineLookupService _lookupService;
    private readonly IProfibusHardwareAdapterDriver? _driver;

    public Cp5711ProfibusAdapterProbe(
        OfflineLookupService lookupService,
        IProfibusHardwareAdapterDriver? driver = null)
    {
        _lookupService = lookupService;
        _driver = driver;
    }

    public string ProbeName => "PROFIBUS Donanım Adaptörü (CP5711 / PC Adapter USB / Softing)";
    public bool RequiresHardwareAdapter => true;

    public bool CanInspect(DiscoveredDevice gatewayDevice, ScanConfig config)
    {
        return config.EnableProfibusSzl && _driver is not null && _driver.IsAdapterPresent();
    }

    public async Task<IReadOnlyList<ProfibusStationInfo>> ProbeFieldbusAsync(
        DiscoveredDevice gatewayDevice,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (_driver is null)
        {
            throw new NotImplementedException(
                "Fiziksel PROFIBUS USB donanım adaptörü sürücüsü (CP5711 / Softing / PC Adapter USB - S7online/FDL API) " +
                "henüz bağlanmadı. Ethernet üzerinden bağlı Siemens PLC'ler için S7ProfibusSzlGatewayProbe kullanılmaktadır.");
        }

        var rawNodes = await _driver.ScanBusAddressesAsync(1500, cancellationToken);
        var stations = new List<ProfibusStationInfo>(rawNodes.Count);

        foreach (var (addr, identNo, isMaster) in rawNodes.Where(n => n.Address is >= 0 and <= 126))
        {
            var (vendor, model, _) = _lookupService.LookupProfibusGsd(identNo);
            stations.Add(new ProfibusStationInfo
            {
                StationAddress = addr,
                MasterSystemId = 1,
                IdentNumber = identNo,
                VendorName = vendor,
                ModelName = isMaster ? $"PROFIBUS Master ({model})" : model,
                IsConfigured = true,
                IsActive = true,
                HasFault = false,
                StatusSummary = isMaster ? "FDL Master (Token Ring)" : "FDL Slave Aktif"
            });
        }

        return stations;
    }
}
