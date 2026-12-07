using System.Text.RegularExpressions;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;

namespace ATSisNetworkScanningSystem.Core.Fingerprinting;

/// <summary>
/// Sınıflandırma sırasında tarayıcı makinenin yerel ağ bağlamını (varsayılan ağ geçidi ve yerel NIC IP/MAC) taşır.
/// </summary>
public sealed class ClassificationContext
{
    public IReadOnlyCollection<string> DefaultGatewayIps { get; init; } = Array.Empty<string>();
    public IReadOnlyCollection<string> LocalMachineIps { get; init; } = Array.Empty<string>();
    public IReadOnlyCollection<string> LocalMachineMacs { get; init; } = Array.Empty<string>();

    public static ClassificationContext Empty { get; } = new();
}

/// <summary>
/// Öncelik sıralı tam kapsamlı OT / IT Cihaz Sınıflandırma Kural Motoru (G1–G9, G15).
/// Tüm sabit listeler ClassificationRules modülünden okunur.
/// </summary>
public sealed partial class DeviceClassifier
{
    private readonly OfflineLookupService _lookupService;

    public DeviceClassifier(OfflineLookupService lookupService)
    {
        _lookupService = lookupService;
    }

    public void Classify(DiscoveredDevice device, ClassificationContext? context = null)
    {
        context ??= ClassificationContext.Empty;

        DeviceCategory ouiCategoryHint = DeviceCategory.Unknown;
        string ouiVendor = string.Empty;
        bool rawLaaBitSet = false;
        string derivedOuiPrefix = string.Empty;
        string derivedOuiVendor = string.Empty;

        // --- 1. MAC OUI, RASTGELE/YEREL MAC (LAA), TÜRETİLMİŞ OUI VE SANAL MAKİNE (VM) ANALİZİ (G3) ---
        if (!string.IsNullOrWhiteSpace(device.MacAddress))
        {
            device.MacAddress = DiscoveredDevice.NormalizeMac(device.MacAddress);
            var macAnalysis = _lookupService.AnalyzeMac(device.MacAddress);
            ouiVendor = macAnalysis.Vendor;
            ouiCategoryHint = macAnalysis.CategoryHint;
            rawLaaBitSet = macAnalysis.IsRandomizedLaa;
            derivedOuiPrefix = macAnalysis.DerivedOuiPrefix;
            derivedOuiVendor = macAnalysis.DerivedOuiVendor;
            device.IsRandomizedMac = macAnalysis.IsRandomizedLaa;
            device.IsVirtualMachine = macAnalysis.IsVirtualMachine;
            device.DerivedOuiPrefix = derivedOuiPrefix;
            device.DerivedOuiVendor = derivedOuiVendor;

            if (!string.IsNullOrWhiteSpace(ouiVendor))
            {
                device.OuiVendor = ouiVendor;
                device.SetFinding("Layer 2 / ARP", "OUI Üretici", ouiVendor);
            }

            device.SetFinding("Layer 2 / ARP", "Rastgele / Yerel MAC (LAA)", device.IsRandomizedMac ? "Evet (LAA Bit=1)" : "Hayır (Global IEEE OUI)");
            if (rawLaaBitSet && !string.IsNullOrWhiteSpace(derivedOuiVendor))
                device.SetFinding("Layer 2 / ARP", "Türetilmiş OUI", $"{derivedOuiPrefix} ({derivedOuiVendor})");

            if (device.IsVirtualMachine)
                device.SetFinding("Layer 2 / ARP", "Sanal Makine (VM)", "Evet (Sanal NIC OUI)");
        }

        if (!string.IsNullOrWhiteSpace(device.IpAddress) && device.IpAddress != "0.0.0.0")
            device.RecordObservedIp(device.IpAddress);

        var findings = device.SnapshotFindings();
        var protocols = device.SnapshotProtocols();
        var openPorts = device.SnapshotOpenPorts();
        var closedPorts = device.SnapshotClosedPorts();
        var filteredPorts = device.SnapshotFilteredPorts();

        // --- 2. WEB TITLE, TLS SERTİFİKA CN VE PROFINET METADATA İZOLASYONU (G2) ---
        PopulateIsolatedMetadataFields(device, findings);

        // --- 3. HOSTNAME (KISA AD), FIRMWARE VE PLACEHOLDER-TEMİZ SERİ NO (G4, G7, G11) ---
        EnrichFirmwareSerialAndCleanHostname(device, findings);

        // --- 4. DOĞRULANMIŞ DONANIM MODELİ / SİPARİŞ KODU (MLFB) (G4, G7) ---
        string? verifiedModel = ResolveVerifiedHardwareModel(device, findings);
        if (!string.IsNullOrWhiteSpace(verifiedModel) && !ClassificationRules.IsPlaceholderModel(verifiedModel))
            device.ModelOrOrderCode = verifiedModel;
        else if (ClassificationRules.IsPlaceholderModel(device.ModelOrOrderCode))
            device.ModelOrOrderCode = string.Empty;

        // --- 5. İŞLETİM SİSTEMİ (G7) ---
        device.OperatingSystem = ResolveOperatingSystem(device, findings);

        // --- 6. CİHAZ KATEGORİSİ, SAYISAL GÜVEN SKORU VE KANIT LİSTELİ GEREKÇE (G2, G3, G8, G9, G15) ---
        bool hasRealPlcMlfb = HasVerifiedPlcHardwareCode(findings, device.ModelOrOrderCode);
        string portNote = BuildPortStatusNote(openPorts, closedPorts, filteredPorts);

        var (category, score, reason) = DetermineCategoryAndConfidence(
            device,
            findings,
            protocols,
            openPorts,
            ouiCategoryHint,
            hasRealPlcMlfb,
            portNote,
            context);

        device.Category = category;
        device.ConfidenceScoreValue = score;
        device.ConfidenceLevel = ClassificationRules.ConfidenceLevelFromScore(score);
        device.ConfidenceScore = score.ToString();
        device.ClassificationReason = reason;

        // --- 6b. KANITA VE KATEGORİYE DAYALI ROLLER (Ağ Cihazları + SCADA/HMI + Tarayıcı Makine) ---
        UpdateEvidenceBasedRoles(device, findings, context, category);

        // --- 6c. LAA / SANAL-PROXY MAC KESİNLEŞTİRME ---
        FinalizeLaaVirtualProxyMac(device, findings, rawLaaBitSet, derivedOuiPrefix, derivedOuiVendor, category);

        // --- 6d. TCP TARAMA ÖZETİ ([TCP Tarama]) — Açık port varsa "yanıt yok" yazılmaz, eski kayıt temizlenir ---
        RecordTcpScanSummary(device, openPorts, closedPorts, filteredPorts);

        // --- 7. ÜRETİCİ ÖNCELİK ZİNCİRİ VE TUTARLI GÜVENLİK / ÇELİŞKİ UYARILARI (G3, G4, G5) ---
        device.Manufacturer = ResolveManufacturer(device, findings, ouiVendor, derivedOuiVendor, category);
        EvaluateSecurityWarnings(device, findings);

        // --- 8. S7 GÜVENLİK SÜTUNU HİJYENİ (G6) ---
        if (!protocols.Contains("S7comm (102)") &&
            !protocols.Contains("ISO-on-TCP (102)"))
        {
            // COTP reddedildiyse (ISO-on-TCP doğrulanamadı) S7 Güvenlik sütunu boş kalır
            device.S7SecurityMode = string.Empty;
        }

        // --- 9. ÇALIŞMA DURUMU VE ÇALIŞMA DURUMU KANITI (G9) ---
        device.PresenceEvidence = BuildPresenceEvidence(device, findings, protocols, openPorts, closedPorts);

        if (findings.TryGetValue("Siemens S7comm", out var s7State) &&
            s7State.TryGetValue("CPU Çalışma Durumu", out var cpuRunStop) &&
            !string.IsNullOrWhiteSpace(cpuRunStop))
        {
            device.OperatingState = cpuRunStop;
        }
        else if (string.IsNullOrWhiteSpace(device.OperatingState))
        {
            device.OperatingState = device.IpAddress == "0.0.0.0" ? "IP Atanmamış (L2)" : "Online";
        }
    }

    private static void PopulateIsolatedMetadataFields(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings)
    {
        if (findings.TryGetValue("HTTP / TLS", out var http))
        {
            // HTTPS başlıkları HTTP'den önceliklidir; geçici/jenerik başlıklar (Opening..., IIS Windows vb.) asla sütuna yazılmaz (G2)
            string? bestTitle = http
                .Where(kv => kv.Key.Contains("HTML <title>", StringComparison.OrdinalIgnoreCase) &&
                             (kv.Key.Contains("HTTPS", StringComparison.OrdinalIgnoreCase) ||
                              kv.Key.Contains("8443", StringComparison.OrdinalIgnoreCase)))
                .Select(kv => kv.Value)
                .FirstOrDefault(v => !ClassificationRules.IsTransientWebTitle(v));

            if (string.IsNullOrWhiteSpace(bestTitle))
            {
                bestTitle = http
                    .Where(kv => kv.Key.Contains("HTML <title>", StringComparison.OrdinalIgnoreCase) &&
                                 !kv.Key.Contains("HTTPS", StringComparison.OrdinalIgnoreCase))
                    .Select(kv => kv.Value)
                    .FirstOrDefault(v => !ClassificationRules.IsTransientWebTitle(v));
            }

            if (!string.IsNullOrWhiteSpace(bestTitle))
                device.WebTitle = TrimSingleLine(bestTitle, 90);
            else if (ClassificationRules.IsTransientWebTitle(device.WebTitle))
                device.WebTitle = string.Empty;

            if (string.IsNullOrWhiteSpace(device.TlsCommonName) &&
                http.TryGetValue("TLS Sertifika CN", out var tlsCn) &&
                !string.IsNullOrWhiteSpace(tlsCn))
            {
                device.TlsCommonName = tlsCn.Trim();
            }
        }
        else if (ClassificationRules.IsTransientWebTitle(device.WebTitle))
        {
            device.WebTitle = string.Empty;
        }

        if (findings.TryGetValue("PROFINET DCP", out var dcp))
        {
            if (string.IsNullOrWhiteSpace(device.ProfinetVendorId) && dcp.TryGetValue("Vendor ID", out var vid))
                device.ProfinetVendorId = vid;
            if (string.IsNullOrWhiteSpace(device.ProfinetDeviceId) && dcp.TryGetValue("Device ID", out var did))
                device.ProfinetDeviceId = did;
            if (string.IsNullOrWhiteSpace(device.ProfinetRole) && dcp.TryGetValue("Device Role", out var role))
                device.ProfinetRole = role;
        }
    }

    private static bool HasVerifiedPlcHardwareCode(
        Dictionary<string, Dictionary<string, string>> findings,
        string currentModel)
    {
        string im0Order = GetVal(findings, "PROFINET I&M", "OrderID (MLFB)");
        string s7Mlfb = GetVal(findings, "Siemens S7comm", "Sipariş Kodu (MLFB)");
        string combined = $"{im0Order} {s7Mlfb} {currentModel}".ToUpperInvariant();

        return combined.Contains("6ES7") ||
               combined.Contains("6AG1") ||
               combined.Contains("6GK5") ||
               combined.Contains("6GK1") ||
               combined.Contains("6SL3") ||
               combined.Contains("6AV2") ||
               combined.Contains("6AV6");
    }

    private static string ResolveOperatingSystem(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings)
    {
        string smbOs = GetVal(findings, "SMB / NTLMSSP", "Windows Sürümü");
        string smbServerType = GetVal(findings, "SMB / NTLMSSP", "SMB Sunucu Türü");
        string ssdpServer = GetVal(findings, "mDNS / SSDP", "SSDP Server");

        // OpenWrt / Linux bilgisi SSDP Server başlığından geliyorsa (G12d uyumlu)
        if (!string.IsNullOrWhiteSpace(ssdpServer) && ssdpServer.Contains("OpenWrt", StringComparison.OrdinalIgnoreCase))
        {
            var m = OpenWrtKernelRegex().Match(ssdpServer);
            if (m.Success)
                return $"OpenWrt (Linux {m.Groups[1].Value})";
            return "OpenWrt (Linux)";
        }

        if (smbServerType.Contains("Samba", StringComparison.OrdinalIgnoreCase) ||
            smbOs.Contains("Samba", StringComparison.OrdinalIgnoreCase))
        {
            return "Linux / Gömülü (Samba)";
        }

        if (!string.IsNullOrWhiteSpace(smbOs))
            return smbOs;

        string adsOs = GetVal(findings, "Beckhoff ADS", "OS Bilgisi");
        if (!string.IsNullOrWhiteSpace(adsOs))
            return adsOs;

        string sshBanner = GetVal(findings, "Banner / Uzak Erişim", "SSH Banner (22/TCP)");
        if (!string.IsNullOrWhiteSpace(sshBanner))
        {
            if (sshBanner.Contains("Ubuntu", StringComparison.OrdinalIgnoreCase)) return "Ubuntu Linux";
            if (sshBanner.Contains("Debian", StringComparison.OrdinalIgnoreCase)) return "Debian Linux";
            if (sshBanner.Contains("Windows", StringComparison.OrdinalIgnoreCase)) return "Windows";
            if (sshBanner.Contains("OpenSSH", StringComparison.OrdinalIgnoreCase) && device.IcmpTtl is > 0 and <= 64)
                return "Linux (Gömülü)";
        }

        string mdnsHost = GetVal(findings, "mDNS / SSDP", "mDNS Hostname");
        string mdnsServices = GetVal(findings, "mDNS / SSDP", "mDNS Servisleri");
        if (mdnsHost.Contains("android", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(device.Hostname, "Android", StringComparison.OrdinalIgnoreCase) ||
            (mdnsServices.Contains("_mi-connect._udp", StringComparison.OrdinalIgnoreCase) && device.IcmpTtl is > 0 and <= 64))
        {
            return "Android";
        }

        return string.Empty;
    }

    private static void UpdateEvidenceBasedRoles(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings,
        ClassificationContext context,
        DeviceCategory category)
    {
        var roles = new List<string>();

        // 0) Ağ cihazları ve mobil istemciler için kategoriye dayalı roller
        if (category == DeviceCategory.Gateway)
        {
            roles.Add("Ağ Geçidi (Router / NAT)");
        }
        else if (category == DeviceCategory.AccessPointRepeater)
        {
            string repText = string.Join(" ",
                device.ModelOrOrderCode,
                device.Hostname,
                device.DnsPtrName,
                device.TlsCommonName,
                device.WebTitle);
            bool isRepeater = repText.Contains("repeater", StringComparison.OrdinalIgnoreCase) ||
                              repText.Contains("extender", StringComparison.OrdinalIgnoreCase) ||
                              ClassificationRules.IsRepeaterEvidence(repText, out _);
            roles.Add(isRepeater ? "Wi-Fi Menzil Genişletici (Repeater)" : "Access Point");
        }
        else if (category == DeviceCategory.MobileClient)
        {
            roles.Add("Mobil İstemci");
        }

        // 1) SCADA/HMI Runtime (WinCC Unified) — yalnızca doğrulanmış web/sertifika kanıtıyla (G7)
        if (device.WebTitle.Contains("WinCC Unified", StringComparison.OrdinalIgnoreCase) ||
            device.TlsCommonName.Contains("_WINCC_", StringComparison.OrdinalIgnoreCase) ||
            GetVal(findings, "HTTP / TLS", "TLS Sertifika Issuer").Contains("WinCC", StringComparison.OrdinalIgnoreCase))
        {
            roles.Add("SCADA/HMI Runtime (WinCC Unified)");
        }
        else if (device.WebTitle.Contains("Ignition", StringComparison.OrdinalIgnoreCase))
        {
            roles.Add("SCADA/HMI Runtime (Ignition)");
        }
        else if (device.WebTitle.Contains("FactoryTalk", StringComparison.OrdinalIgnoreCase))
        {
            roles.Add("SCADA/HMI Runtime (FactoryTalk)");
        }

        // 2) PROFINET IO rolü varsa ekle
        if (!string.IsNullOrWhiteSpace(device.ProfinetRole))
        {
            roles.Add($"PROFINET {device.ProfinetRole}");
        }

        // 3) Tarayıcı makine tespiti (Yerel Ağ Adaptörü bulgusu veya yerel NIC IP/MAC eşleşmesi) (G10)
        bool isLocalMachine =
            GetVal(findings, "Layer 2 / ARP", "Keşif Yöntemi").Equals("Yerel Ağ Adaptörü", StringComparison.OrdinalIgnoreCase) ||
            (!string.IsNullOrWhiteSpace(device.IpAddress) && context.LocalMachineIps.Contains(device.IpAddress, StringComparer.OrdinalIgnoreCase)) ||
            (!string.IsNullOrWhiteSpace(device.MacAddress) && context.LocalMachineMacs.Contains(device.MacAddress, StringComparer.OrdinalIgnoreCase));

        if (isLocalMachine)
        {
            roles.Add("Tarayıcı makine (bu bilgisayar)");
        }

        // Önceki ekstra roller korunurken yeniler tekil sırayla kaydedilir
        device.SetRoles(roles);
    }

    private static void FinalizeLaaVirtualProxyMac(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings,
        bool rawLaaBitSet,
        string derivedOuiPrefix,
        string derivedOuiVendor,
        DeviceCategory category)
    {
        if (!rawLaaBitSet)
        {
            device.IsVirtualProxyMac = false;
            return;
        }

        string tlsSubject = GetVal(findings, "HTTP / TLS", "TLS Sertifika Subject");
        string tlsOrg = ClassificationRules.ExtractTlsOrganization(tlsSubject);
        string? evidenceVendor = InferVendorFromText($"{tlsOrg} {device.TlsCommonName} {device.WebTitle} {device.ModelOrOrderCode} {device.DnsPtrName}");
        string upnpManuf = GetVal(findings, "mDNS / SSDP", "UPnP Üretici");

        bool derivedMatchesEvidence =
            !string.IsNullOrWhiteSpace(derivedOuiVendor) &&
            ((!string.IsNullOrWhiteSpace(evidenceVendor) && ClassificationRules.AreSameVendorBrand(derivedOuiVendor, evidenceVendor)) ||
             (!string.IsNullOrWhiteSpace(upnpManuf) && ClassificationRules.AreSameVendorBrand(derivedOuiVendor, upnpManuf)));

        bool isNetworkInfra = category is DeviceCategory.AccessPointRepeater or DeviceCategory.Gateway or DeviceCategory.Switch;

        if (derivedMatchesEvidence || isNetworkInfra)
        {
            device.IsVirtualProxyMac = true;
            device.IsRandomizedMac = false;
            device.OuiVendor = !string.IsNullOrWhiteSpace(derivedOuiVendor)
                ? $"{derivedOuiVendor} (Türetilmiş - LAA)"
                : "Sanal / Proxy MAC (LAA)";

            device.SetFinding("Layer 2 / ARP", "OUI Üretici", device.OuiVendor);
            device.SetFinding("Layer 2 / ARP", "Rastgele / Yerel MAC (LAA)", "Sanal / Proxy MAC (LAA)");
            if (!string.IsNullOrWhiteSpace(derivedOuiPrefix) && !string.IsNullOrWhiteSpace(derivedOuiVendor))
            {
                device.SetFinding("Layer 2 / ARP", "Türetilmiş OUI", $"{derivedOuiPrefix} ({derivedOuiVendor})");
            }
        }
        else
        {
            device.IsVirtualProxyMac = false;
            device.IsRandomizedMac = true;
        }
    }

    private static void RecordTcpScanSummary(
        DiscoveredDevice device,
        IReadOnlyList<int> openPorts,
        IReadOnlyList<int> closedPorts,
        IReadOnlyList<int> filteredPorts)
    {
        // Önceki ara sınıflandırmalardan kalan eski [TCP Tarama] kayıtlarını her seferinde temizle
        device.RemoveFinding("TCP Tarama");

        // Açık TCP portu bulunan cihazlarda ASLA "yanıt yok" kaydı yazılmaz;
        // yalnızca ayrıca filtreli port varsa ayrı "Filtreli Portlar" anahtarıyla belgelenir.
        if (openPorts.Count > 0)
        {
            if (filteredPorts.Count > 0)
            {
                device.SetFinding("TCP Tarama", "Filtreli Portlar", FormatPortListWithCount(filteredPorts));
            }
            return;
        }

        // Henüz hiç TCP sondajı yapılmadıysa (erken ARP/L2 aşaması) sahte "yanıt yok" kaydı yazma
        if (closedPorts.Count == 0 && filteredPorts.Count == 0)
            return;

        string summary;
        if (closedPorts.Count > 0 && filteredPorts.Count == 0)
        {
            summary = $"Sorgulanan TCP portları kapalı/RST ({FormatCountAndPorts(closedPorts)})";
        }
        else if (filteredPorts.Count > 0 && closedPorts.Count == 0)
        {
            summary = $"Sorgulanan TCP portlarından yanıt yok / filtreli ({FormatCountAndPorts(filteredPorts)})";
        }
        else
        {
            summary = $"Açık TCP portu yok (Kapalı/RST: {FormatCountAndPorts(closedPorts)}; Yanıtsız/Filtreli: {FormatCountAndPorts(filteredPorts)})";
        }

        device.SetFinding("TCP Tarama", "Sonuç", summary);
    }

    private static string FormatPortListWithCount(IReadOnlyList<int> ports, int maxExplicit = 25)
    {
        if (ports.Count <= maxExplicit)
            return $"{string.Join(", ", ports)} ({ports.Count} port)";

        int extra = ports.Count - maxExplicit;
        return $"{string.Join(", ", ports.Take(maxExplicit))}, ... (+{extra} port) ({ports.Count} port)";
    }

    private static string FormatCountAndPorts(IReadOnlyList<int> ports, int maxExplicit = 25)
    {
        if (ports.Count <= maxExplicit)
            return $"{ports.Count} port: {string.Join(", ", ports)}";

        int extra = ports.Count - maxExplicit;
        return $"{ports.Count} port: {string.Join(", ", ports.Take(maxExplicit))}, ... (+{extra} port)";
    }

    private static void EvaluateSecurityWarnings(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings)
    {
        // Dinamik güvenlik uyarılarını güncel konsolide bulgulardan temiz biçimde yeniden hesapla
        device.RemoveWarningsWhere(w =>
            w.StartsWith("Eski/EOL OpenSSH", StringComparison.OrdinalIgnoreCase) ||
            w.StartsWith("HTTPS şifresiz HTTP", StringComparison.OrdinalIgnoreCase));

        // 1) OpenSSH sürüm denetimi (< 8.0 EOL / eski sürüm uyarısı, ör. OpenSSH_6.6.0)
        string sshBanner = GetVal(findings, "Banner / Uzak Erişim", "SSH Banner (22/TCP)");
        if (!string.IsNullOrWhiteSpace(sshBanner))
        {
            var m = OpenSshVersionRegex().Match(sshBanner);
            if (m.Success &&
                int.TryParse(m.Groups[1].Value, out int major) &&
                int.TryParse(m.Groups[2].Value, out int minor))
            {
                if (major < 8)
                {
                    string ver = m.Groups[3].Success ? $"{major}.{minor}.{m.Groups[3].Value}" : $"{major}.{minor}";
                    device.AddWarning($"Eski/EOL OpenSSH sürümü tespit edildi (OpenSSH {ver})");
                }
            }
        }

        // 2) HTTPS -> şifresiz HTTP yönlendirmesi (301/302/307/308 downgrade)
        if (findings.TryGetValue("HTTP / TLS", out var http))
        {
            foreach (var kv in http)
            {
                if (kv.Key.StartsWith("HTTPS", StringComparison.OrdinalIgnoreCase) &&
                    kv.Key.Contains("Yönlendirme", StringComparison.OrdinalIgnoreCase) &&
                    (kv.Key.Contains("301", StringComparison.Ordinal) ||
                     kv.Key.Contains("302", StringComparison.Ordinal) ||
                     kv.Key.Contains("307", StringComparison.Ordinal) ||
                     kv.Key.Contains("308", StringComparison.Ordinal)) &&
                    kv.Value.TrimStart().StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                {
                    device.AddWarning("HTTPS şifresiz HTTP'ye yönlendiriyor");
                    break;
                }
            }
        }
    }

    private string ResolveManufacturer(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings,
        string ouiVendor,
        string derivedOuiVendor,
        DeviceCategory resolvedCategory)
    {
        bool hasValidOui = ClassificationRules.IsValidManufacturerValue(ouiVendor);
        bool ouiIsChipset = ClassificationRules.IsChipsetSdkVendor(ouiVendor);
        bool ouiIsPcNicOnly = ClassificationRules.IsPcNicOnlyVendor(ouiVendor);

        string tlsSubject = GetVal(findings, "HTTP / TLS", "TLS Sertifika Subject");
        string tlsOrg = ClassificationRules.ExtractTlsOrganization(tlsSubject);
        string? tlsVendor = InferVendorFromText($"{tlsOrg} {device.TlsCommonName} {device.WebTitle}");

        string upnpManuf = GetVal(findings, "mDNS / SSDP", "UPnP Üretici");
        bool upnpIsChipset = ClassificationRules.IsChipsetSdkVendor(upnpManuf);

        // Konsolide UPnP üreticisine göre çelişki uyarısını eski uyarıları temizleyerek yeniden değerlendir
        device.RemoveWarningsWhere(w => w.StartsWith("UPnP üretici (", StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(upnpManuf) && hasValidOui && !ClassificationRules.AreSameVendorBrand(upnpManuf, ouiVendor))
        {
            device.AddWarning($"UPnP üretici ({upnpManuf}) ≠ OUI ({ouiVendor})");
        }
        else if (!string.IsNullOrWhiteSpace(upnpManuf) && !string.IsNullOrWhiteSpace(tlsVendor) &&
                 !ClassificationRules.AreSameVendorBrand(upnpManuf, tlsVendor))
        {
            device.AddWarning($"UPnP üretici ({upnpManuf}) ≠ TLS ({tlsVendor})");
        }

        // --- A. Doğrulanmış Endüstriyel OT Protokol Üreticileri ---
        if (findings.TryGetValue("PROFINET I&M", out var im) &&
            im.TryGetValue("Manufacturer ID", out var imVendorRaw))
        {
            var label = ExtractParenthesizedLabel(imVendorRaw);
            if (ClassificationRules.IsValidManufacturerValue(label))
                return label!;
        }

        if (resolvedCategory == DeviceCategory.PLC &&
            findings.TryGetValue("Siemens S7comm", out var s7) &&
            s7.ContainsKey("Bağlantı (Rack/Slot)"))
        {
            return "Siemens AG";
        }

        if (findings.TryGetValue("EtherNet/IP (CIP)", out var cip) && cip.TryGetValue("Vendor ID", out var cipVendorRaw))
        {
            var cipV = ExtractParenthesizedLabel(cipVendorRaw);
            if (ClassificationRules.IsValidManufacturerValue(cipV))
                return cipV!;
        }

        if (findings.ContainsKey("Beckhoff ADS"))
            return "Beckhoff Automation GmbH";

        if (findings.TryGetValue("CODESYS V3", out var cds) &&
            cds.TryGetValue("Vendor Name", out var cdsVendor) &&
            ClassificationRules.IsValidManufacturerValue(cdsVendor))
            return cdsVendor;

        if (findings.ContainsKey("Omron FINS"))
            return "Omron Corporation";

        if (findings.ContainsKey("Mitsubishi MELSEC"))
            return "Mitsubishi Electric";

        if (findings.TryGetValue("BACnet/IP", out var bac) &&
            bac.TryGetValue("Vendor-Name", out var bacVendor) &&
            ClassificationRules.IsValidManufacturerValue(bacVendor))
            return bacVendor;

        if (findings.TryGetValue("PROFINET DCP", out var dcp) &&
            dcp.TryGetValue("PROFINET Üretici", out var pnVendor) &&
            ClassificationRules.IsValidManufacturerValue(pnVendor))
            return pnVendor;

        if (findings.TryGetValue("Modbus TCP", out var mb) &&
            mb.TryGetValue("VendorName (0x00)", out var mbVendor) &&
            ClassificationRules.IsValidManufacturerValue(mbVendor))
            return mbVendor;

        // --- B. PC Kategorisi Özel Kuralı (G5) ---
        if (resolvedCategory == DeviceCategory.PC)
        {
            // Sistem üreticisi olan OUI'ler (Micro-Star/MSI, ASUS, Dell, HP, Lenovo vb.) korunur;
            // yalnızca ağ kartı/Wi-Fi modül üreticileri (Chongqing Fugui, AzureWave, Intel, Realtek vb.) "Bilinmiyor" olur
            if (hasValidOui && !ouiIsPcNicOnly && !ouiIsChipset)
                return ouiVendor;

            return ClassificationRules.UnknownVendorLabel;
        }

        // --- C. Genel Öncelik Zinciri (G4): Geçerli OUI (LAA değilse) > TLS O= / Web > SNMP > UPnP (çip/SDK hariç) ---
        if (hasValidOui && !ouiIsChipset)
            return ouiVendor;

        if (!string.IsNullOrWhiteSpace(tlsVendor))
            return tlsVendor;

        if (findings.TryGetValue("SNMP", out var snmp) && snmp.TryGetValue("IANA Enterprise No", out var snmpEnt))
        {
            var entLabel = ExtractParenthesizedLabel(snmpEnt);
            if (ClassificationRules.IsValidManufacturerValue(entLabel) &&
                !entLabel!.StartsWith("IANA Enterprise", StringComparison.OrdinalIgnoreCase))
            {
                return entLabel;
            }
        }

        if (findings.TryGetValue("HTTP / TLS", out var http))
        {
            foreach (var val in http.Values)
            {
                var v = InferVendorFromText(val);
                if (!string.IsNullOrWhiteSpace(v))
                    return v;
            }
        }

        // DNS PTR veya doğrulanmış modelden marka çıkarımı (ör. TL-WA854RE -> TP-Link Corporation)
        var modelVendor = InferVendorFromText($"{device.ModelOrOrderCode} {device.DnsPtrName}");
        if (!string.IsNullOrWhiteSpace(modelVendor))
            return modelVendor;

        // Sanal / Proxy MAC (LAA) için türetilmiş IEEE OUI üreticisi
        if (device.IsVirtualProxyMac && ClassificationRules.IsValidManufacturerValue(derivedOuiVendor) &&
            !ClassificationRules.IsChipsetSdkVendor(derivedOuiVendor))
        {
            return derivedOuiVendor;
        }

        if (!string.IsNullOrWhiteSpace(upnpManuf) && !upnpIsChipset && ClassificationRules.IsValidManufacturerValue(upnpManuf))
            return upnpManuf;

        // G3: LAA veya kanıt yoksa açıklama cümlesi değil "Bilinmiyor" yaz
        return ClassificationRules.UnknownVendorLabel;
    }

    private static string? ResolveVerifiedHardwareModel(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings)
    {
        // 1) PROFINET I&M0 (0xAFF0) - Kesin sipariş kodu (MLFB)
        if (findings.TryGetValue("PROFINET I&M", out var im0) &&
            im0.TryGetValue("OrderID (MLFB)", out var imOrder) &&
            !string.IsNullOrWhiteSpace(imOrder))
        {
            string pnFam = GetVal(findings, "PROFINET DCP", "Type of Station (Family)");
            return !string.IsNullOrWhiteSpace(pnFam) && !imOrder.Contains(pnFam, StringComparison.OrdinalIgnoreCase)
                ? $"{pnFam} ({imOrder})"
                : imOrder;
        }

        // 2) Siemens S7comm SZL (0x0011 / 0x001C)
        if (findings.TryGetValue("Siemens S7comm", out var s7))
        {
            if (s7.TryGetValue("Sipariş Kodu (MLFB)", out var s7Mlfb) && !string.IsNullOrWhiteSpace(s7Mlfb))
            {
                return s7.TryGetValue("Module Type Name", out var modType) && !string.IsNullOrWhiteSpace(modType)
                    ? $"{modType} ({s7Mlfb})"
                    : s7Mlfb;
            }
            if (s7.TryGetValue("Module Type Name", out var modTypeOnly) && !string.IsNullOrWhiteSpace(modTypeOnly))
                return modTypeOnly;
        }

        // 3) EtherNet/IP CIP Identity
        if (findings.TryGetValue("EtherNet/IP (CIP)", out var cip) &&
            cip.TryGetValue("Product Name", out var cipProd) && !ClassificationRules.IsPlaceholderModel(cipProd))
        {
            return cipProd;
        }

        // 4) Çoklu Marka PLC Modülleri
        if (findings.TryGetValue("CODESYS V3", out var cds) &&
            cds.TryGetValue("Device Name", out var cdsModel) && !ClassificationRules.IsPlaceholderModel(cdsModel))
            return cdsModel;

        if (findings.TryGetValue("Omron FINS", out var fins) &&
            fins.TryGetValue("Controller Model", out var finsModel) && !string.IsNullOrWhiteSpace(finsModel))
            return finsModel;

        if (findings.TryGetValue("Mitsubishi MELSEC", out var melsec) &&
            melsec.TryGetValue("CPU Model", out var melsecCpu) && !string.IsNullOrWhiteSpace(melsecCpu))
            return melsecCpu;

        if (findings.TryGetValue("BACnet/IP", out var bac) &&
            bac.TryGetValue("Model-Name", out var bacModel) && !ClassificationRules.IsPlaceholderModel(bacModel))
            return bacModel;

        // 5) Modbus TCP FC43 / MEI 14
        if (findings.TryGetValue("Modbus TCP", out var mb))
        {
            if (mb.TryGetValue("ModelName (0x05)", out var m5) && !ClassificationRules.IsPlaceholderModel(m5)) return m5;
            if (mb.TryGetValue("ProductName (0x04)", out var m4) && !ClassificationRules.IsPlaceholderModel(m4)) return m4;
            if (mb.TryGetValue("ProductCode (0x01)", out var m1) && !ClassificationRules.IsPlaceholderModel(m1)) return m1;
        }

        // 6) SSDP UPnP XML Donanım Modeli (Yalnızca çip/SDK üreticisi ve placeholder değilse!) (G4)
        if (findings.TryGetValue("mDNS / SSDP", out var upnp))
        {
            string upnpVendor = GetVal(findings, "mDNS / SSDP", "UPnP Üretici");
            string upnpModel = GetVal(findings, "mDNS / SSDP", "UPnP Model Adı");
            string upnpNum = GetVal(findings, "mDNS / SSDP", "UPnP Model No");

            if (!ClassificationRules.IsChipsetSdkVendor(upnpVendor) &&
                !ClassificationRules.IsPlaceholderModel(upnpModel))
            {
                return !string.IsNullOrWhiteSpace(upnpNum) &&
                       !ClassificationRules.IsPlaceholderModel(upnpNum) &&
                       !upnpModel.Contains(upnpNum, StringComparison.OrdinalIgnoreCase)
                    ? $"{upnpModel} ({upnpNum})"
                    : upnpModel;
            }
        }

        // 7) PROFINET DCP Type of Station
        if (findings.TryGetValue("PROFINET DCP", out var dcp) &&
            dcp.TryGetValue("Type of Station (Family)", out var pnFamily) &&
            !string.IsNullOrWhiteSpace(pnFamily))
            return pnFamily;

        // 8) SNMP sysDescr & LLDP System Description
        string snmpSysDescr = GetVal(findings, "SNMP", "sysDescr (1.3.6.1.2.1.1.1.0)");
        if (!string.IsNullOrWhiteSpace(snmpSysDescr))
        {
            var mlfb = MlfbRegex().Match(snmpSysDescr);
            return mlfb.Success ? mlfb.Value.Trim() : TrimSingleLine(snmpSysDescr, 58);
        }

        string lldpDescr = GetVal(findings, "LLDP", "System Description");
        if (!string.IsNullOrWhiteSpace(lldpDescr))
        {
            var mlfb = MlfbRegex().Match(lldpDescr);
            return mlfb.Success ? mlfb.Value.Trim() : TrimSingleLine(lldpDescr, 58);
        }

        // 9) OPC UA ApplicationName (UA Local Discovery Server hariç!)
        string opcApp = GetVal(findings, "OPC UA", "ApplicationName");
        if (!ClassificationRules.IsPlaceholderModel(opcApp))
            return opcApp;

        // 10) DNS PTR adından donanım model kodu çıkarımı (ör. TL-WA854RE.home -> TL-WA854RE; DESKTOP-xxx hariç!)
        string? dnsModel = ExtractHardwareModelFromDnsPtr(device.DnsPtrName);
        if (!string.IsNullOrWhiteSpace(dnsModel))
            return dnsModel;

        // G7: Genel Windows/Linux PC'ler için sahte model metni üretme, boş bırak
        return null;
    }

    private (DeviceCategory Category, int Score, string Reason) DetermineCategoryAndConfidence(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings,
        IReadOnlyList<string> protocols,
        IReadOnlyList<int> openPorts,
        DeviceCategory ouiCategoryHint,
        bool hasRealPlcMlfb,
        string portNote,
        ClassificationContext context)
    {
        // --- 1) Güçlü Router / Gateway Kontrolü (Default Gateway, UPnP IGD/WANDevice/WANConnectionDevice, Zyxel EX3501 vb. — AP/Repeater ve PC'den ÖNCE!) ---
        if (TryDetectStrongGateway(device, findings, context, out int gwScore, out string gwReason))
        {
            return (DeviceCategory.Gateway, gwScore, gwReason);
        }

        // --- 2) Access Point / Repeater Kontrolü (PC'den önce!) (G2) ---
        string repeaterSearchText = string.Join(" | ",
            device.ModelOrOrderCode,
            device.Hostname,
            device.DnsPtrName,
            device.WebTitle,
            device.TlsCommonName,
            GetVal(findings, "mDNS / SSDP", "UPnP Model Adı"),
            GetVal(findings, "mDNS / SSDP", "UPnP Adı (friendlyName)"));

        if (ClassificationRules.IsRepeaterEvidence(repeaterSearchText, out var repeaterToken))
        {
            var ev = new List<string> { $"Repeater/AP imzası ({repeaterToken})" };
            if (!string.IsNullOrWhiteSpace(device.TlsCommonName)) ev.Add($"TLS CN ({device.TlsCommonName})");
            if (!string.IsNullOrWhiteSpace(device.DnsPtrName)) ev.Add($"DNS PTR ({device.DnsPtrName})");
            if (openPorts.Count > 0) ev.Add($"Açık portlar ({string.Join(", ", openPorts)})");
            return (DeviceCategory.AccessPointRepeater, 88, string.Join(" + ", ev));
        }

        // --- 3) Doğrulanmış PC / SCADA-HMI Runtime İş İstasyonu (Port 102'den önce!) ---
        if (!hasRealPlcMlfb && DetectStrongPcWorkstation(device, findings, openPorts, out int pcScore, out string pcReason))
        {
            return (DeviceCategory.PC, pcScore, pcReason);
        }

        // --- 4) Siemens MLFB / PROFINET I&M0 Kodu ---
        if (!string.IsNullOrWhiteSpace(device.ModelOrOrderCode))
        {
            var upperModel = device.ModelOrOrderCode.ToUpperInvariant();
            if (upperModel.Contains("6AV2") || upperModel.Contains("6AV6"))
                return (DeviceCategory.HMI, 98, $"Siemens HMI Sipariş Kodu ({device.ModelOrOrderCode})");
            if (upperModel.Contains("6GK5") || upperModel.Contains("6GK1"))
                return (DeviceCategory.Switch, 98, $"SCALANCE / Ağ Anahtarı Sipariş Kodu ({device.ModelOrOrderCode})");
            if (upperModel.Contains("6SL3") || upperModel.Contains("6SE6"))
                return (DeviceCategory.Drive, 98, $"SINAMICS / Sürücü Sipariş Kodu ({device.ModelOrOrderCode})");
            if (upperModel.Contains("6ES7 155") || upperModel.Contains("6ES7 151") || upperModel.Contains("6ES7 153"))
                return (DeviceCategory.RemoteIO, 98, $"ET 200 Uzak I/O Sipariş Kodu ({device.ModelOrOrderCode})");
            if (upperModel.Contains("6ES7"))
                return (DeviceCategory.PLC, 98, $"SIMATIC PLC Sipariş Kodu ({device.ModelOrOrderCode})");
        }

        // --- 5) Doğrulanmış OT PLC Protokolleri ---
        if (findings.TryGetValue("Siemens S7comm", out var s7) && s7.ContainsKey("Bağlantı (Rack/Slot)"))
            return (DeviceCategory.PLC, 95, $"Siemens S7comm COTP + SZL doğrulandı ({s7["Bağlantı (Rack/Slot)"]})");

        if (findings.ContainsKey("Omron FINS"))
            return (DeviceCategory.PLC, 95, "Omron FINS (9600/UDP) Controller Data okundu");

        if (findings.ContainsKey("Mitsubishi MELSEC"))
            return (DeviceCategory.PLC, 95, "Mitsubishi MELSEC 3E CPU tipi okundu");

        if (findings.ContainsKey("CODESYS V3"))
            return (DeviceCategory.PLC, 92, "CODESYS V3 (11740/UDP) Runtime keşfedildi");

        if (findings.ContainsKey("Beckhoff ADS"))
            return (DeviceCategory.PLC, 92, "Beckhoff ADS / TwinCAT (48898/UDP) keşfedildi");

        if (findings.ContainsKey("BACnet/IP"))
            return (DeviceCategory.PLC, 90, "BACnet/IP (47808/UDP) otomasyon kontrolörü");

        // --- 6) EtherNet/IP CIP Device Type ---
        if (findings.TryGetValue("EtherNet/IP (CIP)", out var cip) && cip.TryGetValue("Device Type", out var dtText))
        {
            int spaceIdx = dtText.IndexOf(' ');
            if (spaceIdx > 0 && ushort.TryParse(dtText[..spaceIdx], out ushort dtCode))
            {
                var (_, cipCat) = _lookupService.LookupCipDeviceType(dtCode);
                if (cipCat != DeviceCategory.Unknown)
                    return (cipCat, 94, $"EtherNet/IP CIP Identity ({dtText})");
            }
        }

        // --- 7) PROFINET DCP ---
        if (findings.TryGetValue("PROFINET DCP", out var dcp))
        {
            if (dcp.TryGetValue("Type of Station (Family)", out var fam))
            {
                var (famCat, famToken) = InferCategoryFromKeywordsWithToken(fam);
                if (famCat != DeviceCategory.Unknown)
                    return (famCat, 92, $"PROFINET DCP İstasyon Ailesi ({fam}, eşleşme: {famToken})");
            }

            if (dcp.TryGetValue("Device Role", out var role) && role.Contains("IO-Controller", StringComparison.OrdinalIgnoreCase))
                return (DeviceCategory.PLC, 90, "PROFINET DCP IO-Controller rolü");
        }

        // --- 8) Pasif Motion Bus ---
        if (findings.ContainsKey("Motion Bus (Pasif)"))
            return (DeviceCategory.Drive, 80, $"Pasif Motion Bus ({GetVal(findings, "Motion Bus (Pasif)", "Hareket Kontrol Protokolü")})");

        // --- 9) HMI VNC / Sm@rtServer / Transfer Portu ---
        if (findings.TryGetValue("Banner / Uzak Erişim", out var banner))
        {
            if (banner.TryGetValue("VNC / Sm@rtServer Banner", out var vncVal))
                return (DeviceCategory.HMI, 82, $"VNC / Sm@rtServer ({vncVal})");
            if (banner.TryGetValue("HMI Servis Portu", out var hmiVal))
                return (DeviceCategory.HMI, 82, $"HMI Servis Portu ({hmiVal})");
        }

        // --- 10) ISO-on-TCP 102 COTP Kabul Edilmiş Cihaz (PC değil) ---
        if (protocols.Contains("ISO-on-TCP (102)"))
            return (DeviceCategory.PLC, 78, "ISO-on-TCP (102) COTP doğrulandı (S7CommPlus / korumalı Siemens cihaz)");

        // --- 11) LLDP Bridge/Switch ---
        if (findings.TryGetValue("LLDP", out var lldp) &&
            lldp.TryGetValue("Enabled Capabilities", out var caps) &&
            caps.Contains("Bridge/Switch", StringComparison.OrdinalIgnoreCase))
        {
            return (DeviceCategory.Switch, 90, $"LLDP Yetenekleri ({caps})");
        }

        // --- 12) Metin bulgularında somut anahtar kelime eşleşmesi (G8: eşleşen kanıtı her zaman listeler) ---
        string combinedEvidence = string.Join(" | ",
            device.ModelOrOrderCode,
            device.WebTitle,
            device.TlsCommonName,
            GetVal(findings, "SNMP", "sysDescr (1.3.6.1.2.1.1.1.0)"),
            GetVal(findings, "LLDP", "System Description"),
            GetVal(findings, "OPC UA", "ApplicationName"),
            GetVal(findings, "Banner / Uzak Erişim", "SSH Banner (22/TCP)"));

        var (keywordCat, matchedKw) = InferCategoryFromKeywordsWithToken(combinedEvidence);
        if (keywordCat != DeviceCategory.Unknown)
        {
            return (keywordCat, 75, $"Protokol/Web/Sertifika kanıtı ({matchedKw})");
        }

        // --- 13) Modbus TCP / OPC UA ---
        if (protocols.Any(p => p.StartsWith("Modbus", StringComparison.OrdinalIgnoreCase) ||
                               p.StartsWith("OPC UA", StringComparison.OrdinalIgnoreCase)))
        {
            var cat = ouiCategoryHint != DeviceCategory.Unknown ? ouiCategoryHint : DeviceCategory.PLC;
            var activeOt = protocols.Where(p => p.StartsWith("Modbus", StringComparison.OrdinalIgnoreCase) || p.StartsWith("OPC UA", StringComparison.OrdinalIgnoreCase));
            return (cat, 72, $"Aktif OT protokolü ({string.Join(", ", activeOt)})");
        }

        // --- 14) Mobil / İstemci: mDNS Android/iPhone/iPad veya Mobil OUI (G8) ---
        string mdnsHost = GetVal(findings, "mDNS / SSDP", "mDNS Hostname");
        bool hasMobileHost = ClassificationRules.IsMobileHostname(device.Hostname, out var mobileHostTok) ||
                             ClassificationRules.IsMobileHostname(mdnsHost, out mobileHostTok);
        bool hasMobileOui = ClassificationRules.IsMobileVendor(device.OuiVendor);

        if (hasMobileHost || hasMobileOui)
        {
            var ev = new List<string>();
            if (hasMobileHost) ev.Add(!string.IsNullOrWhiteSpace(mdnsHost) ? $"mDNS ({mdnsHost})" : $"Hostname ({mobileHostTok})");
            if (hasMobileOui) ev.Add($"IEEE OUI ({device.OuiVendor})");
            if (device.IcmpTtl is > 0) ev.Add($"ICMP TTL={device.IcmpTtl}");
            if (!string.IsNullOrWhiteSpace(portNote)) ev.Add(portNote);

            // Yalnızca hostname kanıtı varsa <= 50; hostname + OUI birlikteyse 65 (Orta)
            int mobileScore = (hasMobileHost && hasMobileOui) ? 65 : (hasMobileHost ? 50 : 45);
            return (DeviceCategory.MobileClient, mobileScore, string.Join(" + ", ev));
        }

        // --- 15) PC: Hostname (DESKTOP-xxxxxxx / *LAPTOP*) veya PC OEM/NIC OUI veya VM veya TTL~128 (G8) ---
        bool hasPcHost = ClassificationRules.IsDesktopOrLaptopHostname(device.Hostname, out var pcHostDesc) ||
                         ClassificationRules.IsDesktopOrLaptopHostname(device.DnsPtrName, out pcHostDesc);
        bool hasPcSystemOui = ClassificationRules.IsPcSystemVendor(device.OuiVendor);
        bool hasPcNicOui = ClassificationRules.IsPcNicOnlyVendor(device.OuiVendor);
        bool hasWinTtl = device.IcmpTtl is >= 100 and <= 130 && !device.IsRandomizedMac;

        if (device.IsVirtualMachine)
        {
            return (DeviceCategory.PC, 70, AppendNote($"Sanal Makine OUI ({device.OuiVendor})", portNote));
        }

        if (hasPcHost || hasPcSystemOui || hasPcNicOui || hasWinTtl)
        {
            var ev = new List<string>();
            if (hasPcHost) ev.Add(pcHostDesc);
            if (hasPcSystemOui) ev.Add($"PC OEM OUI ({device.OuiVendor})");
            else if (hasPcNicOui) ev.Add($"PC NIC OUI ({device.OuiVendor})");
            if (hasWinTtl) ev.Add($"ICMP TTL={device.IcmpTtl}");
            if (!string.IsNullOrWhiteSpace(portNote)) ev.Add(portNote);

            // G8: Yalnızca hostname/OUI kanıtı varsa (doğrudan TCP/SMB/NetBIOS yoksa) güven skoru %50'yi geçmesin
            int score = hasPcHost ? 50 : (hasWinTtl ? 50 : 45);
            return (DeviceCategory.PC, score, string.Join(" + ", ev));
        }

        // --- 16) Bilinen IoT Üreticisi ---
        if (ClassificationRules.IsIoTVendor(device.OuiVendor))
        {
            var ev = new List<string> { $"IoT OUI ({device.OuiVendor})" };
            if (device.IcmpTtl is > 0) ev.Add($"ICMP TTL={device.IcmpTtl}");
            if (!string.IsNullOrWhiteSpace(portNote)) ev.Add(portNote);
            return (DeviceCategory.IoT, 50, string.Join(" + ", ev));
        }

        // --- 17) LAA (Yerel MAC) — Tek başına kesin kanıt değil, en fazla düşük güvenli (%40) Mobil / İstemci tahmini (G3) ---
        if (device.IsRandomizedMac)
        {
            var ev = new List<string> { "Yerel/Rastgele MAC (LAA)" };
            if (protocols.Contains("ARP")) ev.Add("ARP");
            if (device.IcmpTtl is > 0) ev.Add($"ICMP (TTL={device.IcmpTtl})");
            if (!string.IsNullOrWhiteSpace(portNote)) ev.Add(portNote);
            return (DeviceCategory.MobileClient, 40, string.Join(" + ", ev));
        }

        // --- 18) OUI kategori ipucu (ör. Switch/Gateway) ---
        if (ouiCategoryHint != DeviceCategory.Unknown)
        {
            var ev = new List<string> { $"IEEE OUI ({device.OuiVendor})" };
            if (device.IcmpTtl is > 0) ev.Add($"ICMP (TTL={device.IcmpTtl})");
            if (!string.IsNullOrWhiteSpace(portNote)) ev.Add(portNote);
            return (ouiCategoryHint, 45, string.Join(" + ", ev));
        }

        // --- 19) Gerçekten hiçbir kategori tahmini olmayan cihaz -> Unknown (G8) ---
        var fallbackEv = new List<string>();
        if (protocols.Count > 0) fallbackEv.Add($"Yanıt veren protokoller: {string.Join(", ", protocols)}");
        if (ClassificationRules.IsValidManufacturerValue(device.OuiVendor)) fallbackEv.Add($"OUI ({device.OuiVendor})");
        if (!string.IsNullOrWhiteSpace(portNote)) fallbackEv.Add(portNote);
        return (DeviceCategory.Unknown, 20, fallbackEv.Count > 0 ? string.Join(" + ", fallbackEv) : "Sadece Katman 2/3 varlık yanıtı");
    }

    private static bool TryDetectStrongGateway(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings,
        ClassificationContext context,
        out int score,
        out string reason)
    {
        var ev = new List<string>();

        bool isDefaultGatewayIp =
            !string.IsNullOrWhiteSpace(device.IpAddress) &&
            context.DefaultGatewayIps.Contains(device.IpAddress, StringComparer.OrdinalIgnoreCase);
        if (isDefaultGatewayIp)
            ev.Add("Varsayılan Ağ Geçidi (Default Gateway IP)");

        string rootUpnpType = GetVal(findings, "mDNS / SSDP", "UPnP Kök Cihaz Tipi");
        if (string.IsNullOrWhiteSpace(rootUpnpType))
            rootUpnpType = GetVal(findings, "mDNS / SSDP", "UPnP Cihaz Tipi");
        string nestedUpnpTypes = GetVal(findings, "mDNS / SSDP", "UPnP Alt Cihaz Tipleri");
        string allUpnpTypes = $"{rootUpnpType} {nestedUpnpTypes}";

        if (allUpnpTypes.Contains("InternetGatewayDevice", StringComparison.OrdinalIgnoreCase))
            ev.Add($"UPnP ({ShortUrn(rootUpnpType.Contains("InternetGatewayDevice", StringComparison.OrdinalIgnoreCase) ? rootUpnpType : "InternetGatewayDevice:1")})");
        else if (allUpnpTypes.Contains("WANConnectionDevice", StringComparison.OrdinalIgnoreCase))
            ev.Add("UPnP (WANConnectionDevice)");
        else if (allUpnpTypes.Contains("WANDevice", StringComparison.OrdinalIgnoreCase))
            ev.Add("UPnP (WANDevice)");

        string routerModelText = string.Join(" ",
            device.ModelOrOrderCode,
            GetVal(findings, "mDNS / SSDP", "UPnP Model Adı"),
            GetVal(findings, "mDNS / SSDP", "UPnP Model No"),
            GetVal(findings, "mDNS / SSDP", "UPnP Adı (friendlyName)"));
        if (ClassificationRules.IsRouterModelEvidence(routerModelText, out var routerModelTok))
            ev.Add($"Router/IAD modeli ({routerModelTok})");

        string ssdpServer = GetVal(findings, "mDNS / SSDP", "SSDP Server");
        if (ssdpServer.Contains("OpenWrt", StringComparison.OrdinalIgnoreCase) ||
            ssdpServer.Contains("MiniUPnPd", StringComparison.OrdinalIgnoreCase))
        {
            ev.Add($"SSDP Server ({ssdpServer})");
        }

        string ssdpSt = GetVal(findings, "mDNS / SSDP", "SSDP Service Type (ST)");
        if (ssdpSt.Contains("Layer3Forwarding", StringComparison.OrdinalIgnoreCase) ||
            ssdpSt.Contains("InternetGatewayDevice", StringComparison.OrdinalIgnoreCase))
        {
            ev.Add($"SSDP ST ({ShortUrn(ssdpSt)})");
        }

        bool hasGatewayHost = string.Equals(device.Hostname, "GATEWAY", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(device.NetBiosName, "GATEWAY", StringComparison.OrdinalIgnoreCase);

        bool hasRouterVendor = device.OuiVendor.Contains("Zyxel", StringComparison.OrdinalIgnoreCase) ||
                               device.TlsCommonName.Contains("ZyXEL", StringComparison.OrdinalIgnoreCase) ||
                               device.OuiVendor.Contains("MikroTik", StringComparison.OrdinalIgnoreCase) ||
                               device.OuiVendor.Contains("Fortinet", StringComparison.OrdinalIgnoreCase) ||
                               device.OuiVendor.Contains("Keenetic", StringComparison.OrdinalIgnoreCase) ||
                               device.OuiVendor.Contains("DrayTek", StringComparison.OrdinalIgnoreCase);

        if (hasRouterVendor && (isDefaultGatewayIp || ev.Count > 0 || hasGatewayHost || rootUpnpType.Contains("WFADevice", StringComparison.OrdinalIgnoreCase)))
        {
            if (ClassificationRules.IsValidManufacturerValue(device.OuiVendor))
                ev.Add($"OUI ({device.OuiVendor})");
            if (rootUpnpType.Contains("WFADevice", StringComparison.OrdinalIgnoreCase))
                ev.Add($"UPnP ({ShortUrn(rootUpnpType)})");
            if (hasGatewayHost)
                ev.Add("NetBIOS (GATEWAY)");
        }

        if (ev.Count > 0)
        {
            score = ev.Count >= 2 ? 92 : 85;
            reason = string.Join(" + ", ev.Distinct());
            return true;
        }

        score = 0;
        reason = string.Empty;
        return false;
    }

    private static bool DetectStrongPcWorkstation(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings,
        IReadOnlyList<int> openPorts,
        out int score,
        out string reason)
    {
        var ev = new List<string>();

        if (findings.TryGetValue("HTTP / TLS", out var http))
        {
            foreach (var kv in http)
            {
                if (kv.Key.Contains("Server Başlığı", StringComparison.OrdinalIgnoreCase) &&
                    (kv.Value.Contains("Microsoft-IIS", StringComparison.OrdinalIgnoreCase) ||
                     kv.Value.Contains("Microsoft-HTTPAPI", StringComparison.OrdinalIgnoreCase) ||
                     kv.Value.Contains("Kestrel", StringComparison.OrdinalIgnoreCase)))
                {
                    ev.Add($"HTTP Server ({kv.Value})");
                }
            }
        }

        if (device.WebTitle.Contains("WinCC Unified", StringComparison.OrdinalIgnoreCase) ||
            device.TlsCommonName.Contains("_WINCC_", StringComparison.OrdinalIgnoreCase))
        {
            ev.Add("WinCC Unified Runtime");
        }

        if (findings.TryGetValue("SMB / NTLMSSP", out var smb))
        {
            string smbType = GetVal(findings, "SMB / NTLMSSP", "SMB Sunucu Türü");
            string winVer = GetVal(findings, "SMB / NTLMSSP", "Windows Sürümü");
            bool isSamba = smbType.Contains("Samba", StringComparison.OrdinalIgnoreCase) ||
                           winVer.Contains("Samba", StringComparison.OrdinalIgnoreCase);

            // Samba + TTL <= 64 gömülü cihazlar tek başına Windows PC sayılmaz
            if (!isSamba && !(device.IcmpTtl is > 0 and <= 64))
            {
                ev.Add(!string.IsNullOrWhiteSpace(winVer) ? $"SMB ({winVer})" : "SMB (445/TCP)");
            }
        }
        else if (openPorts.Contains(445) && !(device.IcmpTtl is > 0 and <= 64))
        {
            ev.Add("SMB (445/TCP)");
        }

        if (openPorts.Contains(3389))
            ev.Add("RDP (3389/TCP)");

        if (findings.TryGetValue("OPC UA", out var opc) &&
            opc.TryGetValue("ApplicationName", out var opcApp) &&
            opcApp.Contains("UA Local Discovery Server", StringComparison.OrdinalIgnoreCase))
        {
            ev.Add("OPC UA Local Discovery Server");
        }

        if (findings.ContainsKey("NetBIOS-NS") &&
            !findings.ContainsKey("PROFINET DCP") &&
            !findings.ContainsKey("PROFINET I&M") &&
            !(device.IcmpTtl is > 0 and <= 64))
        {
            ev.Add("NetBIOS-NS (137/UDP)");
        }

        if (findings.TryGetValue("WS-Discovery", out var wsd) &&
            wsd.Values.Any(v => v.Contains("Computer", StringComparison.OrdinalIgnoreCase) ||
                                v.Contains("Workstation", StringComparison.OrdinalIgnoreCase)))
        {
            ev.Add("WS-Discovery Computer");
        }

        if (ev.Count > 0)
        {
            score = ev.Count >= 2 ? 95 : 85;
            reason = string.Join(" + ", ev.Distinct());
            return true;
        }

        score = 0;
        reason = string.Empty;
        return false;
    }

    private static string BuildPortStatusNote(
        IReadOnlyList<int> openPorts,
        IReadOnlyList<int> closedPorts,
        IReadOnlyList<int> filteredPorts)
    {
        if (openPorts.Count > 0)
            return string.Empty;

        // G9: Yalnızca tamamı RST döndüyse "kapalı" de; aksi hâlde "yanıt yok (filtreli olabilir)"
        if (closedPorts.Count > 0 && filteredPorts.Count == 0)
            return "sorgulanan TCP portları kapalı (RST)";

        if (filteredPorts.Count > 0)
            return "sorgulanan TCP portlarından yanıt yok (filtreli olabilir)";

        return "açık TCP portu yok (yanıt yok / filtreli olabilir)";
    }

    private static string BuildPresenceEvidence(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings,
        IReadOnlyList<string> protocols,
        IReadOnlyList<int> openPorts,
        IReadOnlyList<int> closedPorts)
    {
        var evidence = new List<string>();

        if (protocols.Contains("ARP") || findings.ContainsKey("Layer 2 / ARP"))
            evidence.Add("ARP");
        if (protocols.Contains("PROFINET DCP") || findings.ContainsKey("PROFINET DCP"))
            evidence.Add("DCP");
        if (protocols.Contains("LLDP") || findings.ContainsKey("LLDP"))
            evidence.Add("LLDP");
        if (protocols.Contains("ICMP") || device.PingRttMs is not null)
            evidence.Add("ICMP");

        // Doğrudan hedef cihazdan gelen TCP yanıtı (açık port veya RST)
        if (openPorts.Count > 0 || closedPorts.Count > 0)
            evidence.Add("TCP");

        // Doğrudan hedef cihazdan gelen UDP yanıtı (Router DNS önbelleğinden dönen DNS PTR hariç!)
        bool hasDirectUdp = protocols.Any(p =>
            p.Equals("SSDP", StringComparison.OrdinalIgnoreCase) ||
            p.Equals("mDNS", StringComparison.OrdinalIgnoreCase) ||
            p.Equals("LLMNR", StringComparison.OrdinalIgnoreCase) ||
            p.Equals("NetBIOS-NS", StringComparison.OrdinalIgnoreCase) ||
            p.Equals("SNMPv2c", StringComparison.OrdinalIgnoreCase) ||
            p.Equals("WS-Discovery", StringComparison.OrdinalIgnoreCase) ||
            p.Equals("PROFINET I&M0", StringComparison.OrdinalIgnoreCase) ||
            p.Equals("Beckhoff ADS", StringComparison.OrdinalIgnoreCase) ||
            p.Equals("Omron FINS", StringComparison.OrdinalIgnoreCase) ||
            p.Equals("CODESYS V3", StringComparison.OrdinalIgnoreCase) ||
            p.Equals("BACnet/IP", StringComparison.OrdinalIgnoreCase));

        if (hasDirectUdp)
            evidence.Add("UDP");

        return evidence.Count > 0 ? string.Join("+", evidence) : "Bilinmiyor";
    }

    private static void EnrichFirmwareSerialAndCleanHostname(
        DiscoveredDevice device,
        Dictionary<string, Dictionary<string, string>> findings)
    {
        // G4: Mevcut SerialNumber placeholder ise (ör. "12345678") kesinlikle temizle
        if (ClassificationRules.IsPlaceholderSerial(device.SerialNumber))
            device.SerialNumber = string.Empty;

        if (string.IsNullOrWhiteSpace(device.SerialNumber))
        {
            var serialCandidates = new[]
            {
                GetVal(findings, "PROFINET I&M", "Serial Number"),
                GetVal(findings, "Siemens S7comm", "Serial Number"),
                GetVal(findings, "EtherNet/IP (CIP)", "Serial Number"),
                GetVal(findings, "mDNS / SSDP", "UPnP Seri No")
            };

            device.SerialNumber = serialCandidates
                .FirstOrDefault(s => !ClassificationRules.IsPlaceholderSerial(s))?.Trim() ?? string.Empty;
        }

        if (string.IsNullOrWhiteSpace(device.FirmwareVersion))
        {
            var fwCandidates = new[]
            {
                GetVal(findings, "PROFINET I&M", "Software Revision (FW)"),
                GetVal(findings, "Siemens S7comm", "Firmware Sürümü"),
                GetVal(findings, "Omron FINS", "Controller Version"),
                GetVal(findings, "CODESYS V3", "Firmware / Runtime"),
                GetVal(findings, "BACnet/IP", "Firmware-Revision"),
                GetVal(findings, "Modbus TCP", "MajorMinorRevision (0x02)"),
                GetVal(findings, "EtherNet/IP (CIP)", "Revision"),
                ExtractFirmwareRegex(GetVal(findings, "SNMP", "sysDescr (1.3.6.1.2.1.1.1.0)")),
                ExtractFirmwareRegex(GetVal(findings, "LLDP", "System Description"))
            };

            device.FirmwareVersion = fwCandidates.FirstOrDefault(c => !string.IsNullOrWhiteSpace(c)) ?? string.Empty;
        }

        // G11: .local mDNS adı DNS PTR sütunundan temizlenir
        if (device.DnsPtrName.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
            device.DnsPtrName = string.Empty;

        // Hostname = ilk noktadan önceki KISA ad; TLS Sertifika CN asla Hostname'e yazılmaz
        var cleanHostCandidates = new[]
        {
            device.NetBiosName,
            GetVal(findings, "SMB / NTLMSSP", "DNS Bilgisayar Adı"),
            GetVal(findings, "SMB / NTLMSSP", "NetBIOS Bilgisayar Adı"),
            device.DnsPtrName,
            GetVal(findings, "SNMP", "sysName (1.3.6.1.2.1.1.5.0)"),
            GetVal(findings, "mDNS / SSDP", "mDNS Hostname"),
            GetVal(findings, "WS-Discovery", "LLMNR Hostname"),
            GetVal(findings, "Beckhoff ADS", "Hostname"),
            GetVal(findings, "CODESYS V3", "Target Name"),
            GetVal(findings, "LLDP", "System Name"),
            GetVal(findings, "Siemens S7comm", "AS Name"),
            device.ProfinetStationName
        };

        string? resolvedHost = cleanHostCandidates.FirstOrDefault(h => !string.IsNullOrWhiteSpace(h));
        if (!string.IsNullOrWhiteSpace(resolvedHost))
        {
            device.Hostname = ClassificationRules.ExtractShortHostname(resolvedHost);
        }
        else if (!string.IsNullOrWhiteSpace(device.TlsCommonName) &&
                 string.Equals(device.Hostname, device.TlsCommonName, StringComparison.OrdinalIgnoreCase))
        {
            device.Hostname = string.Empty;
        }
        else if (!string.IsNullOrWhiteSpace(device.Hostname))
        {
            device.Hostname = ClassificationRules.ExtractShortHostname(device.Hostname);
        }
    }

    public static string ParseFirmwareFromSsdpServer(string? ssdpServer)
    {
        if (string.IsNullOrWhiteSpace(ssdpServer))
            return string.Empty;

        // Ör: "OpenWrt/4.4.115 UPnP/1.1 MiniUPnPd/2.3.1" -> "OpenWrt, Linux 4.4.115, MiniUPnPd 2.3.1"
        var parts = new List<string>();
        var openWrt = OpenWrtKernelRegex().Match(ssdpServer);
        if (openWrt.Success)
        {
            parts.Add("OpenWrt");
            parts.Add($"Linux {openWrt.Groups[1].Value}");
        }

        var miniUpnp = MiniUpnpdRegex().Match(ssdpServer);
        if (miniUpnp.Success)
            parts.Add($"MiniUPnPd {miniUpnp.Groups[1].Value}");

        return parts.Count > 0 ? string.Join(", ", parts) : string.Empty;
    }

    internal static (DeviceCategory Category, string MatchedToken) InferCategoryFromKeywordsWithToken(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return (DeviceCategory.Unknown, string.Empty);

        var upper = text.ToUpperInvariant();

        if (upper.Contains("SCALANCE")) return (DeviceCategory.Switch, "SCALANCE");
        if (upper.Contains("HIOS")) return (DeviceCategory.Switch, "HiOS");
        if (upper.Contains("EDS-")) return (DeviceCategory.Switch, "Moxa EDS");
        if (upper.Contains("CATALYST")) return (DeviceCategory.Switch, "Catalyst");
        if (upper.Contains("ARUBA")) return (DeviceCategory.Switch, "Aruba");
        if (IsStandaloneIndustrialSwitch(upper)) return (DeviceCategory.Switch, "Industrial Switch");

        if (upper.Contains("COMFORT PANEL") || upper.Contains("SIMATIC HMI") || upper.Contains("KTP") ||
            upper.Contains("MTP") || upper.Contains("PANELVIEW") || upper.Contains("MAGELIS") ||
            upper.Contains("WEINTEK") || upper.Contains("GOT2000") || upper.Contains("PRO-FACE") ||
            upper.Contains("BEIJER"))
            return (DeviceCategory.HMI, "HMI Panel");

        if (upper.Contains("SINAMICS") || upper.Contains("V90") || upper.Contains("S120") ||
            upper.Contains("S210") || upper.Contains("G120") || upper.Contains("VFD") ||
            upper.Contains("INVERTER") || upper.Contains("SERVO") || upper.Contains("POWERFLEX") ||
            upper.Contains("KINETIX") || upper.Contains("ALTIVAR") || upper.Contains("CMMT") ||
            upper.Contains("ACS580") || upper.Contains("ACS880") || upper.Contains("MICROMASTER") ||
            upper.Contains("YASKAWA") || upper.Contains("ASDA-"))
            return (DeviceCategory.Drive, "Sürücü / İnvertör");

        if (upper.Contains("ET 200") || upper.Contains("ET200") || upper.Contains("IM 155") ||
            upper.Contains("IM155") || upper.Contains("AXIOLINE") || upper.Contains("U-REMOTE") ||
            upper.Contains("IO-LINK") || upper.Contains("COUPLER") || upper.Contains("BNI "))
            return (DeviceCategory.RemoteIO, "Uzak I/O");

        if (upper.Contains("PNOZ") || upper.Contains("SAFETY") || upper.Contains("PSS 4000"))
            return (DeviceCategory.Safety, "Emniyet Rölesi/PLC");

        if (upper.Contains("ANYBUS") || upper.Contains("IE/PB LINK") || upper.Contains("NPORT") ||
            upper.Contains("MGATE") || upper.Contains("EK9300"))
            return (DeviceCategory.Gateway, "Endüstriyel Ağ Geçidi");

        if (upper.Contains("CLV6") || upper.Contains("INSPECTOR") || upper.Contains("BARCODE") ||
            upper.Contains("LIDAR") || upper.Contains("VISION SENSOR"))
            return (DeviceCategory.Sensor, "Endüstriyel Sensör");

        if (upper.Contains("S7-1200") || upper.Contains("S7-1500") || upper.Contains("S7-300") ||
            upper.Contains("S7-400") || IsSiemensPlcCpuModel(upper) || upper.Contains("PLCNEXT") ||
            upper.Contains("PFC200") || upper.Contains("CONTROLLOGIX") || upper.Contains("COMPACTLOGIX") ||
            upper.Contains("MODICON") || upper.Contains("TWINCAT") || upper.Contains("DVP-") ||
            upper.Contains("AS300") || upper.Contains("SYSMAC") || upper.Contains("FX5U") ||
            upper.Contains("MELSEC"))
            return (DeviceCategory.PLC, "PLC CPU");

        if (upper.Contains("WINDOWS NT") || upper.Contains("UBUNTU") || upper.Contains("DEBIAN") ||
            upper.Contains("WORKSTATION") || upper.Contains("VMWARE"))
            return (DeviceCategory.PC, "PC / Sunucu OS");

        return (DeviceCategory.Unknown, string.Empty);
    }

    internal static DeviceCategory InferCategoryFromKeywords(string? text)
        => InferCategoryFromKeywordsWithToken(text).Category;

    private static bool IsStandaloneIndustrialSwitch(string upperText)
    {
        return (upperText.Contains("SWITCH") || upperText.Contains("SWİTCH")) &&
               (upperText.Contains("MANAGED") || upperText.Contains("UNMANAGED") ||
                upperText.Contains("LAYER") || upperText.Contains("L2") || upperText.Contains("L3") ||
                upperText.Contains("GIGABIT") || upperText.Contains("INDUSTRIAL") || upperText.Contains("ENDÜSTRİYEL") ||
                upperText.Contains("IE-") || upperText.Contains("X-") || upperText.Contains("RS-") ||
                upperText.Contains("FL SWITCH") || upperText.Contains("SCALANCE X"));
    }

    private static bool IsSiemensPlcCpuModel(string upperText)
    {
        return upperText.Contains("CPU ") &&
               (upperText.Contains("CPU 12") || upperText.Contains("CPU 15") ||
                upperText.Contains("CPU 3") || upperText.Contains("CPU 4") ||
                upperText.Contains("CPU 41") || upperText.Contains("CPU 31") ||
                upperText.Contains("CPU 151") || upperText.Contains("CPU 121") ||
                upperText.Contains("CPU ET200") || upperText.Contains("CPU S7-"));
    }

    private static string? InferVendorFromText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;

        var u = text.ToUpperInvariant();
        if (u.Contains("ZYXEL")) return "Zyxel Communications Corporation";
        if (u.Contains("TPLINK") || u.Contains("TP-LINK") || u.Contains("TL-WA") || u.Contains("TL-WR")) return "TP-Link Corporation";
        if (u.Contains("SIEMENS") || u.Contains("SIMATIC") || u.Contains("SCALANCE") || u.Contains("SINAMICS")) return "Siemens AG";
        if (u.Contains("SCHNEIDER") || u.Contains("MODICON") || u.Contains("TELEMECANIQUE")) return "Schneider Electric";
        if (u.Contains("ROCKWELL") || u.Contains("ALLEN-BRADLEY")) return "Rockwell Automation";
        if (u.Contains("BECKHOFF") || u.Contains("TWINCAT")) return "Beckhoff Automation GmbH";
        if (u.Contains("PHOENIX CONTACT") || u.Contains("PLCNEXT")) return "Phoenix Contact GmbH & Co. KG";
        if (u.Contains("WAGO")) return "WAGO GmbH & Co. KG";
        if (u.Contains("OMRON")) return "Omron Corporation";
        if (u.Contains("MITSUBISHI") || u.Contains("MELSEC")) return "Mitsubishi Electric";
        if (u.Contains("DELTA")) return "Delta Electronics, Inc.";
        if (u.Contains("MOXA")) return "Moxa Inc.";
        if (u.Contains("HIRSCHMANN") || u.Contains("HIOS")) return "Hirschmann Automation and Control";
        if (u.Contains("WEIDMULLER") || u.Contains("WEIDMÜLLER")) return "Weidmüller Interface GmbH & Co. KG";
        if (u.Contains("FESTO")) return "Festo SE & Co. KG";
        if (u.Contains("BALLUFF")) return "Balluff GmbH";
        if (u.Contains("PILZ")) return "Pilz GmbH & Co. KG";
        if (u.Contains("SICK")) return "SICK AG";
        if (u.Contains("CISCO")) return "Cisco Systems, Inc.";
        if (u.Contains("WEINTEK")) return "Weintek Labs., Inc.";
        return null;
    }

    private static string? ExtractHardwareModelFromDnsPtr(string? dnsPtrName)
    {
        if (string.IsNullOrWhiteSpace(dnsPtrName))
            return null;

        string shortName = ClassificationRules.ExtractShortHostname(dnsPtrName);
        if (ClassificationRules.IsDesktopOrLaptopHostname(shortName, out _))
            return null;

        var match = DnsModelPatternRegex().Match(shortName);
        if (match.Success)
            return match.Groups[1].Value.Trim();

        return null;
    }

    private static string ShortUrn(string urn)
    {
        var parts = urn.Split(':');
        return parts.Length >= 2 ? $"{parts[^2]}:{parts[^1]}" : urn;
    }

    private static string AppendNote(string baseText, string note)
        => string.IsNullOrWhiteSpace(note) ? baseText : $"{baseText} + {note}";

    private static string? ExtractParenthesizedLabel(string raw)
    {
        int start = raw.IndexOf('(');
        int end = raw.LastIndexOf(')');
        if (start >= 0 && end > start + 1)
            return raw[(start + 1)..end].Trim();
        return null;
    }

    private static string GetVal(Dictionary<string, Dictionary<string, string>> findings, string cat, string key)
    {
        return findings.TryGetValue(cat, out var bucket) && bucket.TryGetValue(key, out var val)
            ? val
            : string.Empty;
    }

    private static string ExtractFirmwareRegex(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return string.Empty;
        var match = FirmwareRegex().Match(text);
        return match.Success ? match.Groups[1].Value.Trim() : string.Empty;
    }

    private static string TrimSingleLine(string raw, int maxLen)
    {
        var line = raw.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? string.Empty;
        return line.Length <= maxLen ? line : line[..maxLen] + "...";
    }

    [GeneratedRegex(@"\b6(?:ES7|GK5|AV2|AV6|SL3|EP1|AG1)[\s\-]?[0-9A-Z]{3}[\s\-]?[0-9A-Z]{5}[\s\-]?[0-9A-Z]{4}\b", RegexOptions.IgnoreCase)]
    private static partial Regex MlfbRegex();

    [GeneratedRegex(@"(?:FW|Firmware|SW|Rev|Version)[\s:=]+(V?\d+\.\d+(?:\.\d+)?)", RegexOptions.IgnoreCase)]
    private static partial Regex FirmwareRegex();

    [GeneratedRegex(@"^([A-Z]{2,4}[-][A-Z0-9]{3,10}(?:[-][A-Z0-9]+)?)$", RegexOptions.IgnoreCase)]
    private static partial Regex DnsModelPatternRegex();

    [GeneratedRegex(@"OpenWrt/([\d\.]+)", RegexOptions.IgnoreCase)]
    private static partial Regex OpenWrtKernelRegex();

    [GeneratedRegex(@"MiniUPnPd/([\d\.]+)", RegexOptions.IgnoreCase)]
    private static partial Regex MiniUpnpdRegex();

    [GeneratedRegex(@"OpenSSH[_\s-]+(\d+)\.(\d+)(?:\.(\d+))?", RegexOptions.IgnoreCase)]
    private static partial Regex OpenSshVersionRegex();
}
