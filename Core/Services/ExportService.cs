using System.IO;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Core.Services;

/// <summary>
/// Keşfedilen OT/IT cihaz envanterini 33 mevcut sütunun ad ve sırasını birebir koruyup
/// sona 5 yeni teşhis sütununu (İşletim Sistemi, Rol, Güven Seviyesi, Çalışma Durumu Kanıtı, Uyarılar)
/// ekleyerek CSV (';' ayraçlı, UTF-8 BOM, CRLF) ve JSON formatlarında dışa aktarır.
/// </summary>
public static class ExportService
{
    public const string CsvHeaderLine =
        "IP Adresi;MAC Adresi;OUI Üretici;Rastgele MAC (LAA);Sanal Makine (VM);Üretici;Cihaz Kategorisi;" +
        "Güven Skoru;Sınıflandırma Gerekçesi;Model / Sipariş Kodu (MLFB);PROFINET İstasyon Adı;" +
        "PROFINET VendorID;PROFINET DeviceID;PROFINET Rolü;Hostname;NetBIOS Adı;Workgroup / Domain;" +
        "DNS PTR Adı;Web Başlığı (Title);TLS Sertifika CN;Ping RTT (ms);ICMP TTL;TTL OS Tahmini;" +
        "Seri No;Firmware;Çalışma Durumu;S7 Güvenlik / Servis Modu;Bağlı Switch / Port (LLDP);" +
        "Alt Modüller / Rack;Açık Portlar;Aktif Protokoller;PROFIBUS DP Alt Ağı;Ham Protokol Özeti;" +
        "İşletim Sistemi;Rol;Güven Seviyesi;Çalışma Durumu Kanıtı;Uyarılar";

    public static string BuildCsvContent(IEnumerable<DiscoveredDevice> devices)
    {
        var sb = new StringBuilder();
        sb.Append(CsvHeaderLine).Append("\r\n");

        foreach (var d in devices)
        {
            var ports = string.Join(", ", d.SnapshotOpenPorts());
            var protos = string.Join(", ", d.SnapshotProtocols());
            var subMods = string.Join(" | ", d.SnapshotSubModules());
            var pbSlaves = string.Join(" | ", d.SnapshotProfibusStations()
                .Select(s => $"DP#{s.MasterSystemId}/#{s.StationAddress}:{s.ModelName}(0x{s.IdentNumber:X4},{s.StatusSummary})"));

            var flatFindings = string.Join(" | ", d.SnapshotFindings()
                .SelectMany(cat => cat.Value.Select(kv => $"[{cat.Key}] {kv.Key}={SanitizeSummaryValue(kv.Value)}")));

            string numericScore = d.ConfidenceScoreValue > 0
                ? d.ConfidenceScoreValue.ToString()
                : d.ConfidenceScore;

            string laaLabel = d.IsVirtualProxyMac
                ? "Sanal / Proxy MAC (LAA)"
                : (d.IsRandomizedMac ? "Evet" : "Hayır");

            var columns = new[]
            {
                d.IpAddress,
                d.MacAddress,
                d.OuiVendor,
                laaLabel,
                d.IsVirtualMachine ? "Evet" : "Hayır",
                d.Manufacturer,
                d.Category.ToStandardLabel(),
                numericScore,
                d.ClassificationReason,
                d.ModelOrOrderCode,
                d.ProfinetStationName,
                d.ProfinetVendorId,
                d.ProfinetDeviceId,
                d.ProfinetRole,
                d.Hostname,
                d.NetBiosName,
                d.WorkgroupOrDomain,
                d.DnsPtrName,
                d.WebTitle,
                d.TlsCommonName,
                d.PingRttMs?.ToString() ?? string.Empty,
                d.IcmpTtl?.ToString() ?? string.Empty,
                d.EstimatedOsByTtl,
                d.SerialNumber,
                d.FirmwareVersion,
                d.OperatingState,
                d.S7SecurityMode,
                d.ConnectedSwitchPort,
                subMods,
                ports,
                protos,
                pbSlaves,
                flatFindings,
                // Sona eklenen 5 yeni sütun (34..38)
                d.OperatingSystem,
                d.RolesText,
                d.ConfidenceLevel,
                d.PresenceEvidence,
                d.WarningsText
            };

            sb.Append(string.Join(";", columns.Select(EscapeCsvField))).Append("\r\n");
        }

        return sb.ToString();
    }

    public static async Task<string?> ExportToCsvAsync(
        string filePath,
        IEnumerable<DiscoveredDevice> devices,
        ScanExecutionSummary? summary = null)
    {
        var list = devices.ToList();
        string content = BuildCsvContent(list);
        await File.WriteAllTextAsync(filePath, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

        if (summary is not null)
        {
            string summaryPath = ResolveCompanionSummaryPath(filePath);
            string summaryText = BuildScanSummaryText(summary);
            await File.WriteAllTextAsync(summaryPath, summaryText, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            return summaryPath;
        }

        return null;
    }

    public static string ResolveCompanionSummaryPath(string csvFilePath)
    {
        string dir = Path.GetDirectoryName(csvFilePath) ?? string.Empty;
        string fileNameNoExt = Path.GetFileNameWithoutExtension(csvFilePath);

        string summaryName;
        const string inventoryPrefix = "OT_Cihaz_Envanteri_";
        if (fileNameNoExt.StartsWith(inventoryPrefix, StringComparison.OrdinalIgnoreCase))
        {
            string suffix = fileNameNoExt[inventoryPrefix.Length..];
            summaryName = $"OT_Tarama_Ozeti_{suffix}.txt";
        }
        else
        {
            summaryName = $"OT_Tarama_Ozeti_{DateTime.Now:yyyyMMdd_HHmmss}.txt";
        }

        return string.IsNullOrEmpty(dir) ? summaryName : Path.Combine(dir, summaryName);
    }

    /// <summary>
    /// G14: Arayüz türü (Ethernet/Wi-Fi), Wi-Fi DCP/LLDP uyarısı, çalışan keşif yöntemleri ve
    /// her yöntemden yanıt veren cihaz sayısını (yanıt yoksa "0 yanıt") içeren tarama özet metni üretir.
    /// </summary>
    public static string BuildScanSummaryText(ScanExecutionSummary summary)
    {
        var sb = new StringBuilder();
        sb.Append("====================================================================\r\n");
        sb.Append("ATSis AĞ TARAMA SİSTEMİ (ATSis Network Scanning System) — TARAMA ÖZETİ\r\n");
        sb.Append("asriakdeniz@gmail.com - www.asriakdeniz.com\r\n");
        sb.Append("====================================================================\r\n");
        sb.Append($"Başlangıç Zamanı   : {summary.StartedAtLocal:yyyy-MM-dd HH:mm:ss}\r\n");
        sb.Append($"Bitiş Zamanı       : {summary.CompletedAtLocal:yyyy-MM-dd HH:mm:ss}\r\n");
        sb.Append($"Seçili Ağ Arayüzü  : {summary.AdapterName} ({summary.AdapterInterfaceType})\r\n");
        if (!string.IsNullOrWhiteSpace(summary.AdapterDescription))
            sb.Append($"Arayüz Açıklaması  : {summary.AdapterDescription}\r\n");
        sb.Append($"Arayüz IP Adresi   : {summary.AdapterIp}\r\n");
        sb.Append($"Hedef Alt Ağ       : {summary.TargetCidr}\r\n");
        sb.Append($"Npcap Katman 2     : {(summary.IsNpcapActive ? "Aktif (Admin + Npcap)" : "Devre Dışı (Layer 3 Modu)")}\r\n");
        sb.Append($"Toplam Cihaz Sayısı: {summary.TotalDiscoveredDevices}\r\n");
        sb.Append("\r\n");

        if (summary.IsWireless || summary.Warnings.Count > 0)
        {
            sb.Append("UYARILAR:\r\n");
            var allWarnings = summary.Warnings.ToList();
            if (summary.IsWireless && !allWarnings.Any(w => w.Contains("Wi-Fi arayüzde DCP/LLDP görülemez", StringComparison.OrdinalIgnoreCase)))
                allWarnings.Insert(0, "Wi-Fi arayüzde DCP/LLDP görülemez");

            foreach (var w in allWarnings)
                sb.Append($"  [!] {w}\r\n");
            sb.Append("\r\n");
        }

        sb.Append("ÇALIŞAN KEŞİF YÖNTEMLERİ VE YANIT SAYILARI:\r\n");
        sb.Append("--------------------------------------------------------------------\r\n");
        foreach (var stat in summary.MethodStats)
        {
            string statusText = stat.Executed
                ? $"{stat.ResponderCount} yanıt"
                : "sorgulanmadı (0 yanıt)";
            string notePart = string.IsNullOrWhiteSpace(stat.Note) ? string.Empty : $"  [{stat.Note}]";
            sb.Append($"  - {stat.MethodName,-56} : {statusText}{notePart}\r\n");
        }
        sb.Append("====================================================================\r\n");
        return sb.ToString();
    }

    public static async Task ExportToJsonAsync(string filePath, IEnumerable<DiscoveredDevice> devices)
    {
        var list = devices.ToList();
        var payload = new
        {
            ExportedAtLocal = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
            ReadOnlySafetyCompliance = true,
            TotalDevices = list.Count,
            Devices = list.Select(d => new
            {
                d.IpAddress,
                d.MacAddress,
                d.OuiVendor,
                d.IsRandomizedMac,
                d.IsVirtualProxyMac,
                d.DerivedOuiPrefix,
                d.DerivedOuiVendor,
                d.IsVirtualMachine,
                d.Manufacturer,
                Category = d.Category.ToStandardLabel(),
                ConfidenceScore = d.ConfidenceScoreValue,
                d.ConfidenceLevel,
                d.ClassificationReason,
                d.ModelOrOrderCode,
                d.OperatingSystem,
                Roles = d.SnapshotRoles(),
                d.ProfinetStationName,
                d.ProfinetVendorId,
                d.ProfinetDeviceId,
                d.ProfinetRole,
                d.Hostname,
                d.NetBiosName,
                d.WorkgroupOrDomain,
                d.DnsPtrName,
                d.WebTitle,
                d.TlsCommonName,
                d.PingRttMs,
                d.IcmpTtl,
                d.EstimatedOsByTtl,
                d.SerialNumber,
                d.FirmwareVersion,
                d.OperatingState,
                d.PresenceEvidence,
                d.S7SecurityMode,
                d.ConnectedSwitchPort,
                Warnings = d.SnapshotWarnings(),
                ObservedIpAddresses = d.SnapshotObservedIps(),
                SubModulesOrRackInfo = d.SnapshotSubModules(),
                OpenPorts = d.SnapshotOpenPorts(),
                ClosedRstPorts = d.SnapshotClosedPorts(),
                FilteredTimeoutPorts = d.SnapshotFilteredPorts(),
                ActiveProtocols = d.SnapshotProtocols(),
                ProfibusSubnetwork = d.SnapshotProfibusStations(),
                RawProtocolFindings = d.SnapshotFindings()
            }).ToList()
        };

        var options = new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };

        string json = JsonSerializer.Serialize(payload, options);
        await File.WriteAllTextAsync(filePath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    public static Task ExportToPdfAsync(
        string filePath,
        IEnumerable<DiscoveredDevice> devices,
        ScanExecutionSummary? summary = null,
        bool isEnglish = false)
    {
        var snapshot = devices.ToList();
        return Task.Run(() => PdfReportExporter.ExportToPdf(filePath, snapshot, summary, isEnglish));
    }

    private static string SanitizeSummaryValue(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;

        string cleaned = value.Replace("\r", " ").Replace("\n", " ");
        // Ham Protokol Özeti ayırıcısı ' | ' sabit kalır; değer içindeki ham '|' karakterleri ', ' ile temizlenir
        cleaned = cleaned.Replace(" | ", ", ").Replace("|", ", ");
        return cleaned.Trim();
    }

    private static string EscapeCsvField(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;

        string cleaned = value.Replace("\r", " ").Replace("\n", " ");
        if (cleaned.Contains(';') || cleaned.Contains('"'))
        {
            return $"\"{cleaned.Replace("\"", "\"\"")}\"";
        }
        return cleaned;
    }
}
