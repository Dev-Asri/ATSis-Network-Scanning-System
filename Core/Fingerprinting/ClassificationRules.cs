using System.Text.RegularExpressions;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Core.Fingerprinting;

/// <summary>
/// Sınıflandırma, üretici filtreleme, placeholder temizliği ve kategori eşleştirmesi için
/// tek merkezi sabit ve kural modülü. Tüm kural listeleri kod içine dağılmadan burada tutulur.
/// </summary>
public static partial class ClassificationRules
{
    /// <summary>
    /// PC kategorisinde cihaz/sistem üreticisi sayılmayacak, yalnızca ağ kartı / Wi-Fi modülü üreticileri (G5).
    /// Micro-Star (MSI), ASUS, Dell, HP, Lenovo gibi sistem üreticileri bu listeye DAHİL DEĞİLDİR.
    /// </summary>
    public static readonly string[] PcNicOnlyVendorKeywords =
    {
        "CHONGQING FUGUI",
        "FOXCONN",
        "HON HAI",
        "AZUREWAVE",
        "INTEL CORP",
        "INTEL CORPORATE",
        "REALTEK",
        "QUALCOMM",
        "ATHEROS",
        "MEDIATEK",
        "RALINK",
        "BROADCOM",
        "KILLER",
        "RIVET NETWORKS",
        "LITEON",
        "LITE-ON",
        "MURATA",
        "UNIVERSAL GLOBAL SCIENTIFIC",
        "QUECTEL",
        "FIBOCOM",
        "GEMTEK",
        "CYBER-TAN",
        "ARCADYAN",
        "WISTRON NEWEB",
        "COMPAL"
    };

    /// <summary>
    /// Sistem / anakart / bilgisayar OEM üreticileri (PC tahmini ve üretici koruma için).
    /// </summary>
    public static readonly string[] PcSystemVendorKeywords =
    {
        "MICRO-STAR",
        "MSI ",
        "ASUSTEK",
        "GIGA-BYTE",
        "GIGABYTE",
        "DELL INC",
        "DELL TECHNOLOGIES",
        "HEWLETT PACKARD",
        "HP INC",
        "LENOVO",
        "ACER INC",
        "TOSHIBA",
        "FUJITSU",
        "ADVANTECH",
        "SUPER MICRO",
        "SUPERMICRO"
    };

    /// <summary>
    /// Yonga seti / SDK üreticileri: UPnP veya benzeri kaynaklardan geldiğinde cihaz üreticisi sayılmaz (G4).
    /// </summary>
    public static readonly string[] ChipsetSdkVendorKeywords =
    {
        "ECONET",
        "REALTEK",
        "MEDIATEK",
        "BROADCOM",
        "QUALCOMM",
        "ATHEROS",
        "RALINK",
        "MARVELL",
        "LANTIQ",
        "CELENO",
        "QUANTENNA",
        "ESPRESSIF"
    };

    /// <summary>
    /// Mobil / akıllı telefon / tablet üreticileri.
    /// </summary>
    public static readonly string[] MobileVendorKeywords =
    {
        "XIAOMI",
        "SAMSUNG ELECTRONICS",
        "APPLE, INC",
        "APPLE INC",
        "HUAWEI",
        "OPPO",
        "VIVO MOBILE",
        "ONEPLUS",
        "REALME",
        "HONOR DEVICE",
        "MOTOROLA MOBILITY",
        "GOOGLE, INC"
    };

    /// <summary>
    /// Bilinen IoT / akıllı ev / kamera / tek kart bilgisayar üreticileri.
    /// </summary>
    public static readonly string[] IoTVendorKeywords =
    {
        "ESPRESSIF",
        "TUYA",
        "SHELLY",
        "ALLTERCO",
        "SONOFF",
        "ITEAD",
        "HIKVISION",
        "DAHUA",
        "AXIS COMMUNICATIONS",
        "RASPBERRY PI",
        "SIGNIFY",
        "PHILIPS LIGHTING",
        "SONOS",
        "ROKU"
    };

    /// <summary>
    /// Varsayılan / sahte (placeholder) seri numarası değerleri (G4).
    /// </summary>
    public static readonly string[] PlaceholderSerialValues =
    {
        "12345678",
        "123456789",
        "1234567890",
        "0123456789",
        "00000000",
        "0000000000",
        "000000000000",
        "0000000000000",
        "11111111",
        "ffffffff",
        "n/a",
        "na",
        "none",
        "null",
        "default",
        "default string",
        "to be filled by o.e.m.",
        "unknown",
        "serial",
        "not specified",
        "system serial number",
        "chassis serial number",
        "empty"
    };

    /// <summary>
    /// Donanım modeli sütununa yazılmaması gereken placeholder veya SDK değerleri (G4, G7).
    /// </summary>
    public static readonly string[] PlaceholderModelValues =
    {
        "ua local discovery server",
        "default string",
        "to be filled by o.e.m.",
        "unknown",
        "n/a",
        "none",
        "null",
        "econet wireless access point",
        "econet-modem",
        "system product name",
        "not specified"
    };

    /// <summary>
    /// Geçici veya jenerik HTML &lt;title&gt; başlıkları: yalnızca gerçek placeholder/varsayılan başlıklar filtrelenir.
    /// Gerçek yönetim arayüzü başlıkları (örn. Zyxel ".::Welcome to the Web-Based Configurator::.") korunur.
    /// </summary>
    public static readonly string[] TransientWebTitles =
    {
        "opening...",
        "opening",
        "loading...",
        "loading",
        "redirecting...",
        "redirecting",
        "redirect",
        "index of",
        "document",
        "untitled",
        "web server",
        "404 ",
        "404",
        "403 ",
        "403",
        "error",
        "iis windows",
        "iis windows server",
        "apache2",
        "apache2 ubuntu",
        "nginx",
        "default",
        "test page"
    };

    /// <summary>
    /// Menzil genişletici / Access Point göstergeleri (G2).
    /// </summary>
    public static readonly string[] RepeaterIndicators =
    {
        "repeater",
        "extender",
        "tplinkrepeater.net",
        "tplinkextender.net",
        "range extender",
        "wi-fi extender",
        "wifi extender"
    };

    /// <summary>
    /// Mobil istemci hostname anahtar kelimeleri (G8).
    /// </summary>
    public static readonly string[] MobileHostnameKeywords =
    {
        "android",
        "iphone",
        "ipad",
        "galaxy",
        "redmi",
        "poco",
        "pixel"
    };

    public const string LaaOuiLabel = "Yok (LAA)";
    public const string UnknownVendorLabel = "Bilinmiyor";

    // Güven seviyesi eşikleri (G15)
    public const int HighConfidenceThreshold = 85;
    public const int MediumConfidenceThreshold = 55;

    public static string ConfidenceLevelFromScore(int score)
    {
        if (score >= HighConfidenceThreshold)
            return "Yüksek";
        if (score >= MediumConfidenceThreshold)
            return "Orta";
        return "Düşük";
    }

    public static bool IsPcNicOnlyVendor(string? vendor)
    {
        if (string.IsNullOrWhiteSpace(vendor))
            return false;

        string u = vendor.ToUpperInvariant();
        if (IsPcSystemVendor(u))
            return false;

        return PcNicOnlyVendorKeywords.Any(k => u.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsPcSystemVendor(string? vendor)
    {
        if (string.IsNullOrWhiteSpace(vendor))
            return false;

        string u = vendor.ToUpperInvariant();
        return PcSystemVendorKeywords.Any(k => u.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsChipsetSdkVendor(string? vendor)
    {
        if (string.IsNullOrWhiteSpace(vendor))
            return false;

        string u = vendor.ToUpperInvariant();
        return ChipsetSdkVendorKeywords.Any(k => u.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsMobileVendor(string? vendor)
    {
        if (string.IsNullOrWhiteSpace(vendor))
            return false;

        string u = vendor.ToUpperInvariant();
        return MobileVendorKeywords.Any(k => u.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsIoTVendor(string? vendor)
    {
        if (string.IsNullOrWhiteSpace(vendor))
            return false;

        string u = vendor.ToUpperInvariant();
        return IoTVendorKeywords.Any(k => u.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsPlaceholderSerial(string? serial)
    {
        if (string.IsNullOrWhiteSpace(serial))
            return true;

        string clean = serial.Trim();
        if (clean == "—" || clean.Length < 2)
            return true;

        string lower = clean.ToLowerInvariant();
        foreach (var bad in PlaceholderSerialValues)
        {
            if (lower == bad)
                return true;
        }

        // Tamamı aynı karakterden oluşan sahte seri numaraları (ör. 00000000, 11111111, XXXXXXXX)
        if (clean.Length >= 6 && clean.All(c => c == clean[0]))
            return true;

        return false;
    }

    public static bool IsPlaceholderModel(string? model)
    {
        if (string.IsNullOrWhiteSpace(model))
            return true;

        string clean = model.Trim();
        if (clean == "—" || clean.Length < 2)
            return true;

        string lower = clean.ToLowerInvariant();
        foreach (var bad in PlaceholderModelValues)
        {
            if (lower.Contains(bad, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return IsTransientWebTitle(clean);
    }

    public static bool IsTransientWebTitle(string? title)
    {
        if (string.IsNullOrWhiteSpace(title))
            return true;

        string clean = title.Trim();
        if (clean == "—")
            return true;

        string lower = clean.ToLowerInvariant();
        foreach (var bad in TransientWebTitles)
        {
            if (lower == bad || lower.Contains(bad, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    public static bool IsRouterModelEvidence(string? combinedText, out string matchedToken)
    {
        matchedToken = string.Empty;
        if (string.IsNullOrWhiteSpace(combinedText))
            return false;

        var m = RouterModelRegex().Match(combinedText);
        if (m.Success)
        {
            matchedToken = m.Value.Trim();
            return true;
        }

        return false;
    }

    public static bool IsRepeaterEvidence(string? combinedText, out string matchedToken)
    {
        matchedToken = string.Empty;
        if (string.IsNullOrWhiteSpace(combinedText))
            return false;

        var m = RepeaterModelRegex().Match(combinedText);
        if (m.Success)
        {
            matchedToken = m.Value.Trim();
            return true;
        }

        foreach (var kw in RepeaterIndicators)
        {
            if (combinedText.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                matchedToken = kw;
                return true;
            }
        }

        return false;
    }

    public static bool IsDesktopOrLaptopHostname(string? shortHost, out string matchedPattern)
    {
        matchedPattern = string.Empty;
        if (string.IsNullOrWhiteSpace(shortHost))
            return false;

        string h = ExtractShortHostname(shortHost);
        if (DesktopHostnameRegex().IsMatch(h))
        {
            matchedPattern = $"DESKTOP deseni ({h})";
            return true;
        }

        if (LaptopHostnameRegex().IsMatch(h))
        {
            matchedPattern = $"Laptop/PC hostname ({h})";
            return true;
        }

        return false;
    }

    public static bool IsMobileHostname(string? host, out string matchedToken)
    {
        matchedToken = string.Empty;
        if (string.IsNullOrWhiteSpace(host))
            return false;

        string shortHost = ExtractShortHostname(host);
        foreach (var kw in MobileHostnameKeywords)
        {
            if (shortHost.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                matchedToken = shortHost;
                return true;
            }
        }

        return false;
    }

    public static string ExtractShortHostname(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        string trimmed = raw.Trim().TrimEnd('.');
        int dotIdx = trimmed.IndexOf('.');
        return dotIdx > 0 ? trimmed[..dotIdx].Trim() : trimmed;
    }

    public static bool IsValidManufacturerValue(string? vendor)
    {
        if (string.IsNullOrWhiteSpace(vendor))
            return false;

        string t = vendor.Trim();
        return !t.Equals(UnknownVendorLabel, StringComparison.OrdinalIgnoreCase) &&
               !t.Equals(LaaOuiLabel, StringComparison.OrdinalIgnoreCase) &&
               !t.StartsWith("Yerel / Rastgele", StringComparison.OrdinalIgnoreCase) &&
               !t.StartsWith("Kayıtsız", StringComparison.OrdinalIgnoreCase) &&
               !t.StartsWith("Bilinmeyen", StringComparison.OrdinalIgnoreCase) &&
               t != "—";
    }

    /// <summary>
    /// İki üretici metninin şirket ekleri temizlendikten sonra aynı markaya ait olup olmadığını karşılaştırır
    /// (ör. "ZYXEL" == "Zyxel Communications Corporation", "TP-Link Systems Inc" == "TP-Link Corporation").
    /// </summary>
    public static bool AreSameVendorBrand(string? a, string? b)
    {
        if (string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(b))
            return false;

        string normA = NormalizeBrandCore(a);
        string normB = NormalizeBrandCore(b);
        if (string.IsNullOrEmpty(normA) || string.IsNullOrEmpty(normB))
            return false;

        if (normA.Equals(normB, StringComparison.OrdinalIgnoreCase))
            return true;

        // Tire/boşluk birleşik karşılaştırma (örn. "TP LINK" == "TPLINK")
        string compactA = normA.Replace(" ", string.Empty);
        string compactB = normB.Replace(" ", string.Empty);
        if (compactA.Equals(compactB, StringComparison.OrdinalIgnoreCase))
            return true;

        var partsA = normA.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var partsB = normB.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        string tokA = partsA.Length > 0 ? partsA[0] : compactA;
        string tokB = partsB.Length > 0 ? partsB[0] : compactB;

        if (tokA.Length < 3 || tokB.Length < 3)
            return string.Equals(compactA, compactB, StringComparison.OrdinalIgnoreCase);

        return tokA.Equals(tokB, StringComparison.OrdinalIgnoreCase) ||
               compactA.StartsWith(compactB, StringComparison.OrdinalIgnoreCase) ||
               compactB.StartsWith(compactA, StringComparison.OrdinalIgnoreCase);
    }

    private static readonly HashSet<string> CorporateSuffixTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "CORP", "CORPORATION", "INC", "INCORPORATED", "CO", "LTD", "LIMITED",
        "GMBH", "AG", "KG", "SE", "LLC", "LLP", "SA", "BV", "NV", "PLC", "PTY",
        "COMMUNICATION", "COMMUNICATIONS", "TECHNOLOGY", "TECHNOLOGIES", "TECH",
        "SYSTEM", "SYSTEMS", "ELECTRONIC", "ELECTRONICS", "NETWORK", "NETWORKS",
        "NETWORKING", "INTERNATIONAL", "INTL", "GROUP", "HOLDING", "HOLDINGS",
        "INDUSTRIAL", "AUTOMATION", "SOLUTIONS", "INDUSTRIES", "ENTERPRISES",
        "TELECOM", "TELECOMMUNICATIONS", "CORPORATE"
    };

    public static string NormalizeBrandCore(string raw)
    {
        var sb = new System.Text.StringBuilder(raw.Length);
        foreach (char c in raw.ToUpperInvariant())
        {
            if (char.IsLetterOrDigit(c))
                sb.Append(c);
            else if (c is ' ' or '-' or '/' or '&' or ',' or '.')
                sb.Append(' ');
        }

        var tokens = sb.ToString()
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Where(t => !CorporateSuffixTokens.Contains(t))
            .ToList();

        return tokens.Count > 0 ? string.Join(" ", tokens) : sb.ToString().Trim();
    }

    public static string ExtractTlsOrganization(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
            return string.Empty;

        var m = TlsOrgRegex().Match(subject);
        return m.Success ? m.Groups[1].Value.Trim() : string.Empty;
    }

    [GeneratedRegex(@"^DESKTOP-[A-Z0-9]{7}$", RegexOptions.IgnoreCase)]
    private static partial Regex DesktopHostnameRegex();

    [GeneratedRegex(@"(?:laptop|notebook|workstation|^WIN-[A-Z0-9]{5,})", RegexOptions.IgnoreCase)]
    private static partial Regex LaptopHostnameRegex();

    [GeneratedRegex(@"\b(?:TL-WA\d{3}RE|RE\d{3}|DAP-\d{4})\b", RegexOptions.IgnoreCase)]
    private static partial Regex RepeaterModelRegex();

    // Zyxel IAD / Router modelleri (EX3501-T0, EX3301, EX5501, VMG3625, DX3301 vb.)
    [GeneratedRegex(@"\b(?:EX(?:33|35|55|56)\d{2}(?:-[A-Z0-9]+)?|VMG\d{4}(?:-[A-Z0-9]+)?|DX\d{4}(?:-[A-Z0-9]+)?|EMG\d{4}(?:-[A-Z0-9]+)?)\b", RegexOptions.IgnoreCase)]
    private static partial Regex RouterModelRegex();

    [GeneratedRegex(@"(?:^|,\s*)O\s*=\s*([^,;]+)", RegexOptions.IgnoreCase)]
    private static partial Regex TlsOrgRegex();
}
