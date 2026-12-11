using System.IO;
using ATSisNetworkScanningSystem.Core.Models;
using PdfSharp;
using PdfSharp.Drawing;
using PdfSharp.Fonts;
using PdfSharp.Pdf;

namespace ATSisNetworkScanningSystem.Core.Services;

/// <summary>
/// Keşfedilen OT/IT cihaz envanterini A4 Yatay (Landscape) sayfaya yatayda tam sığacak şekilde
/// (otomatik satır kaydırmalı, Türkçe Unicode TrueType fontlu ve çok sayfalı) PDF raporuna aktarır.
/// </summary>
public static class PdfReportExporter
{
    private static readonly object FontResolverSync = new();
    private static bool _fontResolverInitialized;

    private const double MarginLeft = 20;
    private const double MarginRight = 20;
    private const double MarginTop = 22;
    private const double MarginBottom = 26;

    private sealed record PdfColumnSpec(string HeaderTr, string HeaderEn, double Weight);

    // Ağırlıklar toplamı = 1.000 -> A4 Yatay (842 pt - 40 pt kenar = 802 pt) genişliğe %100 tam sığar.
    private static readonly PdfColumnSpec[] Columns =
    {
        new("#", "#", 0.028),
        new("IP Adresi", "IP Address", 0.088),
        new("MAC Adresi", "MAC Address", 0.104),
        new("Üretici", "Manufacturer", 0.114),
        new("Cihaz Türü", "Category", 0.084),
        new("Güven", "Conf.", 0.058),
        new("Model / Sipariş Kodu", "Model / Order Code", 0.118),
        new("Hostname / PN Adı", "Hostname / PN Name", 0.106),
        new("OS / Firmware", "OS / Firmware", 0.094),
        new("Durum", "State", 0.072),
        new("Açık Protokoller / Uyarılar", "Protocols / Warnings", 0.134)
    };

    public static void ExportToPdf(
        string filePath,
        IEnumerable<DiscoveredDevice> devices,
        ScanExecutionSummary? summary = null,
        bool isEnglish = false)
    {
        EnsureFontResolver();

        var deviceList = devices.ToList();

        using var document = new PdfDocument();
        document.Info.Title = isEnglish
            ? "ATSis Network Scanning System — Inventory Report"
            : "ATSis Ağ Tarama Sistemi — Envanter Raporu";
        document.Info.Author = "ATSis Network Scanning System (asriakdeniz@gmail.com - www.asriakdeniz.com)";
        document.Info.CreationDate = DateTime.Now;

        var fontTitle = new XFont("ReportFont", 13, XFontStyleEx.Bold);
        var fontSubTitle = new XFont("ReportFont", 8.2, XFontStyleEx.Regular);
        var fontHeader = new XFont("ReportFont", 7.4, XFontStyleEx.Bold);
        var fontCell = new XFont("ReportFont", 7.0, XFontStyleEx.Regular);
        var fontCellBold = new XFont("ReportFont", 7.0, XFontStyleEx.Bold);
        var fontFooter = new XFont("ReportFont", 7.2, XFontStyleEx.Regular);

        var brushNavy = new XSolidBrush(XColor.FromArgb(15, 23, 42));
        var brushAccent = new XSolidBrush(XColor.FromArgb(2, 132, 199));
        var brushTableHeader = new XSolidBrush(XColor.FromArgb(30, 41, 59));
        var brushRowAlt = new XSolidBrush(XColor.FromArgb(244, 247, 251));
        var brushWhite = XBrushes.White;
        var brushTextMain = new XSolidBrush(XColor.FromArgb(15, 23, 42));
        var brushTextMuted = new XSolidBrush(XColor.FromArgb(71, 85, 105));
        var brushBadgeBg = new XSolidBrush(XColor.FromArgb(226, 232, 240));
        var penBorder = new XPen(XColor.FromArgb(203, 213, 225), 0.5);
        var penHeaderBorder = new XPen(XColor.FromArgb(51, 65, 85), 0.6);

        var pages = new List<PdfPage>();
        var graphics = new List<XGraphics>();

        try
        {
            PdfPage CreateLandscapePage(out XGraphics gfx, out double tableWidth, out double[] colWidths)
            {
                var p = document.AddPage();
                p.Size = PageSize.A4;
                p.Orientation = PageOrientation.Landscape;
                gfx = XGraphics.FromPdfPage(p);
                pages.Add(p);
                graphics.Add(gfx);

                double usableWidth = p.Width.Point - MarginLeft - MarginRight;
                tableWidth = usableWidth;
                colWidths = Columns.Select(c => usableWidth * c.Weight).ToArray();
                return p;
            }

            double DrawTableHeader(XGraphics gfx, double y, double[] colWidths)
            {
                const double headerH = 20;
                double x = MarginLeft;

                for (int i = 0; i < Columns.Length; i++)
                {
                    double w = colWidths[i];
                    var rect = new XRect(x, y, w, headerH);
                    gfx.DrawRectangle(brushTableHeader, rect);
                    gfx.DrawRectangle(penHeaderBorder, rect);

                    string caption = isEnglish ? Columns[i].HeaderEn : Columns[i].HeaderTr;
                    var lines = WrapText(gfx, caption, fontHeader, w - 5);
                    double lineH = 8.2;
                    double totalTextH = lines.Count * lineH;
                    double textY = y + Math.Max(2, (headerH - totalTextH) / 2.0) + 6.5;

                    foreach (var line in lines.Take(2))
                    {
                        gfx.DrawString(line, fontHeader, brushWhite, new XPoint(x + 2.5, textY));
                        textY += lineH;
                    }

                    x += w;
                }

                return y + headerH;
            }

            var page = CreateLandscapePage(out var gfx, out double tableWidth, out double[] colWidths);
            double cursorY = MarginTop;

            // 1) Sayfa 1 Üst Rapor Başlık Şeridi
            const double bannerH = 40;
            gfx.DrawRectangle(brushNavy, new XRect(MarginLeft, cursorY, tableWidth, bannerH));
            gfx.DrawRectangle(brushAccent, new XRect(MarginLeft, cursorY + bannerH - 2.5, tableWidth, 2.5));

            string titleText = isEnglish
                ? "ATSis Network Scanning System — Inventory Report (100% Read-Only)"
                : "ATSis Ağ Tarama Sistemi — Envanter Raporu (%100 Salt-Okunur)";
            gfx.DrawString(titleText, fontTitle, brushWhite, new XPoint(MarginLeft + 10, cursorY + 17));

            string metaLeft = summary is not null
                ? (isEnglish
                    ? $"Adapter: {summary.AdapterName} ({summary.AdapterIp}) | Subnet: {summary.TargetCidr} | L2 Npcap: {(summary.IsNpcapActive ? "Active" : "L3 Fallback")}"
                    : $"Adaptör: {summary.AdapterName} ({summary.AdapterIp}) | Alt Ağ: {summary.TargetCidr} | L2 Npcap: {(summary.IsNpcapActive ? "Aktif" : "L3 Modu")}")
                : (isEnglish ? "Mode: 100% Read-Only Discovery" : "Mod: %100 Salt-Okunur Keşif");

            string metaRight = isEnglish
                ? $"Generated: {DateTime.Now:yyyy-MM-dd HH:mm:ss} | Total Devices: {deviceList.Count}"
                : $"Rapor Tarihi: {DateTime.Now:yyyy-MM-dd HH:mm:ss} | Toplam Cihaz: {deviceList.Count}";

            gfx.DrawString(metaLeft, fontSubTitle, new XSolidBrush(XColor.FromArgb(203, 213, 225)), new XPoint(MarginLeft + 10, cursorY + 31));
            var rightSize = gfx.MeasureString(metaRight, fontSubTitle);
            gfx.DrawString(metaRight, fontSubTitle, new XSolidBrush(XColor.FromArgb(56, 189, 248)),
                new XPoint(MarginLeft + tableWidth - rightSize.Width - 10, cursorY + 31));

            cursorY += bannerH + 6;

            // Kategori Özet Şeridi
            if (deviceList.Count > 0)
            {
                var catSummary = string.Join("   |   ", deviceList
                    .GroupBy(d => d.Category.ToStandardLabel())
                    .OrderByDescending(g => g.Count())
                    .Select(g => $"{g.Key}: {g.Count()}"));

                const double summaryH = 16;
                gfx.DrawRectangle(brushBadgeBg, new XRect(MarginLeft, cursorY, tableWidth, summaryH));
                gfx.DrawRectangle(penBorder, new XRect(MarginLeft, cursorY, tableWidth, summaryH));

                string summaryPrefix = isEnglish ? "Category Summary: " : "Kategori Özeti: ";
                string fullSummaryLine = TruncateToFit(gfx, summaryPrefix + catSummary, fontCellBold, tableWidth - 12);
                gfx.DrawString(fullSummaryLine, fontCellBold, brushTextMain, new XPoint(MarginLeft + 6, cursorY + 11));
                cursorY += summaryH + 6;
            }

            // Tablo Başlığı
            cursorY = DrawTableHeader(gfx, cursorY, colWidths);

            double maxBottomY = page.Height.Point - MarginBottom;

            if (deviceList.Count == 0)
            {
                string emptyMsg = isEnglish ? "No discovered devices to export." : "Dışa aktarılacak keşfedilen cihaz bulunamadı.";
                var rect = new XRect(MarginLeft, cursorY, tableWidth, 24);
                gfx.DrawRectangle(penBorder, rect);
                gfx.DrawString(emptyMsg, fontSubTitle, brushTextMuted, new XPoint(MarginLeft + 10, cursorY + 15));
            }
            else
            {
                const double lineHeight = 8.8;
                const double cellPadX = 3.0;
                const double cellPadY = 3.2;

                for (int rowIdx = 0; rowIdx < deviceList.Count; rowIdx++)
                {
                    var d = deviceList[rowIdx];
                    string[] cellValues = BuildRowValues(rowIdx + 1, d);

                    // Her hücrenin satır kaydırmasını önceden hesapla -> satır yüksekliği ve sayfa kırılımı kesin olsun
                    var wrappedCols = new List<string>[Columns.Length];
                    int maxLines = 1;
                    for (int c = 0; c < Columns.Length; c++)
                    {
                        var fontForCol = c == 1 ? fontCellBold : fontCell;
                        wrappedCols[c] = WrapText(gfx, cellValues[c], fontForCol, colWidths[c] - (cellPadX * 2));
                        if (wrappedCols[c].Count > maxLines)
                            maxLines = wrappedCols[c].Count;
                    }

                    // Tek satırın sayfadan taşmaması için aşırı uzun hücreleri 8 satırla sınırla
                    if (maxLines > 8)
                        maxLines = 8;

                    double rowHeight = Math.Max(15.5, (maxLines * lineHeight) + (cellPadY * 2));

                    if (cursorY + rowHeight > maxBottomY)
                    {
                        page = CreateLandscapePage(out gfx, out tableWidth, out colWidths);
                        cursorY = MarginTop;
                        cursorY = DrawTableHeader(gfx, cursorY, colWidths);
                        maxBottomY = page.Height.Point - MarginBottom;
                    }

                    var rowBg = (rowIdx % 2 == 1) ? brushRowAlt : brushWhite;
                    double x = MarginLeft;

                    for (int c = 0; c < Columns.Length; c++)
                    {
                        double w = colWidths[c];
                        var cellRect = new XRect(x, cursorY, w, rowHeight);
                        gfx.DrawRectangle(rowBg, cellRect);
                        gfx.DrawRectangle(penBorder, cellRect);

                        var fontForCol = c == 1 ? fontCellBold : fontCell;
                        var lines = wrappedCols[c];
                        double textY = cursorY + cellPadY + 6.8;

                        int renderCount = Math.Min(lines.Count, maxLines);
                        for (int li = 0; li < renderCount; li++)
                        {
                            string lineText = lines[li];
                            if (li == renderCount - 1 && lines.Count > renderCount)
                                lineText = TruncateToFit(gfx, lineText + "…", fontForCol, w - (cellPadX * 2));

                            gfx.DrawString(lineText, fontForCol, brushTextMain, new XPoint(x + cellPadX, textY));
                            textY += lineHeight;
                        }

                        x += w;
                    }

                    cursorY += rowHeight;
                }
            }

            // Altbilgi (Sayfa X / Y) — tüm sayfalar oluştuktan sonra çizilir
            int totalPages = pages.Count;
            for (int pi = 0; pi < totalPages; pi++)
            {
                var p = pages[pi];
                var g = graphics[pi];
                double footerY = p.Height.Point - 12;
                double w = p.Width.Point - MarginLeft - MarginRight;

                g.DrawLine(penBorder, MarginLeft, footerY - 9, MarginLeft + w, footerY - 9);

                string footerLeft = isEnglish
                    ? "ATSis Network Scanning System — A4 Landscape Inventory (100% Read-Only) • asriakdeniz@gmail.com - www.asriakdeniz.com"
                    : "ATSis Ağ Tarama Sistemi — A4 Yatay Envanter Raporu (%100 Salt-Okunur) • asriakdeniz@gmail.com - www.asriakdeniz.com";
                string footerRight = isEnglish
                    ? $"Page {pi + 1} / {totalPages}"
                    : $"Sayfa {pi + 1} / {totalPages}";

                g.DrawString(footerLeft, fontFooter, brushTextMuted, new XPoint(MarginLeft, footerY));
                var rSize = g.MeasureString(footerRight, fontFooter);
                g.DrawString(footerRight, fontFooter, brushTextMuted, new XPoint(MarginLeft + w - rSize.Width, footerY));
            }
        }
        finally
        {
            foreach (var g in graphics)
                g.Dispose();
        }

        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        document.Save(filePath);
    }

    private static string[] BuildRowValues(int index, DiscoveredDevice d)
    {
        string vendor = !string.IsNullOrWhiteSpace(d.Manufacturer) ? d.Manufacturer : d.OuiVendor;
        if (string.IsNullOrWhiteSpace(vendor))
            vendor = "—";

        string conf = d.ConfidenceScoreValue > 0
            ? $"{d.ConfidenceScoreValue}% ({d.ConfidenceLevel})"
            : (string.IsNullOrWhiteSpace(d.ConfidenceScore) ? "—" : d.ConfidenceScore);

        string model = !string.IsNullOrWhiteSpace(d.ModelOrOrderCode)
            ? d.ModelOrOrderCode
            : (!string.IsNullOrWhiteSpace(d.RolesText) ? d.RolesText : "—");

        string hostOrPn = JoinNonEmpty(" / ", d.Hostname, d.ProfinetStationName);
        if (string.IsNullOrWhiteSpace(hostOrPn))
            hostOrPn = "—";

        string osOrFw = JoinNonEmpty(" | ", d.OperatingSystem, d.FirmwareVersion);
        if (string.IsNullOrWhiteSpace(osOrFw))
            osOrFw = !string.IsNullOrWhiteSpace(d.EstimatedOsByTtl) ? d.EstimatedOsByTtl : "—";

        string state = !string.IsNullOrWhiteSpace(d.OperatingState) ? d.OperatingState : "—";

        var protos = string.Join(", ", d.SnapshotProtocols());
        var ports = d.SnapshotOpenPorts();
        string portPart = ports.Count > 0 ? $"Ports: {string.Join(",", ports)}" : string.Empty;
        string warnPart = !string.IsNullOrWhiteSpace(d.WarningsText) ? $"[!] {d.WarningsText}" : string.Empty;
        string protoCol = JoinNonEmpty(" | ", protos, portPart, warnPart);
        if (string.IsNullOrWhiteSpace(protoCol))
            protoCol = "—";

        return new[]
        {
            index.ToString(),
            string.IsNullOrWhiteSpace(d.IpAddress) ? "0.0.0.0" : d.IpAddress,
            string.IsNullOrWhiteSpace(d.MacAddress) ? "—" : d.MacAddress,
            vendor,
            d.Category.ToStandardLabel(),
            conf,
            model,
            hostOrPn,
            osOrFw,
            state,
            protoCol
        };
    }

    private static string JoinNonEmpty(string separator, params string?[] parts)
        => string.Join(separator, parts.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p!.Trim()).Distinct(StringComparer.OrdinalIgnoreCase));

    private static List<string> WrapText(XGraphics gfx, string text, XFont font, double maxWidth)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(text))
        {
            result.Add("—");
            return result;
        }

        string cleaned = text.Replace("\r", " ").Replace("\n", " ").Trim();
        if (maxWidth <= 8 || gfx.MeasureString(cleaned, font).Width <= maxWidth)
        {
            result.Add(cleaned);
            return result;
        }

        var words = cleaned.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        string current = string.Empty;

        foreach (var word in words)
        {
            string candidate = string.IsNullOrEmpty(current) ? word : $"{current} {word}";
            if (gfx.MeasureString(candidate, font).Width <= maxWidth)
            {
                current = candidate;
                continue;
            }

            if (!string.IsNullOrEmpty(current))
            {
                result.Add(current);
                current = string.Empty;
            }

            // Tek kelime bile sütun genişliğinden büyükse karakter bazlı kır (taşmayı kesin engeller)
            if (gfx.MeasureString(word, font).Width <= maxWidth)
            {
                current = word;
            }
            else
            {
                string chunk = string.Empty;
                foreach (char ch in word)
                {
                    string nextChunk = chunk + ch;
                    if (gfx.MeasureString(nextChunk, font).Width > maxWidth && chunk.Length > 0)
                    {
                        result.Add(chunk);
                        chunk = ch.ToString();
                    }
                    else
                    {
                        chunk = nextChunk;
                    }
                }
                current = chunk;
            }
        }

        if (!string.IsNullOrEmpty(current))
            result.Add(current);

        return result.Count > 0 ? result : new List<string> { "—" };
    }

    private static string TruncateToFit(XGraphics gfx, string text, XFont font, double maxWidth)
    {
        if (string.IsNullOrEmpty(text) || gfx.MeasureString(text, font).Width <= maxWidth)
            return text;

        int lo = 0, hi = text.Length;
        while (lo < hi)
        {
            int mid = (lo + hi + 1) / 2;
            string sub = text[..mid] + "…";
            if (gfx.MeasureString(sub, font).Width <= maxWidth)
                lo = mid;
            else
                hi = mid - 1;
        }

        return lo > 0 ? text[..lo] + "…" : "…";
    }

    public static void EnsureFontResolverInitialized() => EnsureFontResolver();

    private static void EnsureFontResolver()
    {
        lock (FontResolverSync)
        {
            if (_fontResolverInitialized)
                return;

            try
            {
                GlobalFontSettings.FontResolver ??= new WindowsSystemFontResolver();
            }
            catch (InvalidOperationException)
            {
                // Başka bir yerden zaten ayarlandıysa sorun değil
            }

            _fontResolverInitialized = true;
        }
    }

    private sealed class WindowsSystemFontResolver : IFontResolver
    {
        private static readonly string FontsDir = Environment.GetFolderPath(Environment.SpecialFolder.Fonts);

        public FontResolverInfo? ResolveTypeface(string familyName, bool bold, bool italic)
        {
            if (bold && italic) return new FontResolverInfo("ReportFont#BI");
            if (bold) return new FontResolverInfo("ReportFont#B");
            if (italic) return new FontResolverInfo("ReportFont#I");
            return new FontResolverInfo("ReportFont#R");
        }

        public byte[]? GetFont(string faceName)
        {
            string[] candidates = faceName switch
            {
                "ReportFont#B" => new[] { "segoeuib.ttf", "arialbd.ttf", "tahomabd.ttf", "calibrib.ttf" },
                "ReportFont#I" => new[] { "segoeuii.ttf", "ariali.ttf", "calibrii.ttf", "segoeui.ttf" },
                "ReportFont#BI" => new[] { "segoeuiz.ttf", "arialbi.ttf", "segoeuib.ttf", "arialbd.ttf" },
                _ => new[] { "segoeui.ttf", "arial.ttf", "tahoma.ttf", "calibri.ttf" }
            };

            foreach (var file in candidates)
            {
                string fullPath = Path.Combine(FontsDir, file);
                if (File.Exists(fullPath))
                    return File.ReadAllBytes(fullPath);
            }

            // Herhangi bir TTF fallback
            var anyTtf = Directory.EnumerateFiles(FontsDir, "*.ttf").FirstOrDefault();
            return anyTtf is not null ? File.ReadAllBytes(anyTtf) : null;
        }
    }
}
