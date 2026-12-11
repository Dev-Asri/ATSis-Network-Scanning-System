using System.IO;
using System.Text;
using PdfSharp;
using PdfSharp.Drawing;
using PdfSharp.Pdf;

namespace ATSisNetworkScanningSystem.Core.Services;

/// <summary>
/// Programdaki tüm DataGrid listeleri (sağ tuş menüsü ve Ping Verisi dışa aktarma butonları) için
/// evrensel UTF-8 BOM CSV ve A4 Yatay (Landscape) PDF dışa aktarma servisi.
/// </summary>
public static class DataGridExportService
{
    public static async Task ExportTableToCsvAsync(
        string filePath,
        IReadOnlyList<string> headers,
        IReadOnlyList<IReadOnlyList<string>> rows)
    {
        var sb = new StringBuilder();
        sb.Append(string.Join(";", headers.Select(EscapeCsv))).Append("\r\n");

        foreach (var row in rows)
        {
            sb.Append(string.Join(";", row.Select(EscapeCsv))).Append("\r\n");
        }

        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        await File.WriteAllTextAsync(filePath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
    }

    public static Task ExportTableToPdfAsync(
        string filePath,
        string reportTitle,
        IReadOnlyList<string> headers,
        IReadOnlyList<IReadOnlyList<string>> rows,
        bool isEnglish = false)
    {
        var headersCopy = headers.ToList();
        var rowsCopy = rows.Select(r => (IReadOnlyList<string>)r.ToList()).ToList();
        return Task.Run(() => GenerateLandscapeTablePdf(filePath, reportTitle, headersCopy, rowsCopy, isEnglish));
    }

    private static void GenerateLandscapeTablePdf(
        string filePath,
        string reportTitle,
        IReadOnlyList<string> headers,
        IReadOnlyList<IReadOnlyList<string>> rows,
        bool isEnglish)
    {
        PdfReportExporter.EnsureFontResolverInitialized();

        using var doc = new PdfDocument();
        doc.Info.Title = reportTitle;
        doc.Info.Author = "ATSis Network Scanning System - asriakdeniz@gmail.com";

        const double marginX = 24;
        const double marginTop = 26;
        const double marginBottom = 26;

        var fontTitle = new XFont("ATSisSans", 13, XFontStyleEx.Bold);
        var fontSub = new XFont("ATSisSans", 8, XFontStyleEx.Regular);
        var fontHeader = new XFont("ATSisSans", 7.5, XFontStyleEx.Bold);
        var fontCell = new XFont("ATSisSans", 7.2, XFontStyleEx.Regular);
        var fontFooter = new XFont("ATSisSans", 7, XFontStyleEx.Regular);

        var brushTitle = new XSolidBrush(XColor.FromArgb(0x0F, 0x17, 0x2A));
        var brushAccent = new XSolidBrush(XColor.FromArgb(0x02, 0x84, 0xC7));
        var brushMuted = new XSolidBrush(XColor.FromArgb(0x47, 0x55, 0x69));
        var brushHeaderBg = new XSolidBrush(XColor.FromArgb(0x0F, 0x17, 0x2A));
        var brushAltRow = new XSolidBrush(XColor.FromArgb(0xF1, 0xF5, 0xF9));
        var penBorder = new XPen(XColor.FromArgb(0xCB, 0xD5, 0xE1), 0.5);

        int colCount = Math.Max(1, headers.Count);
        double[] colWeights = new double[colCount];
        for (int c = 0; c < colCount; c++)
        {
            int maxLen = Math.Max(4, headers[c].Length);
            int sampleRows = Math.Min(rows.Count, 80);
            for (int r = 0; r < sampleRows; r++)
            {
                if (c < rows[r].Count)
                    maxLen = Math.Max(maxLen, Math.Min(42, rows[r][c].Length));
            }
            colWeights[c] = Math.Clamp(maxLen, 5, 42);
        }
        double totalWeight = colWeights.Sum();

        PdfPage page = doc.AddPage();
        page.Size = PageSize.A4;
        page.Orientation = PageOrientation.Landscape;
        XGraphics gfx = XGraphics.FromPdfPage(page);

        double contentWidth = page.Width.Point - marginX * 2;
        double[] colWidths = colWeights.Select(w => contentWidth * (w / totalWeight)).ToArray();

        double y = marginTop;
        int pageNum = 1;

        void DrawPageHeader()
        {
            string brand = isEnglish ? "ATSis Network Scanning System" : "ATSis Ağ Tarama Sistemi";
            gfx.DrawString($"{brand} — {reportTitle}", fontTitle, brushAccent, new XPoint(marginX, y + 12));
            y += 18;
            string meta = isEnglish
                ? $"Generated: {DateTime.Now:yyyy-MM-dd HH:mm:ss}  |  Total Rows: {rows.Count}  |  100% Read-Only  |  asriakdeniz@gmail.com - www.asriakdeniz.com"
                : $"Oluşturulma: {DateTime.Now:yyyy-MM-dd HH:mm:ss}  |  Toplam Satır: {rows.Count}  |  %100 Salt-Okunur  |  asriakdeniz@gmail.com - www.asriakdeniz.com";
            gfx.DrawString(meta, fontSub, brushMuted, new XPoint(marginX, y + 8));
            y += 15;
            gfx.DrawLine(new XPen(XColor.FromArgb(0x02, 0x84, 0xC7), 1.0), marginX, y, marginX + contentWidth, y);
            y += 7;
        }

        void DrawTableHeader()
        {
            const double hdrH = 18;
            gfx.DrawRectangle(brushHeaderBg, marginX, y, contentWidth, hdrH);
            double x = marginX;
            for (int c = 0; c < headers.Count; c++)
            {
                string txt = TruncateToFit(gfx, SanitizePdfText(headers[c]), fontHeader, colWidths[c] - 5);
                gfx.DrawString(txt, fontHeader, XBrushes.White, new XRect(x + 2.5, y + 2, colWidths[c] - 5, hdrH - 3), XStringFormats.CenterLeft);
                x += colWidths[c];
            }
            y += hdrH;
        }

        void DrawFooter()
        {
            double fy = page.Height.Point - marginBottom + 8;
            string footer = isEnglish
                ? $"ATSis Network Scanning System — Page {pageNum}"
                : $"ATSis Ağ Tarama Sistemi — Sayfa {pageNum}";
            gfx.DrawString(footer, fontFooter, brushMuted, new XPoint(marginX, fy));
        }

        DrawPageHeader();
        DrawTableHeader();

        const double rowH = 15;
        double maxY = page.Height.Point - marginBottom - 10;

        for (int r = 0; r < rows.Count; r++)
        {
            if (y + rowH > maxY)
            {
                DrawFooter();
                gfx.Dispose();
                page = doc.AddPage();
                page.Size = PageSize.A4;
                page.Orientation = PageOrientation.Landscape;
                gfx = XGraphics.FromPdfPage(page);
                pageNum++;
                y = marginTop;
                DrawPageHeader();
                DrawTableHeader();
            }

            if (r % 2 == 1)
                gfx.DrawRectangle(brushAltRow, marginX, y, contentWidth, rowH);

            double x = marginX;
            var row = rows[r];
            for (int c = 0; c < headers.Count; c++)
            {
                string cellVal = c < row.Count ? SanitizePdfText(row[c]) : string.Empty;
                string txt = TruncateToFit(gfx, cellVal, fontCell, colWidths[c] - 5);
                gfx.DrawString(txt, fontCell, brushTitle, new XRect(x + 2.5, y + 1.5, colWidths[c] - 5, rowH - 2), XStringFormats.CenterLeft);
                x += colWidths[c];
            }

            gfx.DrawLine(penBorder, marginX, y + rowH, marginX + contentWidth, y + rowH);
            y += rowH;
        }

        DrawFooter();
        gfx.Dispose();

        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        doc.Save(filePath);
    }

    private static string SanitizePdfText(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return string.Empty;

        var sb = new StringBuilder(value.Length);
        foreach (char ch in value)
        {
            if (char.IsSurrogate(ch))
                continue;
            if (ch is '\r' or '\n' or '\t')
                sb.Append(' ');
            else if (ch >= 0x20)
                sb.Append(ch);
        }
        return sb.ToString().Trim();
    }

    private static string TruncateToFit(XGraphics gfx, string text, XFont font, double maxWidth)
    {
        if (string.IsNullOrEmpty(text) || maxWidth <= 8)
            return string.Empty;

        if (gfx.MeasureString(text, font).Width <= maxWidth)
            return text;

        const string ellipsis = "...";
        int lo = 0;
        int hi = text.Length;
        while (lo < hi)
        {
            int mid = (lo + hi + 1) / 2;
            string candidate = text[..mid] + ellipsis;
            if (gfx.MeasureString(candidate, font).Width <= maxWidth)
                lo = mid;
            else
                hi = mid - 1;
        }

        return lo > 0 ? text[..lo] + ellipsis : string.Empty;
    }

    private static string EscapeCsv(string? value)
    {
        string s = (value ?? string.Empty).Replace("\r\n", " ").Replace("\n", " ").Replace("\r", " ");
        if (s.Contains(';') || s.Contains('"'))
            return $"\"{s.Replace("\"", "\"\"")}\"";
        return s;
    }
}
