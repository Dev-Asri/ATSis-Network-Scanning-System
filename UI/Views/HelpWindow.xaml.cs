using System.Windows;
using System.Windows.Media;

namespace ATSisNetworkScanningSystem.UI.Views;

public partial class HelpWindow : Window
{
    private string _lang = "tr";

    public event Action<string>? LanguageChanged;

    public HelpWindow(string language = "tr", bool isDarkTheme = true)
    {
        InitializeComponent();
        ApplyTheme(isDarkTheme);
        SetLanguage(language, notifyParent: false);
    }

    public void ApplyTheme(bool isDark)
    {
        Background = isDark
            ? new SolidColorBrush(Color.FromRgb(0x0B, 0x0F, 0x19))
            : new SolidColorBrush(Color.FromRgb(0xEA, 0xEE, 0xF4));
    }

    public void SetLanguage(string language, bool notifyParent = false)
    {
        _lang = string.Equals(language, "en", StringComparison.OrdinalIgnoreCase) ? "en" : "tr";
        bool isEn = _lang == "en";

        Title = isEn
            ? "ATSis Network Scanning System — User & Protocol Reference Guide"
            : "ATSis Ağ Tarama Sistemi — Kullanım ve Protokol Kılavuzu";

        if (TxtHeaderTitle != null)
        {
            TxtHeaderTitle.Text = isEn
                ? "ATSis Network Scanning System — User & Protocol Guide"
                : "ATSis Ağ Tarama Sistemi — Kullanım Kılavuzu";
        }

        if (TxtHeaderSubtitle != null)
        {
            TxtHeaderSubtitle.Text = isEn
                ? "asriakdeniz@gmail.com - www.asriakdeniz.com • Read-Only CIDR, Protocols, Cable-Swap & Export Guide"
                : "asriakdeniz@gmail.com - www.asriakdeniz.com • Salt-Okunur (Read-Only) CIDR, Protokol, Sök-Tak ve Rapor Rehberi";
        }

        if (TxtFooterInfo != null)
        {
            TxtFooterInfo.Text = isEn
                ? "ATSis Network Scanning System • 100% Read-Only • asriakdeniz@gmail.com - www.asriakdeniz.com"
                : "ATSis Ağ Tarama Sistemi • %100 Salt-Okunur • asriakdeniz@gmail.com - www.asriakdeniz.com";
        }

        if (BtnClose != null)
            BtnClose.Content = isEn ? "Close" : "Kapat";

        if (BtnLangTr != null)
            BtnLangTr.Background = new SolidColorBrush(!isEn ? Color.FromRgb(2, 132, 199) : Color.FromRgb(51, 65, 85));
        if (BtnLangEn != null)
            BtnLangEn.Background = new SolidColorBrush(isEn ? Color.FromRgb(2, 132, 199) : Color.FromRgb(51, 65, 85));

        if (PnlHelpContentTr != null)
            PnlHelpContentTr.Visibility = isEn ? Visibility.Collapsed : Visibility.Visible;
        if (PnlHelpContentEn != null)
            PnlHelpContentEn.Visibility = isEn ? Visibility.Visible : Visibility.Collapsed;

        if (notifyParent)
            LanguageChanged?.Invoke(_lang);
    }

    private void BtnLangTr_Click(object sender, RoutedEventArgs e) => SetLanguage("tr", notifyParent: true);
    private void BtnLangEn_Click(object sender, RoutedEventArgs e) => SetLanguage("en", notifyParent: true);
    private void BtnClose_Click(object sender, RoutedEventArgs e) => Close();
}
