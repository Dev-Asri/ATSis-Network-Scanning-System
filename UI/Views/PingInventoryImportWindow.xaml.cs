using System.ComponentModel;
using System.Windows;
using System.Windows.Media;
using ATSisNetworkScanningSystem.UI.ViewModels;

namespace ATSisNetworkScanningSystem.UI.Views;

public partial class PingInventoryImportWindow : Window
{
    private readonly List<PingInventoryCandidateItem> _items;
    private readonly bool _isEnglish;

    public IReadOnlyList<DeviceItemViewModel> SelectedDevices { get; private set; } = Array.Empty<DeviceItemViewModel>();

    public PingInventoryImportWindow(
        IEnumerable<PingInventoryCandidateItem> candidates,
        string language,
        bool isDarkTheme)
    {
        InitializeComponent();
        _isEnglish = string.Equals(language, "en", StringComparison.OrdinalIgnoreCase);
        _items = candidates.ToList();

        foreach (var item in _items)
            item.PropertyChanged += OnItemPropertyChanged;

        DgCandidates.ItemsSource = _items;
        ApplyTheme(isDarkTheme);
        ApplyLanguage();
        UpdateSelectionSummary();
    }

    private void OnItemPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(PingInventoryCandidateItem.IsSelected))
            UpdateSelectionSummary();
    }

    private void ApplyTheme(bool isDark)
    {
        if (isDark)
        {
            Resources["DlgBg"] = new SolidColorBrush(Color.FromRgb(0x0B, 0x0F, 0x19));
            Resources["DlgCard"] = new SolidColorBrush(Color.FromRgb(0x13, 0x1B, 0x2E));
            Resources["DlgBorder"] = new SolidColorBrush(Color.FromRgb(0x23, 0x30, 0x4E));
            Resources["DlgText"] = new SolidColorBrush(Color.FromRgb(0xF1, 0xF5, 0xF9));
            Resources["DlgMuted"] = new SolidColorBrush(Color.FromRgb(0x94, 0xA3, 0xB8));
            Resources["DlgAccent"] = new SolidColorBrush(Color.FromRgb(0x38, 0xBD, 0xF8));
            Resources["DlgRowBg"] = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A));
            Resources["DlgAltBg"] = new SolidColorBrush(Color.FromRgb(0x13, 0x1C, 0x31));
            Resources["DlgHeaderBg"] = new SolidColorBrush(Color.FromRgb(0x1E, 0x29, 0x3B));
            Resources["DlgHeaderFg"] = new SolidColorBrush(Color.FromRgb(0x38, 0xBD, 0xF8));
        }
        else
        {
            Resources["DlgBg"] = new SolidColorBrush(Color.FromRgb(0xEA, 0xEE, 0xF4));
            Resources["DlgCard"] = new SolidColorBrush(Color.FromRgb(0xFF, 0xFF, 0xFF));
            Resources["DlgBorder"] = new SolidColorBrush(Color.FromRgb(0xCB, 0xD5, 0xE1));
            Resources["DlgText"] = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A));
            Resources["DlgMuted"] = new SolidColorBrush(Color.FromRgb(0x47, 0x55, 0x69));
            Resources["DlgAccent"] = new SolidColorBrush(Color.FromRgb(0x02, 0x84, 0xC7));
            Resources["DlgRowBg"] = new SolidColorBrush(Color.FromRgb(0xFF, 0xFF, 0xFF));
            Resources["DlgAltBg"] = new SolidColorBrush(Color.FromRgb(0xF8, 0xFA, 0xFC));
            Resources["DlgHeaderBg"] = new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0));
            Resources["DlgHeaderFg"] = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A));
        }
    }

    private void ApplyLanguage()
    {
        if (!_isEnglish)
            return;

        Title = "Import Inventory Devices to Ping List";
        TxtTitle.Text = "📥 Select Inventory Devices to Import into Ping List";
        BtnSelectAll.Content = "☑ Select All";
        BtnDeselectAll.Content = "☐ Deselect All";
        ColSel.Header = "Pick";
        ColIp.Header = "IP Address";
        ColCat.Header = "Category";
        ColVendor.Header = "Manufacturer";
        ColHost.Header = "Hostname";
        ColModel.Header = "Model";
        BtnCancel.Content = "Cancel";
        BtnImport.Content = "📥 Import Selected";
        TxtHint.Text = "Imported devices can be toggled individually before starting Ping.";
    }

    private void UpdateSelectionSummary()
    {
        int selected = _items.Count(i => i.IsSelected);
        TxtSubtitle.Text = _isEnglish
            ? $"Choose devices to import (Selected: {selected} / {_items.Count})"
            : $"Aktarmak istediğiniz cihazları işaretleyin (Seçili: {selected} / {_items.Count})";
        BtnImport.IsEnabled = selected > 0;
    }

    private void BtnSelectAll_Click(object sender, RoutedEventArgs e)
    {
        foreach (var item in _items)
            item.IsSelected = true;
    }

    private void BtnDeselectAll_Click(object sender, RoutedEventArgs e)
    {
        foreach (var item in _items)
            item.IsSelected = false;
    }

    private void BtnImport_Click(object sender, RoutedEventArgs e)
    {
        SelectedDevices = _items
            .Where(i => i.IsSelected)
            .Select(i => i.SourceDevice)
            .ToList();

        DialogResult = true;
        Close();
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    protected override void OnClosed(EventArgs e)
    {
        foreach (var item in _items)
            item.PropertyChanged -= OnItemPropertyChanged;
        base.OnClosed(e);
    }
}
