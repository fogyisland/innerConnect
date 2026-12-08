using System;
using System.Collections.Generic;
using System.Globalization;
using System.Windows;
using InnerConnect.Models;

namespace InnerConnect.Views;

/// <summary>
/// 服务器新增/编辑对话框。支持设置过期日期。
/// </summary>
public partial class HostEditorWindow : Window
{
    private readonly HostInfo? _source;

    public HostEditorWindow(HostInfo? host, IReadOnlyList<string> groups)
    {
        InitializeComponent();
        _source = host;

        CmbSystem.ItemsSource = SystemTypes.All;
        CmbGroup.ItemsSource = groups;

        if (host is null)
        {
            TxtRdpPort.Text = "3389";
            TxtSshPort.Text = "22";
            CmbSystem.SelectedItem = SystemTypes.Unknown;
            DpExpiry.SelectedDate = DateTime.Today.AddMonths(12);
            ChkExpiry.IsChecked = false;
        }
        else
        {
            TxtIp.Text = host.IpAddress;
            TxtHostname.Text = host.Hostname;
            TxtAlias.Text = host.Alias;
            CmbSystem.SelectedItem = SystemTypes.All.Contains(host.SystemType) ? host.SystemType : SystemTypes.Unknown;
            CmbGroup.Text = host.GroupName;
            TxtRdpPort.Text = host.RdpPort.ToString(CultureInfo.InvariantCulture);
            TxtSshPort.Text = host.SshPort.ToString(CultureInfo.InvariantCulture);
            DpExpiry.SelectedDate = host.ExpiryDate;
            ChkExpiry.IsChecked = host.ExpiryDate.HasValue;
            TxtNote.Text = host.Note;
        }

        DpExpiry.IsEnabled = ChkExpiry.IsChecked == true;
    }

    public HostInfo? Result { get; private set; }

    private void ChkExpiry_Changed(object sender, RoutedEventArgs e)
    {
        DpExpiry.IsEnabled = ChkExpiry.IsChecked == true;
    }

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(TxtIp.Text))
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.HostEditor.NeedIpOrHostName"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(TxtRdpPort.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int rdpPort)
            || rdpPort is < 1 or > 65535)
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.HostEditor.BadRdpPort"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(TxtSshPort.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int sshPort)
            || sshPort is < 1 or > 65535)
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.HostEditor.BadSshPort"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        DateTime? expiry = null;
        if (ChkExpiry.IsChecked == true)
        {
            if (!DpExpiry.SelectedDate.HasValue)
            {
                MessageBox.Show(
                    Core.LocalizationService.Get("L.HostEditor.NeedExpiryDate"),
                    Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            expiry = DpExpiry.SelectedDate.Value.Date;
        }

        HostInfo host = _source?.Clone() ?? new HostInfo();
        host.IpAddress = TxtIp.Text.Trim();
        host.Hostname = TxtHostname.Text.Trim();
        host.Alias = TxtAlias.Text.Trim();
        host.SystemType = CmbSystem.SelectedItem as string ?? SystemTypes.Unknown;
        host.GroupName = (CmbGroup.Text ?? string.Empty).Trim();
        host.RdpPort = rdpPort;
        host.SshPort = sshPort;
        host.ExpiryDate = expiry;
        host.Note = TxtNote.Text.Trim();
        host.LastSeen ??= DateTime.Now;

        Result = host;
        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }
}
