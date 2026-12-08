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

        // 网关模式是枚举：存稳定的枚举名，显示走本地化。
        CmbGatewayMode.ItemsSource = RdpGatewayModeText.All;
        CmbGatewayMode.SelectedIndex = 0;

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

            // 这台主机自己的网关。
            HostGatewayProfile gateway = host.Gateway;
            CmbGatewayMode.SelectedIndex = Math.Clamp(
                Array.IndexOf(RdpGatewayModeText.All, RdpGatewayModeText.Format(gateway.Mode)),
                0,
                RdpGatewayModeText.All.Length - 1);
            TxtGatewayHost.Text = gateway.Hostname;
            TxtGatewayUser.Text = gateway.UserName;
            TxtGatewayDomain.Text = gateway.Domain;
            ChkGatewaySameCreds.IsChecked = gateway.UseSameCredential;
        }

        DpExpiry.IsEnabled = ChkExpiry.IsChecked == true;
        UpdateGatewayFieldsEnabled();
    }

    /// <summary>
    /// 网关地址与账号只在「使用网关」时才有意义。
    ///
    /// 不跟着模式走的话，用户会看到一堆填了却不起作用的框，
    /// 以为配上了、实际连接时没走网关。
    /// </summary>
    private void UpdateGatewayFieldsEnabled()
    {
        bool enabled = CmbGatewayMode.SelectedIndex > 0;
        TxtGatewayHost.IsEnabled = enabled;
        ChkGatewaySameCreds.IsEnabled = enabled;

        bool needAccount = enabled && ChkGatewaySameCreds.IsChecked != true;
        TxtGatewayUser.IsEnabled = needAccount;
        TxtGatewayDomain.IsEnabled = needAccount;
    }

    private void ChkGatewaySameCreds_Changed(object sender, RoutedEventArgs e) => UpdateGatewayFieldsEnabled();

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

        // 网关：模式为「不使用」时清空，等同于没配。
        RdpGatewayMode gatewayMode = CmbGatewayMode.SelectedIndex switch
        {
            1 => RdpGatewayMode.Always,
            2 => RdpGatewayMode.Detect,
            _ => RdpGatewayMode.None
        };

        if (gatewayMode != RdpGatewayMode.None && string.IsNullOrWhiteSpace(TxtGatewayHost.Text))
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.HostEditor.Gateway.NeedHostname"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtGatewayHost.Focus();
            return;
        }

        host.Gateway = new HostGatewayProfile
        {
            Mode = gatewayMode,
            Hostname = TxtGatewayHost.Text.Trim(),
            UseSameCredential = ChkGatewaySameCreds.IsChecked == true,
            UserName = TxtGatewayUser.Text.Trim(),
            Domain = TxtGatewayDomain.Text.Trim()
        };

        Result = host;
        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }
}
