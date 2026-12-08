using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;

namespace InnerConnect.Views;

/// <summary>
/// RDP 网关设置对话框：管理可复用的命名网关。
///
/// ## 为什么是「库」
///
/// 网关是共享资源：同一个网关后面可能挂着几十台机器。每台机器各填一遍
/// 地址与账号既啰嗦又容易填错（少填一个域就登不上）。
/// 所以建一次，之后连接哪台机器都可以选它。
///
/// 主机本身**不绑定**网关——连接时选，默认不走网关。
/// </summary>
public partial class GatewaySettingsWindow : Window
{
    private readonly ObservableCollection<RdpGatewayProfile> _gateways = new();

    public GatewaySettingsWindow()
    {
        InitializeComponent();

        LstGateways.ItemsSource = _gateways;

        // 使用方式只有「始终使用」与「按服务器设置自动判断」两种（网关库里的条目一定是要用的）。
        CmbMode.ItemsSource = new[]
        {
            new RdpGatewayModeOption { Mode = RdpGatewayMode.Always, DisplayName = RdpGatewayModeText.Always },
            new RdpGatewayModeOption { Mode = RdpGatewayMode.Detect, DisplayName = RdpGatewayModeText.Detect }
        };
        CmbMode.SelectedIndex = 0;
        LstGateways.SelectionChanged += LstGateways_SelectionChanged;

        Load();
    }

    /// <summary>当前选中的网关（可能为 null）。</summary>
    public RdpGatewayProfile? SelectedGateway => LstGateways.SelectedItem as RdpGatewayProfile;

    private void Load()
    {
        _gateways.Clear();

        foreach (RdpGatewayProfile gateway in AppServices.Database.GetRdpGateways())
        {
            _gateways.Add(gateway);
        }

        if (_gateways.Count > 0)
        {
            LstGateways.SelectedIndex = 0;
        }
        else
        {
            ClearFields();
        }

        TbEmpty.Visibility = _gateways.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void LstGateways_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        RdpGatewayProfile? gateway = SelectedGateway;

        if (gateway is null)
        {
            ClearFields();
            return;
        }

        TxtName.Text = gateway.Name;
        CmbMode.SelectedValue = gateway.Mode;
        TxtHostname.Text = gateway.Hostname;
        TxtUser.Text = gateway.UserName;
        TxtDomain.Text = gateway.Domain;
        ChkSameCredential.IsChecked = gateway.UseSameCredential;
        UpdateCredentialFieldsEnabled();
    }

    private void ClearFields()
    {
        TxtName.Text = string.Empty;
        TxtHostname.Text = string.Empty;
        TxtUser.Text = string.Empty;
        TxtDomain.Text = string.Empty;
        ChkSameCredential.IsChecked = true;
        UpdateCredentialFieldsEnabled();
    }

    /// <summary>
    /// 账号与域只在「不共用凭据」时才有意义。
    ///
    /// 不跟着开关走的话，用户会填一堆不起作用的字段，以为配上了、实际没用上。
    /// </summary>
    private void UpdateCredentialFieldsEnabled()
    {
        bool needAccount = ChkSameCredential.IsChecked != true;
        TxtUser.IsEnabled = needAccount;
        TxtDomain.IsEnabled = needAccount;
    }

    private void ChkSameCredential_Changed(object sender, RoutedEventArgs e) => UpdateCredentialFieldsEnabled();

    private void BtnNew_Click(object sender, RoutedEventArgs e)
    {
        ClearFields();
        TxtName.Focus();
    }

    private void BtnSave_Click(object sender, RoutedEventArgs e)
    {
        string name = TxtName.Text.Trim();
        string hostname = TxtHostname.Text.Trim();

        if (name.Length == 0)
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.Gateway.NeedName"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtName.Focus();
            return;
        }

        if (hostname.Length == 0)
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.Gateway.NeedHostname"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtHostname.Focus();
            return;
        }

        // 名称重名会让使用者分不清是哪台网关，直接拒绝。
        bool duplicated = _gateways.Any(gateway =>
            gateway.Id != (SelectedGateway?.Id ?? 0)
            && string.Equals(gateway.Name, name, StringComparison.OrdinalIgnoreCase));

        if (duplicated)
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.Gateway.DuplicateName"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtName.Focus();
            return;
        }

        RdpGatewayProfile profile = new()
        {
            Id = SelectedGateway?.Id ?? 0,
            Name = name,
            Mode = CmbMode.SelectedValue is RdpGatewayMode mode ? mode : RdpGatewayMode.Always,
            Hostname = hostname,
            UseSameCredential = ChkSameCredential.IsChecked == true,
            UserName = TxtUser.Text.Trim(),
            Domain = TxtDomain.Text.Trim()
        };

        try
        {
            if (profile.Id > 0)
            {
                AppServices.Database.UpdateGateway(profile);
            }
            else
            {
                profile.Id = AppServices.Database.InsertGateway(profile);
            }

            Load();
            SelectById(profile.Id);
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.Gateway.SaveFailed"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnDelete_Click(object sender, RoutedEventArgs e)
    {
        RdpGatewayProfile? gateway = SelectedGateway;

        if (gateway is null)
        {
            return;
        }

        MessageBoxResult answer = MessageBox.Show(
            Core.LocalizationService.Format("L.Gateway.DeleteConfirm", gateway.Name),
            Core.LocalizationService.Get("L.Gateway.DeleteTitle"),
            MessageBoxButton.OKCancel,
            MessageBoxImage.Warning);

        if (answer != MessageBoxResult.OK)
        {
            return;
        }

        try
        {
            AppServices.Database.DeleteGateway(gateway.Id);
            Load();
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.Gateway.DeleteFailed"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void SelectById(int id)
    {
        foreach (RdpGatewayProfile gateway in _gateways)
        {
            if (gateway.Id == id)
            {
                LstGateways.SelectedItem = gateway;
                return;
            }
        }
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e) => Close();

    /// <summary>
    /// 导入网关证书。
    ///
    /// 证书信任是操作系统层面的配置，导入后立刻生效，不等「保存」——
    /// 用户可能只是想先让这次连接通。
    /// </summary>
    private void BtnImportCertificate_Click(object sender, RoutedEventArgs e)
    {
        CertificateImportHelper.Import(this);
    }
}
