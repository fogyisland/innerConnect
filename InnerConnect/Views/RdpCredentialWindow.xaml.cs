using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Models;

namespace InnerConnect.Views;

/// <summary>
/// RDP 一次性凭据窗口：可从已保存凭据中选择，也可自定义输入。
/// 密码只在内存中传递，不写回数据库（除非用户勾选"保存到这条凭据"）。
/// </summary>
public partial class RdpCredentialWindow : Window
{
    private readonly List<CredentialEntry> _savedCredentials;

    /// <summary>当前选中的已保存凭据；自定义输入时为 null。</summary>
    private CredentialEntry? _selectedEntry;

    public RdpCredentialWindow()
    {
        InitializeComponent();

        _savedCredentials = AppServices.Credentials.GetAll()
            .Where(item => item.Protocol.Equals("RDP", StringComparison.OrdinalIgnoreCase)
                || item.Protocol.Equals("ALL", StringComparison.OrdinalIgnoreCase))
            .ToList();

        // 网关库：本次连接可以挑一个，默认不用网关。
        LoadGateways(AppServices.Database.GetRdpGateways());

        // 「自定义输入」是下拉框的第 0 项，判断一律用 SelectedIndex，不比文本。
        CmbSavedCredential.Items.Add(
            Core.LocalizationService.Get("L.RdpCredential.CustomOption"));
        foreach (CredentialEntry entry in _savedCredentials)
        {
            // 此时密码尚未解密，IsPasswordUnavailable 一律为 false，
            // 因此文案要基于"库里存过密码"来判断，否则会误导成"没设密码"。
            CmbSavedCredential.Items.Add(entry.HasStoredPassword
                ? entry.Display
                : entry.Display + "  "
                  + Core.LocalizationService.Get("L.RdpCredential.NoStoredPassword"));
        }

        // 默认选中第一条：换机后第一条可能正是解不开的那条，
        // 但此时还没解密、判断不了，等 ApplySelectedCredential 解密后再决定是否提示。
        CmbSavedCredential.SelectedIndex = _savedCredentials.Count > 0 ? 1 : 0;
        ApplySelectedCredential();
        FocusPasswordIfNeeded();
    }

    public string UserName { get; private set; } = string.Empty;

    public string Domain { get; private set; } = string.Empty;

    public string Password { get; private set; } = string.Empty;

    /// <summary>网关配置（未勾选时 IsEnabled 为 false）。</summary>
    public RdpGatewaySettings Gateway { get; } = new();

    /// <summary>
    /// 是否启用诊断模式。
    ///
    /// 启用后全屏时顶部悬浮条会显示实时网络数据（带宽、延迟、质量、已连时长）。
    /// 这些数据本身不额外消耗带宽，只是在界面上多显示几项。
    /// </summary>
    public bool EnableDiagnostics { get; private set; }

    private void CmbSavedCredential_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        ApplySelectedCredential();
        FocusPasswordIfNeeded();
    }

    private void PbPassword_PasswordChanged(object sender, RoutedEventArgs e)
    {
        // 用户开始输入密码时，说明正在修复这条凭据，提示可以撤掉了。
        if (PbPassword.Password.Length > 0
            && _selectedEntry is not null
            && (_selectedEntry.IsPasswordUnavailable || !_selectedEntry.HasPassword)
            && TbPasswordWarning.Visibility == Visibility.Visible)
        {
            TbPasswordWarning.Text = Core.LocalizationService.Get("L.RdpCredential.PasswordWillBeSaved");
        }
    }

    private void ApplySelectedCredential()
    {
        int index = CmbSavedCredential.SelectedIndex;
        if (index <= 0 || index > _savedCredentials.Count)
        {
            // 自定义输入：清空以便手动填写
            _selectedEntry = null;
            TbUserName.Text = string.Empty;
            TbDomain.Text = string.Empty;
            PbPassword.Clear();
            TbPasswordWarning.Visibility = Visibility.Collapsed;
            ChkRememberPassword.Visibility = Visibility.Collapsed;
            return;
        }

        CredentialEntry entry = _savedCredentials[index - 1];
        _selectedEntry = entry;

        // 列表加载时不解密（避免把所有明文拉进内存），选中这一刻才解密。
        // EnsurePassword 内部有缓存判断，同一个条目不会重复解密。
        AppServices.Credentials.EnsurePassword(entry);

        TbUserName.Text = entry.UserName;
        TbDomain.Text = entry.Domain;
        PbPassword.Password = entry.Password;

        // 密码解不开时必须让用户知道，否则会带着空密码直接点连接，只会收到认证失败。
        // 这里要同时考虑"解不开"和"存过但用户没填过密码"两种情况。
        bool needsPassword = entry.IsPasswordUnavailable
            || (entry.HasStoredPassword && !entry.HasPassword);
        TbPasswordWarning.Visibility = needsPassword
            ? Visibility.Visible
            : Visibility.Collapsed;
        TbPasswordWarning.Text = entry.IsPasswordUnavailable
            ? Core.LocalizationService.Get("L.RdpCredential.PasswordUnavailable")
            : string.Empty;

        // 只有"需要重新录入"时才显示保存选项，正常凭据不要多一个勾选框打扰用户。
        ChkRememberPassword.Visibility = needsPassword
            ? Visibility.Visible
            : Visibility.Collapsed;
        ChkRememberPassword.IsChecked = needsPassword;
    }

    private void FocusPasswordIfNeeded()
    {
        if (_selectedEntry is not null && _selectedEntry.IsPasswordUnavailable)
        {
            PbPassword.Focus();
        }
        else
        {
            BtnConnect.Focus();
        }
    }

    private void BtnConnect_Click(object sender, RoutedEventArgs e)
    {
        string userName = TbUserName.Text.Trim();
        if (userName.Length == 0)
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.RdpCredential.NeedUserName"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string domain = TbDomain.Text.Trim();
        string password = PbPassword.Password;

        // 密码为空时给一次明确提醒：这可能只是没填，而不是真的空密码。
        if (password.Length == 0)
        {
            MessageBoxResult confirm = MessageBox.Show(
                Core.LocalizationService.Get("L.RdpCredential.EmptyPasswordConfirm"),
                Core.LocalizationService.Get("L.RdpCredential.ConfirmTitle"),
                MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes)
            {
                PbPassword.Focus();
                return;
            }
        }

        // 勾选了"保存到这条凭据"就顺手写回，避免用户再跑一趟凭据管理页。
        if (ChkRememberPassword.Visibility == Visibility.Visible
            && ChkRememberPassword.IsChecked == true
            && _selectedEntry is not null
            && password.Length > 0)
        {
            if (!CredentialPromptHelper.TrySavePassword(_selectedEntry, userName, domain, password, out string error))
            {
                // 保存失败不阻断连接：本次仍可用，只是下次要重输。
                MessageBox.Show(
                    Core.LocalizationService.Format("L.RdpCredential.PasswordNotSaved", error),
                    Core.LocalizationService.Get("L.RdpCredential.PasswordNotSavedTitle"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        UserName = userName;
        Domain = domain;
        Password = password;

        // 网关配置：未勾选时只记录「不启用」，其余字段不读，
        // 避免把界面上的残留输入带进连接。
        Gateway.IsEnabled = ChkGateway.IsChecked == true;

        if (Gateway.IsEnabled)
        {
            Gateway.Hostname = TbGatewayHost.Text.Trim();

            if (Gateway.Hostname.Length == 0)
            {
                MessageBox.Show(this,
                    Core.LocalizationService.Get("L.RdpCredential.GatewayMissingHost"),
                    Core.LocalizationService.Get("L.RdpCredential.GatewayMissingHostTitle"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                TbGatewayHost.Focus();
                return;
            }

            Gateway.UseSameCredentialAsHost = ChkGatewaySameCreds.IsChecked == true;

            if (!Gateway.UseSameCredentialAsHost)
            {
                Gateway.UserName = TbGatewayUser.Text.Trim();
                Gateway.Password = PbGatewayPassword.Password;
                Gateway.Domain = TbGatewayDomain.Text.Trim();

                if (Gateway.UserName.Length == 0)
                {
                    MessageBox.Show(this,
                        Core.LocalizationService.Get("L.RdpCredential.GatewayMissingUser"),
                        Core.LocalizationService.Get("L.RdpCredential.GatewayMissingUserTitle"),
                        MessageBoxButton.OK, MessageBoxImage.Warning);
                    TbGatewayUser.Focus();
                    return;
                }
            }
        }

        PbPassword.Clear();
        PbGatewayPassword.Clear();
        EnableDiagnostics = ChkDiagnostics.IsChecked == true;
        DialogResult = true;
    }

    /// <summary>
    /// 用设置里的默认网关预填界面。
    ///
    /// 设置里不保存网关密码（明文 JSON 不能存密码），
    /// 因此勾选「使用网关」后仍需用户输入密码。
    /// </summary>
    public void ApplyDefaultGateway(RdpGatewaySettings gateway)
    {
        if (gateway is null)
        {
            return;
        }

        ChkGateway.IsChecked = gateway.IsEnabled;

        if (!gateway.IsEnabled)
        {
            return;
        }

        TbGatewayHost.Text = gateway.Hostname;
        ChkGatewaySameCreds.IsChecked = gateway.UseSameCredentialAsHost;
        TbGatewayUser.Text = gateway.UserName;
        TbGatewayDomain.Text = gateway.Domain;

        // 密码需要用户输入：定位到密码框，减少手动点击。
        PbGatewayPassword.Focus();
    }

    /// <summary>
    /// 载入网关库，供本次连接挑选。
    ///
    /// 第一项是「不使用网关」——**默认不走网关**：
    /// 主机不绑定网关，需要走哪个网关是连接时的选择。
    /// </summary>
    public void LoadGateways(IReadOnlyList<RdpGatewayProfile> gateways)
    {
        CmbGateway.ItemsSource = gateways;
        CmbGateway.SelectedIndex = 0;
    }

    /// <summary>
    /// 选中网关后把地址与账号带进下方输入框。
    ///
    /// 选的是库里的条目，字段仍然可以临时改（同一个网关有时要换个端口试）。
    /// </summary>
    private void CmbGateway_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (CmbGateway.SelectedItem is not RdpGatewayProfile gateway)
        {
            return;
        }

        ChkGateway.IsChecked = true;
        TbGatewayHost.Text = gateway.Hostname;
        ChkGatewaySameCreds.IsChecked = gateway.UseSameCredential;
        TbGatewayUser.Text = gateway.UserName;
        TbGatewayDomain.Text = gateway.Domain;
    }

    /// <summary>
    /// 勾选网关后才启用下方输入框：避免用户误以为不勾选也会生效。
    /// </summary>
    private void ChkGateway_Changed(object sender, RoutedEventArgs e)
    {
        // XAML 解析阶段 IsChecked 就会触发本事件，此时同级的后续元素还没创建。
        // 不判空会抛 NullReferenceException，导致整个窗口打不开。
        if (GatewayPanel is null)
        {
            return;
        }

        bool enabled = ChkGateway.IsChecked == true;

        GatewayPanel.IsEnabled = enabled;
        GatewayPanel.Opacity = enabled ? 1.0 : 0.5;

        if (enabled && TbGatewayHost is not null)
        {
            TbGatewayHost.Focus();
        }
    }

    /// <summary>勾选「与目标机凭据相同」后，独立的账号密码框就没意义了。</summary>
    private void ChkGatewaySameCreds_Changed(object sender, RoutedEventArgs e)
    {
        // 同上：XAML 里 IsChecked="True" 会在初始化期间就触发，
        // 那时 GatewayCredPanel 尚未创建。
        if (GatewayCredPanel is null)
        {
            return;
        }

        bool independent = ChkGatewaySameCreds.IsChecked != true;

        GatewayCredPanel.IsEnabled = independent;
        GatewayCredPanel.Opacity = independent ? 1.0 : 0.5;
    }

    /// <summary>导入证书：只信任用户明确确认的那一张。</summary>
    private void BtnImportCertificate_Click(object sender, RoutedEventArgs e)
    {
        Microsoft.Win32.OpenFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.RdpCredential.CertDialogTitle"),
            Filter = Core.LocalizationService.Get("L.RdpCredential.CertDialogFilter"),
            CheckFileExists = true
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        CertificateImportDialog certDialog = new(dialog.FileName) { Owner = this };
        if (certDialog.ShowDialog() != true)
        {
            return;
        }

        if (certDialog.Outcome is not null)
        {
            MessageBox.Show(this, certDialog.Outcome.Message,
                Core.LocalizationService.Get(certDialog.Outcome.Succeeded
                    ? "L.RdpCredential.CertImportedTitle"
                    : "L.RdpCredential.CertImportFailedTitle"),
                MessageBoxButton.OK,
                certDialog.Outcome.Succeeded ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        PbPassword.Clear();
        PbGatewayPassword.Clear();
        DialogResult = false;
    }
}