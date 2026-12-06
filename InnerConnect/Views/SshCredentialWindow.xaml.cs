using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;

namespace InnerConnect.Views;

/// <summary>
/// SSH 一次性凭据窗口：可从已保存凭据中选择，也可自定义输入。
/// 密码只在内存中传递，不写回数据库（除非用户勾选"保存到这条凭据"）。
/// </summary>
public partial class SshCredentialWindow : Window
{
    private const string CustomOption = "— 自定义输入 —";
    private readonly List<CredentialEntry> _savedCredentials;

    /// <summary>当前选中的已保存凭据；自定义输入时为 null。</summary>
    private CredentialEntry? _selectedEntry;

    public SshCredentialWindow(int defaultPort = 22)
    {
        InitializeComponent();
        TbPort.Text = defaultPort.ToString(CultureInfo.InvariantCulture);

        _savedCredentials = AppServices.Credentials.GetAll()
            .Where(item => item.Protocol.Equals("SSH", StringComparison.OrdinalIgnoreCase)
                || item.Protocol.Equals("ALL", StringComparison.OrdinalIgnoreCase))
            .ToList();

        CmbSavedCredential.Items.Add(CustomOption);
        foreach (CredentialEntry entry in _savedCredentials)
        {
            // 未解密时 IsPasswordUnavailable 恒为 false，文案按"是否存过密码"区分。
            CmbSavedCredential.Items.Add(entry.HasStoredPassword
                ? entry.Display
                : entry.Display + "  （未保存密码）");
        }

        // 选中的凭据在 ApplySelectedCredential 里才解密，解不开时会在同一次里给出提示。
        CmbSavedCredential.SelectedIndex = _savedCredentials.Count > 0 ? 1 : 0;
        ApplySelectedCredential();
        FocusPasswordIfNeeded();
    }

    public string UserName { get; private set; } = string.Empty;

    public int Port { get; private set; } = 22;

    public string Password { get; private set; } = string.Empty;

    /// <summary>跳板配置（未勾选时 IsEnabled 为 false）。</summary>
    public SshJumpSettings Jump { get; } = new();

    private void CmbSavedCredential_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        ApplySelectedCredential();
        FocusPasswordIfNeeded();
    }

    private void PbPassword_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (PbPassword.Password.Length > 0
            && _selectedEntry is not null
            && (_selectedEntry.IsPasswordUnavailable || !_selectedEntry.HasPassword)
            && TbPasswordWarning.Visibility == Visibility.Visible)
        {
            TbPasswordWarning.Text = "输入密码后点击“连接”，密码会保存到这条凭据。";
        }
    }

    private void ApplySelectedCredential()
    {
        int index = CmbSavedCredential.SelectedIndex;
        if (index <= 0 || index > _savedCredentials.Count)
        {
            _selectedEntry = null;
            TbUserName.Text = string.Empty;
            PbPassword.Clear();
            TbPasswordWarning.Visibility = Visibility.Collapsed;
            ChkRememberPassword.Visibility = Visibility.Collapsed;
            return;
        }

        CredentialEntry entry = _savedCredentials[index - 1];
        _selectedEntry = entry;

        // 列表加载时不解密；选中这一刻才解密（EnsurePassword 内部对已加载的条目不再重复解密）。
        AppServices.Credentials.EnsurePassword(entry);

        TbUserName.Text = entry.UserName;
        PbPassword.Password = entry.Password;

        bool needsPassword = entry.IsPasswordUnavailable
            || (entry.HasStoredPassword && !entry.HasPassword);

        TbPasswordWarning.Visibility = needsPassword
            ? Visibility.Visible
            : Visibility.Collapsed;
        TbPasswordWarning.Text = entry.IsPasswordUnavailable
            ? "该凭据的密码无法解密（多为换机器或更换硬件），请重新输入密码。"
            : string.Empty;

        ChkRememberPassword.Visibility = needsPassword
            ? Visibility.Visible
            : Visibility.Collapsed;
        ChkRememberPassword.IsChecked = needsPassword;
    }

    private void FocusPasswordIfNeeded()
    {
        if (_selectedEntry is not null
            && (_selectedEntry.IsPasswordUnavailable
                || (_selectedEntry.HasStoredPassword && !_selectedEntry.HasPassword)))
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
            MessageBox.Show("请选择已保存凭据，或填写用户名。", "输入无效",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(TbPort.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int port)
            || port is < 1 or > 65535)
        {
            MessageBox.Show("端口必须是 1~65535 的整数。", "输入无效",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string password = PbPassword.Password;

        if (password.Length == 0)
        {
            MessageBoxResult confirm = MessageBox.Show(
                "密码为空，连接很可能失败。要改用空密码继续连接吗？",
                "确认", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes)
            {
                PbPassword.Focus();
                return;
            }
        }

        // SSH 凭据没有"域"字段，回写时沿用原值（为空）。
        if (ChkRememberPassword.Visibility == Visibility.Visible
            && ChkRememberPassword.IsChecked == true
            && _selectedEntry is not null
            && password.Length > 0)
        {
            if (!CredentialPromptHelper.TrySavePassword(
                    _selectedEntry, userName, _selectedEntry.Domain, password, out string error))
            {
                MessageBox.Show(
                    "密码本次可用，但未能保存到凭据：" + error,
                    "密码未保存", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        UserName = userName;
        Port = port;
        Password = password;

        // ===== 跳板配置 =====
        Jump.IsEnabled = ChkJump.IsChecked == true;

        if (Jump.IsEnabled)
        {
            Jump.Host = TbJumpHost.Text.Trim();

            if (Jump.Host.Length == 0)
            {
                MessageBox.Show(this,
                    "已勾选经跳板机连接，但跳板地址为空。\r\n\r\n"
                    + "请填写跳板机地址，或取消勾选「经跳板机连接」。",
                    "缺少跳板地址", MessageBoxButton.OK, MessageBoxImage.Warning);
                TbJumpHost.Focus();
                return;
            }

            if (!int.TryParse(TbJumpPort.Text.Trim(), NumberStyles.None,
                    CultureInfo.InvariantCulture, out int jumpPort)
                || jumpPort is < 1 or > 65535)
            {
                MessageBox.Show(this, "跳板端口必须是 1~65535 的整数。", "输入无效",
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                TbJumpPort.Focus();
                return;
            }

            Jump.Port = jumpPort;
            Jump.UseSameCredentialAsTarget = ChkJumpSameCreds.IsChecked == true;

            if (!Jump.UseSameCredentialAsTarget)
            {
                Jump.UserName = TbJumpUser.Text.Trim();
                Jump.Password = PbJumpPassword.Password;

                if (Jump.UserName.Length == 0)
                {
                    MessageBox.Show(this,
                        "跳板账号不能为空。\r\n\r\n"
                        + "如果跳板与目标机使用同一套凭据，请勾选「跳板与目标机使用同一套账号密码」。",
                        "缺少跳板账号", MessageBoxButton.OK, MessageBoxImage.Warning);
                    TbJumpUser.Focus();
                    return;
                }
            }

            // 常见误配：目标填成回环地址。经跳板时 127.x 指的是跳板机自己，
            // 连接必然失败且报错含糊，这里提前拦下。
        }

        PbPassword.Clear();
        PbJumpPassword.Clear();
        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        PbPassword.Clear();
        PbJumpPassword.Clear();
        DialogResult = false;
    }

    /// <summary>
    /// 勾选跳板后才启用下方输入。
    ///
    /// 必须判空：XAML 解析期间 IsChecked 变化会先于同级元素创建触发本事件，
    /// 不判空会抛 NullReferenceException 导致窗口打不开（RDP 凭据窗口踩过这个坑）。
    /// </summary>
    private void ChkJump_Changed(object sender, RoutedEventArgs e)
    {
        if (JumpPanel is null)
        {
            return;
        }

        bool enabled = ChkJump.IsChecked == true;

        JumpPanel.IsEnabled = enabled;
        JumpPanel.Opacity = enabled ? 1.0 : 0.5;

        if (enabled && TbJumpHost is not null)
        {
            TbJumpHost.Focus();
        }
    }

    /// <summary>勾选「与目标机同凭据」后，跳板的独立账号密码就没意义了。</summary>
    private void ChkJumpSameCreds_Changed(object sender, RoutedEventArgs e)
    {
        // 同上：XAML 初始化期间会先于同级元素创建触发。
        if (TbJumpUser is null)
        {
            return;
        }

        bool independent = ChkJumpSameCreds.IsChecked != true;
        bool jumpEnabled = ChkJump?.IsChecked == true;

        TbJumpUser.IsEnabled = independent && jumpEnabled;
        PbJumpPassword.IsEnabled = independent && jumpEnabled;
        TbJumpUser.Opacity = TbJumpUser.IsEnabled ? 1.0 : 0.5;
        PbJumpPassword.Opacity = PbJumpPassword.IsEnabled ? 1.0 : 0.5;
    }
}