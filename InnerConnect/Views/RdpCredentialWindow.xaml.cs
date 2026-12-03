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
    private const string CustomOption = "— 自定义输入 —";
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

        CmbSavedCredential.Items.Add(CustomOption);
        foreach (CredentialEntry entry in _savedCredentials)
        {
            // 此时密码尚未解密，IsPasswordUnavailable 一律为 false，
            // 因此文案要基于"库里存过密码"来判断，否则会误导成"没设密码"。
            CmbSavedCredential.Items.Add(entry.HasStoredPassword
                ? entry.Display
                : entry.Display + "  （未保存密码）");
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
            TbPasswordWarning.Text = "输入密码后点击“连接”，密码会保存到这条凭据。";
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
            ? "该凭据的密码无法解密（多为换机器或更换硬件），请重新输入密码。"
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
            MessageBox.Show("请选择已保存凭据，或填写用户名。", "输入无效",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string domain = TbDomain.Text.Trim();
        string password = PbPassword.Password;

        // 密码为空时给一次明确提醒：这可能只是没填，而不是真的空密码。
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
                    "密码本次可用，但未能保存到凭据：" + error,
                    "密码未保存", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        UserName = userName;
        Domain = domain;
        Password = password;
        PbPassword.Clear();
        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        PbPassword.Clear();
        DialogResult = false;
    }
}