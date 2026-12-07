using System;
using System.Windows;
using System.Windows.Controls;
using InnerConnect.Models;

namespace InnerConnect.Views;

/// <summary>
/// 凭据新增/编辑对话框。密码默认掩码显示，可临时切换为明文核对。
/// </summary>
public partial class CredentialEditorWindow : Window
{
    private readonly CredentialEntry? _source;
    private bool _isPasswordVisible;

    public CredentialEditorWindow(CredentialEntry? entry)
    {
        InitializeComponent();
        _source = entry;

        if (entry is null)
        {
            CmbProtocol.SelectedIndex = 0;
            return;
        }

        TxtName.Text = entry.Name;
        TxtUserName.Text = entry.UserName;
        TxtDomain.Text = entry.Domain;
        PbPassword.Password = entry.Password;
        TxtNote.Text = entry.Note;
        SelectProtocol(entry.Protocol);

        // 密文解不开时密码框必然是空的，用户很容易误以为"本来就没设密码"。
        // 明确告知：原密文会被保留，但连接时需重新输入。
        if (entry.IsPasswordUnavailable)
        {
            BrokenPasswordNotice.Visibility = Visibility.Visible;
        }
    }

    public CredentialEntry? Result { get; private set; }

    private void SelectProtocol(string protocol)
    {
        foreach (object item in CmbProtocol.Items)
        {
            if (item is ComboBoxItem comboItem
                && string.Equals(comboItem.Content?.ToString(), protocol, StringComparison.OrdinalIgnoreCase))
            {
                CmbProtocol.SelectedItem = comboItem;
                return;
            }
        }

        CmbProtocol.SelectedIndex = 0;
    }

    private void BtnTogglePassword_Click(object sender, RoutedEventArgs e)
    {
        if (!_isPasswordVisible)
        {
            // 切到明文：用 TextBox 显示，PasswordBox 隐藏
            _isPasswordVisible = true;
            PbPassword.Visibility = Visibility.Collapsed;
            TxtPlainPassword.Text = PbPassword.Password;
            TxtPlainPassword.Visibility = Visibility.Visible;
        }
        else
        {
            _isPasswordVisible = false;
            PbPassword.Password = TxtPlainPassword.Text;
            TxtPlainPassword.Visibility = Visibility.Collapsed;
            PbPassword.Visibility = Visibility.Visible;
        }
    }

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        string name = TxtName.Text.Trim();
        if (name.Length == 0)
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.CredentialEditor.NeedName"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string userName = TxtUserName.Text.Trim();
        if (userName.Length == 0)
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.CredentialEditor.NeedUserName"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string password = _isPasswordVisible ? TxtPlainPassword.Text : PbPassword.Password;
        string protocol = (CmbProtocol.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "RDP";

        CredentialEntry entry = _source?.Clone() ?? new CredentialEntry();
        entry.Name = name;
        entry.UserName = userName;
        entry.Domain = TxtDomain.Text.Trim();
        entry.Password = password;
        entry.Protocol = protocol;
        entry.Note = TxtNote.Text.Trim();

        Result = entry;

        // 清空明文控件，减少驻留
        PbPassword.Clear();
        TxtPlainPassword.Clear();
        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        PbPassword.Clear();
        TxtPlainPassword.Clear();
        DialogResult = false;
    }
}