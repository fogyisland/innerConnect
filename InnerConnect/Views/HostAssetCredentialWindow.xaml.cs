using System.Windows;

namespace InnerConnect.Views;

/// <summary>
/// 详细资产扫描的凭据询问窗口。
///
/// 与远程电源的凭据窗口分开但用法一致：一次性管理操作，
/// 账号密码只用于这一次扫描，**不保存**（程序里也不落盘）。
/// </summary>
public partial class HostAssetCredentialWindow : Window
{
    public HostAssetCredentialWindow(string host)
    {
        InitializeComponent();

        TbTarget.Text = host;
    }

    /// <summary>账号（可带域前缀）。</summary>
    public string UserName { get; private set; } = string.Empty;

    /// <summary>密码（只在内存里，不落盘）。</summary>
    public string Password { get; private set; } = string.Empty;

    /// <summary>域（本地账号留空）。</summary>
    public string Domain { get; private set; } = string.Empty;

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        // 账号可以留空：留空表示用当前登录的账号去连（和「安全检测」的口径一致），
        // 有些机器上当前账号就有读取权限。
        UserName = TbUserName.Text.Trim();
        Password = PbPassword.Password;
        Domain = TbDomain.Text.Trim();

        PbPassword.Clear();
        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        PbPassword.Clear();
        DialogResult = false;
    }
}
