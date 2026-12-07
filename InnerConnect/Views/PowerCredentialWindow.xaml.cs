using System.Windows;
using System.Windows.Controls;

namespace InnerConnect.Views;

/// <summary>
/// 远程电源操作的凭据询问窗口。
///
/// 与 RDP 凭据窗口分开：电源操作只需账号密码，不需要选凭据库条目、
/// 也不需要保存密码——它属于一次性管理操作，用完即弃。
/// </summary>
public partial class PowerCredentialWindow : Window
{
    public PowerCredentialWindow(string host, string actionName)
    {
        InitializeComponent();

        Title = Core.LocalizationService.Format("L.PowerCredential.TitleWithAction", actionName);
        TbTarget.Text = host;
        TbAction.Text = actionName;
    }

    public string UserName { get; private set; } = string.Empty;

    public string Password { get; private set; } = string.Empty;

    public string Domain { get; private set; } = string.Empty;

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        string userName = TbUserName.Text.Trim();
        if (userName.Length == 0)
        {
            MessageBox.Show(this,
                Core.LocalizationService.Get("L.PowerCredential.NeedAccount"),
                Core.LocalizationService.Get("L.PowerCredential.NeedAccountTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            TbUserName.Focus();
            return;
        }

        UserName = userName;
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