using System.Windows;

namespace InnerConnect.Views;

/// <summary>
/// 程序锁密码输入窗口。confirmMode=true 时只输入一次密码用于关闭锁。
/// </summary>
public partial class LockPasswordWindow : Window
{
    private readonly bool _confirmMode;

    public LockPasswordWindow(bool confirmMode = false)
    {
        InitializeComponent();
        _confirmMode = confirmMode;

        if (confirmMode)
        {
            Title = "关闭程序锁";
            TbHint.Text = "关闭程序锁需要验证当前密码。";
            TbLabel1.Text = "当前密码";
            ConfirmPanel.Visibility = Visibility.Collapsed;
        }

        Loaded += (_, _) => PbPassword1.Focus();
    }

    public string Password { get; private set; } = string.Empty;

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        string first = PbPassword1.Password;

        if (_confirmMode)
        {
            if (first.Length == 0)
            {
                MessageBox.Show("请输入当前密码。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            Password = first;
            PbPassword1.Clear();
            DialogResult = true;
            return;
        }

        if (first.Length < 6)
        {
            MessageBox.Show("启动密码至少 6 位。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (first != PbPassword2.Password)
        {
            MessageBox.Show("两次输入的密码不一致。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            PbPassword2.Clear();
            PbPassword2.Focus();
            return;
        }

        Password = first;
        PbPassword1.Clear();
        PbPassword2.Clear();
        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        PbPassword1.Clear();
        PbPassword2.Clear();
        DialogResult = false;
    }
}