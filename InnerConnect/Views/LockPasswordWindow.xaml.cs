using System.Windows;

namespace InnerConnect.Views;

/// <summary>
/// 程序锁密码输入窗口，三种模式：
/// - 首次设置：输入两次新密码；
/// - 修改密码（requireCurrent=true）：先验证当前密码，再输入两次新密码；
/// - 关闭程序锁（confirmMode=true）：只输入一次当前密码。
/// </summary>
public partial class LockPasswordWindow : Window
{
    private readonly bool _confirmMode;
    private readonly bool _requireCurrent;

    public LockPasswordWindow(bool confirmMode = false, bool requireCurrent = false)
    {
        InitializeComponent();
        _confirmMode = confirmMode;
        _requireCurrent = requireCurrent && !confirmMode;

        if (confirmMode)
        {
            Title = "关闭程序锁";
            Height = 300;
            TbHint.Text = "关闭程序锁需要验证当前密码。";
            ConfirmPanel.Visibility = Visibility.Collapsed;
            TbLabel1.Visibility = Visibility.Collapsed;
            PbPassword1.Visibility = Visibility.Collapsed;
            CurrentPasswordPanel.Visibility = Visibility.Visible;
            TbCurrentLabel.Text = "当前密码";
            Loaded += (_, _) => PbCurrent.Focus();
            return;
        }

        if (_requireCurrent)
        {
            Title = "修改启动密码";
            Height = 400;
            TbHint.Text = "修改启动密码需要先验证当前密码，再输入两次新密码。";
            CurrentPasswordPanel.Visibility = Visibility.Visible;
        }

        Loaded += (_, _) => (_requireCurrent ? PbCurrent : PbPassword1).Focus();
    }

    /// <summary>新密码；confirmMode 下为待验证的当前密码。</summary>
    public string Password { get; private set; } = string.Empty;

    /// <summary>修改密码时用户填写的当前密码（首次设置时为空）。</summary>
    public string CurrentPassword { get; private set; } = string.Empty;

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        if (_confirmMode)
        {
            string current = PbCurrent.Password;
            if (current.Length == 0)
            {
                MessageBox.Show("请输入当前密码。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
                PbCurrent.Focus();
                return;
            }

            Password = current;
            PbCurrent.Clear();
            DialogResult = true;
            return;
        }

        if (_requireCurrent && PbCurrent.Password.Length == 0)
        {
            MessageBox.Show("请输入当前密码。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            PbCurrent.Focus();
            return;
        }

        string first = PbPassword1.Password;
        if (first.Length < 6)
        {
            MessageBox.Show("启动密码至少 6 位。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            PbPassword1.Focus();
            return;
        }

        if (first != PbPassword2.Password)
        {
            MessageBox.Show("两次输入的密码不一致。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            PbPassword2.Clear();
            PbPassword2.Focus();
            return;
        }

        CurrentPassword = _requireCurrent ? PbCurrent.Password : string.Empty;
        Password = first;
        PbCurrent.Clear();
        PbPassword1.Clear();
        PbPassword2.Clear();
        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        PbCurrent.Clear();
        PbPassword1.Clear();
        PbPassword2.Clear();
        DialogResult = false;
    }
}