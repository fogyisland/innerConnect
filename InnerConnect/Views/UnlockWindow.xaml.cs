using System;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 解锁窗口。两种用途：
/// 1. 启动锁：程序启动时必须输入密码；
/// 2. 运行期锁：遮罩主窗口，密码正确后返回。
/// </summary>
public partial class UnlockWindow : Window
{
    private const int MaxAttempts = 5;
    private readonly bool _lockMode;
    private int _attempts;

    public UnlockWindow(bool lockMode = false, Window? owner = null)
    {
        InitializeComponent();
        _lockMode = lockMode;

        if (lockMode)
        {
            Title = Core.LocalizationService.Get("L.Unlock.Title");
            TbSubtitle.Text = Core.LocalizationService.Get("L.Unlock.Subtitle");
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            Topmost = false;

            // 遮罩铺满主窗口，而不是覆盖整个屏幕，用户仍能感知程序在运行。
            if (owner is not null)
            {
                WindowStartupLocation = WindowStartupLocation.Manual;
                Left = owner.Left;
                Top = owner.Top;
                Width = owner.ActualWidth;
                Height = owner.ActualHeight;
            }

            TbLockedAt.Text = Core.LocalizationService.Format(
                "L.Unlock.LockedAt",
                DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture));
        }

        Loaded += (_, _) => PbPassword.Focus();

        // 运行期锁屏必须屏蔽 Alt+F4：否则用户一条快捷键就能绕过密码直接退出锁屏，
        // 且主窗口会被当作“用户选择退出”一起关掉。
        if (lockMode)
        {
            Closing += (_, args) =>
            {
                if (!_allowClose)
                {
                    args.Cancel = true;
                }
            };
        }
    }

    /// <summary>只有“解锁成功”或“用户明确点击退出”才允许真正关闭窗口。</summary>
    private bool _allowClose;

    private void PbPassword_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            TryUnlock();
            e.Handled = true;
        }
    }

    private void BtnUnlock_Click(object sender, RoutedEventArgs e) => TryUnlock();

    private void TryUnlock()
    {
        string password = PbPassword.Password;
        if (password.Length == 0)
        {
            TbError.Text = Core.LocalizationService.Get("L.Unlock.NeedPassword");
            return;
        }

        if (AppServices.AppLock.Verify(password))
        {
            PbPassword.Clear();
            _allowClose = true;
            DialogResult = true;
            Close();
            return;
        }

        _attempts++;
        PbPassword.Clear();
        PbPassword.Focus();

        int remaining = MaxAttempts - _attempts;
        if (remaining <= 0)
        {
            TbError.Text = Core.LocalizationService.Get("L.Unlock.TooManyAttempts");
            MessageBox.Show(
                Core.LocalizationService.Get("L.Unlock.TooManyAttemptsDialog"),
                Core.LocalizationService.Get("L.Unlock.Title"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            _allowClose = true;
            DialogResult = false;
            Close();
            return;
        }

        TbError.Text = Core.LocalizationService.Format("L.Unlock.WrongPassword", remaining);
    }

    private void BtnExit_Click(object sender, RoutedEventArgs e)
    {
        PbPassword.Clear();
        _allowClose = true;
        DialogResult = false;
        Close();
    }
}