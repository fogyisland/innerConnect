using System;
using System.Windows;
using System.Windows.Threading;
using InnerConnect.Core;
using InnerConnect.Views;

namespace InnerConnect.Views;

/// <summary>
/// 运行期锁屏：覆盖整个主窗口，必须输入密码才能继续操作。
/// 与启动锁共用同一套密码（PBKDF2 校验）。
/// </summary>
public sealed class ScreenLockController
{
    private readonly Window _owner;
    private readonly DispatcherTimer _idleTimer;
    private DateTime _unlockedAt = DateTime.Now;
    private bool _isLocked;

    public ScreenLockController(Window owner)
    {
        _owner = owner;

        // 空闲自动锁定：仅在启用程序锁且设置了自动锁定时长时生效。
        _idleTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _idleTimer.Tick += (_, _) => CheckIdle();
        _idleTimer.Start();

        // 鼠标移动也算活动。只监听 MouseDown 时，用户长时间阅读/滚动网页
        // 会被误判为空闲而突然锁屏。
        _owner.PreviewMouseMove += (_, _) => NotifyActivity();

        // 窗口重新获得焦点时刷新计时：切回来操作不应立刻被锁。
        _owner.Activated += (_, _) => NotifyActivity();
    }

    public bool IsLocked => _isLocked;

    /// <summary>手动锁定（快捷键或按钮触发）。</summary>
    public void Lock()
    {
        if (_isLocked || !AppServices.AppLock.IsEnabled)
        {
            return;
        }

        _isLocked = true;
        UnlockWindow overlay = new(lockMode: true, owner: _owner)
        {
            Owner = _owner,
            WindowStartupLocation = WindowStartupLocation.CenterOwner
        };

        // 窗口被最小化时，居中到 owner 会让遮罩跑到屏幕外，用户以为程序消失了。
        if (_owner.WindowState == WindowState.Minimized)
        {
            _owner.WindowState = WindowState.Normal;
        }

        bool unlocked = overlay.ShowDialog() == true;
        _isLocked = false;
        _unlockedAt = DateTime.Now;

        if (!unlocked)
        {
            // 用户选择退出：关闭主窗口
            _owner.Close();
        }
    }

    /// <summary>记录用户活动，用于空闲计时。</summary>
    public void NotifyActivity() => _unlockedAt = DateTime.Now;

    private void CheckIdle()
    {
        if (_isLocked || !AppServices.AppLock.IsEnabled)
        {
            return;
        }

        int minutes = AppServices.Settings.Current.AutoLockMinutes;
        if (minutes <= 0)
        {
            return;
        }

        // 窗口最小化时不要触发锁定：用户可能正在用别的程序，
        // 一恢复就弹出锁屏会显得程序“自己锁死了”。
        if (_owner.WindowState == WindowState.Minimized)
        {
            _unlockedAt = DateTime.Now;
            return;
        }

        if ((DateTime.Now - _unlockedAt).TotalMinutes >= minutes)
        {
            Lock();
        }
    }
}