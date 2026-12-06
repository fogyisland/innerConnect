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

    /// <summary>
    /// 尝试手动锁定（快捷键或按钮触发）。
    ///
    /// ## 为什么要返回原因
    ///
    /// 原实现未启用程序锁时直接 <c>return</c>，界面上什么都不发生。
    /// 用户点了「锁定程序」看到毫无反应，只能以为功能坏了——
    /// 实际是他从来没设过启动密码，而入口藏在设置页最下面。
    /// 现在把「为什么锁不了」交回调用方，由它弹出提示并给出设置入口。
    /// </summary>
    public LockAttemptResult TryLock()
    {
        if (_isLocked)
        {
            return LockAttemptResult.AlreadyLocked;
        }

        if (!AppServices.AppLock.IsEnabled)
        {
            return LockAttemptResult.NotConfigured;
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

        return LockAttemptResult.Locked;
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
            // 空闲自动锁定沿用同一入口：未启用时 TryLock 返回 NotConfigured，
            // 自动流程不该弹窗打扰，直接忽略即可。
            TryLock();
        }
    }
}

/// <summary>手动锁定的结果。</summary>
public enum LockAttemptResult
{
    /// <summary>已弹出锁屏并完成一次锁定流程。</summary>
    Locked,

    /// <summary>当前已经是锁定状态，无需重复锁。</summary>
    AlreadyLocked,

    /// <summary>没有启用程序锁——还没设过启动密码，因此锁不了。</summary>
    NotConfigured
}