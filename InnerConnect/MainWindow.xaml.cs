using System;
using System.Windows;
using System.Windows.Input;

// UseWindowsForms 会引入 System.Windows.Forms 的同名类型，
// 这里显式消歧，避免 TextBox 变成歧义引用。
using WpfTextBox = System.Windows.Controls.TextBox;
using InnerConnect.Core;
using InnerConnect.ViewModels;
using InnerConnect.Views;

namespace InnerConnect;

/// <summary>
/// 主窗口。负责接入运行期锁屏与空闲计时，以及按屏幕尺寸自适应初始大小。
/// </summary>
public partial class MainWindow : Window
{
    /// <summary>窗口宽高最多占屏幕工作区的比例，留出余量避免贴边。</summary>
    private const double ScreenUsageRatio = 0.92;

    private readonly ScreenLockController _screenLock;

    public MainWindow()
    {
        InitializeComponent();

        // 必须在设置 DataContext 前套用尺寸，避免绑定触发一次无谓的重排。
        ApplyInitialSize();

        DataContext = new MainViewModel();

        _screenLock = new ScreenLockController(this);
        MenuViewModel.LockRequested += OnLockRequested;
        MenuViewModel.FocusSearchRequested += OnFocusSearchRequested;

        // 状态栏的忙碌指示：跑耗时操作时不能还显示「就绪」，
        // 否则用户会以为程序卡死了。
        AppEvents.BusyChanged += OnBusyChanged;

        // 用户操作时刷新空闲计时
        PreviewMouseDown += (_, _) => _screenLock.NotifyActivity();
        PreviewKeyDown += (_, _) => _screenLock.NotifyActivity();
        PreviewMouseMove += (_, _) => _screenLock.NotifyActivity();
    }

    /// <summary>
    /// 状态栏的忙碌指示。
    ///
    /// 早先这里永远是一个绿点加「就绪」：正在跑 AD 体检、生成 PDF、
    /// 同步漏洞库时也是「就绪」，用户会以为程序没反应。
    /// </summary>
    private void OnBusyChanged(bool busy)
    {
        EllipseStatus.Fill = (System.Windows.Media.Brush)Application.Current.TryFindResource(
            busy ? "BrushWarning" : "BrushSuccess");

        TbStatus.Text = Core.LocalizationService.Get(
            busy ? "L.Status.Busy" : "L.Status.Ready");

        TbStatus.Foreground = (System.Windows.Media.Brush)Application.Current.TryFindResource(
            busy ? "BrushWarningText" : "BrushTextSecondary");
    }

    /// <summary>
    /// Ctrl+F：把焦点移到当前页的搜索框。
    ///
    /// 哪些输入框算搜索框由主题里的 SearchBox 样式统一打标记，
    /// 这里只管在当前页里找第一个——不逐页绑定，也不会漏。
    /// </summary>
    private void OnFocusSearchRequested()
    {
        if (MainTabs.SelectedContent is not DependencyObject page)
        {
            return;
        }

        WpfTextBox? search = FindSearchBox(page);

        if (search is null)
        {
            return;
        }

        search.Focus();
        search.SelectAll();
    }

    /// <summary>在视觉树里找第一个被标记为搜索框的输入框。</summary>
    private static WpfTextBox? FindSearchBox(DependencyObject root)
    {
        int count = System.Windows.Media.VisualTreeHelper.GetChildrenCount(root);

        for (int i = 0; i < count; i++)
        {
            DependencyObject child = System.Windows.Media.VisualTreeHelper.GetChild(root, i);

            if (child is WpfTextBox textBox
                && PlaceholderService.GetIsSearchBox(textBox)
                && textBox.IsVisible
                && textBox.IsEnabled)
            {
                return textBox;
            }

            WpfTextBox? nested = FindSearchBox(child);

            if (nested is not null)
            {
                return nested;
            }
        }

        return null;
    }

    /// <summary>
    /// 窗口尺寸的绝对下限：再小就不可用了。
    ///
    /// 设计下限是 1040×660，但低分辨率或高缩放比下工作区可能比它还小
    /// （例如 175% 缩放的 1080p，逻辑工作区约 1097×577）。
    /// 这时强行保持设计下限会让窗口比屏幕还大、底部状态栏被裁掉，
    /// 所以下限要跟着工作区压低，但不低于这个绝对值。
    /// </summary>
    private const double AbsoluteMinWidth = 760;

    private const double AbsoluteMinHeight = 520;

    /// <summary>
    /// 按当前屏幕可用区域（扣除任务栏）计算初始尺寸。
    ///
    /// 原先固定 Width=1320 Height=800：在 175% 缩放的 4K 屏上逻辑尺寸约 1646×1029，
    /// 窗口只占 80%×78%，四周留出大片空白，看起来就像"只显示在中间一块"。
    /// 这里改为跟随屏幕比例，并保证不超过工作区。
    /// </summary>
    private void ApplyInitialSize()
    {
        // SystemParameters 返回的是 DIP（已按当前 DPI 换算），与 WPF 的 Width/Height 单位一致。
        double workWidth = SystemParameters.WorkArea.Width;
        double workHeight = SystemParameters.WorkArea.Height;
        if (workWidth <= 0 || workHeight <= 0)
        {
            // 极少数多屏/远程会话下取不到，退回固定尺寸。
            Width = 1320;
            Height = 800;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            return;
        }

        (double width, double height, double minWidth, double minHeight) = ResolveInitialSize(
            workWidth, workHeight, MinWidth, MinHeight, ScreenUsageRatio);

        // 下限也要跟着工作区压低，否则窗口会被 MinWidth/MinHeight 顶出屏幕。
        MinWidth = minWidth;
        MinHeight = minHeight;
        Width = width;
        Height = height;

        // 居中显示，避免出现在屏幕角落。
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
    }

    /// <summary>
    /// 计算初始尺寸与实际下限。抽成纯函数以便单测覆盖各种工作区尺寸。
    /// </summary>
    internal static (double Width, double Height, double MinWidth, double MinHeight) ResolveInitialSize(
        double workWidth, double workHeight, double designMinWidth, double designMinHeight, double usageRatio)
    {
        double minWidth = Math.Max(AbsoluteMinWidth, Math.Min(designMinWidth, workWidth));
        double minHeight = Math.Max(AbsoluteMinHeight, Math.Min(designMinHeight, workHeight));

        double width = Math.Max(minWidth, Math.Min(workWidth * usageRatio, workWidth));
        double height = Math.Max(minHeight, Math.Min(workHeight * usageRatio, workHeight));

        return (width, height, minWidth, minHeight);
    }

    /// <summary>
    /// 点击标题栏的仓库地址，在浏览器打开项目主页。
    ///
    /// 地址取自 ProductInfo，不在这里硬编码——仓库换地址时只改一处。
    /// </summary>
    private void RepositoryHint_Click(object sender, MouseButtonEventArgs e)
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = Core.ProductInfo.RepositoryUrl,
                UseShellExecute = true
            });
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                Core.LocalizationService.Format(
                    "L.Main.OpenBrowserFailed", exception.Message, Core.ProductInfo.RepositoryUrl),
                Core.LocalizationService.Get("L.Common.OpenFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }

        e.Handled = true;
    }

    private void OnLockRequested()
    {
        LockAttemptResult result = _screenLock.TryLock();

        switch (result)
        {
            case LockAttemptResult.NotConfigured:
                // 未设过启动密码时，「锁定程序」什么都不会发生。
                // 原实现静默返回，用户只能以为功能坏了——必须说清楚并给出入口。
                OfferToConfigureLock();
                break;

            case LockAttemptResult.AlreadyLocked:
                // 已经锁着了，重复触发不需要提示。
                break;
        }
    }

    /// <summary>
    /// 提示用户尚未启用程序锁，并可直接跳到设置页对应位置。
    ///
    /// 只说「没有启用」不够——用户很可能不知道程序锁在设置页的哪个角落。
    /// 所以给一个按钮直接打开设置窗口，省掉「自己找」这一步。
    /// </summary>
    private void OfferToConfigureLock()
    {
        MessageBoxResult choice = MessageBox.Show(
            Core.LocalizationService.Get("L.Main.LockNotConfiguredBody"),
            Core.LocalizationService.Get("L.Main.LockNotConfiguredTitle"),
            MessageBoxButton.YesNo, MessageBoxImage.Information);

        if (choice != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            SettingsWindow window = new() { Owner = this };
            window.ShowDialog();
        }
        catch (Exception exception)
        {
            MessageBox.Show(this,
                Core.LocalizationService.Format("L.Main.OpenSettingsFailed", exception.Message),
                Core.LocalizationService.Get("L.Common.OpenFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    /// <summary>是否处于远程桌面全屏模式。</summary>
    public bool IsRemoteFullScreen { get; private set; }

    /// <summary>进入全屏前的窗口样式与状态，退出时恢复。</summary>
    private WindowStyle _savedWindowStyle;
    private WindowState _savedWindowState;
    private Action? _onExitRemoteFullScreen;

    /// <summary>
    /// 远程桌面全屏：由主窗口接管，而不是让 RDP 控件自己建顶层窗口。
    ///
    /// 关键点：会话区就在 MainTabs 内部，所以绝不能把 MainTabs 整个隐藏，
    /// 否则全屏后画面会直接消失。正确做法是只隐藏标签头与外围界面，
    /// 由调用方（RemoteView）再把会话列表、按钮等辅助界面隐藏，
    /// 最终屏幕上只剩远程画面。
    /// </summary>
    public void EnterRemoteFullScreen(RemoteView remoteView, Action enterDisplayOnly, Action onExit)
    {
        if (IsRemoteFullScreen)
        {
            return;
        }

        IsRemoteFullScreen = true;
        _onExitRemoteFullScreen = onExit;

        // 记录原状态，退出时精确恢复。
        _savedWindowStyle = WindowStyle;
        _savedWindowState = WindowState;
        _savedMainTabsMargin = MainTabs.Margin;

        // 只隐藏外围：菜单/标题栏、状态栏。MainTabs 必须保留，它承载会话区。
        TitleBarContainer.Visibility = Visibility.Collapsed;
        StatusBar.Visibility = Visibility.Collapsed;

        // 隐藏主标签头，让内容区直接顶到窗口边缘。
        SetTabHeadersVisible(false);

        // 去掉外层边距，让画面真正贴边铺满。
        MainTabs.Margin = new Thickness(0);

        // 无边框 + 最大化，才能覆盖任务栏。
        WindowStyle = WindowStyle.None;
        ResizeMode = ResizeMode.NoResize;
        WindowState = WindowState.Normal;
        WindowState = WindowState.Maximized;

        // 让 RemoteView 隐藏会话列表、操作按钮、内层标签头，只留画面。
        enterDisplayOnly();

        // 等布局稳定后再同步一次远端分辨率。
        Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.Background,
            new Action(() =>
            {
                remoteView.RequestFitToContainer();

                // 告诉控件由宿主接管全屏，避免它自己建顶层窗口。
                if (remoteView.DataContext is ViewModels.RemoteViewModel vm)
                {
                    vm.SelectedSession?.View.EnsureHostHandledFullScreen();
                }
            }));

        // Esc 退出全屏。
        // 注意：RDP ActiveX 控件会吞掉键盘消息，WPF 的 PreviewKeyDown 收不到，
        // 因此必须用系统级键盘钩子拦截。
        InstallEscapeHook();
    }

    /// <summary>退出远程桌面全屏，恢复窗口样式与外围界面。</summary>
    public void ExitRemoteFullScreen()
    {
        if (!IsRemoteFullScreen)
        {
            return;
        }

        IsRemoteFullScreen = false;
        UninstallEscapeHook();

        // 先回 Normal 再恢复原状态，避免无边框最大化残留。
        WindowState = WindowState.Normal;
        WindowStyle = _savedWindowStyle;
        ResizeMode = ResizeMode.CanResize;
        WindowState = _savedWindowState;

        TitleBarContainer.Visibility = Visibility.Visible;
        StatusBar.Visibility = Visibility.Visible;
        SetTabHeadersVisible(true);
        MainTabs.Margin = _savedMainTabsMargin;

        Action? callback = _onExitRemoteFullScreen;
        _onExitRemoteFullScreen = null;
        callback?.Invoke();
    }

    /// <summary>键盘钩子句柄。</summary>
    private IntPtr _keyboardHook = IntPtr.Zero;

    /// <summary>保持委托引用，避免被 GC 回收导致钩子失效。</summary>
    private HookProc? _hookProc;

    private delegate IntPtr HookProc(int code, IntPtr wParam, IntPtr lParam);

    private const int WH_KEYBOARD_LL = 13;
    private const int WM_KEYDOWN = 0x0100;
    private const int WM_SYSKEYDOWN = 0x0104;
    private const int VK_ESCAPE = 0x1B;

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetWindowsHookEx(int idHook, HookProc callback, IntPtr module, uint threadId);

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern bool UnhookWindowsHookEx(IntPtr hook);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr CallNextHookEx(IntPtr hook, int code, IntPtr wParam, IntPtr lParam);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Auto)]
    private static extern IntPtr GetModuleHandle(string? moduleName);

    /// <summary>
    /// 安装 Esc 钩子：全屏时按 Esc 退出。
    ///
    /// ActiveX 控件会吞掉键盘消息，WPF 层收不到 PreviewKeyDown，
    /// 所以只能装系统级键盘钩子，在消息到达控件之前拦截。
    /// </summary>
    private void InstallEscapeHook()
    {
        if (_keyboardHook != IntPtr.Zero)
        {
            return;
        }

        _hookProc = OnKeyboardHook;
        _keyboardHook = SetWindowsHookEx(WH_KEYBOARD_LL, _hookProc, GetModuleHandle(null), 0);
        RdpDiagnostics.Log(
            _keyboardHook != IntPtr.Zero
                ? "Esc 钩子已安装"
                : "Esc 钩子安装失败，只能点按钮退出");
    }

    private void UninstallEscapeHook()
    {
        if (_keyboardHook == IntPtr.Zero)
        {
            return;
        }

        UnhookWindowsHookEx(_keyboardHook);
        _keyboardHook = IntPtr.Zero;
        _hookProc = null;
        RdpDiagnostics.Log("Esc 钩子已卸载");
    }

    private IntPtr OnKeyboardHook(int code, IntPtr wParam, IntPtr lParam)
    {
        if (code >= 0 && IsRemoteFullScreen)
        {
            int message = wParam.ToInt32();
            if (message is WM_KEYDOWN or WM_SYSKEYDOWN)
            {
                int key = System.Runtime.InteropServices.Marshal.ReadInt32(lParam);
                if (key == VK_ESCAPE)
                {
                    // 在 UI 线程执行退出，避免在钩子回调里直接操作窗口。
                    Dispatcher.BeginInvoke(new Action(ExitRemoteFullScreen));
                    return new IntPtr(1);
                }
            }
        }

        return CallNextHookEx(_keyboardHook, code, wParam, lParam);
    }

    /// <summary>
    /// 显示 / 隐藏主标签头。
    ///
    /// WPF 的 TabControl 没有直接控制标签头的属性。
    /// 默认模板里的标签头容器名为 HeaderPanel，
    /// 把它折叠后内容区会自然铺满，且不影响选中项与内容承载。
    /// 模板取不到时保持原样，绝不隐藏 TabItem（那会连同内容一起消失）。
    /// </summary>
    private void SetTabHeadersVisible(bool visible)
    {
        if (MainTabs.Template.FindName("HeaderPanel", MainTabs) is FrameworkElement panel)
        {
            panel.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    private Thickness _savedMainTabsMargin;

    protected override void OnClosed(EventArgs e)
    {
        MenuViewModel.LockRequested -= OnLockRequested;
        MenuViewModel.FocusSearchRequested -= OnFocusSearchRequested;
        AppEvents.BusyChanged -= OnBusyChanged;

        // 窗口关闭时解除各 ViewModel 对静态事件的订阅，避免程序再次打开后重复响应。
        if (DataContext is MainViewModel main)
        {
            main.Detach();
        }

        // 必须卸载键盘钩子，否则进程退出前会留下悬挂的全局钩子。
        UninstallEscapeHook();

        base.OnClosed(e);
    }
}