using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Animation;
using System.Windows.Threading;

// UseWindowsForms 会引入 System.Windows.Forms 的同名类型，这里显式消歧。
using MouseEventArgs = System.Windows.Input.MouseEventArgs;

namespace InnerConnect.Views;

/// <summary>
/// 全屏状态下的顶部悬浮操作条。
///
/// ## 为什么必须用 Popup
///
/// RDP 的 ActiveX 是**原生 Win32 子窗口**（有独立的 HWND），
/// 它永远绘制在 WPF 内容之上——普通 WPF 元素即使 Panel.ZIndex 设到 100
/// 也会被它完全盖住（实测放 Grid 里根本看不见）。
///
/// <see cref="Popup"/> 是独立的顶层窗口，才能盖在 ActiveX 之上。
/// 这是 WPF 与 WindowsFormsHost 混排时无法回避的限制。
///
/// ## 为什么不能用普通的 MouseEnter
///
/// 同样因为 ActiveX 会吃掉画面区的鼠标消息，WPF 收不到进入事件。
/// 因此由宿主（RemoteView）在定时器里调用 <see cref="NotifyPointerPosition"/>。
///
/// ## 自动隐藏
///
/// 鼠标离开操作条后延迟收起，避免贴着顶部移动时反复闪现。
/// </summary>
public partial class FullScreenOverlayBar : UserControl
{
    /// <summary>鼠标距屏幕顶部多少像素内视为「想唤出操作条」。</summary>
    private const double TriggerZoneHeight = 4;

    /// <summary>鼠标离开后多久收起（毫秒）。给用户时间从顶部移到按钮上。</summary>
    private const int HideDelayMs = 700;

    private readonly DispatcherTimer _hideTimer;
    private bool _isShown;

    public FullScreenOverlayBar()
    {
        InitializeComponent();

        _hideTimer = new DispatcherTimer(
            TimeSpan.FromMilliseconds(HideDelayMs),
            DispatcherPriority.Background,
            (_, _) =>
            {
                _hideTimer?.Stop();
                HideBar();
            },
            Dispatcher);

        _hideTimer.Stop();

        // 宿主尺寸变化时同步 Popup 宽度：Popup 不参与布局，
        // 不手动同步的话操作条会停在初始宽度上。
        SizeChanged += (_, _) => SyncPopupWidth();
        Bar.Loaded += (_, _) => SyncPopupWidth();
    }

    /// <summary>请求重新连接当前会话。</summary>
    public event Action? ReconnectRequested;

    /// <summary>请求退出全屏。</summary>
    public event Action? ExitFullScreenRequested;

    /// <summary>请求关闭当前会话。</summary>
    public event Action? CloseSessionRequested;

    /// <summary>设置操作条上显示的会话名。</summary>
    public void SetSession(string displayName)
    {
        TbSession.Text = displayName ?? string.Empty;
    }

    /// <summary>设置诊断文本；传空则隐藏诊断区域。</summary>
    public void SetDiagnostics(string? text)
    {
        bool hasText = !string.IsNullOrWhiteSpace(text);

        TbDiagnostics.Text = hasText ? text : string.Empty;
        DiagPanel.Visibility = hasText ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>
    /// 由宿主在定时器里喂入鼠标的屏幕坐标。
    ///
    /// 用「是否贴近顶部」判断是否唤出，而不是依赖 WPF 的鼠标事件——
    /// RDP 控件会吞掉画面区的鼠标消息。
    /// </summary>
    public void NotifyPointerPosition(double screenY)
    {
        if (screenY <= TriggerZoneHeight)
        {
            ShowBar();
            return;
        }

        // 鼠标还在操作条范围内（高度约 46px）就不用收起，
        // 否则用户想点按钮时它会先消失。
        if (_isShown && screenY <= Bar.ActualHeight + 8)
        {
            _hideTimer.Stop();
            return;
        }

        if (_isShown && !_hideTimer.IsEnabled)
        {
            _hideTimer.Start();
        }
    }

    /// <summary>进入全屏时重置为收起状态，避免上次的残留。</summary>
    public void Reset()
    {
        _hideTimer.Stop();

        // 强制收起：不能依赖 _isShown 判断，
        // 否则「外部已打开但 _isShown 为 false」时收不起来。
        _isShown = false;
        Bar.BeginAnimation(OpacityProperty, null);
        BarPopup.IsOpen = false;
        Visibility = Visibility.Collapsed;
    }

    private void SyncPopupWidth()
    {
        // Popup 不参与布局，必须手动同步宽度与位置。
        // 依次回退：自身宽度 → 父级宽度 → 窗口宽度，
        // 因为 Collapsed 状态下自身 ActualWidth 是 0。
        double width = ActualWidth;

        if (width <= 0 && Parent is FrameworkElement parent)
        {
            width = parent.ActualWidth;
        }

        Window? window = Window.GetWindow(this);
        if (width <= 0 && window is not null)
        {
            width = window.ActualWidth;
        }

        if (width > 0)
        {
            Bar.Width = width;
        }

        // Absolute 定位以屏幕左上角为原点：全屏时窗口就在 (0,0)，
        // 直接用窗口位置即可；拿不到窗口时退回 (0,0)。
        if (window is not null && window.WindowState == WindowState.Maximized)
        {
            BarPopup.HorizontalOffset = 0;
            BarPopup.VerticalOffset = 0;
            return;
        }

        if (window is not null)
        {
            BarPopup.HorizontalOffset = window.Left;
            BarPopup.VerticalOffset = window.Top;
            return;
        }

        BarPopup.HorizontalOffset = 0;
        BarPopup.VerticalOffset = 0;
    }

    private void ShowBar()
    {
        _hideTimer.Stop();

        if (_isShown)
        {
            return;
        }

        _isShown = true;
        Visibility = Visibility.Visible;
        SyncPopupWidth();

        // 从上方滑入 + 淡入，比瞬间出现更不容易被错过。
        Bar.RenderTransform = new System.Windows.Media.TranslateTransform(0, -12);
        Bar.BeginAnimation(
            System.Windows.Media.TranslateTransform.YProperty,
            new DoubleAnimation(-12, 0, TimeSpan.FromMilliseconds(160))
            {
                EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseOut }
            });

        Bar.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(160)));

        BarPopup.IsOpen = true;
    }

    private void HideBar()
    {
        if (!_isShown)
        {
            return;
        }

        _isShown = false;

        Bar.BeginAnimation(OpacityProperty, null);
        BarPopup.IsOpen = false;
        Visibility = Visibility.Collapsed;
    }

    private void Bar_MouseEnter(object sender, MouseEventArgs e) => _hideTimer.Stop();

    private void Bar_MouseLeave(object sender, MouseEventArgs e)
    {
        if (_isShown)
        {
            _hideTimer.Start();
        }
    }

    private void BtnReconnect_Click(object sender, RoutedEventArgs e) => ReconnectRequested?.Invoke();

    private void BtnExitFullScreen_Click(object sender, RoutedEventArgs e) => ExitFullScreenRequested?.Invoke();

    private void BtnCloseSession_Click(object sender, RoutedEventArgs e) => CloseSessionRequested?.Invoke();
}