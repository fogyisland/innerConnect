using System.Windows;
using System.Windows.Controls;
using InnerConnect.Models;
using InnerConnect.ViewModels;

using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 远程连接视图。快速连接与筛选栏可折叠，节省纵向空间给会话区。
/// RDP 会话区支持向左收起会话列表、向上隐藏上方两栏，把画面尽量放大。
/// </summary>
public partial class RemoteView : UserControl
{
    public RemoteView()
    {
        InitializeComponent();

        // 列头不在可视化树里，DynamicResource 对它们无效，必须交给
        // LocalizedColumns 在语言切换时统一重设。
        LocalizedColumns.Bind(DgRemoteHosts, new[]
        {
            new LocalizedColumns.Binding("L.Remote.Column.Group", ColGroup),
            new LocalizedColumns.Binding("L.Remote.Column.Ip", ColIp),
            new LocalizedColumns.Binding("L.Remote.Column.Alias", ColAlias),
            new LocalizedColumns.Binding("L.Remote.Column.Hostname", ColHostname),
            new LocalizedColumns.Binding("L.Remote.Column.System", ColSystem),
            new LocalizedColumns.Binding("L.Remote.Column.Mac", ColMac),
            new LocalizedColumns.Binding("L.Remote.Column.Status", ColStatus),
            new LocalizedColumns.Binding("L.Remote.Column.Expiry", ColExpiry),
            new LocalizedColumns.Binding("L.Remote.Column.Connect", ColConnect)
        });

        // WPF 的 DataGridColumn.Width 写 Width="*" 会被解析成 Auto，
        // 列不会伸展剩余空间，这里在加载后统一把末列改成星号宽度。
        // 延后到空闲时机再处理：此时布局已完成，列宽才会重新计算。
        Loaded += (_, _) => Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));

        TgQuick.Checked += (_, _) => SetPanel(QuickPanel, QuickArrow, true);
        TgQuick.Unchecked += (_, _) => SetPanel(QuickPanel, QuickArrow, false);
        TgFilter.Checked += (_, _) => SetPanel(FilterPanel, FilterArrow, true);
        TgFilter.Unchecked += (_, _) => SetPanel(FilterPanel, FilterArrow, false);

        SetPanel(QuickPanel, QuickArrow, TgQuick.IsChecked == true);
        SetPanel(FilterPanel, FilterArrow, TgFilter.IsChecked == true);

        TgRdpList.Checked += (_, _) => SetSessionList(true, "");
        TgRdpList.Unchecked += (_, _) => SetSessionList(false, "◀");
        SetSessionList(TgRdpList.IsChecked == true, "");

        TgFocusMode.Checked += (_, _) => SetFocusMode(true);
        TgFocusMode.Unchecked += (_, _) => SetFocusMode(false);
        SetFocusMode(TgFocusMode.IsChecked == true);

        // 切到 RDP / SSH 会话页时自动进入专注模式：
        // 上方「快速连接」「筛选与刷新」两栏只为挑选主机，
        // 一旦开始看远程画面就不需要它们，留着会把画面高度压到只剩三分之一。
        RemoteInnerTabs.SelectionChanged += (_, _) =>
        {
            if (RemoteInnerTabs.SelectedIndex != 0
                && TgFocusMode.IsChecked != true)
            {
                TgFocusMode.IsChecked = true;
            }
        };
    }

    /// <summary>
    /// 专注模式：隐藏“快速连接”和“筛选与刷新”两张卡片，把纵向空间让给远程画面。
    ///
    /// 用 Collapsed 而不是改高度：Collapsed 会同时把 Grid.Row 的高度压成 0（Auto 行），
    /// 画面能立刻长高；若只改 Visibility.Hidden 仍会占位。
    /// </summary>
    private void SetFocusMode(bool focused)
    {
        QuickConnectCard.Visibility = focused ? Visibility.Collapsed : Visibility.Visible;
        FilterCard.Visibility = focused ? Visibility.Collapsed : Visibility.Visible;

        FocusArrow.Text = focused ? "▼" : "▲";
        FocusLabel.Text = Core.LocalizationService.Get(focused
            ? "L.Remote.FocusExit"
            : "L.Remote.FocusEnter");
        TgFocusMode.ToolTip = Core.LocalizationService.Get(focused
            ? "L.Remote.FocusExitHint"
            : "L.Remote.FocusEnterHint");
    }

    /// <summary>
    /// 双击主机行：直接打开内置 RDP。
    /// 与分组管理页的双击行为一致，避免两个页面操作习惯不同。
    /// </summary>
    private void DgRemoteHosts_MouseDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        // 只有双击落在真实数据行上才响应，避免双击表头或空白处误连。
        if (e.OriginalSource is not DependencyObject source)
        {
            return;
        }

        DataGridRow? row = ItemsControl.ContainerFromElement(DgRemoteHosts, source) as DataGridRow;
        if (row is null)
        {
            return;
        }

        DgRemoteHosts.SelectedItem = row.Item;

        if (DataContext is RemoteViewModel viewModel
            && viewModel.ConnectEmbeddedHostCommand.CanExecute(row.Item))
        {
            viewModel.ConnectEmbeddedHostCommand.Execute(row.Item);
            e.Handled = true;
        }
    }

    private void RdpActiveSessions_SelectionChanged(object sender, SelectionChangedEventArgs e)    {
        if (DataContext is RemoteViewModel viewModel
            && RdpActiveSessions.SelectedItem is InnerConnect.Models.RdpSession session)
        {
            viewModel.SelectedSession = session;
        }
    }

    private void RdpClosedSessions_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DataContext is RemoteViewModel viewModel
            && RdpClosedSessions.SelectedItem is InnerConnect.Models.RdpSession session)
        {
            viewModel.SelectedSession = session;
        }
    }

    private void SshActiveSessions_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DataContext is RemoteViewModel viewModel
            && SshActiveSessions.SelectedItem is InnerConnect.Models.SshSession session)
        {
            viewModel.SelectedSshSession = session;
        }
    }

    private void SshClosedSessions_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DataContext is RemoteViewModel viewModel
            && SshClosedSessions.SelectedItem is InnerConnect.Models.SshSession session)
        {
            viewModel.SelectedSshSession = session;
        }
    }

    private void RdpClosedSessions_MouseDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (DataContext is RemoteViewModel viewModel && RdpClosedSessions.SelectedItem is InnerConnect.Models.RdpSession session)
        {
            viewModel.ReconnectRdpCommand.Execute(session);
        }
    }

    private void SshClosedSessions_MouseDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (DataContext is RemoteViewModel viewModel && SshClosedSessions.SelectedItem is InnerConnect.Models.SshSession session)
        {
            viewModel.ReconnectSshCommand.Execute(session);
        }
    }

    /// <summary>
    /// 进入真正的全屏：只保留远程画面，其余界面全部隐藏。
    ///
    /// 之前只让主窗口最大化，标签页、会话列表、底部按钮都还在，
    /// 相当于"把窗口放大"而不是全屏。这里把 RemoteView 内部的
    /// 会话列表、专注模式栏、操作按钮、内层标签头一并隐藏，
    /// 只留 RdpDisplayBorder，再配合主窗口无边框最大化，才是全屏。
    /// </summary>
    public void EnterDisplayOnlyMode()
    {
        if (_isDisplayOnly)
        {
            return;
        }

        _isDisplayOnly = true;

        // 先把当前值记下来，退出时原样恢复。
        // 早先退出时写死 new Thickness(16) / (10) / (0,0,0,10)，
        // 与主题里的 PageMargin(16) / DenseCard(Padding 12,10, Margin 0,0,0,12)
        // 差着几个像素，来回进出一次全屏界面就一直对不齐，
        // 而且绕过了主题令牌，主题一改这里就跟不上了。
        _savedRootLayoutMargin = RootLayout.Margin;
        _savedRdpTabRootMargin = RdpTabRoot.Margin;
        _savedSessionAreaPadding = SessionAreaCard.Padding;
        _savedSessionAreaMargin = SessionAreaCard.Margin;
        _savedSessionAreaBorderThickness = SessionAreaCard.BorderThickness;
        _savedSessionAreaCornerRadius = SessionAreaCard.CornerRadius;
        _savedDisplayBorderMargin = RdpDisplayBorder.Margin;
        _savedDisplayBorderCornerRadius = RdpDisplayBorder.CornerRadius;
        _savedOuterGridMargin = (RdpSessionListArea.Parent as Grid)?.Margin;

        // 1. 隐藏画面之外的界面（底部工具条含全屏/断开/关闭，全屏时也要隐藏）
        RdpSessionListArea.Visibility = Visibility.Collapsed;
        RdpActionBar.Visibility = Visibility.Collapsed;
        HideInnerTabHeaders(true);

        // 2. 逐层清零边距 —— 这是"包边"的真正来源。
        //    根 Grid 的 PageMargin(16)、TabItem 内容的 8px、卡片的 Padding/Margin，
        //    任何一层留着都会让画面四周出现一圈留白。
        RootLayout.Margin = new Thickness(0);
        RdpTabRoot.Margin = new Thickness(0);

        SessionAreaCard.Padding = new Thickness(0);
        SessionAreaCard.Margin = new Thickness(0);
        SessionAreaCard.BorderThickness = new Thickness(0);
        SessionAreaCard.CornerRadius = new CornerRadius(0);

        RdpDisplayBorder.Margin = new Thickness(0);
        RdpDisplayBorder.CornerRadius = new CornerRadius(0);

        // 3. 会话区外层 Grid 也不能留间距
        if (RdpSessionListArea.Parent is Grid outerGrid)
        {
            outerGrid.Margin = new Thickness(0);
        }
    }

    /// <summary>退出全屏前记下的界面尺寸，退出时原样恢复。</summary>
    private Thickness _savedRootLayoutMargin;
    private Thickness _savedRdpTabRootMargin;
    private Thickness _savedSessionAreaPadding;
    private Thickness _savedSessionAreaMargin;
    private Thickness _savedSessionAreaBorderThickness;
    private CornerRadius _savedSessionAreaCornerRadius;
    private Thickness _savedDisplayBorderMargin;
    private CornerRadius _savedDisplayBorderCornerRadius;
    private Thickness? _savedOuterGridMargin;

    /// <summary>退出全屏，恢复所有界面元素。</summary>
    public void ExitDisplayOnlyMode()
    {
        if (!_isDisplayOnly)
        {
            return;
        }

        _isDisplayOnly = false;

        RdpSessionListArea.Visibility = Visibility.Visible;
        RdpActionBar.Visibility = Visibility.Visible;
        HideInnerTabHeaders(false);

        // 恢复边距：原样还原进入全屏前记下的值，
        // 不写死数字，否则与主题令牌差几个像素，来回一次就永久对不齐。
        RootLayout.Margin = _savedRootLayoutMargin;
        RdpTabRoot.Margin = _savedRdpTabRootMargin;

        SessionAreaCard.Padding = _savedSessionAreaPadding;
        SessionAreaCard.Margin = _savedSessionAreaMargin;
        SessionAreaCard.BorderThickness = _savedSessionAreaBorderThickness;
        SessionAreaCard.CornerRadius = _savedSessionAreaCornerRadius;

        RdpDisplayBorder.Margin = _savedDisplayBorderMargin;
        RdpDisplayBorder.CornerRadius = _savedDisplayBorderCornerRadius;

        if (RdpSessionListArea.Parent is Grid outerGrid && _savedOuterGridMargin is Thickness savedMargin)
        {
            outerGrid.Margin = savedMargin;
        }
    }

    /// <summary>显示 / 隐藏内层 TabControl 的标签头。</summary>
    private void HideInnerTabHeaders(bool hidden)
    {
        if (RemoteInnerTabs.Template.FindName("HeaderPanel", RemoteInnerTabs) is FrameworkElement panel)
        {
            panel.Visibility = hidden ? Visibility.Collapsed : Visibility.Visible;
        }
    }

    private bool _isDisplayOnly;

    /// <summary>请求会话视图按其容器尺寸重新校准远端分辨率。</summary>
    public void RequestFitToContainer()
    {
        if (DataContext is RemoteViewModel viewModel)
        {
            viewModel.SelectedSession?.View.FitToContainerNow();
        }
    }

    private void SetSessionList(bool expanded, string collapsedArrow)
    {
        RdpListPanel.Visibility = expanded ? Visibility.Visible : Visibility.Collapsed;
        RdpListArrow.Text = expanded ? "◀" : "▶";
        TgRdpList.ToolTip = Core.LocalizationService.Get(expanded
            ? "L.Remote.CollapseSessions"
            : "L.Remote.ExpandSessions");
    }

    private static void SetPanel(FrameworkElement panel, TextBlock arrow, bool expanded)
    {
        panel.Visibility = expanded ? Visibility.Visible : Visibility.Collapsed;
        arrow.Text = expanded ? "▼" : "▶";
    }

    private void BtnRdpFullScreen_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not RemoteViewModel viewModel || viewModel.SelectedSession is null)
        {
            return;
        }

        Window? owner = Window.GetWindow(this);
        if (owner is null || owner is not MainWindow mainWindow)
        {
            return;
        }

        if (mainWindow.IsRemoteFullScreen)
        {
            ExitFullScreen();
            return;
        }

        // 进入全屏：同时隐藏主窗口外围与本视图内的所有辅助界面，只留远程画面。
        mainWindow.EnterRemoteFullScreen(this, EnterDisplayOnlyMode, ExitFullScreen);

        // 悬浮操作条：进入全屏后启用，让用户有可见的退出入口
        // （只靠 Esc 的话，忘了快捷键就会以为程序卡死）。
        EnableOverlayBar();
    }

    /// <summary>退出全屏并恢复界面。</summary>
    private void ExitFullScreen()
    {
        DisableOverlayBar();

        Window? owner = Window.GetWindow(this);
        if (owner is MainWindow mainWindow && mainWindow.IsRemoteFullScreen)
        {
            mainWindow.ExitRemoteFullScreen();
        }

        ExitDisplayOnlyMode();
        BtnRdpFullScreen.Content = Core.LocalizationService.Get("L.Remote.FullScreen");
    }

    // ===== 全屏悬浮操作条 =====

    /// <summary>悬浮条的鼠标轮询定时器。</summary>
    private System.Windows.Threading.DispatcherTimer? _overlayTimer;

    /// <summary>
    /// 启用悬浮操作条。
    ///
    /// 用定时器轮询鼠标的屏幕坐标，而不是依赖 WPF 的 MouseEnter：
    /// RDP 的 ActiveX 是独立 Win32 子窗口，会吞掉画面区的鼠标消息，
    /// WPF 根本收不到进入事件。
    /// </summary>
    private void EnableOverlayBar()
    {
        // 必须先 Reset 再显示：Reset 内部会把 Visibility 设为 Collapsed，
        // 顺序反了会让悬浮条刚显示就被收起来。
        OverlayBar.Reset();
        OverlayBar.Visibility = Visibility.Visible;

        UpdateOverlaySessionInfo();

        _overlayTimer?.Stop();
        _overlayTimer = new System.Windows.Threading.DispatcherTimer(
            TimeSpan.FromMilliseconds(120),
            System.Windows.Threading.DispatcherPriority.Background,
            (_, _) =>
            {
                double screenY = GetCursorScreenY();
                OverlayBar.NotifyPointerPosition(screenY);
                UpdateOverlaySessionInfo();
            },
            Dispatcher);

        _overlayTimer.Start();

        RdpDiagnostics.Log($"全屏悬浮条已启用（屏幕 {GetCursorScreenY():F0} 处鼠标）");
    }

    private void DisableOverlayBar()
    {
        _overlayTimer?.Stop();
        _overlayTimer = null;

        OverlayBar.Reset();
        OverlayBar.Visibility = Visibility.Collapsed;
    }

    /// <summary>刷新悬浮条上的会话名与诊断数据。</summary>
    private void UpdateOverlaySessionInfo()
    {
        if (DataContext is not ViewModels.RemoteViewModel viewModel)
        {
            return;
        }

        RdpSession? session = viewModel.SelectedSession;
        if (session is null)
        {
            OverlayBar.SetSession(string.Empty);
            OverlayBar.SetDiagnostics(null);
            return;
        }

        OverlayBar.SetSession(session.DisplayName);
        OverlayBar.SetDiagnostics(session.View.GetDiagnosticsText());
    }

    /// <summary>取鼠标的屏幕 Y 坐标（物理像素）。</summary>
    private static double GetCursorScreenY()
    {
        if (!GetCursorPos(out NativePoint point))
        {
            return double.MaxValue;
        }

        return point.Y;
    }

    [System.Runtime.InteropServices.StructLayout(
        System.Runtime.InteropServices.LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool GetCursorPos(out NativePoint point);

    private void OverlayBar_ReconnectRequested()
    {
        if (DataContext is ViewModels.RemoteViewModel viewModel)
        {
            viewModel.ReconnectRdpCommand.Execute(viewModel.SelectedSession);
        }
    }

    private void OverlayBar_ExitFullScreenRequested() => ExitFullScreen();

    private void OverlayBar_CloseSessionRequested()
    {
        if (DataContext is ViewModels.RemoteViewModel viewModel)
        {
            // 关闭会话会让画面消失，必须同时退出全屏，否则用户会停在黑屏上。
            ExitFullScreen();
            viewModel.CloseSessionCommand.Execute(viewModel.SelectedSession);
        }
    }
}
