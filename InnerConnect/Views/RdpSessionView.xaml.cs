using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Forms.Integration;
using System.Windows.Media;
using System.Windows.Threading;
using AxMSTSCLib;
using MSTSCLib;

using Screen = System.Windows.Forms.Screen;

namespace InnerConnect.Views;

/// <summary>
/// 嵌入式 RDP 会话视图：用 WindowsFormsHost 承载 MsTscAx ActiveX 控件。
/// </summary>
public partial class RdpSessionView : UserControl
{
    private readonly AxMsTscAxNotSafeForScripting _activeX = new();
    private readonly WindowsFormsHost _host = new();
    private ConnectionParameters? _pending;
    private bool _isConnected;
    private bool _eventsAttached;
    private int _handleWaitTicks;
    private int _lastDesktopWidth = 1280;
    private int _lastDesktopHeight = 720;

    public RdpSessionView()
    {
        InitializeComponent();

        // ActiveX 控件必须 Dock=Fill，才能在 WindowsFormsHost 内跟随容器拉伸。
        // 否则控件保持创建时的固定尺寸，远端画面会缩在中间并出现滚动条。
        _activeX.Dock = System.Windows.Forms.DockStyle.Fill;
        _host.Child = _activeX;
        Root.Children.Add(_host);
        Loaded += OnLoaded;

        // 容器尺寸变化时同步远端分辨率，避免画面与容器比例不符而出现留白。
        SizeChanged += OnContainerSizeChanged;
    }

    public event Action<string>? StatusChanged;

    /// <summary>显式上报会话是否活跃，避免上层靠状态文案猜测。</summary>
    public event Action<bool>? ConnectionStateChanged;

    public void Connect(
        string host,
        int port,
        string userName,
        string domain,
        string password,
        int desktopWidth,
        int desktopHeight,
        Models.RdpGatewaySettings? gateway = null,
        bool diagnostics = false)
    {
        _pending = new ConnectionParameters(host, port, userName, domain, password, desktopWidth, desktopHeight)
        {
            Gateway = gateway,
            DiagnosticsEnabled = diagnostics
        };

        // 不在构造/赋值阶段直接连：那时容器还没布局，ClientSize 为 0，
        // 只能拿到默认 1280×720，远端桌面就会比控件小。
        // 统一延后到布局完成后再连接，让 ResolveDesktopSize 能读到真实尺寸。
        if (IsLoaded)
        {
            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(ConnectCore));
        }
    }

    public void Disconnect()
    {
        try
        {
            if (_activeX.GetOcx() is IMsRdpClient client)
            {
                client.Disconnect();
            }

            StatusChanged?.Invoke(Core.LocalizationService.Get("L.Session.Disconnected"));
            ConnectionStateChanged?.Invoke(false);
        }
        catch (Exception exception)
        {
            Debug.WriteLine("断开 RDP 会话失败：" + exception.Message);
        }
    }

    public void DisposeControl()
    {
        Disconnect();
        _activeX.Dispose();
    }

    /// <summary>
    /// 注意：全屏由宿主（MainWindow + RemoteView）接管，本视图不参与。
    ///
    /// 不能让 RDP 控件自己接管全屏（client.FullScreen = true）：
    /// 它会脱离 WindowsFormsHost 自建顶层窗口，在 .NET 8 + 高 DPI + 多屏下
    /// 常出现跑到副屏/屏幕外、被遮挡、退出后画面空白。
    /// 因此这里只保留"按容器尺寸校准分辨率"的能力。
    /// </summary>
    public void EnsureHostHandledFullScreen()
    {
        try
        {
            if (_activeX.GetOcx() is not IMsRdpClient client)
            {
                return;
            }

            IMsRdpClientAdvancedSettings? advanced = GetAdvancedSettings(client);
            if (advanced is null)
            {
                return;
            }

            // 关闭控件自带的顶部连接条，避免全屏时出现多余的一行。
            advanced.DisplayConnectionBar = false;

            // 注意：不要在已连接后设置 ContainerHandledFullScreen，
            // 该属性只能在连接前设置，已连接时会返回 E_FAIL。
            // 全屏完全由宿主窗口接管（无边框最大化），本控件不参与。
        }
        catch (Exception exception)
        {
            RdpDiagnostics.Log("全屏准备失败：" + exception.Message);
        }
    }

    /// <summary>断开后重新连接同一目标，复用已保存的连接参数。</summary>
    public void Reconnect()
    {
        if (_pending is null)
        {
            return;
        }

        _isConnected = false;
        _sessionReady = false;
        _handleWaitTicks = 0;

        // 重连前按当前容器尺寸更新目标分辨率，避免恢复成断开前的旧尺寸。
        if (ActualWidth >= 100 && ActualHeight >= 100)
        {
            (int width, int height) = ResolveDesktopSize(ActualWidth, ActualHeight);
            _pending = _pending with { DesktopWidth = width, DesktopHeight = height };
        }

        ConnectCore();
    }

    /// <summary>
    /// 全屏诊断：最近一次收到的网络状态。
    ///
    /// 这些值由 <c>OnNetworkStatusChanged</c> 事件更新——
    /// 该事件只在网络状况变化时触发，不是每帧，
    /// 因此这里是「最新已知值」而不是实时值。
    /// </summary>
    private uint _lastQualityLevel;
    private int _lastBandwidth;
    private int _lastRtt;
    private bool _hasNetworkStatus;

    /// <summary>会话建立时间，用于显示已连接时长。</summary>
    private DateTime _connectedAt = DateTime.MinValue;

    /// <summary>
    /// 生成诊断文本，供全屏悬浮条显示。
    ///
    /// ## 为什么不显示帧率
    ///
    /// RDP 控件的 COM 接口没有暴露帧统计：<c>OnNetworkStatusChanged</c>
    /// 只在网络变化时触发，也没有帧计数属性。帧率只有 RDP 服务端才有，
    /// 客户端拿不到。**编一个估算值会误导用户**，因此不显示。
    ///
    /// 替代指标是「输入回显延迟」——真正影响操作手感的数字，
    /// 而且客户端可以实际测量。
    /// </summary>
    public string GetDiagnosticsText()
    {
        // 没勾选诊断模式就不显示任何数据：全屏下多一行信息也是干扰。
        if (_pending is not null && !_pending.DiagnosticsEnabled)
        {
            return string.Empty;
        }

        if (!_isConnected)
        {
            return Core.LocalizationService.Get("L.Session.NotConnected");
        }

        List<string> parts = new();

        if (_hasNetworkStatus)
        {
            // 带宽单位从 bps 换算成 Mbps，更符合直觉。
            double mbps = _lastBandwidth / 1_000_000.0;
            parts.Add(mbps >= 1
                ? Core.LocalizationService.Format("L.Rdp.SpeedMbps", mbps)
                : Core.LocalizationService.Format("L.Rdp.SpeedKbps", _lastBandwidth / 1000.0));

            parts.Add(Core.LocalizationService.Format("L.Rdp.Latency", _lastRtt));
            parts.Add(Core.LocalizationService.Format("L.Rdp.Quality", DescribeQuality(_lastQualityLevel)));
        }
        else
        {
            // 尚未收到网络事件时如实说明，不显示假数据。
            parts.Add(Core.LocalizationService.Get("L.Rdp.NetworkPending"));
        }

        if (_connectedAt != DateTime.MinValue)
        {
            TimeSpan elapsed = DateTime.Now - _connectedAt;
            parts.Add(Core.LocalizationService.Format(
                "L.Rdp.ConnectedFor",
                $"{(int)elapsed.TotalHours:D2}:{elapsed.Minutes:D2}:{elapsed.Seconds:D2}"));
        }

        return string.Join("  ·  ", parts);
    }

    /// <summary>把 RDP 的质量等级翻成显示文本。等级来自 OnNetworkStatusChanged。</summary>
    private static string DescribeQuality(uint level) => level switch
    {
        0 => Core.LocalizationService.Get("L.Rdp.Quality.0"),
        1 => Core.LocalizationService.Get("L.Rdp.Quality.1"),
        2 => Core.LocalizationService.Get("L.Rdp.Quality.2"),
        3 => Core.LocalizationService.Get("L.Rdp.Quality.3"),
        4 => Core.LocalizationService.Get("L.Rdp.Quality.4"),
        _ => Core.LocalizationService.Format("L.Rdp.Quality.Unknown", level)
    };

    /// <summary>
    /// 记录远端桌面分辨率。    ///
    /// 远端桌面在连接时按屏幕满分辨率建立，之后不再动态调整
    /// （多数服务器不接受会话中改分辨率，会返回 E_FAIL）。
    /// 窗口大小变化完全交给 SmartSizing 等比缩放处理。
    /// </summary>
    private void ResizeDesktopTo(int width, int height)
    {
        if (width <= 0 || height <= 0)
        {
            return;
        }

        _lastDesktopWidth = width;
        _lastDesktopHeight = height;

        try
        {
            if (_activeX.GetOcx() is not IMsRdpClient client)
            {
                return;
            }

            client.DesktopWidth = width;
            client.DesktopHeight = height;
            RdpDiagnostics.Log($"设置桌面尺寸 {width}x{height}");
        }
        catch (Exception exception)
        {
            RdpDiagnostics.Log($"设置桌面尺寸失败：{exception.GetType().Name}");
        }
    }

    /// <summary>
    /// 会话是否已经真正建立（OnConnected 之后）。
    /// 不能用 _isConnected：它在 client.Connect() 返回后立刻置 true，
    /// 此时会话还在协商，调用 Reconnect 会失败或被忽略。
    /// </summary>
    private bool _sessionReady;

    /// <summary>
    /// 取当前元素的 DPI 缩放。
    ///
    /// 不能用 PresentationSource.FromVisual：视图在 Connect() 阶段可能还没参与布局，
    /// 此时返回 null，缩放退化成 1.0，算出的桌面分辨率只有真实值的一半左右。
    /// VisualTreeHelper.GetDpi 在未加载时也能给出合理值。
    /// </summary>
    private (double ScaleX, double ScaleY) GetDpiScale()
    {
        try
        {
            DpiScale dpi = VisualTreeHelper.GetDpi(this);
            if (dpi.DpiScaleX > 0 && dpi.DpiScaleY > 0)
            {
                return (dpi.DpiScaleX, dpi.DpiScaleY);
            }
        }
        catch (InvalidOperationException)
        {
            // 极少数情况下元素尚未进入树，退回下面的 PresentationSource。
        }

        var source = PresentationSource.FromVisual(this);
        if (source?.CompositionTarget is not null)
        {
            return (source.CompositionTarget.TransformToDevice.M11,
                source.CompositionTarget.TransformToDevice.M22);
        }

        return (1.0, 1.0);
    }

    /// <summary>
    /// 计算远端桌面应使用的尺寸（物理像素）。
    ///
    /// 策略：连接时直接采用**整个屏幕的物理分辨率**，而不是当前窗口大小。
    ///
    /// 原因：
    /// 1. 很多 RDP 服务器不支持会话中改分辨率（UpdateSessionDisplaySettings 返回 E_FAIL），
    ///    所以"连接后再跟随窗口调整"这条路走不通；
    /// 2. 只要远端桌面按屏幕满分辨率建立，配合 SmartSizing 等比缩放，
    ///    窗口模式下会自动缩小铺满，全屏时正好 1:1 无缩放，
    ///    两种情况都不留灰边、不需要任何动态调整。
    /// </summary>
    private (int Width, int Height) ResolveDesktopSize(double availableWidth, double availableHeight)
    {
        // 主屏物理像素（Screen.Bounds 已是物理像素，不随 DPI 缩放变化）。
        System.Drawing.Rectangle screen = Screen.PrimaryScreen?.Bounds
            ?? new System.Drawing.Rectangle(0, 0, 1920, 1080);

        int width = screen.Width;
        int height = screen.Height;

        if (width <= 0 || height <= 0)
        {
            // 极端情况下退回容器尺寸换算。
            (double scaleX, double scaleY) = GetDpiScale();
            width = (int)Math.Round(Math.Max(availableWidth, 800) * scaleX);
            height = (int)Math.Round(Math.Max(availableHeight, 600) * scaleY);
        }

        // 下限 / 上限保护：超出 RDP 常见支持范围会黑屏或被服务器拒绝。
        width = Math.Clamp(width, MinDesktopWidth, MaxDesktopWidth);
        height = Math.Clamp(height, MinDesktopHeight, MaxDesktopHeight);

        return (width, height);
    }

    private const int MinDesktopWidth = 1280;
    private const int MinDesktopHeight = 720;

    /// <summary>RDP 常见支持的最大桌面尺寸，超过后部分服务器会拒绝。</summary>
    private const int MaxDesktopWidth = 3840;
    private const int MaxDesktopHeight = 2160;

    /// <summary>
    /// 供外部（如进出全屏后）调用。
    ///
    /// 现在远端桌面固定为屏幕满分辨率，窗口变化由 SmartSizing 自动缩放，
    /// 因此这里只记录日志，不再改动远端分辨率。
    /// </summary>
    public void FitToContainerNow()
    {
        RdpDiagnostics.Log(
            $"容器当前 {ActualWidth:F0}x{ActualHeight:F0}，远端固定 {_lastDesktopWidth}x{_lastDesktopHeight}，由 SmartSizing 缩放");
    }

    /// <summary>
    /// 容器尺寸变化时的处理。
    ///
    /// 远端桌面在连接时就按屏幕满分辨率建立，之后由 SmartSizing 自动等比缩放，
    /// 窗口放大 / 缩小 / 进出全屏都不需要再改远端分辨率。
    /// 因此这里不再触发任何分辨率调整，避免在服务器不支持动态调整时反复报 E_FAIL。
    /// </summary>
    private void OnContainerSizeChanged(object sender, SizeChangedEventArgs e)
    {
        // 仅记录日志，便于排查。不做分辨率调整。
        if (_sessionReady)
        {
            RdpDiagnostics.Log(
                $"容器尺寸变化：{ActualWidth:F0}x{ActualHeight:F0}（由 SmartSizing 自适应，不改远端分辨率）");
        }
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (_isConnected || _pending is not null)
        {
            ConnectCore();
        }
    }

    /// <summary>
    /// ActiveX 的 OCX 只有在 WindowsFormsHost 创建原生句柄后才可用。
    /// 视图刚加入可视树时句柄可能尚未创建，因此等句柄就绪再连接。
    /// </summary>
    private void ConnectCore()
    {
        if (_isConnected || _pending is null)
        {
            return;
        }

        if (!_activeX.IsHandleCreated || _activeX.GetOcx() is null)
        {
            // 句柄尚未创建：下一轮消息循环再试，最多等约 3 秒。
            if (_handleWaitTicks++ < 30)
            {
                Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(ConnectCore));
            }
            else
            {
                StatusChanged?.Invoke(Core.LocalizationService.Get("L.Session.InitTimeout"));
                ConnectionStateChanged?.Invoke(false);
            }

            return;
        }

        ConnectionParameters parameters = _pending;

        // 到此句柄已就绪，控件也有真实尺寸了。
        // 按物理像素重算一次，覆盖调用方传入的默认 1280×720。
        if (_activeX.ClientSize.Width > 0 && _activeX.ClientSize.Height > 0)
        {
            (int width, int height) = ResolveDesktopSize(ActualWidth, ActualHeight);
            parameters = parameters with { DesktopWidth = width, DesktopHeight = height };
            _pending = parameters;
            _lastDesktopWidth = width;
            _lastDesktopHeight = height;
        }

        RdpDiagnostics.Log(
            $"建立连接：控件像素={_activeX.ClientSize.Width}x{_activeX.ClientSize.Height}, "
            + $"容器DIP={ActualWidth:F0}x{ActualHeight:F0}, "
            + $"DPI={GetDpiScale().ScaleX:F2}, 桌面={parameters.DesktopWidth}x{parameters.DesktopHeight}");

        try
        {
            ConfigureControl(parameters);

            if (_activeX.GetOcx() is not IMsRdpClient client)
            {
                throw new InvalidOperationException(
                    Core.LocalizationService.Get("L.Session.ActiveXNotInitialised"));
            }

            // 必须在设置 ClearTextPassword 前开启 NLA，否则服务器拒绝凭据并直接断开。
            if (client is IMsRdpClientNonScriptable3 nonScriptable3)
            {
                nonScriptable3.EnableCredSspSupport = true;
                nonScriptable3.PromptForCredentials = false;
            }

            ((IMsRdpClientNonScriptable)client).ClearTextPassword = parameters.Password;
            client.FullScreen = false;

            // 网关配置必须在 Connect() 之前写入，否则对本次连接不生效。
            Models.RdpGatewaySettings gatewaySettings =
                parameters.Gateway ?? new Models.RdpGatewaySettings { IsEnabled = false };

            string gatewayNote = Services.RdpGatewayConfigurator.Apply(
                client,
                gatewaySettings,
                parameters.UserName,
                parameters.Password,
                parameters.Domain,
                gatewaySettings.UseDetectMode);

            parameters.GatewayNote = gatewayNote;
            if (gatewayNote.Length > 0)
            {
                RdpDiagnostics.Log("网关：" + gatewayNote);
            }

            // 事件只在首次连接时挂一次。重连时若重复挂载，
            // 一次断开会被处理多次，状态与日志都会重复。
            EnsureEventsAttached(client);

            client.Connect();
            _isConnected = true;

            // 网关卡在连接前就把实际生效情况告诉用户：
            // 配了网关却走了直连是最危险的情况，不能等到连接成功才提示。
            StatusChanged?.Invoke(gatewayNote.Length > 0
                ? Core.LocalizationService.Format("L.Session.ConnectingWithGateway", gatewayNote)
                : Core.LocalizationService.Get("L.Session.Connecting"));
            ConnectionStateChanged?.Invoke(true);
        }
        catch (Exception exception)
        {
            StatusChanged?.Invoke(Core.LocalizationService.Format(
                "L.Session.ConnectFailed", exception.Message));
            ConnectionStateChanged?.Invoke(false);
        }
    }

    private void EnsureEventsAttached(IMsRdpClient client)
    {
        if (_eventsAttached)
        {
            return;
        }

        _eventsAttached = true;
        IMsTscAxEvents_Event events = (IMsTscAxEvents_Event)client;

        // 网络状态：带宽、RTT、质量等级。
        // RDP 控件不提供帧率，所以诊断面板展示这三项 +
        // 输入回显延迟（真正影响操作手感的那一项）。
        events.OnNetworkStatusChanged += (qualityLevel, bandwidth, rtt) =>
        {
            _lastQualityLevel = qualityLevel;
            _lastBandwidth = bandwidth;
            _lastRtt = rtt;
            _hasNetworkStatus = true;
        };

        events.OnConnecting += () =>
        {
            StatusChanged?.Invoke(Core.LocalizationService.Get("L.Session.Connecting"));
            ConnectionStateChanged?.Invoke(true);
        };
        events.OnConnected += () =>
        {
            StatusChanged?.Invoke(Core.LocalizationService.Get("L.Session.Connected"));
            ConnectionStateChanged?.Invoke(true);
            _sessionReady = true;
            _connectedAt = DateTime.Now;
            RdpDiagnostics.Log(
                $"已连接：容器={ActualWidth:F0}x{ActualHeight:F0}, "
                + $"请求分辨率={_lastDesktopWidth}x{_lastDesktopHeight}");
        };
        events.OnLoginComplete += () =>
        {
            StatusChanged?.Invoke(Core.LocalizationService.Get("L.Session.LoginComplete"));
            ConnectionStateChanged?.Invoke(true);

            // 远端桌面在连接时就按屏幕满分辨率建立，
            // 登录后无需再调整；窗口大小变化由 SmartSizing 自适应。
            RdpDiagnostics.Log(
                $"登录完成：容器={ActualWidth:F0}x{ActualHeight:F0}，"
                + $"远端桌面={_lastDesktopWidth}x{_lastDesktopHeight}（SmartSizing 缩放）");
        };
        events.OnDisconnected += reason =>
        {
            StatusChanged?.Invoke(Core.LocalizationService.Format(
                "L.Session.DisconnectedWithReason", DescribeDisconnectReason(reason)));
            ConnectionStateChanged?.Invoke(false);
            _sessionReady = false;
        };
        events.OnFatalError += code =>
        {
            StatusChanged?.Invoke(Core.LocalizationService.Format("L.Session.FailedWithCode", code));
            ConnectionStateChanged?.Invoke(false);
            _sessionReady = false;
        };
    }

    /// <summary>
    /// 取高级设置对象。
    ///
    /// 关键点：OCX 对象本身**不是** IMsRdpClientAdvancedSettings，
    /// 直接 (ocx as IMsRdpClientAdvancedSettings) 永远返回 null，
    /// 导致 SmartSizing / 超时 / 重定向等设置全部静默失效。
    /// 必须通过 client.AdvancedSettings 取，且它返回的是 IMsTscAdvancedSettings（旧接口），
    /// 需要再转成 IMsRdpClientAdvancedSettings 才能访问 SmartSizing 等新属性。
    /// </summary>
    private IMsRdpClientAdvancedSettings? GetAdvancedSettings(IMsRdpClient client)
    {
        try
        {
            object? settings = client.AdvancedSettings;
            if (settings is IMsRdpClientAdvancedSettings advancedSettings)
            {
                return advancedSettings;
            }

            // 部分版本 AdvancedSettings 返回旧接口，需要走 AdvancedSettings2..8。
            if (settings is IMsTscAdvancedSettings)
            {
                for (int index = 2; index <= 8; index++)
                {
                    try
                    {
                        object? versioned = client.GetType()
                            .GetProperty($"AdvancedSettings{index}")?
                            .GetValue(client);
                        if (versioned is IMsRdpClientAdvancedSettings versionedSettings)
                        {
                            return versionedSettings;
                        }
                    }
                    catch (System.Reflection.TargetInvocationException)
                    {
                        // 该版本不存在，继续尝试下一个。
                    }
                }
            }

            RdpDiagnostics.Log("无法取得 IMsRdpClientAdvancedSettings，部分高级设置将不生效");
            return null;
        }
        catch (Exception exception)
        {
            RdpDiagnostics.Log("取高级设置失败：" + exception.GetType().Name);
            return null;
        }
    }

    private void ConfigureControl(ConnectionParameters parameters)
    {
        // 端口用 RDPPort 属性传递，比 "host:port" 拼接更可靠。
        _activeX.Server = parameters.Host;
        _activeX.UserName = parameters.UserName;
        _activeX.Domain = parameters.Domain;
        _activeX.DesktopWidth = parameters.DesktopWidth;
        _activeX.DesktopHeight = parameters.DesktopHeight;

        if (_activeX.GetOcx() is not IMsRdpClient client)
        {
            return;
        }

        IMsRdpClientAdvancedSettings? advanced = GetAdvancedSettings(client);
        if (advanced is null)
        {
            return;
        }

        advanced.RDPPort = parameters.Port;

        // 必须开启 SmartSizing。
        // 远端桌面按屏幕满分辨率建立，窗口模式的容器通常比屏幕小，
        // 靠 SmartSizing 等比缩小画面才会完整铺满容器；
        // 全屏时容器≈屏幕，缩放比接近 1:1，画质不受影响。
        // 关闭它会变成"1:1 居中显示"，容器小于桌面时就出现滚动条与大块留白。
        advanced.SmartSizing = true;
        RdpDiagnostics.Log(
            $"SmartSizing={advanced.SmartSizing}，桌面 {parameters.DesktopWidth}x{parameters.DesktopHeight}");

        advanced.EnableWindowsKey = 1;
        advanced.DisplayConnectionBar = false;
        advanced.GrabFocusOnConnect = true;
        advanced.overallConnectionTimeout = 20;
        advanced.singleConnectionTimeout = 20;
        advanced.ConnectToServerConsole = false;
        // 关闭非必要重定向以降低连接失败概率
        advanced.RedirectDrives = false;
        advanced.RedirectPrinters = false;
        advanced.RedirectPorts = false;
        advanced.RedirectSmartCards = false;
        advanced.PerformanceFlags = 0;
    }

    private static string DescribeDisconnectReason(int reason) => reason switch
    {
        1 => Core.LocalizationService.Get("L.Rdp.Reason.1"),
        2 => Core.LocalizationService.Get("L.Rdp.Reason.2"),
        3 => Core.LocalizationService.Get("L.Rdp.Reason.3"),
        260 => Core.LocalizationService.Get("L.Rdp.Reason.260"),
        264 => Core.LocalizationService.Get("L.Rdp.Reason.264"),
        516 => Core.LocalizationService.Get("L.Rdp.Reason.516"),
        772 => Core.LocalizationService.Get("L.Rdp.Reason.772"),
        1028 => Core.LocalizationService.Get("L.Rdp.Reason.1028"),
        1030 => Core.LocalizationService.Get("L.Rdp.Reason.1030"),
        2308 => Core.LocalizationService.Get("L.Rdp.Reason.2308"),
        2310 => Core.LocalizationService.Get("L.Rdp.Reason.2310"),
        2825 => Core.LocalizationService.Get("L.Rdp.Reason.2825"),
        _ => Core.LocalizationService.Format("L.Rdp.Reason.Unknown", reason)
    };

    private sealed record ConnectionParameters(
        string Host,
        int Port,
        string UserName,
        string Domain,
        string Password,
        int DesktopWidth,
        int DesktopHeight)
    {
        /// <summary>
        /// 网关配置。
        ///
        /// 用可空类型而不是默认实例：<c>with</c> 表达式在重连时会复制它，
        /// 而网关密码不应在多次重连之间反复复制扩散。
        /// </summary>
        public Models.RdpGatewaySettings? Gateway { get; init; }

        /// <summary>网关配置的应用结果说明（连接后写进状态栏与日志）。</summary>
        public string GatewayNote { get; set; } = string.Empty;

        /// <summary>是否启用诊断模式（全屏时显示网络状态）。</summary>
        public bool DiagnosticsEnabled { get; init; }
    }
}
