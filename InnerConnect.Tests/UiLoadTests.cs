using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using InnerConnect.Views;
using Xunit;

// 测试工程启用了 UseWindowsForms，System.Windows.Forms 与 System.Windows 存在同名类型
// （Application / Size），这里用别名消歧。
using Application = System.Windows.Application;
using Rect = System.Windows.Rect;
using Size = System.Windows.Size;
using CheckBox = System.Windows.Controls.CheckBox;
using ComboBox = System.Windows.Controls.ComboBox;
using TextBox = System.Windows.Controls.TextBox;

namespace InnerConnect.Tests;

/// <summary>
/// UI 加载测试独占的 collection。
///
/// 它会在 STA 线程上创建 WPF Application 并常驻 Dispatcher，与其他测试类并行执行时会产生竞争，
/// 实测把全量套件从 3 秒拖到近 4 分钟（逐类单独跑都只需几十毫秒）。
/// 放进独立 collection 后，它与其它 collection 仍可并行，但内部串行。
/// </summary>
[CollectionDefinition(UiCollection.Name, DisableParallelization = true)]
public class UiCollection
{
    public const string Name = "UI 加载测试";
}

/// <summary>
/// 界面运行时加载测试。
///
/// XAML 编译期不校验两件事：
/// 1. StaticResource 在运行时能否解析（键名写错、字典合并顺序不对，编译能过、运行时报错）；
/// 2. RelativeSource / AncestorType 绑定路径是否有效。
///
/// 这些只有真正加载视图才会暴露。界面改动后跑这组测试，
/// 能在不启动 GUI 的情况下确认各页都能加载。
///
/// 关键约束：
/// - 必须先把 App.xaml 合并的两个主题字典装进 Application.Resources，
///   否则 {StaticResource PageMargin} 这类引用会解析失败——那是测试环境问题，不是界面问题。
/// - WPF 的 Application 与 Dispatcher 都有线程亲和性且会阻止进程退出，
///   所以整个测试类共用一条 STA 线程，并在类终结时显式关闭 Application。
/// </summary>
[Collection(UiCollection.Name)]
public class UiLoadTests : IDisposable
{
    private static readonly string[] ViewTypes =
    {
        "ScanView", "PortScanView", "RemoteView", "GroupsView", "AuditView",
        "SecurityAuditView", "SecurityScanView", "ReportView", "NetworkToolsView", "SettingsView"
    };

    [Fact]
    public void 全部功能页_XAML能成功加载()
    {
        List<string> failures = new();

        StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            foreach (string name in ViewTypes)
            {
                try
                {
                    Type? type = typeof(ScanView).Assembly.GetType("InnerConnect.Views." + name);
                    if (type is null)
                    {
                        throw new InvalidOperationException($"视图类型未找到：{name}");
                    }

                    // 构造函数走 InitializeComponent —— 真正的 XAML 加载路径。
                    // StaticResource 解析失败、绑定路径错误都会在这里抛出。
                    var view = (FrameworkElement)Activator.CreateInstance(type)!;
                    view.Measure(new Size(1400, 900));
                    view.Arrange(new Rect(0, 0, 1400, 900));
                    view.UpdateLayout();
                }
                catch (Exception exception)
                {
                    failures.Add($"{name}: {Describe(exception)}");
                }
            }
        });

        Assert.True(
            failures.Count == 0,
            "以下视图加载失败：\n" + string.Join("\n", failures));
    }

    [Fact]
    public void 设计系统资源字典_关键样式齐全()
    {
        List<string> missing = new();

        StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            string[] required =
            {
                "BrushPrimary", "BrushAccent", "BrushCard", "BrushCanvas",
                "BrushTextPrimary", "BrushTextSecondary", "BrushBorder",
                "BrushWarningBg", "BrushWarningBorder", "BrushWarningText",
                "BrushTerminalBackdrop", "BrushOverlay", "BrushSubtle",
                "PageTitle", "SectionTitle", "HintText", "StatusText",
                "Card", "DenseCard", "WarningNotice", "EmptyState",
                "TabBadge", "TabBadgeText", "TabLabel",
                "BoolToVisibility", "InverseBool", "CountToVisibility"
            };

            ResourceDictionary dictionary = StaTestContext.Current.Application.Resources;

            foreach (string key in required)
            {
                if (!dictionary.Contains(key))
                {
                    missing.Add(key);
                }
            }
        });

        Assert.True(missing.Count == 0, "资源字典缺少：\n" + string.Join("\n", missing));
    }

    public void Dispose()
    {
        // 不主动关闭：Lazy 会在整个测试程序集生命周期内复用同一条线程，
        // 关闭会让后续用例失效。测试宿主退出时进程会自行结束。
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// 对话框的 XAML 同样需要运行时验证。
    ///
    /// 这些窗口不在主界面里，配置错了一个 StaticResource 键要等到用户真正
    /// 点开对话框才炸——而那条路径往往只有换机器、改密码这种低频操作才会走到。
    /// 这里逐个构造，确认初始化不抛异常。
    /// </summary>
    [Fact]
    public void 各类对话框_XAML能成功加载()
    {
        List<string> failures = new();

        StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            (string Name, Func<Window> Factory)[] dialogs =
            {
                ("凭据编辑（新建）", () => new CredentialEditorWindow(null)),
                ("程序锁密码（首次设置）", () => new LockPasswordWindow()),
                ("程序锁密码（修改密码）", () => new LockPasswordWindow(requireCurrent: true)),
                ("程序锁密码（关闭锁）", () => new LockPasswordWindow(confirmMode: true)),
                ("解锁窗口（启动锁）", () => new UnlockWindow()),
                // 网关设置窗口：新增的对话框，XAML 里少一个资源键就会在打开时抛异常。
                ("网关设置", () => new GatewaySettingsWindow()),
                // 资产扫描的凭据窗口：同上。
                ("资产扫描凭据", () => new HostAssetCredentialWindow("10.0.0.1")),
                // 主机详情窗口：包含多段 StaticResource 与指纹列表模板，
                // XAML 里少一个资源键就会在打开时抛异常，这里提前拦住。
                ("主机详情", () => new HostDetailWindow(
                    new InnerConnect.Models.HostInfo
                    {
                        IpAddress = "10.0.0.1",
                        Alias = "测试机",
                        SystemType = InnerConnect.Models.SystemTypes.Windows,
                        IsPort3389Open = true
                    },
                    Array.Empty<InnerConnect.Services.ServiceFingerprint>())),
                ("主机详情（有指纹）", () => new HostDetailWindow(
                    new InnerConnect.Models.HostInfo
                    {
                        IpAddress = "10.0.0.2",
                        MacAddress = "AA-BB-CC-DD-EE-FF",
                        MacVendor = "Intel",
                        Fingerprint = "SSH 2.0 / OpenSSH 8.9p1"
                    },
                    new[]
                    {
                        new InnerConnect.Services.ServiceFingerprint
                        {
                            Port = 22,
                            Protocol = "SSH",
                            SystemType = InnerConnect.Models.SystemTypes.Linux,
                            Product = "OpenSSH 8.9p1",
                            Version = "2.0",
                            Detail = "SSH 2.0 / OpenSSH 8.9p1 / Ubuntu",
                            RawBanner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"
                        }
                    })),
            };

            foreach ((string name, Func<Window> factory) in dialogs)
            {
                try
                {
                    Window window = factory();

                    // Window 不在正常的布局树里，Measure 对它没有意义；
                    // 但 UpdateLayout 会真正走一遍模板套用，StaticResource 解析
                    // 失败、模板绑定路径错误都会在这里暴露。
                    window.UpdateLayout();
                    window.Close();
                }
                catch (Exception exception)
                {
                    failures.Add($"{name}: {Describe(exception)}");
                }
            }
        });

        Assert.True(
            failures.Count == 0,
            "以下对话框加载失败：\n" + string.Join("\n", failures));
    }

    /// <summary>
    /// 修改密码模式必须暴露"当前密码"输入项。
    ///
    /// 这条约束是安全性的：已经启用锁的情况下改密码若不验证旧密码，
    /// 任何人碰到这台机器都能把启动密码换成自己的。
    /// </summary>
    [Fact]
    public void 修改密码模式_必须要求输入当前密码()
    {
        bool visible = false;

        StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            LockPasswordWindow window = new(requireCurrent: true);
            window.UpdateLayout();

            FrameworkElement? panel = window.FindName("CurrentPasswordPanel") as FrameworkElement;
            visible = panel is not null && panel.Visibility == Visibility.Visible;

            window.Close();
        });

        Assert.True(visible, "修改密码模式没有显示当前密码输入项");
    }

    /// <summary>首次设置不需要当前密码，那一栏必须隐藏。</summary>
    [Fact]
    public void 首次设置模式_不显示当前密码输入项()
    {
        bool visible = true;

        StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            LockPasswordWindow window = new();
            window.UpdateLayout();

            FrameworkElement? panel = window.FindName("CurrentPasswordPanel") as FrameworkElement;
            visible = panel is not null && panel.Visibility == Visibility.Visible;

            window.Close();
        });

        Assert.False(visible, "首次设置模式不该显示当前密码输入项");
    }

    /// <summary>
    /// 连接窗口默认**不使用网关**。
    ///
    /// 这是安全边界：主机不绑定网关，不选就是直连。
    /// 曾经把网关库里的第一个网关当成默认项，
    /// 结果用户没选也走了网关——看着是直连、实际绕了一圈。
    /// </summary>
    [Fact]
    public void 连接窗口_默认不使用网关()
    {
        bool gatewayEnabled = true;
        bool firstItemIsNone = false;
        string host = "not-empty";

        StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            RdpCredentialWindow window = new();
            window.LoadGateways(new[]
            {
                new InnerConnect.Models.RdpGatewayProfile
                {
                    Id = 1,
                    Name = "测试网关",
                    Hostname = "gw.local"
                }
            });
            window.UpdateLayout();

            ComboBox combo = (ComboBox)window.FindName("CmbGateway");
            TextBox hostBox = (TextBox)window.FindName("TbGatewayHost");

            firstItemIsNone = combo.Items.Count > 0
                && combo.Items[0] is InnerConnect.Models.RdpGatewayChoice choice
                && choice.IsNone;
            host = hostBox.Text;
            gatewayEnabled = window.ReadGatewaySettings().IsEnabled;

            window.Close();
        });

        Assert.True(firstItemIsNone, "下拉框第一项不是「不使用网关」");
        Assert.Equal(string.Empty, host);
        Assert.False(gatewayEnabled, "连接窗口默认就启用了网关");
    }

    /// <summary>
    /// 没有网关时，网关那一块下面**不显示任何内容**。
    ///
    /// 下面全是网关库里的配置，没有网关就没有内容可显示——
    /// 空着一片输入框只会让人以为可以在这里填。
    /// </summary>
    [Fact]
    public void 连接窗口_没选网关时下面不显示内容()
    {
        bool visible = true;

        StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            RdpCredentialWindow window = new();
            window.LoadGateways(new[]
            {
                new InnerConnect.Models.RdpGatewayProfile
                {
                    Id = 1,
                    Name = "测试网关",
                    Hostname = "gw.local"
                }
            });
            window.UpdateLayout();

            FrameworkElement panel = (FrameworkElement)window.FindName("GatewayDetailPanel");
            visible = panel.Visibility == Visibility.Visible;

            window.Close();
        });

        Assert.False(visible, "没选网关时下面不该显示内容");
    }

    /// <summary>
    /// 网关的配置是**引用**网关库里的值，不能在这里改。
    ///
    /// 允许临时改的话，同一个网关在不同机器上连出来的行为就不一样了，
    /// 出问题很难查。
    /// </summary>
    [Fact]
    public void 连接窗口_网关配置只读()
    {
        bool addressReadOnly = false;
        bool userReadOnly = false;

        StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            RdpCredentialWindow window = new();
            window.LoadGateways(new[]
            {
                new InnerConnect.Models.RdpGatewayProfile
                {
                    Id = 1,
                    Name = "测试网关",
                    Hostname = "gw.local",
                    UserName = "gwuser",
                    Domain = "CORP"
                }
            });

            ComboBox combo = (ComboBox)window.FindName("CmbGateway");
            combo.SelectedIndex = 1;
            window.UpdateLayout();

            TextBox hostBox = (TextBox)window.FindName("TbGatewayHost");
            TextBox userBox = (TextBox)window.FindName("TbGatewayUser");

            addressReadOnly = hostBox.IsReadOnly;
            userReadOnly = userBox.IsReadOnly;

            window.Close();
        });

        Assert.True(addressReadOnly, "网关地址不该能改");
        Assert.True(userReadOnly, "网关账号不该能改");
    }

    /// <summary>
    /// 选了网关就该用它：地址带过来、并且真的会用网关。
    ///
    /// 选了却不生效，等于用户以为自己走了网关、实际直连。
    /// </summary>
    [Fact]
    public void 连接窗口_选中网关后自动启用()
    {
        bool gatewayEnabled = false;
        string host = string.Empty;

        StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            RdpCredentialWindow window = new();
            window.LoadGateways(new[]
            {
                new InnerConnect.Models.RdpGatewayProfile
                {
                    Id = 1,
                    Name = "测试网关",
                    Hostname = "gw.local",
                    UserName = "gwuser",
                    Domain = "CORP"
                }
            });

            ComboBox combo = (ComboBox)window.FindName("CmbGateway");
            TextBox hostBox = (TextBox)window.FindName("TbGatewayHost");

            combo.SelectedIndex = 1;
            window.UpdateLayout();

            host = hostBox.Text;
            gatewayEnabled = window.ReadGatewaySettings().IsEnabled;

            window.Close();
        });

        Assert.Equal("gw.local", host);
        Assert.True(gatewayEnabled, "选了网关却没有启用");
    }

    /// <summary>
    /// 网关的「使用方式」必须原样传到连接参数。
    ///
    /// 漏掉它，「按服务器设置自动判断」会变成「一定走网关」——
    /// 服务器没要求走网关也被硬塞了一层。
    /// </summary>
    [Fact]
    public void 连接窗口_网关的使用方式会传到连接参数()
    {
        bool detectMode = true;

        StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            RdpCredentialWindow window = new();
            window.LoadGateways(new[]
            {
                new InnerConnect.Models.RdpGatewayProfile
                {
                    Id = 1,
                    Name = "测试网关",
                    Hostname = "gw.local",
                    Mode = InnerConnect.Models.RdpGatewayMode.Detect
                }
            });

            ComboBox combo = (ComboBox)window.FindName("CmbGateway");
            combo.SelectedIndex = 1;
            window.UpdateLayout();

            InnerConnect.Models.RdpGatewaySettings settings = window.ReadGatewaySettings();
            detectMode = settings.UseDetectMode;

            window.Close();
        });

        Assert.True(detectMode, "「按服务器设置自动判断」没有传到连接参数");
    }

    /// <summary>把反射包装异常拆开，拿到真正的失败原因。</summary>
    private static string Describe(Exception exception)
    {
        Exception current = exception;
        while (current is System.Reflection.TargetInvocationException
               && current.InnerException is not null)
        {
            current = current.InnerException;
        }

        return $"{current.GetType().Name}: {current.Message}";
    }

}
