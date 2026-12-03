using System;
using System.Collections.Generic;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using InnerConnect.Views;
using Xunit;

// 测试工程启用了 UseWindowsForms，System.Windows.Forms 与 System.Windows 存在同名类型
// （Application / Size），这里用别名消歧。
using Application = System.Windows.Application;
using Rect = System.Windows.Rect;
using Size = System.Windows.Size;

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
        "AdAuditView", "SecurityScanView", "PasswordComplianceView",
        "ReportView", "NetworkToolsView", "SettingsView"
    };

    private static readonly Lazy<StaContext> Context = new(() => new StaContext());

    [Fact]
    public void 全部功能页_XAML能成功加载()
    {
        List<string> failures = new();

        Context.Value.Invoke(() =>
        {
            EnsureResourcesLoaded();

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

        Context.Value.Invoke(() =>
        {
            EnsureResourcesLoaded();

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

            ResourceDictionary dictionary = Application.Current?.Resources
                ?? throw new InvalidOperationException("Application 未创建");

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

    private static bool _resourcesLoaded;

    /// <summary>
    /// 加载 App.xaml 里的两个主题字典。
    /// 走 pack URI 而不是直接 new Application()，因为 App.xaml 的合并字典
    /// 只在真正的 App 启动时才会被加载。
    /// </summary>
    private static void EnsureResourcesLoaded()
    {
        if (_resourcesLoaded)
        {
            return;
        }

        Application application = Application.Current ?? new Application();

        application.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri("pack://application:,,,/InnerConnect;component/Themes/Tokens.xaml")
        });

        application.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri("pack://application:,,,/InnerConnect;component/Themes/Controls.xaml")
        });

        _resourcesLoaded = true;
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

    /// <summary>
    /// 一条常驻的 STA 线程 + Dispatcher。
    /// WPF 的 Application 与 Dispatcher 有线程亲和性，且 Dispatcher 存活会阻止进程退出，
    /// 因此整个测试类共用一条线程，而不是每次调用新建一条。
    /// </summary>
    private sealed class StaContext
    {
        private Dispatcher _dispatcher = null!;

        public StaContext()
        {
            using ManualResetEventSlim ready = new(false);

            Thread thread = new(() =>
            {
                _dispatcher = Dispatcher.CurrentDispatcher;
                ready.Set();
                Dispatcher.Run();
            })
            {
                IsBackground = true,
                Name = "UiLoadTests STA"
            };

            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();

            ready.Wait(TimeSpan.FromSeconds(10));
        }

        public void Invoke(Action action)
        {
            Exception? captured = null;
            _dispatcher.Invoke(() =>
            {
                try
                {
                    action();
                }
                catch (Exception exception)
                {
                    captured = exception;
                }
            });

            if (captured is not null)
            {
                throw captured;
            }
        }
    }
}
