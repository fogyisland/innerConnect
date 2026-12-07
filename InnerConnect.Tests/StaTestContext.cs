using System;
using System.Threading;
using System.Windows;
using System.Windows.Threading;

// 测试工程启用了 UseWindowsForms，System.Windows.Forms 与 System.Windows 存在同名类型，
// 这里用别名消歧。
using Application = System.Windows.Application;

namespace InnerConnect.Tests;

/// <summary>
/// 全局唯一的 STA 测试线程。
///
/// WPF 的 Application 是进程级单例且绑定创建它的线程，
/// 不同测试类各起一条 STA 线程会互相踩（后建的拿不到 Application，
/// 或者在别的线程上访问导致 InvalidOperationException）。
/// 因此所有需要 WPF 的测试共用这一条线程。
/// </summary>
internal sealed class StaTestContext
{
    private static readonly Lazy<StaTestContext> Instance = new(() => new StaTestContext());

    private Dispatcher _dispatcher = null!;

    private Application _application = null!;

    private StaTestContext()
    {
        using ManualResetEventSlim ready = new(false);

        Thread thread = new(() =>
        {
            _dispatcher = Dispatcher.CurrentDispatcher;

            // Application 必须在 STA 线程上创建，且整个进程只能有一个。
            // 这里创建并保存引用，后续一律用保存的实例，
            // 不依赖 Application.Current —— 它在别的线程上会返回 null。
            _application = new Application
            {
                // 默认的 OnLastWindowClose 会在测试关闭窗口时关掉整个 Application，
                // 导致后续用例报"应用程序对象正在关闭"。
                ShutdownMode = ShutdownMode.OnExplicitShutdown
            };

            ready.Set();
            Dispatcher.Run();
        })
        {
            IsBackground = true,
            Name = "InnerConnect.Tests STA"
        };

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();

        ready.Wait(TimeSpan.FromSeconds(10));
    }

    public static StaTestContext Current => Instance.Value;

    /// <summary>在 STA 线程上执行操作，返回异常（null 表示成功）。</summary>
    public Exception? Invoke(Action action)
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

        return captured;
    }

    /// <summary>
    /// 让 Dispatcher 把排队的操作处理完，直到 ContextIdle 优先级的任务也跑完。
    /// 视图 Loaded 里用 BeginInvoke(ContextIdle) 排队的逻辑，
    /// 不同步等待就读不到生效后的结果。
    /// </summary>
    public void Drain()
    {
        for (int i = 0; i < 3; i++)
        {
            _dispatcher.Invoke(
                DispatcherPriority.ContextIdle,
                new Action(() => { }));
        }
    }

    /// <summary>确保设计系统的资源字典已加载。</summary>
    public void EnsureResourcesLoaded()
    {
        if (_application.Resources.MergedDictionaries.Count > 0)
        {
            return;
        }

        _application.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri("pack://application:,,,/InnerConnect;component/Themes/Tokens.xaml")
        });

        _application.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri("pack://application:,,,/InnerConnect;component/Themes/Controls.xaml")
        });

        // 语言包同样必须加载：界面文案已改为 {DynamicResource L.*}，
        // 不装语言包的话所有文字都会退化成键名（L.Scan.Start 之类），
        // 断言「列标题是『连接』」这类测试会全部失败。
        _application.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri("pack://application:,,,/InnerConnect;component/Resources/Strings.zh-CN.xaml")
        });

        // 让 LocalizationService 知道字典已装上——
        // 否则 Get() 只会返回键名，断言文案就会失败。
        InnerConnect.Core.LocalizationService.LoadInto(_application);
    }

    /// <summary>当前 STA 线程上的 Application 实例。</summary>
    public Application Application => _application;
}
