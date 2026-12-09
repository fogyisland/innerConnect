using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using InnerConnect.Core;
using InnerConnect.Views;

namespace InnerConnect;

/// <summary>
/// 应用入口：初始化数据库与设置，必要时先解锁，再显示主窗口。
/// </summary>
public partial class App : Application
{
    private const string ErrorLogName = "InnerConnectStartupError.txt";

    /// <summary>忘记程序锁密码时的恢复参数。</summary>
    private const string ResetLockArgument = "--reset-lock";

    /// <summary>
    /// 导出漏洞库种子数据的参数：<c>--export-vuln-seed [输出路径]</c>。
    ///
    /// 种子文件要随程序一起发布，得有个能重复生成它的入口——
    /// 用 PowerShell 直接读 SQLite 在这台机器上不可行（没有 provider）。
    /// </summary>
    private const string ExportVulnSeedArgument = "--export-vuln-seed";

    public App()
    {
        // 未显式创建主窗口，改为在 OnStartup 中按需创建。
        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        System.Threading.Tasks.TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // 全局异常兜底必须在最前面注册好，否则初始化阶段的崩溃会没有任何提示。
        try
        {
            // 数据只在程序目录下的 data\ 里：有就用，没有就建。
            // 程序不检测、不读取、也不写入用户的个人目录。
            AppServices.Database.Initialize();

            // 旧版本把设置存在数据库里，先一次性导入配置文件再读。
            Services.ConfigMigration.Run(AppServices.Config, AppServices.Database);

            AppServices.Settings.Load();

            // 语言必须在创建主窗口之前应用。
            // 放到窗口创建之后的话，已加载的界面不会跟着变——XAML 里的
            // StaticResource 只在加载时解析一次，用户会看到中文闪一下再切走。
            Core.LocalizationService.InitializeFromSettings();
        }
        catch (Exception exception)
        {
            WriteErrorLog(exception);
            MessageBox.Show(
                $"初始化失败：{exception.Message}\r\n\r\n"
                + $"详细信息已写入：{Path.Combine(Path.GetTempPath(), ErrorLogName)}",
                "InnerConnect", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown();
            return;
        }

        // --export-vuln-seed：把当前漏洞库导出成随程序发布的种子数据。
        // 导出完就退出，不进主界面。
        int seedArgumentIndex = Array.FindIndex(
            e.Args,
            arg => string.Equals(arg, ExportVulnSeedArgument, StringComparison.OrdinalIgnoreCase));

        if (seedArgumentIndex >= 0)
        {
            string output = seedArgumentIndex + 1 < e.Args.Length
                ? e.Args[seedArgumentIndex + 1]
                : Services.VulnSeedService.DefaultSeedPath;

            try
            {
                int exported = Services.VulnSeedService.Export(AppServices.Database, output);
                MessageBox.Show(
                    $"已导出 {exported} 条漏洞记录：\r\n{output}",
                    "InnerConnect", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception exception)
            {
                MessageBox.Show(
                    $"导出失败：{exception.Message}",
                    "InnerConnect", MessageBoxButton.OK, MessageBoxImage.Error);
            }

            Shutdown();
            return;
        }

        // --reset-lock：忘记密码时的恢复路径。
        //
        // 只清掉程序锁本身，资产库、审计日志、报告一概不动。
        // 必须在解锁检查**之前**执行，否则用户连输入密码的地方都到不了。
        if (e.Args.Any(arg => string.Equals(arg, ResetLockArgument, StringComparison.OrdinalIgnoreCase)))
        {
            AppServices.AppLock.Reset();
            MessageBox.Show(
                Core.LocalizationService.Get("L.AppLock.ResetDone"),
                "InnerConnect",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }

        // 启用程序锁时先解锁；未通过则直接退出。
        if (AppServices.AppLock.IsEnabled)
        {
            UnlockWindow unlock = new();
            bool unlocked = unlock.ShowDialog() == true;
            if (!unlocked)
            {
                Shutdown();
                return;
            }
        }

        MainWindow window = new();
        MainWindow = window;
        ShutdownMode = ShutdownMode.OnMainWindowClose;
        window.Show();

        // 漏洞库种子：库里空着且随程序带了种子文件时，后台导入一次。
        //
        // 放后台是必须的：几十万条要导入十几秒，卡住界面等于程序假死。
        // 失败不影响使用——漏洞库本来就是可选的，用户还能自己从 NVD 同步。
        _ = ImportVulnSeedInBackground();

        // 若用户在设置里启用了 HTTP MCP 服务，启动时自动拉起监听（失败不阻断主界面）。
        if (AppServices.Settings.Current.McpEnabled)
        {
            AppServices.McpServer.ApplySettings(AppServices.Settings.Current, out _);
        }
    }

    /// <summary>
    /// 后台导入漏洞库种子数据。
    ///
    /// 只在「库里一条都没有」且「程序目录里有种子文件」时才导入：
    /// 已经有数据说明用户同步过或导入过种子，再导一遍是白费时间。
    /// </summary>
    private static async Task ImportVulnSeedInBackground()
    {
        try
        {
            if (AppServices.Database.GetVulnEntryCount() > 0)
            {
                return;
            }

            string seedPath = Services.VulnSeedService.DefaultSeedPath;
            if (!Services.VulnSeedService.SeedExists(seedPath))
            {
                return;
            }

            int imported = await Task.Run(
                () => Services.VulnSeedService.Import(AppServices.Database, seedPath)).ConfigureAwait(false);

            if (imported > 0)
            {
                AppEvents.RaiseHostsChanged();
            }
        }
        catch (Exception exception)
        {
            // 种子导入失败不该影响程序启动：漏洞库可以之后从 NVD 同步。
            Debug.WriteLine($"漏洞库种子导入失败：{exception.Message}");
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        AppServices.McpServer.Stop();
        base.OnExit(e);
    }

    /// <summary>界面线程异常：记录并提示，避免整个程序静默退出。</summary>
    private static void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        WriteErrorLog(e.Exception);

        MessageBoxResult choice = MessageBox.Show(
            "程序遇到一个未处理的错误：\r\n\r\n" + e.Exception.Message
            + "\r\n\r\n点击“确定”继续使用，点击“取消”退出程序。",
            "InnerConnect 发生错误", MessageBoxButton.OKCancel, MessageBoxImage.Error);

        // 标记为已处理，防止一次普通异常就把整个程序关掉。
        e.Handled = true;
        if (choice == MessageBoxResult.Cancel)
        {
            Application.Current.Shutdown(1);
        }
    }

    /// <summary>后台线程异常无法恢复，但至少要留下日志，而不是无声消失。</summary>
    private static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception exception)
        {
            WriteErrorLog(exception);
        }
    }

    /// <summary>未被观察的 Task 异常：记录即可，不影响程序继续运行。</summary>
    private static void OnUnobservedTaskException(
        object? sender, System.Threading.Tasks.UnobservedTaskExceptionEventArgs e)
    {
        WriteErrorLog(e.Exception);
        e.SetObserved();
    }

    /// <summary>写错误日志。追加而不是覆盖，避免连续异常时丢掉前面的信息。</summary>
    private static void WriteErrorLog(Exception exception)
    {
        try
        {
            string path = Path.Combine(Path.GetTempPath(), ErrorLogName);
            string content = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}]\r\n{exception}\r\n\r\n";
            File.AppendAllText(path, content);
        }
        catch (Exception logException)
        {
            System.Diagnostics.Debug.WriteLine("无法写入错误日志：" + logException.Message);
        }
    }
}
