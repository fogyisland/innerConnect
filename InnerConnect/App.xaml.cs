using System;
using System.IO;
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

    /// <summary>用户选择「不导入旧数据」的标记文件名（放在数据目录里）。</summary>
    private const string LegacyDeclinedFileName = "legacy-import-declined.txt";

    /// <summary>
    /// 检测到旧版本的数据时，问用户要不要导入。
    ///
    /// 默认是**不导入**：新装的程序应当是干净的。旧数据仍然留在原处
    /// （%LocalAppData%\InnerConnect\innerconnect.db），需要的话可以自己拷过来，
    /// 提示里会把这个路径写清楚。
    ///
    /// 用户选择「不导入」后记下一个标记文件，之后不再打扰。
    /// </summary>
    private static void OfferLegacyDataImport()
    {
        if (!InnerConnect.Data.DatabaseService.TryFindLegacyDatabase(out string legacyPath))
        {
            return;
        }

        string dataFolder = System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "data");
        string declinedMarker = System.IO.Path.Combine(dataFolder, LegacyDeclinedFileName);

        if (System.IO.File.Exists(declinedMarker))
        {
            return;
        }

        string body = Core.LocalizationService.Format("L.LegacyData.AskBody", legacyPath);
        MessageBoxResult answer = MessageBox.Show(
            body,
            Core.LocalizationService.Get("L.LegacyData.AskTitle"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (answer == MessageBoxResult.Yes)
        {
            InnerConnect.Data.DatabaseService.MigrateFromLegacyLocation(dataFolder);
            return;
        }

        try
        {
            System.IO.Directory.CreateDirectory(dataFolder);
            System.IO.File.WriteAllText(declinedMarker, legacyPath);
        }
        catch (Exception exception) when (exception is System.IO.IOException or UnauthorizedAccessException)
        {
            // 写标记失败只会导致下次再问一次，不影响启动。
            System.Diagnostics.Debug.WriteLine("写入「不导入旧数据」标记失败：" + exception.Message);
        }
    }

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
            // 旧版本的数据要不要搬过来，先问用户。
            //
            // 原先是无条件自动迁移，结果是：新装的程序里莫名其妙多出几年前的资产，
            // 还会被旧版本设过的程序锁挡在门外（锁已不再迁移，但数据仍然会）。
            // 默认应该是**空库**：工具装在哪就是哪，搬不搬旧数据是用户的事。
            OfferLegacyDataImport();

            AppServices.Database.Initialize();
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

        // 若用户在设置里启用了 HTTP MCP 服务，启动时自动拉起监听（失败不阻断主界面）。
        if (AppServices.Settings.Current.McpEnabled)
        {
            AppServices.McpServer.ApplySettings(AppServices.Settings.Current, out _);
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
