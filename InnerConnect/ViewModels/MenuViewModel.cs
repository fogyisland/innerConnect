using System;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Views;
using Microsoft.Win32;

namespace InnerConnect.ViewModels;

/// <summary>
/// 顶部菜单栏 ViewModel：文件、视图、工具、帮助。
/// </summary>
public sealed class MenuViewModel : ObservableObject
{
    public MenuViewModel()
    {
        ImportCommand = new RelayCommand(_ => ImportHosts());
        ExportJsonCommand = new RelayCommand(_ => ExportJson());
        ExportCsvCommand = new RelayCommand(_ => ExportCsv());
        OpenDatabaseFolderCommand = new RelayCommand(_ => OpenDatabaseFolder());
        ExitCommand = new RelayCommand(_ => Application.Current.Shutdown());
        OpenSettingsCommand = new RelayCommand(_ => OpenSettings());
        OpenGatewaySettingsCommand = new RelayCommand(_ => OpenGatewaySettings());
        OpenCredentialsCommand = new RelayCommand(_ => OpenCredentials());
        LockCommand = new RelayCommand(_ => RequestLock());
        RefreshAllCommand = new RelayCommand(_ => RefreshAll());
        ShowDashboardCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.Dashboard));
        ShowScanCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.Scan));
        ShowPortsCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.Ports));
        ShowRemoteCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.Remote));
        ShowGroupsCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.Groups));
        ShowAuditCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.Audit));
        ShowSecurityAuditCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.SecurityAudit));
        ShowSecurityCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.Security));
        ShowReportCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.Report));
        ShowNetworkToolsCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.NetworkTools));
        ShowVulnDatabaseCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.VulnDatabase));
        ShowPasswordAuditCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(TabIndexes.PasswordAudit));
        ShowScanHistoryCommand = new RelayCommand(_ => AppEvents.RaiseScanHistoryRequested());
        OpenReadmeCommand = new RelayCommand(_ => OpenHelp());
        OpenNtdsGuideCommand = new RelayCommand(_ => OpenHelp(1));
        OpenDonationCommand = new RelayCommand(_ => OpenDonation());
        AboutCommand = new RelayCommand(_ => ShowAbout());
        FocusSearchCommand = new RelayCommand(_ => FocusSearchRequested?.Invoke());
    }

    /// <summary>
    /// 请求把焦点移到当前页的搜索框（Ctrl+F），由主窗口处理。
    ///
    /// 做成事件而不是直接操作界面：ViewModel 不该认识控件。
    /// </summary>
    public static event Action? FocusSearchRequested;

    /// <summary>定位到当前页的搜索框（Ctrl+F）。</summary>
    public ICommand FocusSearchCommand { get; }

    public ICommand ImportCommand { get; }

    public ICommand ExportJsonCommand { get; }

    public ICommand ExportCsvCommand { get; }

    public ICommand OpenDatabaseFolderCommand { get; }

    public ICommand ExitCommand { get; }

    public ICommand OpenSettingsCommand { get; }

    /// <summary>打开 RDP 网关设置：管理可复用的命名网关（共享资源，主机不绑定）。</summary>
    public ICommand OpenGatewaySettingsCommand { get; }

    /// <summary>
    /// 打开凭据管理窗口。
    ///
    /// 内容与分组管理页右侧的凭据抽屉是同一套（同一个面板控件 + 同一份数据），
    /// 不是另写一份。
    /// </summary>
    public ICommand OpenCredentialsCommand { get; }

    public ICommand LockCommand { get; }

    /// <summary>请求锁定当前界面，由主窗口订阅后弹出锁屏。</summary>
    public static event Action? LockRequested;

    private static void RequestLock() => LockRequested?.Invoke();

    public ICommand RefreshAllCommand { get; }

    /// <summary>跳到首页总览（Ctrl+Home）。</summary>
    public ICommand ShowDashboardCommand { get; }

    public ICommand ShowAuditCommand { get; }

    /// <summary>跳到 AD 活动目录问题审计（Ctrl+6）。域策略体检、账号合规、基线差距与许可式验证。</summary>
    public ICommand ShowSecurityAuditCommand { get; }

    public ICommand ShowSecurityCommand { get; }

    /// <summary>跳到安全报告（Ctrl+9）。生成报告与查看历史记录在同一页。</summary>
    public ICommand ShowReportCommand { get; }

    /// <summary>
    /// 跳到安全报告页的「历史记录」子页。
    ///
    /// 菜单里仍保留「安全历史」，因为「我要看以前的报告」是一个独立意图，
    /// 不该要求用户先跳到报告页再自己找子页。
    /// 这里先请求切页，再让报告页自己选中「历史记录」子页。
    /// </summary>
    public ICommand ShowScanHistoryCommand { get; }

    public ICommand ShowNetworkToolsCommand { get; }

    /// <summary>跳到漏洞库管理（Ctrl+Shift+V）。</summary>
    public ICommand ShowVulnDatabaseCommand { get; }

    /// <summary>跳到口令审计（Ctrl+Shift+P）。</summary>
    public ICommand ShowPasswordAuditCommand { get; }

    public ICommand ShowGroupsCommand { get; }

    public ICommand ShowScanCommand { get; }

    public ICommand ShowPortsCommand { get; }

    public ICommand ShowRemoteCommand { get; }

    public ICommand OpenReadmeCommand { get; }

    public ICommand OpenNtdsGuideCommand { get; }

    /// <summary>打开捐赠窗口（支持作者）。</summary>
    public ICommand OpenDonationCommand { get; }

    public ICommand AboutCommand { get; }

    private static void ImportHosts()
    {
        OpenFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.Menu.Dialog.ImportTitle"),
            Filter = Core.LocalizationService.Get("L.Menu.Dialog.ImportFilter"),
            CheckFileExists = true
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            int count = AppServices.HostTransfer.Import(dialog.FileName);
            AppEvents.RaiseHostsChanged();
            MessageBox.Show(
                Core.LocalizationService.Format("L.Menu.ImportDone", count),
                Core.LocalizationService.Get("L.Menu.ImportDoneTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.Menu.ImportFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void ExportJson()
    {
        SaveFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.Menu.Dialog.ExportJsonTitle"),
            Filter = Core.LocalizationService.Get("L.Menu.Dialog.JsonFilter"),
            FileName = Core.LocalizationService.Format(
                "L.Menu.Dialog.ServerListJsonName",
                DateTime.Now.ToString("yyyyMMdd_HHmmss", System.Globalization.CultureInfo.InvariantCulture))
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            int count = AppServices.HostTransfer.ExportJson(dialog.FileName);
            MessageBox.Show(
                Core.LocalizationService.Format("L.Menu.ExportDone", count, dialog.FileName),
                Core.LocalizationService.Get("L.Menu.ExportDoneTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.Menu.ExportFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void ExportCsv()
    {
        SaveFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.Menu.Dialog.ExportCsvTitle"),
            Filter = Core.LocalizationService.Get("L.Menu.Dialog.CsvFilter"),
            FileName = Core.LocalizationService.Format(
                "L.Menu.Dialog.ServerListCsvName",
                DateTime.Now.ToString("yyyyMMdd_HHmmss", System.Globalization.CultureInfo.InvariantCulture))
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            int count = AppServices.HostTransfer.ExportCsv(dialog.FileName);
            MessageBox.Show(
                Core.LocalizationService.Format("L.Menu.ExportDone", count, dialog.FileName),
                Core.LocalizationService.Get("L.Menu.ExportDoneTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.Menu.ExportFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void OpenDatabaseFolder()
    {
        try
        {
            string? folder = Path.GetDirectoryName(AppServices.Database.DatabasePath);
            if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder))
            {
                MessageBox.Show(
                    Core.LocalizationService.Get("L.Menu.DbFolderMissing"),
                    Core.LocalizationService.Get("L.Menu.NoticeTitle"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            Process.Start(new ProcessStartInfo { FileName = folder, UseShellExecute = true });
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.Menu.CannotOpenFolderTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void RefreshAll()
    {
        AppEvents.RaiseHostsChanged();
        MessageBox.Show(
            Core.LocalizationService.Get("L.Menu.Refreshed"),
            Core.LocalizationService.Get("L.Menu.RefreshTitle"),
            MessageBoxButton.OK, MessageBoxImage.Information);
    }

    /// <summary>
    /// 打开 RDP 网关设置：管理可复用的命名网关。
    /// </summary>
    private static void OpenGatewaySettings()
    {
        GatewaySettingsWindow window = new() { Owner = Application.Current.MainWindow };
        window.ShowDialog();
    }

    /// <summary>
    /// 打开凭据管理窗口。
    ///
    /// 与分组管理页的凭据抽屉共用同一个面板控件和同一份数据
    /// （CredentialsViewModel.Shared），所以两处看到的内容永远一致。
    /// </summary>
    private static void OpenCredentials()
    {
        CredentialsWindow window = new() { Owner = Application.Current.MainWindow };
        window.ShowDialog();
    }

    private static void OpenSettings()
    {
        SettingsWindow window = new() { Owner = Application.Current.MainWindow };
        window.ShowDialog();
    }

    /// <summary>打开捐赠窗口。收款码是嵌入资源，不依赖外部文件。</summary>
    private static void OpenDonation()
    {
        try
        {
            DonationWindow window = new() { Owner = Application.Current?.MainWindow };
            window.ShowDialog();
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                Core.LocalizationService.Format("L.Menu.DonationOpenFailed", exception.Message),
                Core.LocalizationService.Get("L.Menu.OpenFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    /// <summary>
    /// 打开内置帮助窗口。
    ///
    /// 不用系统默认程序打开 .md：具体用什么程序取决于机器上装了什么，
    /// 很多机器没有能渲染 Markdown 的程序，用户看到的是一堆原始符号。
    /// 内置浏览器（WebView2）展示效果一致。
    /// </summary>
    private static void OpenHelp(int documentIndex = 0)    {
        try
        {
            HelpWindow window = new(documentIndex) { Owner = Application.Current?.MainWindow };
            window.ShowDialog();
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                string.Join(
                    "\r\n\r\n",
                    Core.LocalizationService.Format("L.Menu.HelpOpenFailed", exception.Message),
                    Core.LocalizationService.Get("L.Help.WebViewMissingBody")),
                Core.LocalizationService.Get("L.Menu.HelpOpenFailedTitle"),
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private static void ShowAbout()
    {
        try
        {
            AboutWindow window = new() { Owner = Application.Current?.MainWindow };
            window.ShowDialog();
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                Core.LocalizationService.Format("L.Menu.AboutOpenFailed", exception.Message),
                Core.LocalizationService.Get("L.Menu.AboutTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
