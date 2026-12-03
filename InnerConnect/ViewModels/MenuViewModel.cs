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
        LockCommand = new RelayCommand(_ => RequestLock());
        RefreshAllCommand = new RelayCommand(_ => RefreshAll());
        ShowScanCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(0));
        ShowPortsCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(1));
        ShowRemoteCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(2));
        ShowAuditCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(4));
        ShowAdAuditCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(5));
        ShowSecurityCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(6));
        ShowPasswordCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(7));
        ShowReportCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(8));
        ShowNetworkToolsCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(9));
        ShowGroupsCommand = new RelayCommand(_ => AppEvents.RaiseTabRequested(3));
        OpenReadmeCommand = new RelayCommand(_ => OpenReadme());
        OpenNtdsGuideCommand = new RelayCommand(_ => OpenDocument("NTDS离线审计说明.md"));
        OpenDictionaryGuideCommand = new RelayCommand(_ => OpenDocument("弱口令字典说明.md"));
        AboutCommand = new RelayCommand(_ => ShowAbout());
    }

    public ICommand ImportCommand { get; }

    public ICommand ExportJsonCommand { get; }

    public ICommand ExportCsvCommand { get; }

    public ICommand OpenDatabaseFolderCommand { get; }

    public ICommand ExitCommand { get; }

    public ICommand OpenSettingsCommand { get; }

    public ICommand LockCommand { get; }

    /// <summary>请求锁定当前界面，由主窗口订阅后弹出锁屏。</summary>
    public static event Action? LockRequested;

    private static void RequestLock() => LockRequested?.Invoke();

    public ICommand RefreshAllCommand { get; }

    public ICommand ShowAuditCommand { get; }

    public ICommand ShowAdAuditCommand { get; }

    public ICommand ShowSecurityCommand { get; }

    public ICommand ShowPasswordCommand { get; }

    public ICommand ShowReportCommand { get; }

    public ICommand ShowNetworkToolsCommand { get; }

    public ICommand ShowGroupsCommand { get; }

    public ICommand ShowScanCommand { get; }

    public ICommand ShowPortsCommand { get; }

    public ICommand ShowRemoteCommand { get; }

    public ICommand OpenReadmeCommand { get; }

    public ICommand OpenNtdsGuideCommand { get; }

    public ICommand OpenDictionaryGuideCommand { get; }

    public ICommand AboutCommand { get; }

    private static void ImportHosts()
    {
        OpenFileDialog dialog = new()
        {
            Title = "导入服务器清单",
            Filter = "服务器清单 (*.json;*.csv)|*.json;*.csv|JSON 文件 (*.json)|*.json|CSV 文件 (*.csv)|*.csv",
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
            MessageBox.Show($"已导入 {count} 台服务器。", "导入完成", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "导入失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void ExportJson()
    {
        SaveFileDialog dialog = new()
        {
            Title = "导出服务器清单（JSON）",
            Filter = "JSON 文件 (*.json)|*.json",
            FileName = $"服务器清单_{DateTime.Now:yyyyMMdd_HHmmss}.json"
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            int count = AppServices.HostTransfer.ExportJson(dialog.FileName);
            MessageBox.Show($"已导出 {count} 台服务器到：\r\n{dialog.FileName}", "导出完成",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "导出失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void ExportCsv()
    {
        SaveFileDialog dialog = new()
        {
            Title = "导出服务器清单（CSV）",
            Filter = "CSV 文件 (*.csv)|*.csv",
            FileName = $"服务器清单_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            int count = AppServices.HostTransfer.ExportCsv(dialog.FileName);
            MessageBox.Show($"已导出 {count} 台服务器到：\r\n{dialog.FileName}", "导出完成",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "导出失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void OpenDatabaseFolder()
    {
        try
        {
            string? folder = Path.GetDirectoryName(AppServices.Database.DatabasePath);
            if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder))
            {
                MessageBox.Show("数据库目录不存在。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            Process.Start(new ProcessStartInfo { FileName = folder, UseShellExecute = true });
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "无法打开目录", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void RefreshAll()
    {
        AppEvents.RaiseHostsChanged();
        MessageBox.Show("已刷新主机与分组数据。", "刷新", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private static void OpenSettings()
    {
        SettingsWindow window = new() { Owner = Application.Current.MainWindow };
        window.ShowDialog();
    }

    private static void OpenReadme() => OpenDocument("README.md");

    private static void OpenDocument(string fileName)
    {
        try
        {
            string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "docs", fileName);
            if (!File.Exists(path))
            {
                path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, fileName);
            }

            if (!File.Exists(path))
            {
                MessageBox.Show($"未找到文档：{fileName}", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            Process.Start(new ProcessStartInfo { FileName = path, UseShellExecute = true });
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "无法打开说明文档", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void ShowAbout()
    {
        MessageBox.Show(
            "InnerConnect 内网通联工具\r\n\r\n" +
            "网段扫描 · 端口扫描 · 嵌入式 RDP/SSH · 分组管理 · 命令审计\r\n\r\n" +
            "密码仅在内存中用于建立连接，不写入数据库或配置文件。",
            "关于 InnerConnect", MessageBoxButton.OK, MessageBoxImage.Information);
    }
}
