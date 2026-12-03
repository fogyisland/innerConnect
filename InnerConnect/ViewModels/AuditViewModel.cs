using System;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using Microsoft.Win32;

namespace InnerConnect.ViewModels;

/// <summary>
/// 审计页：SSH 命令审计 + 远程连接审计。
/// 命令只记录文本，不记录输出；连接只记录元数据，不记录口令。
/// </summary>
public sealed class AuditViewModel : ObservableObject
{
    private readonly ObservableCollection<CommandLog> _logs = new();
    private readonly ObservableCollection<ConnectionLog> _connections = new();
    private string _keyword = string.Empty;
    private DateTime? _from;
    private DateTime? _to;
    private string _statusMessage = "命令审计已就绪。";
    private string _connectionStatus = "连接审计已就绪。";

    public AuditViewModel()
    {
        SearchCommand = new RelayCommand(_ => Search());
        DeleteOldCommand = new RelayCommand(_ => DeleteOld());
        ExportCommand = new RelayCommand(_ => ExportCsv());
        SearchConnectionsCommand = new RelayCommand(_ => SearchConnections());
        ExportConnectionsCommand = new RelayCommand(_ => ExportConnectionsCsv());
        DeleteOldConnectionsCommand = new RelayCommand(_ => DeleteOldConnections());
        AppEvents.CommandLogged += OnCommandLogged;
        AppEvents.ConnectionLogged += OnConnectionLogged;
        Search();
        SearchConnections();
    }

    public ObservableCollection<CommandLog> Logs => _logs;

    public ObservableCollection<ConnectionLog> Connections => _connections;

    public string Keyword
    {
        get => _keyword;
        set => Set(ref _keyword, value);
    }

    public DateTime? From
    {
        get => _from;
        set => Set(ref _from, value);
    }

    public DateTime? To
    {
        get => _to;
        set => Set(ref _to, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => Set(ref _statusMessage, value);
    }

    public string ConnectionStatus
    {
        get => _connectionStatus;
        private set => Set(ref _connectionStatus, value);
    }

    public ICommand SearchCommand { get; }

    public ICommand DeleteOldCommand { get; }

    public ICommand ExportCommand { get; }

    public ICommand SearchConnectionsCommand { get; }

    public ICommand ExportConnectionsCommand { get; }

    public ICommand DeleteOldConnectionsCommand { get; }

        /// <summary>解除静态事件订阅。</summary>
    public void Detach()
    {
        AppEvents.CommandLogged -= OnCommandLogged;
        AppEvents.ConnectionLogged -= OnConnectionLogged;
    }

    private void OnCommandLogged()
    {
        Search();
    }

    private void OnConnectionLogged()
    {
        SearchConnections();
    }

    private (DateTime? From, DateTime? To) NormalizeRange()
    {
        DateTime? fromDate = From?.Date;
        DateTime? toDate = To?.Date.AddDays(1).AddTicks(-1);
        return (fromDate, toDate);
    }

    private void Search()
    {
        (DateTime? from, DateTime? to) = NormalizeRange();
        _logs.Clear();
        foreach (CommandLog log in AppServices.Database.GetCommandLogs(Keyword.Trim(), from, to))
        {
            _logs.Add(log);
        }

        StatusMessage = $"共 {_logs.Count} 条命令记录。";
    }

    private void SearchConnections()
    {
        (DateTime? from, DateTime? to) = NormalizeRange();
        _connections.Clear();
        foreach (ConnectionLog log in AppServices.Database.GetConnectionLogs(Keyword.Trim(), from, to))
        {
            _connections.Add(log);
        }

        ConnectionStatus = $"共 {_connections.Count} 条连接记录。";
    }

    private void DeleteOld()
    {
        MessageBoxResult confirm = MessageBox.Show(
            "确定删除 30 天前的命令记录吗？此操作不可撤销。",
            "确认清理", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            int deleted = AppServices.Database.DeleteCommandLogsBefore(DateTime.Now.AddDays(-30));
            StatusMessage = $"已清理 {deleted} 条旧记录。";
            Search();
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "清理失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void DeleteOldConnections()
    {
        MessageBoxResult confirm = MessageBox.Show(
            "确定删除 30 天前的连接记录吗？此操作不可撤销。",
            "确认清理", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            int deleted = AppServices.Database.DeleteConnectionLogsBefore(DateTime.Now.AddDays(-30));
            ConnectionStatus = $"已清理 {deleted} 条旧记录。";
            SearchConnections();
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "清理失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ExportCsv()
    {
        if (_logs.Count == 0)
        {
            StatusMessage = "没有可导出的结果。";
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = "导出命令审计",
            Filter = "CSV 文件 (*.csv)|*.csv",
            FileName = $"命令审计_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            StringBuilder content = new();
            content.AppendLine("序号,主机,用户名,命令,执行时间,状态");
            foreach (CommandLog log in _logs)
            {
                content.AppendLine(string.Join(",",
                    log.Id,
                    Escape(log.Host),
                    Escape(log.UserName),
                    Escape(log.Command),
                    Escape(log.ExecutedAt.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)),
                    Escape(log.Status)));
            }

            // 显式写 BOM：Excel 打开无 BOM 的 UTF-8 CSV 会按本地代码页解释，中文全部乱码。
            File.WriteAllText(dialog.FileName, content.ToString(), new UTF8Encoding(true));
            StatusMessage = $"已导出 {_logs.Count} 条记录到：{dialog.FileName}";
        }
        catch (Exception exception)
        {
            StatusMessage = "导出失败：" + exception.Message;
        }
    }

    private void ExportConnectionsCsv()
    {
        if (_connections.Count == 0)
        {
            ConnectionStatus = "没有可导出的结果。";
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = "导出连接审计",
            Filter = "CSV 文件 (*.csv)|*.csv",
            FileName = $"连接审计_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            StringBuilder content = new();
            content.AppendLine("序号,连接时间,协议,目标,端口,操作者,目标账号,方式,结果,备注");
            foreach (ConnectionLog log in _connections)
            {
                content.AppendLine(string.Join(",",
                    log.Id,
                    Escape(log.ConnectedAtText),
                    Escape(log.ProtocolText),
                    Escape(log.Host),
                    log.Port.ToString(CultureInfo.InvariantCulture),
                    Escape(log.Operator),
                    Escape(log.UserName),
                    Escape(log.Mode),
                    Escape(log.Result),
                    Escape(log.Note)));
            }

            // 同样写 BOM，保证 Excel 直接双击打开不乱码。
            File.WriteAllText(dialog.FileName, content.ToString(), new UTF8Encoding(true));
            ConnectionStatus = $"已导出 {_connections.Count} 条记录到：{dialog.FileName}";
        }
        catch (Exception exception)
        {
            ConnectionStatus = "导出失败：" + exception.Message;
        }
    }

    private static string Escape(string value) =>
        $"\"{(value ?? string.Empty).Replace("\"", "\"\"")}\"";
}