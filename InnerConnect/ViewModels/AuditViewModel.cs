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
    private string _statusMessage = Core.LocalizationService.Get("L.Audit.Status.CommandsReady");
    private string _connectionStatus = Core.LocalizationService.Get("L.Audit.Status.ConnectionsReady");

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
        Core.LocalizationService.LanguageChanged += OnLanguageChanged;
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
        Core.LocalizationService.LanguageChanged -= OnLanguageChanged;
    }

    /// <summary>
    /// 切换语言后重算本页的代码文案。
    ///
    /// 列表行的「方式 / 结果 / 状态」是模型上的显示属性，重新查询生成新行才会重新求值；
    /// 两条状态栏消息是旧语言拼的，无法回译，回到就绪文案。
    /// </summary>
    private void OnLanguageChanged()
    {
        StatusMessage = Core.LocalizationService.Get("L.Audit.Status.CommandsReady");
        ConnectionStatus = Core.LocalizationService.Get("L.Audit.Status.ConnectionsReady");
        Search();
        SearchConnections();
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

        StatusMessage = Core.LocalizationService.Format("L.Audit.Status.CommandCount", _logs.Count);
    }

    private void SearchConnections()
    {
        (DateTime? from, DateTime? to) = NormalizeRange();
        _connections.Clear();
        foreach (ConnectionLog log in AppServices.Database.GetConnectionLogs(Keyword.Trim(), from, to))
        {
            _connections.Add(log);
        }

        ConnectionStatus = Core.LocalizationService.Format(
            "L.Audit.Status.ConnectionCount", _connections.Count);
    }

    private void DeleteOld()
    {
        MessageBoxResult confirm = MessageBox.Show(
            Core.LocalizationService.Get("L.Audit.ConfirmClearCommands"),
            Core.LocalizationService.Get("L.Audit.ConfirmClearTitle"),
            MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            int deleted = AppServices.Database.DeleteCommandLogsBefore(DateTime.Now.AddDays(-30));
            StatusMessage = Core.LocalizationService.Format("L.Audit.Status.Cleared", deleted);
            Search();
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.Audit.ClearFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void DeleteOldConnections()
    {
        MessageBoxResult confirm = MessageBox.Show(
            Core.LocalizationService.Get("L.Audit.ConfirmClearConnections"),
            Core.LocalizationService.Get("L.Audit.ConfirmClearTitle"),
            MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            int deleted = AppServices.Database.DeleteConnectionLogsBefore(DateTime.Now.AddDays(-30));
            ConnectionStatus = Core.LocalizationService.Format("L.Audit.Status.Cleared", deleted);
            SearchConnections();
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.Audit.ClearFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ExportCsv()
    {
        if (_logs.Count == 0)
        {
            StatusMessage = Core.LocalizationService.Get("L.Audit.Status.NothingToExport");
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.Audit.Dialog.ExportCommands"),
            Filter = Core.LocalizationService.Get("L.Audit.Dialog.CsvFilter"),
            FileName = Core.LocalizationService.Format(
                "L.Audit.Dialog.CommandsFileName",
                DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture))
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            StringBuilder content = new();
            content.AppendLine(Core.LocalizationService.Get("L.Audit.Csv.CommandHeader"));
            foreach (CommandLog log in _logs)
            {
                content.AppendLine(string.Join(",",
                    log.Id,
                    Escape(log.Host),
                    Escape(log.UserName),
                    Escape(log.Command),
                    Escape(log.ExecutedAt.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)),
                    Escape(log.StatusText)));
            }

            // 显式写 BOM：Excel 打开无 BOM 的 UTF-8 CSV 会按本地代码页解释，中文全部乱码。
            File.WriteAllText(dialog.FileName, content.ToString(), new UTF8Encoding(true));
            StatusMessage = Core.LocalizationService.Format(
                "L.Audit.Status.Exported", _logs.Count, dialog.FileName);
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format(
                "L.Audit.Status.ExportFailed", exception.Message);
        }
    }

    private void ExportConnectionsCsv()
    {
        if (_connections.Count == 0)
        {
            ConnectionStatus = Core.LocalizationService.Get("L.Audit.Status.NothingToExport");
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.Audit.Dialog.ExportConnections"),
            Filter = Core.LocalizationService.Get("L.Audit.Dialog.CsvFilter"),
            FileName = Core.LocalizationService.Format(
                "L.Audit.Dialog.ConnectionsFileName",
                DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture))
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            StringBuilder content = new();
            content.AppendLine(Core.LocalizationService.Get("L.Audit.Csv.ConnectionHeader"));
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
                    Escape(log.ModeText),
                    Escape(log.ResultText),
                    Escape(log.Note)));
            }

            // 同样写 BOM，保证 Excel 直接双击打开不乱码。
            File.WriteAllText(dialog.FileName, content.ToString(), new UTF8Encoding(true));
            ConnectionStatus = Core.LocalizationService.Format(
                "L.Audit.Status.Exported", _connections.Count, dialog.FileName);
        }
        catch (Exception exception)
        {
            ConnectionStatus = Core.LocalizationService.Format(
                "L.Audit.Status.ExportFailed", exception.Message);
        }
    }

    private static string Escape(string value) =>
        $"\"{(value ?? string.Empty).Replace("\"", "\"\"")}\"";
}