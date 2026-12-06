using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// 安全历史记录页。
///
/// ## 只读归档，不重跑扫描
///
/// 这里展示的是「过去扫过什么」，数据来自扫描完成时写入的摘要。
/// 要重新检测请回对应页面——历史页不做扫描，避免用户误以为
/// 「点开历史」就等于「重新体检」。
///
/// ## 报告可能已不存在
///
/// PDF 存在本地磁盘，用户可能手动删除或整个目录被清理。
/// 打开前必须检查文件是否存在并如实提示，不能双击后毫无反应。
/// </summary>
public sealed class ScanHistoryViewModel : ObservableObject
{
    private const string AllTypes = "全部类型";

    private readonly ObservableCollection<string> _types = new();
    private ObservableCollection<ScanHistoryEntry> _entries = new();
    private ScanHistoryEntry? _selectedEntry;
    private string _selectedType = AllTypes;
    private string _statusMessage = "这里保存每次扫描完成时自动生成的报告与结论摘要。";
    private string _summaryText = "暂无记录";

    public ScanHistoryViewModel()
    {
        _types.Add(AllTypes);
        RefreshCommand = new RelayCommand(_ => Refresh());
        OpenReportCommand = new RelayCommand(_ => OpenReport(), _ => SelectedEntry is not null);
        OpenReportExternallyCommand = new RelayCommand(
            _ => OpenReportExternally(),
            _ => SelectedEntry is not null && SelectedEntry.HasReport);
        OpenFolderCommand = new RelayCommand(_ => OpenReportFolder());
        DeleteCommand = new RelayCommand(_ => DeleteSelected(), _ => SelectedEntry is not null);
        ClearAllCommand = new RelayCommand(_ => ClearAll(), _ => _entries.Count > 0);

        Refresh();
    }

    public ObservableCollection<ScanHistoryEntry> Entries
    {
        get => _entries;
        private set => Set(ref _entries, value);
    }

    public ObservableCollection<string> Types => _types;

    public ScanHistoryEntry? SelectedEntry
    {
        get => _selectedEntry;
        set
        {
            if (Set(ref _selectedEntry, value))
            {
                OpenReportCommand.RaiseCanExecuteChanged();
                OpenReportExternallyCommand.RaiseCanExecuteChanged();
                DeleteCommand.RaiseCanExecuteChanged();
                OnPropertyChanged(nameof(SelectedReportPath));
                OnPropertyChanged(nameof(SelectedReportHint));
            }
        }
    }

    public string SelectedType
    {
        get => _selectedType;
        set
        {
            if (Set(ref _selectedType, value))
            {
                Refresh();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => Set(ref _statusMessage, value);
    }

    public string SummaryText
    {
        get => _summaryText;
        private set => Set(ref _summaryText, value);
    }

    public bool HasEntries => Entries.Count > 0;

    /// <summary>选中记录的完整报告路径。</summary>
    public string SelectedReportPath => SelectedEntry?.ReportPath ?? string.Empty;

    /// <summary>
    /// 报告状态提示。
    ///
    /// 三种情况必须分开说：没生成、已生成且存在、已生成但文件不见了。
    /// 把「文件被删了」显示成「未生成」会让人以为当时没存。
    /// </summary>
    public string SelectedReportHint
    {
        get
        {
            if (SelectedEntry is null)
            {
                return string.Empty;
            }

            if (!SelectedEntry.HasReport)
            {
                return "这条记录没有生成报告（可能当时保存失败）。";
            }

            if (!File.Exists(SelectedEntry.ReportPath))
            {
                return "报告文件已不存在，可能被移动或删除。";
            }

            return SelectedEntry.ReportPath;
        }
    }

    public RelayCommand RefreshCommand { get; }

    public RelayCommand OpenReportCommand { get; }

    /// <summary>用系统默认程序打开报告。</summary>
    public RelayCommand OpenReportExternallyCommand { get; }

    public RelayCommand OpenFolderCommand { get; }

    public RelayCommand DeleteCommand { get; }

    public RelayCommand ClearAllCommand { get; }

    public void Refresh()
    {
        try
        {
            string type = SelectedType == AllTypes ? string.Empty : SelectedType;
            List<ScanHistoryEntry> entries = AppServices.Database.GetScanHistory(type);

            Entries = new ObservableCollection<ScanHistoryEntry>(entries);
            SelectedEntry = Entries.FirstOrDefault();

            RefreshTypeOptions();

            int total = AppServices.Database.GetScanHistoryCount();
            SummaryText = total == 0
                ? "暂无记录"
                : $"共 {total} 条记录" + (type.Length > 0 ? $"，当前显示 {Entries.Count} 条" : string.Empty);

            OnPropertyChanged(nameof(HasEntries));
            ClearAllCommand.RaiseCanExecuteChanged();
        }
        catch (Exception exception)
        {
            StatusMessage = "读取历史记录失败：" + exception.Message;
        }
    }

    /// <summary>
    /// 刷新类型下拉框。
    ///
    /// 保留「全部类型」在首位，其余按库中实际出现过的类型排序——
    /// 写死类型列表会在新增扫描种类时漏项。
    /// </summary>
    private void RefreshTypeOptions()
    {
        List<string> existing = AppServices.Database.GetScanHistoryTypes();

        if (_types.Count == existing.Count + 1 && existing.All(_types.Contains))
        {
            return;
        }

        string previous = SelectedType;

        _types.Clear();
        _types.Add(AllTypes);
        foreach (string type in existing)
        {
            _types.Add(type);
        }

        // 之前选中的类型若已不存在，回落到「全部类型」。
        _selectedType = _types.Contains(previous) ? previous : AllTypes;
        OnPropertyChanged(nameof(SelectedType));
    }

    private void OpenReport()
    {
        if (SelectedEntry is null)
        {
            return;
        }

        if (!SelectedEntry.HasReport)
        {
            MessageBox.Show(
                "这条记录没有生成报告。\r\n\r\n"
                + "可能是当时保存失败（磁盘空间不足或目录只读）。\r\n\r\n"
                + "可以回到「安全报告」页，用当前数据重新生成一份。",
                "没有报告", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        if (!File.Exists(SelectedEntry.ReportPath))
        {
            MessageBox.Show(
                $"报告文件已不存在：\r\n{SelectedEntry.ReportPath}\r\n\r\n"
                + "可能被移动、重命名，或整个 reports 目录被清理。",
                "文件不存在", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            // 默认在程序内预览：不打断工作流，也避免依赖机器上装了哪个 PDF 阅读器。
            PdfViewerWindow window = new(SelectedEntry.ReportPath)
            {
                Owner = Application.Current?.MainWindow
            };
            window.ShowDialog();

            StatusMessage = $"已预览：{Path.GetFileName(SelectedEntry.ReportPath)}";
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                $"无法打开报告：{exception.Message}\r\n\r\n路径：{SelectedEntry.ReportPath}",
                "打开失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    /// <summary>用系统默认程序打开（Acrobat / 浏览器等）。</summary>
    private void OpenReportExternally()
    {
        if (SelectedEntry is null || !SelectedEntry.HasReport)
        {
            MessageBox.Show("这条记录没有可打开的报告。", "没有报告",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        if (!File.Exists(SelectedEntry.ReportPath))
        {
            MessageBox.Show(
                $"报告文件已不存在：\r\n{SelectedEntry.ReportPath}",
                "文件不存在", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = SelectedEntry.ReportPath,
                UseShellExecute = true
            });
            StatusMessage = $"已用外部程序打开：{Path.GetFileName(SelectedEntry.ReportPath)}";
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                $"无法打开报告：{exception.Message}\r\n\r\n路径：{SelectedEntry.ReportPath}",
                "打开失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OpenReportFolder()
    {
        try
        {
            string folder = ScanHistoryService.DefaultReportFolder;
            Directory.CreateDirectory(folder);

            Process.Start(new ProcessStartInfo { FileName = folder, UseShellExecute = true });
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "无法打开目录",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void DeleteSelected()
    {
        if (SelectedEntry is null)
        {
            return;
        }

        MessageBoxResult choice = MessageBox.Show(
            $"确定删除这条记录？\r\n\r\n"
            + $"{SelectedEntry.ScanType} · {SelectedEntry.ScannedAtText}\r\n"
            + $"{SelectedEntry.SeveritySummary}\r\n\r\n"
            + "只删除记录，不删除已生成的 PDF 文件。",
            "删除记录", MessageBoxButton.OKCancel, MessageBoxImage.Warning);

        if (choice != MessageBoxResult.OK)
        {
            return;
        }

        AppServices.Database.DeleteScanHistory(SelectedEntry.Id);
        StatusMessage = "已删除记录。";
        Refresh();
    }

    private void ClearAll()
    {
        MessageBoxResult choice = MessageBox.Show(
            $"确定清空全部 {Entries.Count} 条历史记录？\r\n\r\n"
            + "只删除记录，不删除已生成的 PDF 文件。",
            "清空历史", MessageBoxButton.OKCancel, MessageBoxImage.Warning);

        if (choice != MessageBoxResult.OK)
        {
            return;
        }

        AppServices.Database.ClearScanHistory();
        StatusMessage = "历史记录已清空（PDF 文件仍保留在 reports 目录）。";
        Refresh();
    }
}