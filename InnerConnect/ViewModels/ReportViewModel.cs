using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// 安全报告页：生成报告 + 查看历史记录。
///
/// ## 为什么合并
///
/// 原先「安全报告」与「安全历史」是两页，但它们是同一件事的两端：
/// 一个生成 PDF，一个查看已生成的 PDF。用户生成完要切页才能找到，
/// 而两页都有各自的页头、状态栏和「打开报告」入口。
///
/// 合并后共用一个状态栏，且修掉了一个真实缺陷——
/// 手动生成的报告原先**不进历史记录**（只有扫描完成时的自动归档会写库），
/// 于是「我在报告页生成过，历史里怎么没有」。
///
/// ## 两个子页的职责界线
///
/// - **生成报告**：选模块、生成 PDF、选保存位置。生成后自动归档。
/// - **历史记录**：查看历次归档、预览/外部打开、删除记录。
///
/// 历史页只读，不重跑扫描——避免用户误以为「点开历史」等于「重新体检」。
///
/// ## 报告可能已被删除
///
/// PDF 存在本地磁盘，用户可能手动删除或整个目录被清理。
/// 打开前必须检查文件是否存在并如实提示，不能双击后毫无反应。
/// </summary>
public sealed class ReportViewModel : ObservableObject
{
    private const string AllTypes = "全部类型";

    // 生成报告
    private bool _includeAdAudit = true;
    private bool _includeAccounts = true;
    private bool _includeSecurity = true;
    private string _generateStatus = "选择要包含的模块后生成报告。";

    // 历史记录
    private readonly ObservableCollection<string> _types = new();
    private ObservableCollection<ScanHistoryEntry> _entries = new();
    private ScanHistoryEntry? _selectedEntry;
    private string _selectedType = AllTypes;
    private string _historyStatus = "每次扫描完成与手动生成的报告都会归档在这里。";
    private string _summaryText = "暂无记录";

    private int _selectedSectionIndex;

    public ReportViewModel()
    {
        GenerateCommand = new RelayCommand(_ => Generate());
        RefreshSummaryCommand = new RelayCommand(_ => RefreshSummary());
        OpenLastReportCommand = new RelayCommand(_ => OpenLastReport(), _ => _lastReportPath.Length > 0);

        RefreshHistoryCommand = new RelayCommand(_ => RefreshHistory());
        OpenReportCommand = new RelayCommand(_ => OpenReport(), _ => SelectedEntry is not null);
        OpenReportExternallyCommand = new RelayCommand(
            _ => OpenReportExternally(),
            _ => SelectedEntry is not null && SelectedEntry.HasReport);
        OpenFolderCommand = new RelayCommand(_ => OpenReportFolder());
        DeleteCommand = new RelayCommand(_ => DeleteSelected(), _ => SelectedEntry is not null);
        ClearAllCommand = new RelayCommand(_ => ClearAll(), _ => _entries.Count > 0);

        _types.Add(AllTypes);

        RefreshSummary();
        RefreshHistory();
    }

    // ---------- 生成报告 ----------

    public bool IncludeAdAudit
    {
        get => _includeAdAudit;
        set => Set(ref _includeAdAudit, value);
    }

    public bool IncludeAccounts
    {
        get => _includeAccounts;
        set => Set(ref _includeAccounts, value);
    }

    public bool IncludeSecurity
    {
        get => _includeSecurity;
        set => Set(ref _includeSecurity, value);
    }

    /// <summary>生成区的状态提示。</summary>
    public string GenerateStatus
    {
        get => _generateStatus;
        private set => Set(ref _generateStatus, value);
    }

    public string SummaryText { get; private set; } = string.Empty;

    public RelayCommand GenerateCommand { get; }

    public ICommand RefreshSummaryCommand { get; }

    public RelayCommand OpenLastReportCommand { get; }

    private string _lastReportPath = string.Empty;

    // ---------- 历史记录 ----------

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
            if (!Set(ref _selectedEntry, value))
            {
                return;
            }

            OpenReportCommand.RaiseCanExecuteChanged();
            OpenReportExternallyCommand.RaiseCanExecuteChanged();
            DeleteCommand.RaiseCanExecuteChanged();
            OnPropertyChanged(nameof(SelectedReportHint));
        }
    }

    public string SelectedType
    {
        get => _selectedType;
        set
        {
            if (Set(ref _selectedType, value))
            {
                RefreshHistory();
            }
        }
    }

    /// <summary>历史区的状态提示。</summary>
    public string HistoryStatus
    {
        get => _historyStatus;
        private set => Set(ref _historyStatus, value);
    }

    public bool HasEntries => Entries.Count > 0;

    /// <summary>历史记录条数摘要。</summary>
    public string HistorySummaryText
    {
        get => _summaryText;
        private set => Set(ref _summaryText, value);
    }

    /// <summary>
    /// 选中记录的报告状态提示。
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

    public RelayCommand RefreshHistoryCommand { get; }

    public RelayCommand OpenReportCommand { get; }

    /// <summary>用系统默认程序打开报告。</summary>
    public RelayCommand OpenReportExternallyCommand { get; }

    public RelayCommand OpenFolderCommand { get; }

    public RelayCommand DeleteCommand { get; }

    public RelayCommand ClearAllCommand { get; }

    /// <summary>
    /// 当前子页：0 = 生成报告，1 = 历史记录。
    ///
    /// 菜单里的「安全历史」需要直接落到历史子页，
    /// 否则用户点了「安全历史」却看到「生成报告」，还得自己再找一次。
    /// </summary>
    public int SelectedSectionIndex
    {
        get => _selectedSectionIndex;
        set => Set(ref _selectedSectionIndex, value);
    }

    /// <summary>子页索引常量，避免视图与 ViewModel 各写一份数字。</summary>
    public const int SectionGenerate = 0;

    public const int SectionHistory = 1;

    // ---------- 生成 ----------

    /// <summary>
    /// 刷新数据源摘要，并据「有没有数据」自动勾选模块。
    ///
    /// 默认勾选有数据的模块，是为了避免用户生成一份全空的报告；
    /// 但他仍可手动改，这里只是给一个合理的初始状态。
    /// </summary>
    public void RefreshSummary()
    {
        AdAuditResult? audit = ReportDataStore.LastAdAudit;
        int accountCount = ReportDataStore.LastAccounts.Count;
        int risky = 0;
        foreach (AdAccountCompliance account in ReportDataStore.LastAccounts)
        {
            if (account.Enabled && account.Risks.Count > 0)
            {
                risky++;
            }
        }

        int security = ReportDataStore.LastSecurityFindings.Count;

        List<string> parts = new();
        parts.Add(audit is null
            ? "域审计：未执行"
            : $"域审计：{audit.Findings.Count} 项发现（{ReportDataStore.LastAdAuditAt:MM-dd HH:mm}）");
        parts.Add(accountCount == 0
            ? "账号合规：未读取"
            : $"账号合规：{accountCount} 个账号，{risky} 个有风险");
        parts.Add(security == 0
            ? "安全检测：未执行"
            : $"安全检测：{security} 项发现（{ReportDataStore.LastSecurityTargetCount} 个目标）");

        SummaryText = string.Join("    |    ", parts);
        OnPropertyChanged(nameof(SummaryText));

        IncludeAdAudit = audit is not null;
        IncludeAccounts = accountCount > 0;
        IncludeSecurity = security > 0;
    }

    private void Generate()
    {
        if (!IncludeAdAudit && !IncludeAccounts && !IncludeSecurity)
        {
            GenerateStatus = "请至少选择一个要包含的模块。";
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = "保存安全评估报告",
            Filter = "PDF 文件 (*.pdf)|*.pdf",
            FileName = $"安全评估报告_{DateTime.Now:yyyyMMdd_HHmmss}.pdf"
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            GenerateStatus = "正在生成 PDF...";

            PdfReportService service = new();
            ReportSummary summary = service.Build(dialog.FileName, new ReportOptions
            {
                IncludeAdAudit = IncludeAdAudit,
                IncludeAccountCompliance = IncludeAccounts,
                IncludeSecurity = IncludeSecurity
            });

            _lastReportPath = dialog.FileName;
            OpenLastReportCommand.RaiseCanExecuteChanged();

            // 归档：手动生成的报告同样要进历史，否则程序一关就查不到。
            // 归档失败不能把「报告已生成」说成失败——文件确实已经在了。
            string archiveNote;
            try
            {
                ScanArchiveResult archived = new ScanHistoryService().ArchiveManualReport(dialog.FileName);
                archiveNote = archived.Succeeded
                    ? "，已归档到历史记录"
                    : $"，但归档失败（{archived.Message}）";

                if (archived.Succeeded)
                {
                    // 立刻刷新历史页，让用户切过去就能看到刚生成的这条。
                    RefreshHistory();
                }
            }
            catch (Exception exception)
            {
                archiveNote = $"，但归档失败（{exception.Message}）";
            }

            GenerateStatus = $"报告已生成：{dialog.FileName}"
                + $"（涵盖 {summary.ModuleCount} 个模块）{archiveNote}";
        }
        catch (Exception exception)
        {
            GenerateStatus = "生成失败：" + exception.Message;
        }
    }

    private void OpenLastReport()
    {
        if (_lastReportPath.Length == 0)
        {
            return;
        }

        try
        {
            // 优先用内嵌预览：不打断工作流，也不依赖机器上装了哪个 PDF 阅读器。
            if (File.Exists(_lastReportPath))
            {
                PdfViewerWindow window = new(_lastReportPath)
                {
                    Owner = Application.Current?.MainWindow
                };
                window.ShowDialog();
                return;
            }

            GenerateStatus = $"上次生成的报告已不存在：{_lastReportPath}";
            MessageBox.Show(
                $"报告文件已不存在：\r\n{_lastReportPath}\r\n\r\n"
                + "可能被移动或删除。可在「历史记录」里找其他报告。",
                "文件不存在", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception exception)
        {
            GenerateStatus = "无法打开报告：" + exception.Message;
        }
    }

    // ---------- 历史记录 ----------

    public void RefreshHistory()
    {
        try
        {
            string type = SelectedType == AllTypes ? string.Empty : SelectedType;
            List<ScanHistoryEntry> entries = AppServices.Database.GetScanHistory(type);

            Entries = new ObservableCollection<ScanHistoryEntry>(entries);
            SelectedEntry = Entries.FirstOrDefault();

            RefreshTypeOptions();

            int total = AppServices.Database.GetScanHistoryCount();
            HistorySummaryText = total == 0
                ? "暂无记录"
                : $"共 {total} 条记录" + (type.Length > 0 ? $"，当前显示 {Entries.Count} 条" : string.Empty);

            OnPropertyChanged(nameof(HasEntries));
            ClearAllCommand.RaiseCanExecuteChanged();
        }
        catch (Exception exception)
        {
            HistoryStatus = "读取历史记录失败：" + exception.Message;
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
                + "可以切到「生成报告」子页，用当前数据重新生成一份。",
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
            PdfViewerWindow window = new(SelectedEntry.ReportPath)
            {
                Owner = Application.Current?.MainWindow
            };
            window.ShowDialog();

            HistoryStatus = $"已预览：{Path.GetFileName(SelectedEntry.ReportPath)}";
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                $"无法打开报告：{exception.Message}\r\n\r\n路径：{SelectedEntry.ReportPath}",
                "打开失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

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
            HistoryStatus = $"已用外部程序打开：{Path.GetFileName(SelectedEntry.ReportPath)}";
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
        HistoryStatus = "已删除记录。";
        RefreshHistory();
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
        HistoryStatus = "历史记录已清空（PDF 文件仍保留在 reports 目录）。";
        RefreshHistory();
    }
}