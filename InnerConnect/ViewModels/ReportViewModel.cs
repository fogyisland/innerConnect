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
    /// <summary>
    /// 「全部类型」的稳定标识（与显示文本分离）。
    ///
    /// 筛选下拉显示的是随语言变化的文字，判断用的是这个标识——
    /// 两者混在一个字符串里，切到英文后筛选会全部落空。
    /// </summary>
    private const string AllTypes = "__ALLTYPES__";

    // 综合报告汇编（持久化快照列表）
    private readonly ObservableCollection<SelectableSnapshotItem> _snapshots = new();
    private bool _includeAdAudit = true;
    private bool _includePolicyGap = true;
    private bool _includeAccounts = true;
    private bool _includePasswordAudit = true;
    private bool _includeSecurity = true;
    private string _organizationName = string.Empty;
    private string _reportId = string.Empty;
    private string _assessorName = Environment.UserName;
    private string _classification = Core.LocalizationService.Get("L.Report.Classification.Default");
    private string _scopeDescription = string.Empty;
    private string _generateStatus = Core.LocalizationService.Get("L.Report.Status.GenerateReady");

    // 历史记录
    private readonly ObservableCollection<string> _types = new();
    private ObservableCollection<ScanHistoryEntry> _entries = new();
    private ScanHistoryEntry? _selectedEntry;
    private string _selectedType = string.Empty;
    private string _historyStatus = Core.LocalizationService.Get("L.Report.Status.HistoryReady");
    private string _summaryText = Core.LocalizationService.Get("L.Report.Status.NoRecords");

    private int _selectedSectionIndex;

    public ReportViewModel()
    {
        GenerateCommand = new RelayCommand(_ => Generate());
        ExportRemediationCommand = new RelayCommand(_ => ExportRemediationCsv());
        RefreshSummaryCommand = new RelayCommand(_ => RefreshSummary());
        SelectLatestPerModuleCommand = new RelayCommand(_ => SelectLatestPerModule(), _ => _snapshots.Count > 0);
        SelectAllSnapshotsCommand = new RelayCommand(_ => SetAllSnapshotsSelected(true), _ => _snapshots.Count > 0);
        ClearSnapshotSelectionCommand = new RelayCommand(_ => SetAllSnapshotsSelected(false), _ => _snapshots.Count > 0);
        DeleteSelectedSnapshotsCommand = new RelayCommand(_ => DeleteSelectedSnapshots(), _ => _snapshots.Any(s => s.IsSelected));
        OpenLastReportCommand = new RelayCommand(_ => OpenLastReport(), _ => _lastReportPath.Length > 0);

        RefreshHistoryCommand = new RelayCommand(_ => RefreshHistory());
        OpenReportCommand = new RelayCommand(_ => OpenReport(), _ => SelectedEntry is not null);
        OpenReportExternallyCommand = new RelayCommand(
            _ => OpenReportExternally(),
            _ => SelectedEntry is not null && SelectedEntry.HasReport);
        OpenFolderCommand = new RelayCommand(_ => OpenReportFolder());
        DeleteCommand = new RelayCommand(_ => DeleteSelected(), _ => SelectedEntry is not null);
        ClearAllCommand = new RelayCommand(_ => ClearAll(), _ => _entries.Count > 0);

        _types.Add(Core.LocalizationService.Get("L.Report.Filter.AllTypes"));

        // 界面状态是现拼的，切语言时要重算。
        Core.LocalizationService.LanguageChanged += OnLanguageChanged;

        RefreshSummary();
        RefreshHistory();
    }

    // ---------- 生成报告 ----------

    public bool IncludeAdAudit
    {
        get => _includeAdAudit;
        set => Set(ref _includeAdAudit, value);
    }

    public bool IncludePolicyGap
    {
        get => _includePolicyGap;
        set => Set(ref _includePolicyGap, value);
    }

    public bool IncludeAccounts
    {
        get => _includeAccounts;
        set => Set(ref _includeAccounts, value);
    }

    public bool IncludePasswordAudit
    {
        get => _includePasswordAudit;
        set => Set(ref _includePasswordAudit, value);
    }

    public bool IncludeSecurity
    {
        get => _includeSecurity;
        set => Set(ref _includeSecurity, value);
    }

    public string OrganizationName
    {
        get => _organizationName;
        set => Set(ref _organizationName, value);
    }

    public string ReportId
    {
        get => _reportId;
        set => Set(ref _reportId, value);
    }

    public string AssessorName
    {
        get => _assessorName;
        set => Set(ref _assessorName, value);
    }

    /// <summary>
    /// 解除静态事件订阅。主窗口关闭时调用。
    /// </summary>
    public void Detach()
    {
        Core.LocalizationService.LanguageChanged -= OnLanguageChanged;
    }

    /// <summary>
    /// 语言切换后重算现拼的界面状态。
    ///
    /// 字段初始值在构造时给定（那时语言包可能还没装上，只能给中文兜底），
    /// 切语言后必须重算，否则这些文案会一直停在旧语言。
    /// </summary>
    private void OnLanguageChanged()
    {
        _classification = Core.LocalizationService.Get("L.Report.Classification.Default");
        _generateStatus = Core.LocalizationService.Get("L.Report.Status.GenerateReady");
        _historyStatus = Core.LocalizationService.Get("L.Report.Status.HistoryReady");

        OnPropertyChanged(nameof(Classification));
        OnPropertyChanged(nameof(GenerateStatus));
        OnPropertyChanged(nameof(HistoryStatus));
    }

    /// <summary>
    /// 生成范围说明（供报告封面与归档使用）。
    /// </summary>
    public string ScopeSummary
    {
        get => _scopeSummary;
        private set => Set(ref _scopeSummary, value);
    }

    private string _scopeSummary = string.Empty;

    public string Classification
    {
        get => _classification;
        set => Set(ref _classification, value);
    }

    public string ScopeDescription
    {
        get => _scopeDescription;
        set => Set(ref _scopeDescription, value);
    }

    /// <summary>生成区的状态提示。</summary>
    public string GenerateStatus
    {
        get => _generateStatus;
        private set => Set(ref _generateStatus, value);
    }

    public string SummaryText { get; private set; } = string.Empty;

    public ObservableCollection<SelectableSnapshotItem> Snapshots => _snapshots;

    public bool HasSnapshots => _snapshots.Count > 0;

    public RelayCommand GenerateCommand { get; }

    public RelayCommand ExportRemediationCommand { get; }

    public ICommand RefreshSummaryCommand { get; }

    public RelayCommand SelectLatestPerModuleCommand { get; }

    public RelayCommand SelectAllSnapshotsCommand { get; }

    public RelayCommand ClearSnapshotSelectionCommand { get; }

    public RelayCommand DeleteSelectedSnapshotsCommand { get; }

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
                return Core.LocalizationService.Get("L.Report.Hint.NoReport");
            }

            if (!File.Exists(SelectedEntry.ReportPath))
            {
                return Core.LocalizationService.Get("L.Report.Hint.FileGone");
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
    /// 刷新持久化快照列表（重启不丢失）。
    /// 首次加载时自动勾选每类模块的最新一条，后续刷新保留用户的勾选状态。
    /// </summary>
    public void RefreshSummary()
    {
        HashSet<string> previouslySelected = _snapshots
            .Where(item => item.IsSelected)
            .Select(item => item.Snapshot.Id)
            .ToHashSet(StringComparer.Ordinal);
        bool isInitialLoad = _snapshots.Count == 0;

        List<SavedReportSnapshot> loaded = new ReportSnapshotStore().LoadAll();
        _snapshots.Clear();

        HashSet<SnapshotModuleKind> selectedKindsOnInit = new();
        foreach (SavedReportSnapshot snap in loaded)
        {
            bool select = isInitialLoad
                ? selectedKindsOnInit.Add(snap.Kind)
                : previouslySelected.Contains(snap.Id);

            SelectableSnapshotItem item = new(snap, select, UpdateSelectionSummary);
            _snapshots.Add(item);
        }

        OnPropertyChanged(nameof(HasSnapshots));
        SelectLatestPerModuleCommand.RaiseCanExecuteChanged();
        SelectAllSnapshotsCommand.RaiseCanExecuteChanged();
        ClearSnapshotSelectionCommand.RaiseCanExecuteChanged();
        UpdateSelectionSummary();
    }

    private void SelectLatestPerModule()
    {
        HashSet<SnapshotModuleKind> seen = new();
        foreach (SelectableSnapshotItem item in _snapshots)
        {
            item.SetSelectedSilent(seen.Add(item.Snapshot.Kind));
        }

        UpdateSelectionSummary();
    }

    private void SetAllSnapshotsSelected(bool selected)
    {
        foreach (SelectableSnapshotItem item in _snapshots)
        {
            item.SetSelectedSilent(selected);
        }

        UpdateSelectionSummary();
    }

    private void DeleteSelectedSnapshots()
    {
        List<SelectableSnapshotItem> targets = _snapshots.Where(s => s.IsSelected).ToList();
        if (targets.Count == 0)
        {
            return;
        }

        MessageBoxResult choice = MessageBox.Show(
            Core.LocalizationService.Format("L.Report.Snapshot.DeleteConfirm", targets.Count),
            Core.LocalizationService.Get("L.Report.Snapshot.DeleteTitle"), MessageBoxButton.OKCancel, MessageBoxImage.Warning);
        if (choice != MessageBoxResult.OK)
        {
            return;
        }

        ReportSnapshotStore store = new();
        foreach (SelectableSnapshotItem item in targets)
        {
            store.Delete(item.Snapshot.Id);
            _snapshots.Remove(item);
        }

        OnPropertyChanged(nameof(HasSnapshots));
        SelectLatestPerModuleCommand.RaiseCanExecuteChanged();
        SelectAllSnapshotsCommand.RaiseCanExecuteChanged();
        ClearSnapshotSelectionCommand.RaiseCanExecuteChanged();
        UpdateSelectionSummary();
        GenerateStatus = Core.LocalizationService.Format("L.Report.Status.SnapshotsDeleted", targets.Count);
    }

    private void UpdateSelectionSummary()
    {
        DeleteSelectedSnapshotsCommand.RaiseCanExecuteChanged();

        List<SavedReportSnapshot> selected = _snapshots
            .Where(item => item.IsSelected)
            .Select(item => item.Snapshot)
            .ToList();

        if (_snapshots.Count == 0)
        {
            // 若磁盘尚无快照但内存中有临时数据，仍做如实提示。
            bool hasMemory = ReportDataStore.LastAdAudit is not null
                || ReportDataStore.LastSecurityFindings.Count > 0
                || ReportDataStore.LastOfflineAuditEntries.Count > 0;
            SummaryText = hasMemory
                ? Core.LocalizationService.Get("L.Report.Status.NoSnapshotInMemory")
                : Core.LocalizationService.Get("L.Report.Status.NoSnapshotAtAll");
            OnPropertyChanged(nameof(SummaryText));
            return;
        }

        if (selected.Count == 0)
        {
            SummaryText = Core.LocalizationService.Format("L.Report.Status.PickAtLeastOne", _snapshots.Count);
            OnPropertyChanged(nameof(SummaryText));
            return;
        }

        // 分组按 Kind 枚举（稳定），显示才用 KindText（随语言变化）。
        var kindCounts = selected
            .GroupBy(s => s.Kind)
            .Select(g => Core.LocalizationService.Format(
                "L.Report.Status.KindCount", g.First().KindText, g.Count()));

        SummaryText = Core.LocalizationService.Format("L.Report.Status.Selected",
            selected.Count, _snapshots.Count, string.Join(" · ", kindCounts));
        OnPropertyChanged(nameof(SummaryText));
    }

    private (ReportInputData Data, string ScopeSummary) CollectSelectedInputData()
    {
        List<SavedReportSnapshot> selected = _snapshots
            .Where(item => item.IsSelected)
            .Select(item => item.Snapshot)
            .ToList();

        if (selected.Count > 0)
        {
            ReportInputData merged = ReportSnapshotStore.MergeSnapshots(selected);
            string scope = Core.LocalizationService.Format("L.Report.Scope.Compiled", selected.Count,
                string.Join("、", selected.GroupBy(s => s.Kind)
                    .Select(g => Core.LocalizationService.Format(
                        "L.Report.Status.KindCount", g.First().KindText, g.Count()))));
            return (merged, scope);
        }

        return (ReportInputData.FromMemoryStore(), Core.LocalizationService.Get("L.Report.Scope.CompiledDefault"));
    }

    private ReportOptions BuildReportOptions() => new()
    {
        IncludeAdAudit = IncludeAdAudit,
        IncludePolicyGap = IncludePolicyGap,
        IncludeAccountCompliance = IncludeAccounts,
        IncludePasswordAudit = IncludePasswordAudit,
        IncludeSecurity = IncludeSecurity,
        OrganizationName = OrganizationName,
        ReportId = ReportId,
        AssessorName = AssessorName,
        Classification = Classification,
        ScopeDescription = ScopeDescription
    };

    private void Generate()
    {
        // 状态栏显示「正在执行…」：生成 PDF 要跑一会儿。
        using Core.AppEvents.BusyScope _busy = Core.AppEvents.EnterBusy();
        (ReportInputData input, string archiveScope) = CollectSelectedInputData();
        bool hasAnyData = input.AdAudit is not null
            || input.Accounts.Count > 0
            || input.OfflineEntries.Count > 0
            || input.SecurityFindings.Count > 0;

        if (!hasAnyData)
        {
            GenerateStatus = _snapshots.Count > 0
                ? Core.LocalizationService.Get("L.Report.Status.NeedSnapshot")
                : Core.LocalizationService.Get("L.Report.Status.NothingToCompile");
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.Report.SaveDialog.Title"),
            Filter = Core.LocalizationService.Get("L.Report.SaveDialog.Filter"),
            FileName = Core.LocalizationService.Format("L.Report.SaveFileName", DateTime.Now.ToString("yyyyMMdd_HHmmss"))
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            GenerateStatus = Core.LocalizationService.Get("L.Report.Status.Generating");

            PdfReportService service = new();
            ReportSummary summary = service.BuildFromData(dialog.FileName, BuildReportOptions(), input);

            _lastReportPath = dialog.FileName;
            OpenLastReportCommand.RaiseCanExecuteChanged();

            string archiveNote;
            try
            {
                ScanArchiveResult archived = new ScanHistoryService()
                    .ArchiveManualReport(dialog.FileName, summary, archiveScope);
                archiveNote = archived.Succeeded
                    ? Core.LocalizationService.Get("L.Report.Status.Archived")
                    : Core.LocalizationService.Format("L.Report.Status.ArchiveFailed", archived.Message);

                if (archived.Succeeded)
                {
                    RefreshHistory();
                }
            }
            catch (Exception exception)
            {
                archiveNote = Core.LocalizationService.Format("L.Report.Status.ArchiveFailed", exception.Message);
            }

            GenerateStatus = Core.LocalizationService.Format(
                "L.Report.Status.Generated",
                dialog.FileName, summary.ReportId, summary.OverallRiskLevel,
                summary.RemediationCount, archiveNote);
        }
        catch (Exception exception)
        {
            GenerateStatus = Core.LocalizationService.Format("L.Report.Status.GenerateFailed", exception.Message);
        }
    }

    private void ExportRemediationCsv()
    {
        (ReportInputData input, _) = CollectSelectedInputData();
        bool hasAnyData = input.AdAudit is not null
            || input.Accounts.Count > 0
            || input.OfflineEntries.Count > 0
            || input.SecurityFindings.Count > 0;

        if (!hasAnyData)
        {
            GenerateStatus = _snapshots.Count > 0
                ? Core.LocalizationService.Get("L.Report.Status.NeedSnapshot")
                : Core.LocalizationService.Get("L.Report.Status.NothingToExport");
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.Report.ExportDialog.Title"),
            Filter = Core.LocalizationService.Get("L.Report.ExportDialog.Filter"),
            FileName = Core.LocalizationService.Format("L.Report.ExportFileName", DateTime.Now.ToString("yyyyMMdd_HHmmss"))
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            PdfReportService service = new();
            int count = service.ExportRemediationCsvFromData(dialog.FileName, BuildReportOptions(), input);
            GenerateStatus = count == 0
                ? Core.LocalizationService.Format("L.Report.Status.ExportedEmpty", dialog.FileName)
                : Core.LocalizationService.Format("L.Report.Status.Exported", dialog.FileName, count);
        }
        catch (Exception exception)
        {
            GenerateStatus = Core.LocalizationService.Format("L.Report.Status.ExportFailed", exception.Message);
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

            GenerateStatus = Core.LocalizationService.Format("L.Report.Status.LastReportGone", _lastReportPath);
            MessageBox.Show(
                Core.LocalizationService.Format("L.Report.FileGoneBody", _lastReportPath),
                Core.LocalizationService.Get("L.Report.FileNotFound.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception exception)
        {
            GenerateStatus = Core.LocalizationService.Format("L.Report.Status.CannotOpen", exception.Message);
        }
    }

    // ---------- 历史记录 ----------

    public void RefreshHistory()
    {
        try
        {
            string type = SelectedType == Core.LocalizationService.Get("L.Report.Filter.AllTypes")
                ? string.Empty
                : SelectedType;
            List<ScanHistoryEntry> entries = AppServices.Database.GetScanHistory(type);

            Entries = new ObservableCollection<ScanHistoryEntry>(entries);
            SelectedEntry = Entries.FirstOrDefault();

            RefreshTypeOptions();

            int total = AppServices.Database.GetScanHistoryCount();
            HistorySummaryText = total == 0
                ? Core.LocalizationService.Get("L.Report.Count.None")
                : Core.LocalizationService.Format("L.Report.Count.Total", total)
                + (type.Length > 0 ? Core.LocalizationService.Format("L.Report.Count.Filtered", Entries.Count) : string.Empty);

            OnPropertyChanged(nameof(HasEntries));
            ClearAllCommand.RaiseCanExecuteChanged();
        }
        catch (Exception exception)
        {
            HistoryStatus = Core.LocalizationService.Format("L.Report.Status.HistoryLoadFailed", exception.Message);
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

        // 「全部类型」这一项是界面文案，走资源；其余是数据库里的扫描类型
        // （安全检测、漏洞扫描…），是业务数据，保持原值。
        _types.Add(Core.LocalizationService.Get("L.Report.Filter.AllTypes"));
        foreach (string type in existing)
        {
            _types.Add(type);
        }

        // 之前选中的类型若已不存在，回落到「全部类型」。
        _selectedType = _types.Contains(previous) ? previous : _types[0];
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
                Core.LocalizationService.Get("L.Report.NoReport.Body"),
                Core.LocalizationService.Get("L.Report.NoReport.Title"), MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        if (!File.Exists(SelectedEntry.ReportPath))
        {
            MessageBox.Show(
                Core.LocalizationService.Format("L.Report.FileGoneBody2", SelectedEntry.ReportPath),
                Core.LocalizationService.Get("L.Report.FileNotFound.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            PdfViewerWindow window = new(SelectedEntry.ReportPath)
            {
                Owner = Application.Current?.MainWindow
            };
            window.ShowDialog();

            HistoryStatus = Core.LocalizationService.Format("L.Report.Status.Previewed", Path.GetFileName(SelectedEntry.ReportPath));
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                Core.LocalizationService.Format("L.Report.OpenFailed.Body", exception.Message, SelectedEntry.ReportPath),
                Core.LocalizationService.Get("L.Report.OpenFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OpenReportExternally()
    {
        if (SelectedEntry is null || !SelectedEntry.HasReport)
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Report.NothingToOpen"), Core.LocalizationService.Get("L.Report.NoReport.Title"),
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        if (!File.Exists(SelectedEntry.ReportPath))
        {
            MessageBox.Show(
                Core.LocalizationService.Format("L.Report.FileGoneBody2", SelectedEntry.ReportPath),
                Core.LocalizationService.Get("L.Report.FileNotFound.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = SelectedEntry.ReportPath,
                UseShellExecute = true
            });
            HistoryStatus = Core.LocalizationService.Format("L.Report.Status.OpenedExternally", Path.GetFileName(SelectedEntry.ReportPath));
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                Core.LocalizationService.Format("L.Report.OpenFailed.Body", exception.Message, SelectedEntry.ReportPath),
                Core.LocalizationService.Get("L.Report.OpenFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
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
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Report.Status.FolderOpenFailed"),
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
            Core.LocalizationService.Get("L.Report.DeleteRecordConfirm"),
            Core.LocalizationService.Get("L.Report.DeleteRecord.Title"), MessageBoxButton.OKCancel, MessageBoxImage.Warning);

        if (choice != MessageBoxResult.OK)
        {
            return;
        }

        AppServices.Database.DeleteScanHistory(SelectedEntry.Id);
        HistoryStatus = Core.LocalizationService.Get("L.Report.Status.RecordDeleted");
        RefreshHistory();
    }

    private void ClearAll()
    {
        MessageBoxResult choice = MessageBox.Show(
            Core.LocalizationService.Format("L.Report.ClearHistoryConfirm", Entries.Count),
            Core.LocalizationService.Get("L.Report.ClearHistory.Title"), MessageBoxButton.OKCancel, MessageBoxImage.Warning);

        if (choice != MessageBoxResult.OK)
        {
            return;
        }

        AppServices.Database.ClearScanHistory();
        HistoryStatus = Core.LocalizationService.Get("L.Report.Status.HistoryCleared");
        RefreshHistory();
    }
}

/// <summary>综合报告汇编列表中可勾选的检查快照项。</summary>
public sealed class SelectableSnapshotItem : ObservableObject
{
    private readonly Action _onSelectionChanged;
    private bool _isSelected;

    public SelectableSnapshotItem(SavedReportSnapshot snapshot, bool isSelected, Action onSelectionChanged)
    {
        Snapshot = snapshot;
        _isSelected = isSelected;
        _onSelectionChanged = onSelectionChanged;
    }

    public SavedReportSnapshot Snapshot { get; }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (Set(ref _isSelected, value))
            {
                _onSelectionChanged();
            }
        }
    }

    public void SetSelectedSilent(bool value) => Set(ref _isSelected, value, nameof(IsSelected));

    public string CapturedAtText => Snapshot.CapturedAtText;
    public string KindText => Snapshot.KindText;
    public string Title => Snapshot.Title;
    public string ScopeSummary => Snapshot.ScopeSummary;
    public string RiskSummary => Snapshot.RiskSummary;
}
