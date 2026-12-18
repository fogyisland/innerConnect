using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;

namespace InnerConnect.ViewModels;

/// <summary>
/// 漏洞库管理页。
///
/// 只负责「库本身」：下载策略、同步、条目增删查。
/// 「指纹 → 漏洞」的比对在安全检测页，本页不做任何资产侧的事，
/// 这样漏洞库的维护与资产扫描互不干扰。
///
/// 隐私边界（界面上也会如实说明）：
/// - 同步时只**下载**公开的 NVD feed，请求里不含任何内网信息；
/// - 比对全程在本机进行，不向外部发送资产清单。
/// </summary>
public sealed class VulnDatabaseViewModel : ObservableObject
{
    private readonly VulnDatabaseService _service = new();

    private ObservableCollection<VulnEntry> _entries = new();
    private VulnEntry? _selectedEntry;
    private string _searchText = string.Empty;
    private string _statusMessage = Core.LocalizationService.Get("L.VulnDb.Status.NotSynced");
    private bool _isSyncing;
    private double _syncPercent;
    private string _syncMessage = string.Empty;
    private CancellationTokenSource? _cancellation;
    private VulnUpdatePolicy _policy = new();
    private int _totalCount;
    private string _severitySummary = string.Empty;

    public VulnDatabaseViewModel()
    {
        SyncCommand = new RelayCommand(_ => _ = SyncAsync(), _ => !IsSyncing);
        StopSyncCommand = new RelayCommand(_ => StopSync(), _ => IsSyncing);
        RefreshCommand = new RelayCommand(_ => Refresh());
        SavePolicyCommand = new RelayCommand(_ => SavePolicy());
        AddEntryCommand = new RelayCommand(_ => AddEntry());
        DeleteEntryCommand = new RelayCommand(_ => DeleteEntry(), _ => SelectedEntry is not null);
        ClearAllCommand = new RelayCommand(_ => ClearAll(), _ => _totalCount > 0 && !IsSyncing);

        _policy = AppServices.VulnPolicy.Get();
        Refresh();

        Core.LocalizationService.LanguageChanged += OnLanguageChanged;
    }

    // ===== 属性 =====

    public ObservableCollection<VulnEntry> Entries
    {
        get => _entries;
        private set => Set(ref _entries, value);
    }

    public VulnEntry? SelectedEntry
    {
        get => _selectedEntry;
        set
        {
            if (Set(ref _selectedEntry, value))
            {
                DeleteEntryCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string SearchText
    {
        get => _searchText;
        set
        {
            if (Set(ref _searchText, value))
            {
                RefreshEntries();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => Set(ref _statusMessage, value);
    }

    public bool IsSyncing
    {
        get => _isSyncing;
        private set
        {
            if (Set(ref _isSyncing, value))
            {
                SyncCommand.RaiseCanExecuteChanged();
                StopSyncCommand.RaiseCanExecuteChanged();
                ClearAllCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public double SyncPercent
    {
        get => _syncPercent;
        private set => Set(ref _syncPercent, value);
    }

    public string SyncMessage
    {
        get => _syncMessage;
        private set => Set(ref _syncMessage, value);
    }

    public VulnUpdatePolicy Policy
    {
        get => _policy;
        private set => Set(ref _policy, value);
    }

    public int TotalCount
    {
        get => _totalCount;
        private set
        {
            if (Set(ref _totalCount, value))
            {
                OnPropertyChanged(nameof(TotalCountText));
                ClearAllCommand.RaiseCanExecuteChanged();
            }
        }
    }

    /// <summary>
    /// 最后同步时间的完整文案（含「上次同步：」前缀）。
    ///
    /// 不用 XAML 的 StringFormat 拼前缀——那会让前缀变成不可翻译的硬编码。
    /// </summary>
    public string LastUpdateText =>
        Core.LocalizationService.Format("L.VulnDb.LastUpdateFormat", Policy.LastUpdateText);

    public string SeveritySummary
    {
        get => _severitySummary;
        private set => Set(ref _severitySummary, value);
    }

    public string TotalCountText => TotalCount == 0
        ? Core.LocalizationService.Get("L.VulnDb.Count.Empty")
        : Core.LocalizationService.Format("L.VulnDb.Count.Total", TotalCount);

    public bool HasEntries => Entries.Count > 0;

    public IReadOnlyList<string> SeverityOptions => VulnSeverity.All;

    // ===== 命令 =====

    public RelayCommand SyncCommand { get; }

    public RelayCommand StopSyncCommand { get; }

    public RelayCommand RefreshCommand { get; }

    public RelayCommand SavePolicyCommand { get; }

    public RelayCommand AddEntryCommand { get; }

    public RelayCommand DeleteEntryCommand { get; }

    public RelayCommand ClearAllCommand { get; }

    /// <summary>
    /// 程序启动时调用：策略到期则后台同步一次。
    ///
    /// 失败只写状态栏，不弹窗——启动时的自动同步不该打断用户。
    /// </summary>
    public async Task AutoSyncIfDueAsync()
    {
        Policy = AppServices.VulnPolicy.Get();
        if (!Policy.IsDue)
        {
            return;
        }

        StatusMessage = Core.LocalizationService.Get("L.VulnDb.Status.AutoUpdateDue");
        await SyncAsync().ConfigureAwait(false);
    }

    /// <summary>解除静态事件订阅。</summary>
    public void Detach()
    {
        Core.LocalizationService.LanguageChanged -= OnLanguageChanged;
        _cancellation?.Cancel();
        _cancellation?.Dispose();
        _cancellation = null;
    }

    /// <summary>
    /// 切换语言后重算本页的代码文案。
    ///
    /// 漏洞条目的来源 / 版本区间 / 同步时间，以及策略区的提示与下次同步时间，
    /// 都是模型上的显示属性；重新读取生成新对象才会按新语言求值。
    /// 上一条状态消息是旧语言拼的，无法回译，回到初始文案。
    /// </summary>
    private void OnLanguageChanged()
    {
        StatusMessage = Core.LocalizationService.Get("L.VulnDb.Status.NotSynced");
        SyncMessage = string.Empty;
        Refresh();
    }

    private void Refresh()
    {
        Policy = AppServices.VulnPolicy.Get();
        RefreshEntries();
    }

    private void RefreshEntries()
    {
        List<VulnEntry> list = AppServices.Database.GetVulnEntries(SearchText, 500);
        Entries = new ObservableCollection<VulnEntry>(list);
        OnPropertyChanged(nameof(HasEntries));

        TotalCount = AppServices.Database.GetVulnEntryCount();
        SeveritySummary = BuildSeveritySummary();
    }

    private string BuildSeveritySummary()
    {
        if (TotalCount == 0)
        {
            return string.Empty;
        }

        Dictionary<string, int> counts = AppServices.Database.GetVulnSeverityCounts();
        List<string> parts = new();

        foreach (string severity in new[] { VulnSeverity.Critical, VulnSeverity.High, VulnSeverity.Medium, VulnSeverity.Low })
        {
            if (counts.TryGetValue(severity, out int count) && count > 0)
            {
                parts.Add($"{VulnSeverity.ToDisplay(severity)} {count}");
            }
        }

        return parts.Count == 0
            ? Core.LocalizationService.Get("L.VulnDb.Severity.None")
            : string.Join("  ·  ", parts);
    }

    private async Task SyncAsync()
    {
        // 状态栏显示「正在执行…」：漏洞库同步要下载并解析整个 feed。
        using Core.AppEvents.BusyScope _busy = Core.AppEvents.EnterBusy();
        if (IsSyncing)
        {
            return;
        }

        // 保存策略：用户刚改的间隔与年份范围应该立即生效，而不是等下次点保存。
        SavePolicy(silent: true);

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        IsSyncing = true;
        SyncPercent = 0;
        SyncMessage = Core.LocalizationService.Get("L.VulnDb.Sync.Preparing");

        Progress<VulnSyncProgress> progress = new(update =>
        {
            SyncPercent = update.Percent;
            SyncMessage = update.Message;
        });

        try
        {
            VulnSyncResult result = await _service
                .SyncAsync(Policy, progress, _cancellation.Token)
                .ConfigureAwait(true);

            Policy.LastUpdateAt = DateTime.Now;
            Policy.LastImportedCount = result.ImportedCount;
            Policy.LastUpdateStatus = result.Message;
            AppServices.VulnPolicy.Save(Policy);

            StatusMessage = result.Message;

            if (!result.Succeeded && result.ImportedCount == 0)
            {
                MessageBox.Show(
                    Core.LocalizationService.Get("L.VulnDb.Sync.NoEntries"),
                    Core.LocalizationService.Get("L.VulnDb.Sync.FailedTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
        catch (OperationCanceledException)
        {
            // 用户点停止：保留已下载的部分（SyncAsync 内部是逐年在事务外累积，
            // 取消时还没入库，因此这里如实说明"未写入"）。
            StatusMessage = Core.LocalizationService.Get("L.VulnDb.Sync.Stopped");
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.VulnDb.Sync.Failed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.VulnDb.Sync.FailedTitle"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsSyncing = false;
            _cancellation?.Dispose();
            _cancellation = null;
            Refresh();
        }
    }

    private void StopSync()
    {
        _cancellation?.Cancel();
        SyncMessage = Core.LocalizationService.Get("L.VulnDb.Sync.Stopping");
    }

    private void SavePolicy() => SavePolicy(silent: false);

    private void SavePolicy(bool silent)
    {
        // 策略字段在 UI 上可编辑，先夹紧再存，避免写入离谱的值。
        Policy.IntervalDays = Math.Clamp(Policy.IntervalDays, 1, 90);
        Policy.YearSpan = Math.Clamp(Policy.YearSpan, 1, 10);

        if (!VulnDatabaseService.IsAllowedFeedUrl(Policy.FeedBaseUrl))
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.VulnDb.Sync.InvalidSource"),
                Core.LocalizationService.Get("L.VulnDb.Sync.InvalidSourceTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
            Policy.FeedBaseUrl = VulnFeedSources.NvdDefault;
            return;
        }

        AppServices.VulnPolicy.Save(Policy);

        if (!silent)
        {
            StatusMessage = Core.LocalizationService.Format("L.VulnDb.Status.PolicySaved", Policy.NextUpdateText);
        }
    }

    private void AddEntry()
    {
        Views.VulnEntryEditorWindow window = new()
        {
            Owner = Application.Current?.MainWindow
        };

        if (window.ShowDialog() != true || window.Result is null)
        {
            return;
        }

        VulnEntry entry = window.Result;

        if (AppServices.Database.InsertVulnEntry(entry))
        {
            StatusMessage = Core.LocalizationService.Format("L.VulnDb.Status.EntryAdded", entry.CveId);
        }
        else
        {
            MessageBox.Show(
                Core.LocalizationService.Format("L.VulnDb.Entry.Exists", entry.CveId),
                Core.LocalizationService.Get("L.VulnDb.Entry.ExistsTitle"), MessageBoxButton.OK, MessageBoxImage.Information);
        }

        Refresh();
    }

    private void DeleteEntry()
    {
        if (SelectedEntry is null)
        {
            return;
        }

        MessageBoxResult choice = MessageBox.Show(
            Core.LocalizationService.Format("L.VulnDb.Entry.DeleteConfirm", SelectedEntry.CveId),
            Core.LocalizationService.Get("L.VulnDb.Entry.DeleteTitle"), MessageBoxButton.OKCancel, MessageBoxImage.Warning);

        if (choice != MessageBoxResult.OK)
        {
            return;
        }

        AppServices.Database.DeleteVulnEntry(SelectedEntry.Id);
        StatusMessage = Core.LocalizationService.Format("L.VulnDb.Status.EntryDeleted", SelectedEntry.CveId);
        Refresh();
    }

    private void ClearAll()
    {
        MessageBoxResult choice = MessageBox.Show(
            Core.LocalizationService.Format("L.VulnDb.ClearAll.Confirm", TotalCount),
            Core.LocalizationService.Get("L.VulnDb.ClearAll.Title"), MessageBoxButton.OKCancel, MessageBoxImage.Warning);

        if (choice != MessageBoxResult.OK)
        {
            return;
        }

        AppServices.Database.ClearVulnEntries();
        StatusMessage = Core.LocalizationService.Get("L.VulnDb.Status.Cleared");
        Refresh();
    }
}
