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
    private string _statusMessage = "漏洞库尚未同步，可点击「立即同步」下载公开的 NVD 数据。";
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

        _policy = AppServices.Database.GetVulnPolicy();
        Refresh();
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

    public string SeveritySummary
    {
        get => _severitySummary;
        private set => Set(ref _severitySummary, value);
    }

    public string TotalCountText => TotalCount == 0 ? "库为空" : $"共 {TotalCount} 条";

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
        Policy = AppServices.Database.GetVulnPolicy();
        if (!Policy.IsDue)
        {
            return;
        }

        StatusMessage = "自动更新已到期，正在后台同步…";
        await SyncAsync().ConfigureAwait(false);
    }

    /// <summary>解除静态事件订阅。</summary>
    public void Detach()
    {
        _cancellation?.Cancel();
        _cancellation?.Dispose();
        _cancellation = null;
    }

    private void Refresh()
    {
        Policy = AppServices.Database.GetVulnPolicy();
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

        return parts.Count == 0 ? "无分级条目" : string.Join("  ·  ", parts);
    }

    private async Task SyncAsync()
    {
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
        SyncMessage = "准备同步…";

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
            AppServices.Database.SaveVulnPolicy(Policy);

            StatusMessage = result.Message;

            if (!result.Succeeded && result.ImportedCount == 0)
            {
                MessageBox.Show(
                    "未能从数据源下载到任何条目。\r\n\r\n"
                    + "常见原因：\r\n"
                    + "  · 本机无法访问外网（NVD 在境外）\r\n"
                    + "  · 数据源地址不可达或被防火墙拦截\r\n"
                    + "  · 所选年份的数据尚未发布\r\n\r\n"
                    + "若内网完全隔离，可在外网机器下载后用「导入」功能离线导入。",
                    "同步失败", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
        catch (OperationCanceledException)
        {
            // 用户点停止：保留已下载的部分（SyncAsync 内部是逐年在事务外累积，
            // 取消时还没入库，因此这里如实说明"未写入"）。
            StatusMessage = "同步已停止，本次未写入任何条目。";
        }
        catch (Exception exception)
        {
            StatusMessage = $"同步失败：{exception.Message}";
            MessageBox.Show(exception.Message, "同步失败", MessageBoxButton.OK, MessageBoxImage.Error);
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
        SyncMessage = "正在停止…";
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
                "数据源地址无效。\r\n\r\n"
                + "出于安全考虑，只允许 NVD 官方的 https 地址：\r\n"
                + $"  {VulnFeedSources.NvdDefault}",
                "地址无效", MessageBoxButton.OK, MessageBoxImage.Warning);
            Policy.FeedBaseUrl = VulnFeedSources.NvdDefault;
            return;
        }

        AppServices.Database.SaveVulnPolicy(Policy);

        if (!silent)
        {
            StatusMessage = $"更新策略已保存：{Policy.NextUpdateText}。";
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
            StatusMessage = $"已添加漏洞条目：{entry.CveId}";
        }
        else
        {
            MessageBox.Show(
                $"漏洞编号 {entry.CveId} 已存在，未重复添加。\r\n\r\n"
                + "如需修改，请先删除原条目再添加。",
                "已存在", MessageBoxButton.OK, MessageBoxImage.Information);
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
            $"确定删除漏洞条目 {SelectedEntry.CveId}？\r\n\r\n"
            + "删除后，基于该条目的比对结果也会消失；下次同步会重新下载。",
            "删除漏洞条目", MessageBoxButton.OKCancel, MessageBoxImage.Warning);

        if (choice != MessageBoxResult.OK)
        {
            return;
        }

        AppServices.Database.DeleteVulnEntry(SelectedEntry.Id);
        StatusMessage = $"已删除漏洞条目：{SelectedEntry.CveId}";
        Refresh();
    }

    private void ClearAll()
    {
        MessageBoxResult choice = MessageBox.Show(
            $"确定清空全部 {TotalCount} 条漏洞记录？\r\n\r\n"
            + "清空后所有比对结果都会消失，需要重新同步或导入。",
            "清空漏洞库", MessageBoxButton.OKCancel, MessageBoxImage.Warning);

        if (choice != MessageBoxResult.OK)
        {
            return;
        }

        AppServices.Database.ClearVulnEntries();
        StatusMessage = "漏洞库已清空。";
        Refresh();
    }
}