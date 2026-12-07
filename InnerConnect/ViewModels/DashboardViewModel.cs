using System;
using System.Collections.Generic;
using System.Linq;
using InnerConnect.Core;
using InnerConnect.Models;

namespace InnerConnect.ViewModels;

/// <summary>
/// 首页概览的一个指标卡片。
/// </summary>
public sealed class DashboardMetric
{
    public string Title { get; init; } = string.Empty;

    public string Value { get; init; } = string.Empty;

    /// <summary>补充说明，例如「其中 3 台端口可达」。</summary>
    public string Hint { get; init; } = string.Empty;

    /// <summary>卡片左侧色条的画刷键名（对应 Themes/Tokens.xaml 里的 Brush*）。</summary>
    public string AccentKey { get; init; } = "BrushPrimary";

    /// <summary>点击卡片跳转的页签索引；null 表示不可点击。</summary>
    public int? TargetTab { get; init; }

    /// <summary>是否可点击（不可点击的卡片不带悬停效果，避免误导）。</summary>
    public bool IsClickable => TargetTab.HasValue;
}

/// <summary>
/// 分布条目（分组 / 系统类型占比）。
/// </summary>
public sealed class DashboardSlice
{
    public string Name { get; init; } = string.Empty;

    public int Count { get; init; }

    /// <summary>占总量的百分比（0~100）。</summary>
    public double Percent { get; init; }

    public string CountText => Core.LocalizationService.Format("L.Dashboard.HostCount", Count);

    public string PercentText => $"{Percent:F0}%";

    /// <summary>条形宽度（像素）。用固定上限而不是星号，条形才能在任意窗口宽度下保持比例。</summary>
    public double BarWidth => Math.Max(2, Percent * 2.2);
}

/// <summary>
/// 首页仪表盘：打开程序时先看到整体状况，再决定去哪一页。
///
/// 设计约束：
/// - **只读本机已有数据**，不做任何联网查询，避免把内网资产信息带出去。
/// - 安全发现来自 `ReportDataStore`（内存暂存），没有跑过检测时如实显示「未检测」，
///   不能把「没查过」呈现成「没风险」。
/// </summary>
public sealed class DashboardViewModel : ObservableObject
{
    private const int RecentConnectionCount = 6;
    private IReadOnlyList<DashboardMetric> _metrics = Array.Empty<DashboardMetric>();
    private IReadOnlyList<DashboardSlice> _groupSlices = Array.Empty<DashboardSlice>();
    private IReadOnlyList<DashboardSlice> _systemSlices = Array.Empty<DashboardSlice>();
    private IReadOnlyList<ConnectionLog> _recentConnections = Array.Empty<ConnectionLog>();
    private string _lastRefreshText = string.Empty;
    private int _hostTotal;
    private int _onlineCount;
    private int _riskCount;
    private int _expiredCount;

    public DashboardViewModel()
    {
        RefreshCommand = new RelayCommand(_ => Refresh());
        AppEvents.HostsChanged += OnHostsChanged;
        AppEvents.SettingsChanged += OnHostsChanged;
        AppEvents.ConnectionLogged += OnHostsChanged;

        // 语言切换后卡片标题与提示要重新生成——它们是在 Refresh() 里
        // 用当前语言拼出来的字符串，不会自动跟着资源变化。
        Core.LocalizationService.LanguageChanged += OnLanguageChanged;

        Refresh();
    }

    private void OnLanguageChanged()
    {
        // 直接重跑 Refresh：指标卡片与分布都是按当前语言现拼的。
        Refresh();
    }

    public RelayCommand RefreshCommand { get; }

    public IReadOnlyList<DashboardMetric> Metrics
    {
        get => _metrics;
        private set => Set(ref _metrics, value);
    }

    public IReadOnlyList<DashboardSlice> GroupSlices
    {
        get => _groupSlices;
        private set => Set(ref _groupSlices, value);
    }

    public IReadOnlyList<DashboardSlice> SystemSlices
    {
        get => _systemSlices;
        private set => Set(ref _systemSlices, value);
    }

    public IReadOnlyList<ConnectionLog> RecentConnections
    {
        get => _recentConnections;
        private set => Set(ref _recentConnections, value);
    }

    public string LastRefreshText
    {
        get => _lastRefreshText;
        private set => Set(ref _lastRefreshText, value);
    }

    public bool HasHosts => _hostTotal > 0;

    public bool HasGroups => _groupSlices.Count > 0;

    public bool HasSystems => _systemSlices.Count > 0;

    public bool HasConnections => _recentConnections.Count > 0;

    /// <summary>是否有安全检测结果（没有则显示「未检测」而不是「0 个风险」）。</summary>
    public bool HasSecurityResult => ReportDataStore.LastSecurityAt.HasValue;

    public string SecuritySummary
    {
        get
        {
            if (!HasSecurityResult)
            {
                return Core.LocalizationService.Get("L.Dashboard.Risk.NotScanned");
            }

            int critical = ReportDataStore.LastSecurityFindings
                .Count(f => f.Severity == SecuritySeverity.Critical);
            int high = ReportDataStore.LastSecurityFindings
                .Count(f => f.Severity == SecuritySeverity.High);

            if (critical > 0 || high > 0)
            {
                return Core.LocalizationService.Format("L.Dashboard.Risk.HighCount", critical + high);
            }

            return Core.LocalizationService.Get("L.Dashboard.Risk.None");
        }
    }

    /// <summary>解除静态事件订阅。主窗口关闭时调用。</summary>
    public void Detach()
    {
        AppEvents.HostsChanged -= OnHostsChanged;
        AppEvents.SettingsChanged -= OnHostsChanged;
        AppEvents.ConnectionLogged -= OnHostsChanged;
        Core.LocalizationService.LanguageChanged -= OnLanguageChanged;
    }

    /// <summary>状态栏用的资产总数（无主机时显示破折号，不显示 0 免得像是清空了）。</summary>
    public string HostTotalText => _hostTotal == 0 ? "—" : _hostTotal.ToString();

    /// <summary>状态栏用的在线主机数。</summary>
    public string OnlineCountText => _hostTotal == 0 ? "—" : _onlineCount.ToString();

    private void OnHostsChanged() => Refresh();

    /// <summary>
    /// 重新统计。主机数量到几千时遍历开销可忽略，但连接审计查询要限量，
    /// 否则会把整张表拉进内存。
    /// </summary>
    public void Refresh()
    {
        List<HostInfo> hosts = AppServices.Database.GetAllHosts();
        List<HostGroup> groups = AppServices.Database.GetAllGroups();

        _hostTotal = hosts.Count;
        _onlineCount = hosts.Count(h => h.IsAlive);
        _expiredCount = hosts.Count(h => h.IsExpired);

        int reachable = hosts.Count(h => h.HasConnectablePort);
        int withMac = hosts.Count(h => h.CanWake);
        int withFingerprint = hosts.Count(h => h.HasFingerprint);
        int portOnly = hosts.Count(h => !h.IsAlive && h.HasConnectablePort);

        _riskCount = ReportDataStore.LastSecurityFindings
            .Count(f => f.Severity is SecuritySeverity.Critical or SecuritySeverity.High);

        Metrics = new List<DashboardMetric>
        {
            new()
            {
                Title = Core.LocalizationService.Get("L.Dashboard.Metric.Hosts"),
                Value = _hostTotal.ToString(),
                Hint = Core.LocalizationService.Format("L.Dashboard.Metric.HostsHintGroups", groups.Count),
                AccentKey = "BrushPrimary",
                TargetTab = TabIndexes.Groups
            },
            new()
            {
                Title = Core.LocalizationService.Get("L.Dashboard.Metric.Online"),
                Value = _onlineCount.ToString(),
                Hint = portOnly > 0
                    ? Core.LocalizationService.Format("L.Dashboard.Metric.OnlineHintPortOnly", portOnly)
                    : Core.LocalizationService.Get("L.Dashboard.Metric.OnlineHintPing"),
                AccentKey = "BrushSuccess",
                TargetTab = TabIndexes.Groups
            },
            new()
            {
                Title = Core.LocalizationService.Get("L.Dashboard.Metric.Remote"),
                Value = reachable.ToString(),
                Hint = Core.LocalizationService.Get("L.Dashboard.Metric.RemoteHint"),
                AccentKey = "BrushAccent",
                TargetTab = TabIndexes.Remote
            },
            new()
            {
                Title = Core.LocalizationService.Get("L.Dashboard.Metric.Risk"),
                Value = HasSecurityResult ? _riskCount.ToString() : "—",
                Hint = HasSecurityResult
                    ? Core.LocalizationService.Format(
                        "L.Dashboard.Metric.RiskScannedAt",
                        ReportDataStore.LastSecurityAt?.ToString("MM-dd HH:mm") ?? string.Empty)
                    : Core.LocalizationService.Get("L.Dashboard.Metric.RiskNotScanned"),
                AccentKey = _riskCount > 0 ? "BrushDanger" : "BrushTextSecondary",
                TargetTab = TabIndexes.Security
            },
            new()
            {
                Title = Core.LocalizationService.Get("L.Dashboard.Metric.Expired"),
                Value = _expiredCount.ToString(),
                Hint = _expiredCount > 0
                    ? Core.LocalizationService.Get("L.Dashboard.Metric.ExpiredHint")
                    : Core.LocalizationService.Get("L.Dashboard.Metric.ExpiredHintNone"),
                AccentKey = _expiredCount > 0 ? "BrushWarning" : "BrushTextSecondary",
                TargetTab = TabIndexes.Groups
            },
            new()
            {
                Title = Core.LocalizationService.Get("L.Dashboard.Metric.Recognized"),
                Value = _hostTotal == 0 ? "—" : $"{withFingerprint * 100 / _hostTotal}%",
                Hint = Core.LocalizationService.Format("L.Dashboard.Metric.RecognizedHint", withFingerprint, withMac),
                AccentKey = "BrushPrimaryLight",
                TargetTab = TabIndexes.Groups
            }
        };

        GroupSlices = BuildSlices(
            hosts.GroupBy(h => string.IsNullOrWhiteSpace(h.GroupName)
                ? Core.LocalizationService.Get("L.Dashboard.Ungrouped")
                : h.GroupName),
            _hostTotal,
            maxItems: 8);

        // 分组键用原值（保证同一类型合并成一片），显示名在 BuildSlices 里映射。
        SystemSlices = BuildSlices(
            hosts.GroupBy(h => string.IsNullOrWhiteSpace(h.SystemType) ? SystemTypes.Unknown : h.SystemType),
            _hostTotal,
            maxItems: 6,
            Services.LocalizationSystemTypes.DisplayText);

        RecentConnections = AppServices.Database
            .GetConnectionLogs(string.Empty, null, null, RecentConnectionCount);

        LastRefreshText = Core.LocalizationService.Format(
            "L.Dashboard.RefreshedAt", DateTime.Now.ToString("HH:mm:ss"));

        OnPropertyChanged(nameof(HasHosts));
        OnPropertyChanged(nameof(HasGroups));
        OnPropertyChanged(nameof(HasSystems));
        OnPropertyChanged(nameof(HasConnections));
        OnPropertyChanged(nameof(HasSecurityResult));
        OnPropertyChanged(nameof(SecuritySummary));
        OnPropertyChanged(nameof(HostTotalText));
        OnPropertyChanged(nameof(OnlineCountText));
    }

    /// <summary>
    /// 把分组统计转成占比条目。
    ///
    /// 超过 maxItems 时把剩余的合并成「其他」，而不是直接截断——
    /// 截断会让用户以为分组只有这几个，合并则保留了总量信息。
    ///
    /// <paramref name="displayName"/> 用于把分组键（可能是落库的中文原值）
    /// 映射成当前语言的显示名；不传时直接用键本身（分组名本身就是用户填的文本）。
    /// </summary>
    private static IReadOnlyList<DashboardSlice> BuildSlices(
        IEnumerable<IGrouping<string, HostInfo>> groups,
        int total,
        int maxItems,
        Func<string, string>? displayName = null)
    {
        List<(string Name, int Count)> ordered = groups
            .Select(g => (Name: g.Key, Count: g.Count()))
            .OrderByDescending(item => item.Count)
            .ThenBy(item => item.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        List<DashboardSlice> slices = new();

        foreach ((string name, int count) in ordered.Take(maxItems))
        {
            slices.Add(new DashboardSlice
            {
                Name = displayName is null ? name : displayName(name),
                Count = count,
                Percent = total == 0 ? 0 : count * 100.0 / total
            });
        }

        int restCount = ordered.Skip(maxItems).Sum(item => item.Count);
        if (restCount > 0)
        {
            slices.Add(new DashboardSlice
            {
                Name = Core.LocalizationService.Format("L.Dashboard.OtherGroups", ordered.Count - maxItems),
                Count = restCount,
                Percent = total == 0 ? 0 : restCount * 100.0 / total
            });
        }

        return slices;
    }
}