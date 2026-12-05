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

    public string CountText => $"{Count} 台";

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
                return "未检测";
            }

            int critical = ReportDataStore.LastSecurityFindings
                .Count(f => f.Severity == SecuritySeverity.Critical);
            int high = ReportDataStore.LastSecurityFindings
                .Count(f => f.Severity == SecuritySeverity.High);

            if (critical > 0 || high > 0)
            {
                return $"{critical + high} 项高危";
            }

            return "无高危";
        }
    }

    /// <summary>解除静态事件订阅。主窗口关闭时调用。</summary>
    public void Detach()
    {
        AppEvents.HostsChanged -= OnHostsChanged;
        AppEvents.SettingsChanged -= OnHostsChanged;
        AppEvents.ConnectionLogged -= OnHostsChanged;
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
                Title = "纳管资产",
                Value = _hostTotal.ToString(),
                Hint = $"{groups.Count} 个分组",
                AccentKey = "BrushPrimary",
                TargetTab = TabIndexes.Groups
            },
            new()
            {
                Title = "在线主机",
                Value = _onlineCount.ToString(),
                Hint = portOnly > 0 ? $"另有 {portOnly} 台仅端口可达" : "Ping 响应正常",
                AccentKey = "BrushSuccess",
                TargetTab = TabIndexes.Groups
            },
            new()
            {
                Title = "可远程连接",
                Value = reachable.ToString(),
                Hint = "22 / 3389 / 23 至少一个开放",
                AccentKey = "BrushAccent",
                TargetTab = TabIndexes.Remote
            },
            new()
            {
                Title = "高危风险",
                Value = HasSecurityResult ? _riskCount.ToString() : "—",
                Hint = HasSecurityResult
                    ? $"检测于 {ReportDataStore.LastSecurityAt:MM-dd HH:mm}"
                    : "尚未执行安全检测",
                AccentKey = _riskCount > 0 ? "BrushDanger" : "BrushTextSecondary",
                TargetTab = TabIndexes.Security
            },
            new()
            {
                Title = "已过期",
                Value = _expiredCount.ToString(),
                Hint = _expiredCount > 0 ? "需要复核" : "全部在有效期内",
                AccentKey = _expiredCount > 0 ? "BrushWarning" : "BrushTextSecondary",
                TargetTab = TabIndexes.Groups
            },
            new()
            {
                Title = "识别度",
                Value = _hostTotal == 0 ? "—" : $"{withFingerprint * 100 / _hostTotal}%",
                Hint = $"指纹 {withFingerprint} 台 · MAC {withMac} 台",
                AccentKey = "BrushPrimaryLight",
                TargetTab = TabIndexes.Groups
            }
        };

        GroupSlices = BuildSlices(
            hosts.GroupBy(h => string.IsNullOrWhiteSpace(h.GroupName) ? "未分组" : h.GroupName),
            _hostTotal,
            maxItems: 8);

        SystemSlices = BuildSlices(
            hosts.GroupBy(h => string.IsNullOrWhiteSpace(h.SystemType) ? SystemTypes.Unknown : h.SystemType),
            _hostTotal,
            maxItems: 6);

        RecentConnections = AppServices.Database
            .GetConnectionLogs(string.Empty, null, null, RecentConnectionCount);

        LastRefreshText = $"统计于 {DateTime.Now:HH:mm:ss}";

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
    /// </summary>
    private static IReadOnlyList<DashboardSlice> BuildSlices(
        IEnumerable<IGrouping<string, HostInfo>> groups, int total, int maxItems)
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
                Name = name,
                Count = count,
                Percent = total == 0 ? 0 : count * 100.0 / total
            });
        }

        int restCount = ordered.Skip(maxItems).Sum(item => item.Count);
        if (restCount > 0)
        {
            slices.Add(new DashboardSlice
            {
                Name = $"其他（{ordered.Count - maxItems} 个）",
                Count = restCount,
                Percent = total == 0 ? 0 : restCount * 100.0 / total
            });
        }

        return slices;
    }
}