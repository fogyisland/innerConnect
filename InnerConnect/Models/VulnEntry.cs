using System;
using System.Collections.Generic;
using InnerConnect.Core;

namespace InnerConnect.Models;

/// <summary>
/// 一条漏洞记录。
///
/// 版本匹配用「产品 + 版本范围」表达，而不是存 CPE 字符串：
/// CPE 原文解析起来冗长，而比对时真正需要的只是
/// 「哪个厂商的哪个产品、哪些版本受影响」。
/// </summary>
public sealed class VulnEntry : ObservableObject
{
    private string _cveId = string.Empty;
    private string _severity = VulnSeverity.Unknown;
    private double _cvssScore;
    private string _description = string.Empty;
    private string _vendor = string.Empty;
    private string _product = string.Empty;
    private string _versionStart = string.Empty;
    private string _versionEnd = string.Empty;
    private bool _startInclusive = true;
    private bool _endInclusive;
    private DateTime? _publishedAt;
    private string _source = SourceManual;
    private DateTime _createdAt = DateTime.Now;

    /// <summary>手动录入条目的来源原值（会落库，不能翻译）。</summary>
    public const string SourceManual = "手动";

    /// <summary>同步入库条目的来源原值。</summary>
    public const string SourceNvd = "NVD";

    public int Id { get; set; }

    public string CveId
    {
        get => _cveId;
        set => Set(ref _cveId, value);
    }

    /// <summary>严重级别，取值见 <see cref="VulnSeverity"/>。</summary>
    public string Severity
    {
        get => _severity;
        set
        {
            if (Set(ref _severity, value))
            {
                OnPropertyChanged(nameof(SeverityText));
                OnPropertyChanged(nameof(SeverityKey));
            }
        }
    }

    public double CvssScore
    {
        get => _cvssScore;
        set => Set(ref _cvssScore, value);
    }

    public string Description
    {
        get => _description;
        set => Set(ref _description, value);
    }

    /// <summary>厂商名（来自 CPE 的 vendor 段，已小写化）。</summary>
    public string Vendor
    {
        get => _vendor;
        set => Set(ref _vendor, value);
    }

    /// <summary>产品名（来自 CPE 的 product 段，已小写化）。</summary>
    public string Product
    {
        get => _product;
        set => Set(ref _product, value);
    }

    /// <summary>受影响版本下界，空串表示不限。</summary>
    public string VersionStart
    {
        get => _versionStart;
        set
        {
            if (Set(ref _versionStart, value))
            {
                OnPropertyChanged(nameof(VersionRangeText));
            }
        }
    }

    /// <summary>受影响版本上界，空串表示不限。</summary>
    public string VersionEnd
    {
        get => _versionEnd;
        set
        {
            if (Set(ref _versionEnd, value))
            {
                OnPropertyChanged(nameof(VersionRangeText));
            }
        }
    }

    /// <summary>下界是否含等号。</summary>
    public bool StartInclusive
    {
        get => _startInclusive;
        set
        {
            if (Set(ref _startInclusive, value))
            {
                OnPropertyChanged(nameof(VersionRangeText));
            }
        }
    }

    /// <summary>上界是否含等号。</summary>
    public bool EndInclusive
    {
        get => _endInclusive;
        set
        {
            if (Set(ref _endInclusive, value))
            {
                OnPropertyChanged(nameof(VersionRangeText));
            }
        }
    }

    public DateTime? PublishedAt
    {
        get => _publishedAt;
        set => Set(ref _publishedAt, value);
    }

    /// <summary>来源：NVD / 手动 / 导入文件。</summary>
    public string Source
    {
        get => _source;
        set => Set(ref _source, value);
    }

    /// <summary>
    /// 来源的显示文本。
    ///
    /// <see cref="Source"/> 会落库（手动 / NVD），所以原值不翻译；
    /// 界面显示时把「手动」映射成当前语言，其余（如 NVD）原样显示。
    /// </summary>
    public string SourceText => string.Equals(Source, SourceManual, StringComparison.Ordinal)
        ? Core.LocalizationService.Get("L.Vuln.Source.Manual", Source)
        : Source;

    public DateTime CreatedAt
    {
        get => _createdAt;
        set => Set(ref _createdAt, value);
    }

    /// <summary>界面展示用的严重级别中文名。</summary>
    public string SeverityText => VulnSeverity.ToDisplay(_severity);

    /// <summary>严重级别对应的画刷资源键，交给 ResourceKeyToBrush 转换。</summary>
    public string SeverityKey => VulnSeverity.ToBrushKey(_severity);

    public string CvssText => CvssScore <= 0 ? "—" : CvssScore.ToString("F1");

    public string PublishedText => PublishedAt?.ToString("yyyy-MM-dd") ?? "—";

    /// <summary>
    /// 版本范围的可读描述。
    /// 「≥ 8.0」「&lt; 8.9」「全部版本」三种形态，
    /// 让用户在列表里一眼看出这条漏洞管哪些版本。
    /// </summary>
    public string VersionRangeText
    {
        get
        {
            bool hasStart = !string.IsNullOrWhiteSpace(VersionStart);
            bool hasEnd = !string.IsNullOrWhiteSpace(VersionEnd);

            if (!hasStart && !hasEnd)
            {
                return Core.LocalizationService.Get("L.VulnEntry.AllVersions");
            }

            string start = hasStart ? $"{(StartInclusive ? "≥" : ">")} {VersionStart}" : string.Empty;
            string end = hasEnd ? $"{(EndInclusive ? "≤" : "<")} {VersionEnd}" : string.Empty;

            if (hasStart && hasEnd)
            {
                return Core.LocalizationService.Format("L.VulnEntry.RangeAnd", start, end);
            }

            return hasStart ? start : end;
        }
    }

    public string ProductText =>
        string.IsNullOrWhiteSpace(Vendor) ? Product : $"{Vendor} / {Product}";
}

/// <summary>
/// 漏洞严重级别取值。
///
/// 用字符串常量而不是枚举：数据库里存的是文本，
/// 枚举在跨层传递时容易因"未知值"抛异常，而字符串可以原样读回。
/// </summary>
public static class VulnSeverity
{
    public const string Critical = "Critical";
    public const string High = "High";
    public const string Medium = "Medium";
    public const string Low = "Low";
    public const string Info = "Info";
    public const string Unknown = "Unknown";

    public static readonly string[] All = { Critical, High, Medium, Low, Info, Unknown };

    /// <summary>
    /// 把 CVSS 评分换算成级别（NVD 的官方分档）。
    /// 9.0+ 严重、7.0+ 高、4.0+ 中、0.1+ 低、0 为无。
    /// </summary>
    public static string FromCvss(double score) => score switch
    {
        >= 9.0 => Critical,
        >= 7.0 => High,
        >= 4.0 => Medium,
        >= 0.1 => Low,
        _ => Unknown
    };

    /// <summary>
    /// 级别的显示文本。
    ///
    /// 走资源字典：这个值只用于展示，**不能拿来做筛选匹配**——
    /// 筛选必须比 <see cref="VulnSeverity"/> 的英文常量（Critical/High/…），
    /// 否则切到英文后下拉框选「High」却拿它去比中文「高危」，一条都筛不出来。
    /// </summary>
    public static string ToDisplay(string severity) => severity switch
    {
        Critical => Core.LocalizationService.Get("L.Vuln.Severity.Critical"),
        High => Core.LocalizationService.Get("L.Vuln.Severity.High"),
        Medium => Core.LocalizationService.Get("L.Vuln.Severity.Medium"),
        Low => Core.LocalizationService.Get("L.Vuln.Severity.Low"),
        Info => Core.LocalizationService.Get("L.Vuln.Severity.Info"),
        _ => Core.LocalizationService.Get("L.Vuln.Severity.Unknown")
    };

    public static string ToBrushKey(string severity) => severity switch
    {
        Critical => "BrushDanger",
        High => "BrushWarning",
        Medium => "BrushWarningText",
        Low => "BrushTextSecondary",
        _ => "BrushTextSecondary"
    };

    /// <summary>排序权重：严重排最前。</summary>
    public static int Rank(string severity) => severity switch
    {
        Critical => 0,
        High => 1,
        Medium => 2,
        Low => 3,
        Info => 4,
        _ => 5
    };
}

/// <summary>
/// 漏洞库自动更新策略。
///
/// 只描述"什么时候、从哪里、下多少"，不保存任何下载内容。
/// </summary>
public sealed class VulnUpdatePolicy : ObservableObject
{
    private bool _autoUpdateEnabled;
    private int _intervalDays = 7;
    private int _yearSpan = 3;
    private string _feedBaseUrl = VulnFeedSources.NvdDefault;
    private string _vendorFilter = string.Empty;
    private DateTime? _lastUpdateAt;
    private string _lastUpdateStatus = Core.LocalizationService.Get("L.VulnEntry.NeverSynced");
    private int _lastImportedCount;

    /// <summary>是否启用自动更新。</summary>
    public bool AutoUpdateEnabled
    {
        get => _autoUpdateEnabled;
        set => Set(ref _autoUpdateEnabled, value);
    }

    /// <summary>自动更新间隔（天）。1~90。</summary>
    public int IntervalDays
    {
        get => _intervalDays;
        set => Set(ref _intervalDays, value);
    }

    /// <summary>每次下载最近多少年的数据。1~10。</summary>
    public int YearSpan
    {
        get => _yearSpan;
        set => Set(ref _yearSpan, value);
    }

    /// <summary>feed 基础地址（不含年份与文件名）。</summary>
    public string FeedBaseUrl
    {
        get => _feedBaseUrl;
        set => Set(ref _feedBaseUrl, value);
    }

    /// <summary>
    /// 厂商/产品筛选关键字，逗号分隔（如 <c>microsoft, openssh</c>）。
    ///
    /// 空串表示不过滤（同步全量）。
    ///
    /// 设置后同步时只保留 vendor 或 product 含任一关键字的条目，
    /// 并且**丢弃没有产品名的条目**——那些条目（占 NVD 全量约三成，
    /// 源于 NIST 的 CVE 富化积压）永远无法与任何主机匹配，只占空间。
    /// 换关键字需要重新同步：过滤发生在流式解析阶段，原始数据不落盘。
    /// </summary>
    public string VendorFilter
    {
        get => _vendorFilter;
        set
        {
            if (Set(ref _vendorFilter, value))
            {
                OnPropertyChanged(nameof(HasVendorFilter));
                OnPropertyChanged(nameof(VendorFilterHint));
            }
        }
    }

    /// <summary>是否启用了厂商筛选。</summary>
    public bool HasVendorFilter => !string.IsNullOrWhiteSpace(VendorFilter);

    public string VendorFilterHint => HasVendorFilter
        ? Core.LocalizationService.Format("L.VulnEntry.FilterHintOn", VendorFilter)
        : Core.LocalizationService.Get("L.VulnEntry.FilterHintOff");

    public DateTime? LastUpdateAt
    {
        get => _lastUpdateAt;
        set
        {
            if (Set(ref _lastUpdateAt, value))
            {
                OnPropertyChanged(nameof(LastUpdateText));
                OnPropertyChanged(nameof(NextUpdateText));
                OnPropertyChanged(nameof(IsDue));
            }
        }
    }

    public string LastUpdateStatus
    {
        get => _lastUpdateStatus;
        set => Set(ref _lastUpdateStatus, value);
    }

    public int LastImportedCount
    {
        get => _lastImportedCount;
        set => Set(ref _lastImportedCount, value);
    }

    public string LastUpdateText => LastUpdateAt?.ToString("yyyy-MM-dd HH:mm:ss")
        ?? Core.LocalizationService.Get("L.VulnEntry.LastUpdateNever");

    /// <summary>
    /// 是否已到更新时机。
    ///
    /// 从未同步过算"到期"：用户启用自动更新后应该立刻拉一次，
    /// 而不是等到下一个周期才发现库里是空的。
    /// </summary>
    public bool IsDue
    {
        get
        {
            if (!AutoUpdateEnabled)
            {
                return false;
            }

            if (!LastUpdateAt.HasValue)
            {
                return true;
            }

            return DateTime.Now - LastUpdateAt.Value >= TimeSpan.FromDays(Math.Max(1, IntervalDays));
        }
    }

    public string NextUpdateText
    {
        get
        {
            if (!AutoUpdateEnabled)
            {
                return Core.LocalizationService.Get("L.VulnEntry.AutoUpdateOff");
            }

            if (!LastUpdateAt.HasValue)
            {
                return Core.LocalizationService.Get("L.VulnEntry.SyncOnNextStart");
            }

            DateTime next = LastUpdateAt.Value.AddDays(Math.Max(1, IntervalDays));
            return next <= DateTime.Now
                ? Core.LocalizationService.Get("L.VulnEntry.DueOnNextStart")
                : Core.LocalizationService.Format("L.VulnEntry.ScheduledAt", next);
        }
    }
}

/// <summary>可用的漏洞数据源。</summary>
public static class VulnFeedSources
{
    /// <summary>
    /// NVD 官方按年 feed。
    /// 完整地址形如 <c>{Base}nvdcve-2.0-{year}.json.gz</c>。
    /// </summary>
    public const string NvdDefault = "https://nvd.nist.gov/feeds/json/cve/2.0/";

    public static readonly string[] Available = { NvdDefault };
}
