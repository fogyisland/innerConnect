using System;

namespace InnerConnect.Models;

/// <summary>AD 体检发现项的严重级别。</summary>
public enum FindingSeverity
{
    Info,
    Low,
    Medium,
    High,
    Critical
}

/// <summary>
/// AD 安全体检的一条发现。全部为只读检测结论，不包含任何密码或凭据。
/// </summary>
public sealed class AdFinding
{
    /// <summary>
    /// 发现项的稳定标识（见 <see cref="AdFindingKeys"/>）。
    ///
    /// ## 为什么需要它
    ///
    /// <c>PolicyGapService</c> 原本靠 <see cref="Title"/> 的中文字面量识别发现项
    /// （<c>title.StartsWith("最小密码长度")</c> 之类）。标题一旦随语言变化，
    /// 基线比对会**静默**失效——表现为「10 条基线全部无法判定」或「全部判成符合」，
    /// 程序不崩、界面正常，只是结论错了。
    ///
    /// 现在匹配一律走 <c>Key</c>；<c>Key</c> 为空说明是旧快照，
    /// 调用方退回按标题匹配以保持向后兼容。
    /// </summary>
    public string Key { get; set; } = string.Empty;

    public string Category { get; set; } = string.Empty;

    public string Title { get; set; } = string.Empty;

    public FindingSeverity Severity { get; set; } = FindingSeverity.Info;

    /// <summary>属性值无法读取时为 true，用于区分"配置差"与"读不到"。</summary>
    public bool IsUnknown { get; set; }

    public string Detail { get; set; } = string.Empty;

    public string Recommendation { get; set; } = string.Empty;

    /// <summary>受影响的账号/主机/模板等对象名称（上限截断保护，供正式报告与整改台账导出）。</summary>
    public List<string> AffectedItems { get; set; } = new();

    /// <summary>
    /// 严重级别的显示文本。
    ///
    /// 走资源字典而不是硬编码中文：界面上有 DataTrigger 按这个值匹配配色
    /// （<c>Value="严重"</c>），若显示文本随语言变化而触发条件不变，
    /// 切到英文后颜色就失效了。
    /// </summary>
    public string SeverityText => IsUnknown
        ? Core.LocalizationService.Get("L.Common.Severity.Unknown")
        : Severity switch
        {
            FindingSeverity.Critical => Core.LocalizationService.Get("L.Common.Severity.Critical"),
            FindingSeverity.High => Core.LocalizationService.Get("L.Common.Severity.High"),
            FindingSeverity.Medium => Core.LocalizationService.Get("L.Common.Severity.Medium"),
            FindingSeverity.Low => Core.LocalizationService.Get("L.Common.Severity.Low"),
            _ => Core.LocalizationService.Get("L.Common.Severity.Info")
        };

    /// <summary>
    /// 严重级别的稳定标识，供界面做配色匹配。
    ///
    /// 界面的 DataTrigger 应匹配这个值而不是 SeverityText——
    /// 后者随语言变化，一旦语言切换，触发条件就失效（颜色不再生效）。
    /// </summary>
    public string SeverityKey => IsUnknown
        ? "Unknown"
        : Severity switch
        {
            FindingSeverity.Critical => "Critical",
            FindingSeverity.High => "High",
            FindingSeverity.Medium => "Medium",
            FindingSeverity.Low => "Low",
            _ => "Info"
        };
}

/// <summary>域控制器基础信息（只读采集，供正式报告与版本风险评估）。</summary>
public sealed class AdDomainControllerInfo
{
    public string Name { get; set; } = string.Empty;

    public string DnsHostName { get; set; } = string.Empty;

    public string OperatingSystem { get; set; } = string.Empty;

    public string OperatingSystemVersion { get; set; } = string.Empty;

    public bool IsReadOnly { get; set; }

    public string RoleText => IsReadOnly
        ? Core.LocalizationService.Get("L.Common.Dc.Rodc")
        : Core.LocalizationService.Get("L.Common.Dc.Rwdc");
}

/// <summary>域信任关系基础信息（只读采集）。</summary>
public sealed class AdTrustInfo
{
    public string Partner { get; set; } = string.Empty;

    public string DirectionText { get; set; } = string.Empty;

    public bool IsWithinForest { get; set; }

    public bool SidFilteringEnabled { get; set; }

    public string TypeText => IsWithinForest
        ? Core.LocalizationService.Get("L.Common.Trust.InForest")
        : Core.LocalizationService.Get("L.Common.Trust.External");
}

/// <summary>一次 AD 体检的完整结果。</summary>
public sealed class AdAuditResult
{
    public string DomainController { get; set; } = string.Empty;

    public string DomainName { get; set; } = string.Empty;

    public string BaseDn { get; set; } = string.Empty;

    public string DomainFunctionalLevel { get; set; } = string.Empty;

    public string ForestFunctionalLevel { get; set; } = string.Empty;

    public int? MachineAccountQuota { get; set; }

    public bool? RecycleBinEnabled { get; set; }

    public int UserCount { get; set; }

    public int GroupCount { get; set; }

    public int ComputerCount { get; set; }

    public List<AdDomainControllerInfo> DomainControllers { get; set; } = new();

    public List<AdTrustInfo> Trusts { get; set; } = new();

    /// <summary>本次审计实际启用的检查项清单（供报告与基线差距如实记录范围）。</summary>
    public List<string> EnabledScopes { get; set; } = new();

    /// <summary>用户主动取消勾选的检查项，防止基线对照把“未查”误判为“符合”。</summary>
    public List<string> SkippedScopes { get; set; } = new();

    /// <summary>本次审计使用的长期未登录判定阈值（天）。</summary>
    public int StaleDaysThreshold { get; set; } = 180;

    /// <summary>本次审计使用的 krbtgt 密码轮换判定阈值（天）。</summary>
    public int KrbtgtRotationDaysThreshold { get; set; } = 180;

    public DateTime CollectedAt { get; set; } = DateTime.Now;

    public List<AdFinding> Findings { get; set; } = new();
}
