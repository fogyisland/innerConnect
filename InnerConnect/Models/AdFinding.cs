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
    public string Category { get; set; } = string.Empty;

    public string Title { get; set; } = string.Empty;

    public FindingSeverity Severity { get; set; } = FindingSeverity.Info;

    /// <summary>属性值无法读取时为 true，用于区分"配置差"与"读不到"。</summary>
    public bool IsUnknown { get; set; }

    public string Detail { get; set; } = string.Empty;

    public string Recommendation { get; set; } = string.Empty;

    /// <summary>受影响的账号/主机/模板等对象名称（上限截断保护，供正式报告与整改台账导出）。</summary>
    public List<string> AffectedItems { get; set; } = new();

    public string SeverityText => IsUnknown ? "未知" : Severity switch
    {
        FindingSeverity.Critical => "严重",
        FindingSeverity.High => "高",
        FindingSeverity.Medium => "中",
        FindingSeverity.Low => "低",
        _ => "提示"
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

    public string RoleText => IsReadOnly ? "RODC（只读域控）" : "RWDC（可写域控）";
}

/// <summary>域信任关系基础信息（只读采集）。</summary>
public sealed class AdTrustInfo
{
    public string Partner { get; set; } = string.Empty;

    public string DirectionText { get; set; } = string.Empty;

    public bool IsWithinForest { get; set; }

    public bool SidFilteringEnabled { get; set; }

    public string TypeText => IsWithinForest ? "林内信任" : "外部/跨林信任";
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
