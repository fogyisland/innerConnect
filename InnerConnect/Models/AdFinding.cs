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

    public string SeverityText => IsUnknown ? "未知" : Severity switch
    {
        FindingSeverity.Critical => "严重",
        FindingSeverity.High => "高",
        FindingSeverity.Medium => "中",
        FindingSeverity.Low => "低",
        _ => "提示"
    };
}

/// <summary>一次 AD 体检的完整结果。</summary>
public sealed class AdAuditResult
{
    public string DomainController { get; set; } = string.Empty;

    public string DomainName { get; set; } = string.Empty;

    public string BaseDn { get; set; } = string.Empty;

    public int UserCount { get; set; }

    public int GroupCount { get; set; }

    public int ComputerCount { get; set; }

    public DateTime CollectedAt { get; set; } = DateTime.Now;

    public List<AdFinding> Findings { get; set; } = new();
}
