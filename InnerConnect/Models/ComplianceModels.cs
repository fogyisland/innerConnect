using System;

namespace InnerConnect.Models;

/// <summary>密码强度分级。</summary>
public enum PasswordStrength
{
    Unknown,
    Critical,
    Weak,
    Medium,
    Strong
}

/// <summary>
/// 离线审计结果条目。
/// 设计原则：不保存任何明文口令，只保存强度结论与可量化的特征。
/// </summary>
public sealed class OfflineAuditEntry
{
    public string Account { get; set; } = string.Empty;

    public string HashPrefix { get; set; } = string.Empty;

    public bool IsCracked { get; set; }

    public int PasswordLength { get; set; }

    public PasswordStrength Strength { get; set; } = PasswordStrength.Unknown;

    public string Pattern { get; set; } = string.Empty;

    public string SeverityText => Strength switch
    {
        PasswordStrength.Critical => "极弱",
        PasswordStrength.Weak => "弱",
        PasswordStrength.Medium => "中",
        PasswordStrength.Strong => "强",
        _ => "未破解"
    };
}

/// <summary>单次密码合规校验结果。</summary>
public sealed class PasswordCheckResult
{
    public PasswordStrength Strength { get; set; }

    public int Length { get; set; }

    public bool InLocalDictionary { get; set; }

    public bool MatchesUserName { get; set; }

    public bool OnlyDigits { get; set; }

    public bool IsCommonPattern { get; set; }

    /// <summary>HIBP 命中次数；null 表示未执行或网络不可用。</summary>
    public int? HibpCount { get; set; }

    public string HibpNote { get; set; } = string.Empty;

    public List<string> Reasons { get; } = new();

    public string StrengthText => Strength switch
    {
        PasswordStrength.Critical => "极弱",
        PasswordStrength.Weak => "弱",
        PasswordStrength.Medium => "中",
        PasswordStrength.Strong => "强",
        _ => "未知"
    };
}

/// <summary>策略合规项（对标 CIS / 等保 2.0 的常见要求）。</summary>
public sealed class PolicyRule
{
    public string Id { get; set; } = string.Empty;

    public string Category { get; set; } = string.Empty;

    public string Requirement { get; set; } = string.Empty;

    public string Reference { get; set; } = string.Empty;

    public string Recommendation { get; set; } = string.Empty;
}

/// <summary>策略合规评估结果。</summary>
public sealed class PolicyGapResult
{
    public PolicyRule Rule { get; set; } = new();

    public bool Passed { get; set; }

    public string Evidence { get; set; } = string.Empty;

    public string StatusText => Passed ? "符合" : "不符合";
}
