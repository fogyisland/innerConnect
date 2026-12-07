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
        PasswordStrength.Critical => Core.LocalizationService.Get("L.Common.Strength.Critical"),
        PasswordStrength.Weak => Core.LocalizationService.Get("L.Common.Strength.Weak"),
        PasswordStrength.Medium => Core.LocalizationService.Get("L.Common.Strength.Medium"),
        PasswordStrength.Strong => Core.LocalizationService.Get("L.Common.Strength.Strong"),
        _ => Core.LocalizationService.Get("L.Common.Strength.NotCracked")
    };

    /// <summary>
    /// 强度的稳定标识，供界面做配色匹配。
    ///
    /// 界面的 DataTrigger 应匹配这个值而不是 SeverityText——
    /// 后者随语言变化，语言一切换触发条件就失效（颜色不再显示）。
    /// </summary>
    public string StrengthKey => Strength switch
    {
        PasswordStrength.Critical => "Critical",
        PasswordStrength.Weak => "Weak",
        PasswordStrength.Medium => "Medium",
        PasswordStrength.Strong => "Strong",
        _ => "Unknown"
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
        PasswordStrength.Critical => Core.LocalizationService.Get("L.Common.Strength.Critical"),
        PasswordStrength.Weak => Core.LocalizationService.Get("L.Common.Strength.Weak"),
        PasswordStrength.Medium => Core.LocalizationService.Get("L.Common.Strength.Medium"),
        PasswordStrength.Strong => Core.LocalizationService.Get("L.Common.Strength.Strong"),
        _ => Core.LocalizationService.Get("L.AdAudit.Policy.Unknown")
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

/// <summary>策略合规评估结论。</summary>
public enum PolicyGapStatus
{
    /// <summary>实测值满足基线要求。</summary>
    Passed,

    /// <summary>实测值不满足基线要求。</summary>
    Failed,

    /// <summary>所需数据未能读取，既不能判符合也不能判不符合。</summary>
    Unknown
}

/// <summary>策略合规评估结果。</summary>
public sealed class PolicyGapResult
{
    public PolicyRule Rule { get; set; } = new();

    public PolicyGapStatus Status { get; set; } = PolicyGapStatus.Unknown;

    /// <summary>
    /// 是否判定为符合。
    ///
    /// 只有 <see cref="PolicyGapStatus.Passed"/> 才为 true ——
    /// 「读不到」不能算符合，这是本项目反复强调的同一条边界。
    /// 保留这个属性是因为视图用它做配色，改成三态后它只表示"通过与否"。
    /// </summary>
    public bool Passed => Status == PolicyGapStatus.Passed;

    /// <summary>是否因数据缺失而无法判定。</summary>
    public bool IsUnknown => Status == PolicyGapStatus.Unknown;

    /// <summary>是否判定为不符合。</summary>
    public bool IsFailed => Status == PolicyGapStatus.Failed;

    /// <summary>基线编号快捷属性（供视图与报告直接绑定）。</summary>
    public string Id => Rule.Id;

    /// <summary>基线要求快捷属性（供视图与报告直接绑定）。</summary>
    public string Requirement => Rule.Requirement;

    public string Evidence { get; set; } = string.Empty;

    public string StatusText => Status switch
    {
        PolicyGapStatus.Passed => Core.LocalizationService.Get("L.Common.Gap.Passed"),
        PolicyGapStatus.Failed => Core.LocalizationService.Get("L.Common.Gap.Failed"),
        _ => Core.LocalizationService.Get("L.Common.Gap.Unknown")
    };
}
