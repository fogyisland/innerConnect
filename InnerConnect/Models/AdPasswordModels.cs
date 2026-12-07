using System;

namespace InnerConnect.Models;

/// <summary>域密码策略（含默认策略与细粒度 PSO）。</summary>
public sealed class AdPasswordPolicy
{
    /// <summary>
    /// 策略名称。
    ///
    /// 默认值走资源字典：这是显示值，会出现在表格与报告里。
    /// </summary>
    public string Name { get; set; } = Core.LocalizationService.Get("L.AdAudit.Policy.Default");

    public string DistinguishedName { get; set; } = string.Empty;

    public int MinLength { get; set; }

    public bool MinLengthReadable { get; set; } = true;

    public bool ComplexityEnabled { get; set; }

    public bool ComplexityReadable { get; set; } = true;

    public int HistoryLength { get; set; }

    public bool HistoryLengthReadable { get; set; } = true;

    /// <summary>密码最长使用期（天）；0 表示永不过期。</summary>
    public int MaxAgeDays { get; set; }

    public bool MaxAgeReadable { get; set; } = true;

    /// <summary>锁定阈值（次）；0 表示不锁定。</summary>
    public int LockoutThreshold { get; set; }

    public bool LockoutThresholdReadable { get; set; } = true;

    /// <summary>锁定时长（分钟）；0 表示锁定直到管理员手工解锁。</summary>
    public int LockoutDurationMinutes { get; set; }

    /// <summary>
    /// lockoutDuration 是否读取成功。
    /// false 表示属性读不到（权限不足），此时 LockoutDurationMinutes 的 0 没有"永不解锁"的含义，
    /// 不能据此判定账号已永久锁定。
    /// </summary>
    public bool LockoutDurationReadable { get; set; } = true;

    /// <summary>失败计数观察窗口（分钟）。</summary>
    public int LockoutObservationMinutes { get; set; }

    public bool IsFineGrained { get; set; }

    public string TypeText => IsFineGrained
        ? Core.LocalizationService.Get("L.AdAudit.Policy.FineGrained")
        : Core.LocalizationService.Get("L.AdAudit.Policy.Default");

    public string MinLengthText => MinLengthReadable
        ? Core.LocalizationService.Format("L.AdAudit.Policy.Chars", MinLength)
        : Core.LocalizationService.Get("L.AdAudit.Policy.Unknown");

    public string ComplexityText => !ComplexityReadable
        ? Core.LocalizationService.Get("L.AdAudit.Policy.Unknown")
        : Core.LocalizationService.Get(ComplexityEnabled
            ? "L.AdAudit.Policy.On"
            : "L.AdAudit.Policy.Off");

    public string HistoryLengthText => HistoryLengthReadable
        ? Core.LocalizationService.Format("L.AdAudit.Policy.Times", HistoryLength)
        : Core.LocalizationService.Get("L.AdAudit.Policy.Unknown");

    public string MaxAgeText => !MaxAgeReadable
        ? Core.LocalizationService.Get("L.AdAudit.Policy.Unknown")
        : MaxAgeDays <= 0
            ? Core.LocalizationService.Get("L.AdAudit.Policy.NeverExpires")
            : Core.LocalizationService.Format("L.AdAudit.Policy.Days", MaxAgeDays);

    public string LockoutThresholdText => !LockoutThresholdReadable
        ? Core.LocalizationService.Get("L.AdAudit.Policy.Unknown")
        : LockoutThreshold <= 0
            ? Core.LocalizationService.Get("L.AdAudit.Policy.NotEnabled")
            : Core.LocalizationService.Format("L.AdAudit.Policy.Times", LockoutThreshold);

    public string LockoutDurationText => DurationText;

    public string Summary => Core.LocalizationService.Format(
        "L.AdAudit.Policy.Summary",
        MinLengthText,
        ComplexityText,
        HistoryLengthText,
        MaxAgeText,
        !LockoutThresholdReadable
            ? Core.LocalizationService.Get("L.AdAudit.Policy.Unknown")
            : LockoutThreshold <= 0
                ? Core.LocalizationService.Get("L.AdAudit.Policy.NotEnabled")
                : Core.LocalizationService.Format("L.AdAudit.Policy.Times", LockoutThreshold)
                    + " / " + DurationText);

    private string DurationText => !LockoutDurationReadable
        ? Core.LocalizationService.Get("L.AdAudit.Policy.LockDurationUnknown")
        : LockoutDurationMinutes <= 0
            ? Core.LocalizationService.Get("L.AdAudit.Policy.LockUntilAdmin")
            : Core.LocalizationService.Format(
                "L.AdAudit.Policy.Minutes", LockoutDurationMinutes);
}

/// <summary>一次策略读取的结果，包含 PSO 权限异常信息。</summary>
public sealed class AdPolicyReadResult
{
    public AdPasswordPolicy Default { get; set; } = new();

    public List<AdPasswordPolicy> FineGrained { get; set; } = new();

    /// <summary>PSO 读取被拒绝（多为权限不足）。此时不能断言"没有 PSO"。</summary>
    public bool FineGrainedAccessDenied { get; set; }

    public string FineGrainedNote { get; set; } = string.Empty;

    public DateTime CollectedAt { get; set; } = DateTime.Now;
}

/// <summary>单个账号的密码合规评估结果（只读）。</summary>
public sealed class AdAccountCompliance
{
    public string Account { get; set; } = string.Empty;

    public bool Enabled { get; set; }

    /// <summary>pwdLastSet = 0：下次登录必须更改密码（也可能是新建账号）。</summary>
    public bool MustChangePassword { get; set; }

    /// <summary>计算得到的密码年龄（天）。0 表示未知。</summary>
    public int PasswordAgeDays { get; set; }

    public bool PasswordExpired { get; set; }

    public bool PasswordNeverExpires { get; set; }

    /// <summary>UAC 标记 PASSWD_NOTREQD：密码非必需。</summary>
    public bool PasswordNotRequired { get; set; }

    /// <summary>UAC 标记 SMARTCARD_REQUIRED：密码为系统生成，设计上不过期。</summary>
    public bool SmartCardRequired { get; set; }

    /// <summary>账号实际生效的策略名（来自 msDS-ResultantPSO）。</summary>
    public string EffectivePolicy { get; set; } = Core.LocalizationService.Get("L.AdAudit.Policy.Default");

    /// <summary>是否处于锁定状态（已按锁定时长判断是否过期）。</summary>
    public bool LockedOut { get; set; }

    /// <summary>本 DC 上的失败计数。注意：该值不跨 DC 复制，仅供参考。</summary>
    public int BadPasswordCount { get; set; }

    public bool RequiresPreauth { get; set; } = true;

    public List<string> Risks { get; } = new();

    public string RiskText => Risks.Count == 0
        ? Core.LocalizationService.Get("L.AdAudit.Account.RiskNone")
        : string.Join("、", Risks);

    public string StatusText => !Enabled
        ? Core.LocalizationService.Get("L.AdAudit.Account.Disabled")
        : LockedOut
            ? Core.LocalizationService.Get("L.AdAudit.Account.Locked")
            : Risks.Count == 0
                ? Core.LocalizationService.Get("L.AdAudit.Account.Compliant")
                : Core.LocalizationService.Get("L.AdAudit.Account.NeedsAttention");

    public string PasswordExpiryText
    {
        get
        {
            if (!Enabled)
            {
                return "-";
            }

            if (SmartCardRequired && PasswordNeverExpires)
            {
                return Core.LocalizationService.Get("L.AdAudit.Account.SmartCard");
            }

            if (PasswordNeverExpires)
            {
                return Core.LocalizationService.Get("L.AdAudit.Policy.NeverExpires");
            }

            if (MustChangePassword)
            {
                return Core.LocalizationService.Get("L.AdAudit.Account.MustChange");
            }

            if (PasswordExpired)
            {
                return Core.LocalizationService.Get("L.AdAudit.Account.Expired");
            }

            return PasswordAgeDays > 0
                ? Core.LocalizationService.Format("L.AdAudit.Policy.Days", PasswordAgeDays)
                : Core.LocalizationService.Get("L.AdAudit.Policy.Unknown");
        }
    }
}

/// <summary>单账号许可式口令验证结果。</summary>
public sealed class PasswordVerifyResult
{
    public bool Succeeded { get; set; }

    public bool Attempted { get; set; }

    public string Message { get; set; } = string.Empty;

    public string Advice { get; set; } = string.Empty;

    public int BadPasswordBefore { get; set; }

    public int LockoutThreshold { get; set; }

    public string StrengthText { get; set; } = string.Empty;

    /// <summary>是否因安全前置条件被拒绝（未真正发起绑定）。</summary>
    public bool Blocked { get; set; }
}