using System;

namespace InnerConnect.Models;

/// <summary>域密码策略（含默认策略与细粒度 PSO）。</summary>
public sealed class AdPasswordPolicy
{
    public string Name { get; set; } = "默认域策略";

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

    public string TypeText => IsFineGrained ? "细粒度 (PSO)" : "默认域策略";

    public string MinLengthText => MinLengthReadable ? $"{MinLength} 位" : "未知";

    public string ComplexityText => !ComplexityReadable ? "未知" : (ComplexityEnabled ? "开" : "关");

    public string HistoryLengthText => HistoryLengthReadable ? $"{HistoryLength} 次" : "未知";

    public string MaxAgeText => !MaxAgeReadable
        ? "未知"
        : MaxAgeDays <= 0 ? "永不过期" : $"{MaxAgeDays} 天";

    public string LockoutThresholdText => !LockoutThresholdReadable
        ? "未知"
        : LockoutThreshold <= 0 ? "未启用" : $"{LockoutThreshold} 次";

    public string LockoutDurationText => DurationText;

    public string Summary =>
        $"最小长度 {MinLengthText} · 复杂性 {ComplexityText} · 历史 {HistoryLengthText} · "
        + $"最长使用期 {MaxAgeText} · "
        + $"锁定 {(!LockoutThresholdReadable ? "未知" : LockoutThreshold <= 0 ? "未启用" : LockoutThreshold + " 次 / " + DurationText)}";

    private string DurationText => !LockoutDurationReadable
        ? "锁定时长未知"
        : LockoutDurationMinutes <= 0
            ? "锁定至管理员解锁"
            : LockoutDurationMinutes + " 分钟";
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
    public string EffectivePolicy { get; set; } = "默认域策略";

    /// <summary>是否处于锁定状态（已按锁定时长判断是否过期）。</summary>
    public bool LockedOut { get; set; }

    /// <summary>本 DC 上的失败计数。注意：该值不跨 DC 复制，仅供参考。</summary>
    public int BadPasswordCount { get; set; }

    public bool RequiresPreauth { get; set; } = true;

    public List<string> Risks { get; } = new();

    public string RiskText => Risks.Count == 0 ? "无" : string.Join("、", Risks);

    public string StatusText => !Enabled ? "已禁用"
        : LockedOut ? "已锁定"
        : Risks.Count == 0 ? "合规"
        : "需关注";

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
                return "智能卡账号";
            }

            if (PasswordNeverExpires)
            {
                return "永不过期";
            }

            if (MustChangePassword)
            {
                return "下次登录须改";
            }

            if (PasswordExpired)
            {
                return "已过期";
            }

            return PasswordAgeDays > 0 ? $"{PasswordAgeDays} 天" : "未知";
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