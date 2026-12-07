using System;
using System.Collections.Generic;
using System.Linq;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// C：策略差距分析。把 AD 体检结果对照 CIS / 等保 2.0 常见基线要求，
/// 输出符合项、不符合项与无法判定项。只做规则映射，不连接任何目标。
///
/// 三类结论必须严格区分（这是本项目反复踩过的同一条边界）：
/// <list type="bullet">
/// <item>符合：读到了值且满足要求</item>
/// <item>不符合：读到了值且不满足要求</item>
/// <item>无法判定：属性读不到，既不能算符合也不能算不符合</item>
/// </list>
///
/// 原实现把所有"没找到发现项"一律当成符合，于是「权限不足读不到域策略」
/// 会在差距分析里显示成「符合」—— 用户看到 10 条全部绿色，以为域策略没问题。
/// 现在用 <see cref="AdFinding.IsUnknown"/> 这个机器可读标记区分，不再靠标题字符串猜。
/// </summary>
public sealed class PolicyGapService
{
    /// <summary>
    /// 基线阈值。必须与 AD 审计的告警阈值一致，否则会出现"报告说符合、基线说不符合"。
    ///
    /// 原来两边不一致：POL-03 要求历史 ≥ 24 次，但 AD 只在 &lt; 10 次时才告警，
    /// 于是 10~23 次被判为符合；POL-04 要求阈值 ≤ 10 次，AD 却在 &gt; 20 次才告警，
    /// 11~20 次被判为符合。
    /// </summary>
    internal const int BaselineMinPasswordLength = 8;

    internal const int BaselineMinHistory = 10;

    internal const int BaselineMaxLockoutThreshold = 20;

    internal const int BaselineStaleDays = 180;

    private static readonly List<PolicyRule> Rules = new()
    {
        new PolicyRule
        {
            Id = "POL-01",
            Category = "密码策略",
            Requirement = "最小密码长度不少于 8 位（推荐 12 位以上）",
            Reference = "CIS 1.1.4 / 等保 2.0 身份鉴别",
            Recommendation = "将最小长度提升到 14 位以上，并配合禁用弱口令清单。"
        },
        new PolicyRule
        {
            Id = "POL-02",
            Category = "密码策略",
            Requirement = "启用密码复杂性要求",
            Reference = "CIS 1.1.5",
            Recommendation = "启用复杂性，或改为更长的最小长度并校验泄露库。"
        },
        new PolicyRule
        {
            Id = "POL-03",
            Category = "密码策略",
            Requirement = "密码历史不少于 10 次（推荐 24 次）",
            Reference = "CIS 1.1.6",
            Recommendation = "提高历史记录数量，避免口令循环复用。"
        },
        new PolicyRule
        {
            Id = "POL-04",
            Category = "锁定策略",
            Requirement = "设置账户锁定阈值（不超过 20 次，推荐 5~10 次）",
            Reference = "CIS 1.2.1 / 等保 2.0 登录失败处理",
            Recommendation = "设置 5~10 次锁定阈值并确认帮助台解锁流程。"
        },
        new PolicyRule
        {
            Id = "POL-05",
            Category = "账号管理",
            Requirement = "不存在密码永不过期的启用账号",
            Reference = "CIS 1.1.1 / 等保 2.0",
            Recommendation = "普通账号启用有效期，服务账号迁移到 gMSA。"
        },
        new PolicyRule
        {
            Id = "POL-06",
            Category = "Kerberos",
            Requirement = "不存在未要求 Kerberos 预认证的账号",
            Reference = "CIS 2.3.4 / AS-REP Roasting 防护",
            Recommendation = "重新启用预认证，确需关闭的账号单独审批并加监控。"
        },
        new PolicyRule
        {
            Id = "POL-07",
            Category = "Kerberos",
            Requirement = "SPN 账号使用长随机口令或 gMSA",
            Reference = "Kerberoasting 防护",
            Recommendation = "服务账号口令不少于 25 位随机字符，或改用 gMSA。"
        },
        new PolicyRule
        {
            Id = "POL-08",
            Category = "账号管理",
            Requirement = "不存在超过 180 天未登录的启用账号",
            Reference = "等保 2.0 账号生命周期",
            Recommendation = "建立定期账号回收流程，及时停用闲置账号。"
        },
        new PolicyRule
        {
            Id = "POL-09",
            Category = "权限",
            Requirement = "adminCount=1 账号与当前特权组成员一致",
            Reference = "CIS 2.2.x / AdminSDHolder",
            Recommendation = "清理历史遗留标记与冗余 ACL。"
        },
        new PolicyRule
        {
            Id = "POL-10",
            Category = "委派",
            Requirement = "无不受限的委派配置",
            Reference = "CIS 2.3.x",
            Recommendation = "改用约束委派并限定目标服务。"
        }
    };

    public IReadOnlyList<PolicyRule> AllRules => Rules;

    public List<PolicyGapResult> Evaluate(AdAuditResult audit)
    {
        List<AdFinding> findings = audit.Findings;

        // 只有"整个域密码策略读取失败"或用户主动跳过该模块时，才会让全部密码类基线无法判定。
        // 单项属性读不到只影响它对应的那一条 —— 否则一个属性缺失就把
        // 其余能读到的基线也标成未知，等于用未知掩盖了已知的合规结果。
        bool passwordPolicySkipped = audit.SkippedScopes.Contains(AdAuditService.ScopePasswordPolicy, StringComparer.Ordinal);
        bool usersSkipped = audit.SkippedScopes.Contains(AdAuditService.ScopeUsers, StringComparer.Ordinal);
        bool computersSkipped = audit.SkippedScopes.Contains(AdAuditService.ScopeComputers, StringComparer.Ordinal);

        bool passwordPolicyUnreadable = passwordPolicySkipped
            || HasUnknown(findings, AdFindingKeys.CannotReadDomainPasswordPolicy, AdFindingKeys.CannotReadDomainObject);
        bool usersUnreadable = usersSkipped || HasUnknown(findings, AdFindingKeys.CannotEnumerateDomainUsers);
        bool computersUnreadable = computersSkipped || HasUnknown(findings, AdFindingKeys.CannotCountComputers);
        int staleDays = audit.StaleDaysThreshold > 0 ? audit.StaleDaysThreshold : BaselineStaleDays;

        return new List<PolicyGapResult>
        {
            EvaluateMinLength(findings, passwordPolicyUnreadable),
            EvaluateComplexity(findings, passwordPolicyUnreadable),
            EvaluateHistory(findings, passwordPolicyUnreadable),
            EvaluateLockout(findings, passwordPolicyUnreadable),
            EvaluateNeverExpires(findings, passwordPolicyUnreadable, usersUnreadable),
            EvaluateNoPreauth(findings, usersUnreadable),
            EvaluateSpn(findings, usersUnreadable),
            EvaluateStale(findings, usersUnreadable, staleDays),
            EvaluateAdminCount(findings, usersUnreadable),
            EvaluateDelegation(findings, usersUnreadable, computersUnreadable),
        };
    }

    private static PolicyGapResult Result(string id, PolicyGapStatus status, string evidence)
    {
        PolicyRule rule = Rules.First(item => item.Id == id);
        return new PolicyGapResult { Rule = rule, Status = status, Evidence = evidence };
    }

    private static PolicyGapResult Pass(string id, string evidence) =>
        Result(id, PolicyGapStatus.Passed, evidence);

    private static PolicyGapResult Fail(string id, string evidence) =>
        Result(id, PolicyGapStatus.Failed, evidence);

    private static PolicyGapResult Unknown(string id, string evidence) =>
        Result(id, PolicyGapStatus.Unknown, evidence);

    // ---------- 密码策略 ----------

    private static PolicyGapResult EvaluateMinLength(List<AdFinding> findings, bool policyUnreadable)
    {
        // AD 侧只在长度 < 8 时告警，阈值与 BaselineMinPasswordLength 一致，
        // 所以只要出现这条告警就必然不符合，不需要再判一次数值。
        AdFinding? warn = FindKnown(findings, AdFindingKeys.MinPasswordLengthTooShort);
        if (warn is not null)
        {
            return Fail("POL-01", warn.Title);
        }

        return policyUnreadable || HasUnknown(findings, AdFindingKeys.CannotReadMinPasswordLength)
            ? Unknown("POL-01", "域密码策略未读取到（属性 minPwdLength 不可读），无法判断最小长度是否达标。")
            : Pass("POL-01", $"最小密码长度不低于 {BaselineMinPasswordLength} 位。");
    }

    private static PolicyGapResult EvaluateComplexity(List<AdFinding> findings, bool policyUnreadable)
    {
        AdFinding? warn = FindKnown(findings, AdFindingKeys.PasswordComplexityDisabled);
        if (warn is not null)
        {
            return Fail("POL-02", warn.Title);
        }

        return policyUnreadable || HasUnknown(findings, AdFindingKeys.CannotReadPasswordComplexity)
            ? Unknown("POL-02", "密码复杂性设置未读取到（属性 pwdProperties 不可读），无法判断。")
            : Pass("POL-02", "密码复杂性要求已启用。");
    }

    private static PolicyGapResult EvaluateHistory(List<AdFinding> findings, bool policyUnreadable)
    {
        AdFinding? warn = FindKnown(findings, AdFindingKeys.PasswordHistoryTooShort);
        if (warn is not null)
        {
            return Fail("POL-03", warn.Title);
        }

        return policyUnreadable || HasUnknown(findings, AdFindingKeys.CannotReadPasswordHistory)
            ? Unknown("POL-03", "密码历史长度未读取到（属性 pwdHistoryLength 不可读），无法判断。")
            : Pass("POL-03", $"密码历史记录不少于 {BaselineMinHistory} 次。");
    }

    // ---------- 锁定策略 ----------

    private static PolicyGapResult EvaluateLockout(List<AdFinding> findings, bool policyUnreadable)
    {
        // 阈值读不到 → 无法判定（不能因为"没看到告警"就说符合）
        if (policyUnreadable || HasUnknown(findings, AdFindingKeys.CannotReadLockoutThreshold))
        {
            return Unknown("POL-04", "账户锁定阈值未读取到（属性 lockoutThreshold 不可读），无法判断。");
        }

        AdFinding? none = FindKnown(findings, AdFindingKeys.LockoutThresholdNotSet);
        if (none is not null)
        {
            return Fail("POL-04", "未配置锁定阈值，可无限次尝试口令。");
        }

        AdFinding? tooHigh = FindKnown(findings, AdFindingKeys.LockoutThresholdTooHigh);
        if (tooHigh is not null)
        {
            return Fail("POL-04", tooHigh.Title);
        }

        return Pass("POL-04", $"已设置锁定阈值且不超过 {BaselineMaxLockoutThreshold} 次。");
    }

    // ---------- 账号与 Kerberos ----------

    private static PolicyGapResult EvaluateNeverExpires(
        List<AdFinding> findings, bool policyUnreadable, bool usersUnreadable)
    {
        // 账号级优先于策略级：两者都是「存在永不过期」，但账号级更具体。
        AdFinding? accountLevel = FindKnown(findings, AdFindingKeys.AccountsPasswordNeverExpires);
        AdFinding? policyLevel = FindKnown(findings, AdFindingKeys.DomainPasswordNeverExpires);
        AdFinding? hit = accountLevel ?? policyLevel;
        if (hit is not null)
        {
            return Fail("POL-05", hit.Title);
        }

        if (policyUnreadable || HasUnknown(findings, AdFindingKeys.CannotReadMaxPasswordAge) || usersUnreadable)
        {
            return Unknown("POL-05", "域密码最长使用期或域用户清单未读取到，无法确认是否存在永不过期账号。");
        }

        return Pass("POL-05", "未发现密码永不过期的账号。");
    }

    private static PolicyGapResult EvaluateNoPreauth(List<AdFinding> findings, bool usersUnreadable)
    {
        AdFinding? hit = FindKnown(findings, AdFindingKeys.AccountsWithoutPreauth);
        if (hit is not null)
        {
            return Fail("POL-06", hit.Title);
        }

        return usersUnreadable
            ? Unknown("POL-06", "无法枚举域用户，无法判断是否关闭了 Kerberos 预认证。")
            : Pass("POL-06", "所有启用账号均要求 Kerberos 预认证。");
    }

    private static PolicyGapResult EvaluateSpn(List<AdFinding> findings, bool usersUnreadable)
    {
        AdFinding? hit = FindKnown(findings, AdFindingKeys.SpnKerberoastable);
        if (hit is not null)
        {
            return Fail("POL-07", hit.Title);
        }

        return usersUnreadable
            ? Unknown("POL-07", "无法枚举域用户，无法判断是否存在可 Kerberoast 的 SPN 账号。")
            : Pass("POL-07", "未发现可 Kerberoast 的 SPN 账号。");
    }

    private static PolicyGapResult EvaluateStale(List<AdFinding> findings, bool usersUnreadable, int staleDays)
    {
        // 「从未登录」与「超过 N 天未登录」都是长期未活跃，都算不符合。
        AdFinding? hit = FindKnown(findings, AdFindingKeys.StaleAccounts)
            ?? FindKnown(findings, AdFindingKeys.AccountsNeverLoggedOn);
        if (hit is not null)
        {
            return Fail("POL-08", hit.Title);
        }

        if (usersUnreadable || HasUnknown(findings, AdFindingKeys.AccountsWithUnknownPasswordOrLogon))
        {
            return Unknown("POL-08", "部分或全部账号的登录历史无法读取或未启用账号检查，无法确认是否存在长期未登录账号。");
        }

        return Pass("POL-08", $"未发现超过 {staleDays} 天未登录的启用账号。");
    }

    private static PolicyGapResult EvaluateAdminCount(List<AdFinding> findings, bool usersUnreadable)
    {
        AdFinding? hit = FindKnown(findings, AdFindingKeys.OrphanedAdminCount);
        if (hit is not null)
        {
            return Fail("POL-09", hit.Title);
        }

        return usersUnreadable
            ? Unknown("POL-09", "无法枚举域用户，无法核对 adminCount 标记残留。")
            : Pass("POL-09", "未发现 adminCount 标记残留。");
    }

    private static PolicyGapResult EvaluateDelegation(
        List<AdFinding> findings, bool usersUnreadable, bool computersUnreadable)
    {
        // 「非约束委派」才是不受限的委派；「约束委派目标」是有配置但不等于违规。
        // 账号侧与计算机侧都要看。
        AdFinding? hit = FindKnown(findings, AdFindingKeys.AccountsUnconstrainedDelegation)
            ?? FindKnown(findings, AdFindingKeys.ComputersUnconstrainedDelegation);
        if (hit is not null)
        {
            return Fail("POL-10", hit.Title);
        }

        if (usersUnreadable || computersUnreadable)
        {
            return Unknown("POL-10", "无法完整枚举域用户或域内计算机，无法确认是否存在非约束委派配置。");
        }

        return Pass("POL-10", "未发现非约束委派配置。");
    }

    // ---------- 辅助 ----------

    /// <summary>
    /// 按稳定标识查找「有实际结论」的发现项，跳过 <see cref="AdFinding.IsUnknown"/>。
    /// 这样"读不到"不会被当成告警去判定不符合，也不会被当成符合。
    /// </summary>
    private static AdFinding? FindKnown(List<AdFinding> findings, params string[] keys) =>
        findings.FirstOrDefault(item =>
            !item.IsUnknown && MatchesAnyKey(item, keys));

    private static bool HasUnknown(List<AdFinding> findings, params string[] keys) =>
        findings.Any(item => item.IsUnknown && MatchesAnyKey(item, keys));

    /// <summary>
    /// 判断发现项是否属于给定标识之一。
    ///
    /// ## 为什么要保留标题兜底
    ///
    /// <c>AdFinding.Key</c> 是后加的字段。升级前落盘的快照里它是空的，
    /// 而那些快照仍会被重新汇编成报告并跑基线比对。
    /// 若只认 Key，旧快照会「一条都匹配不上」——10 条基线全部变成
    /// 「无法判定」，用户会以为权限不足，而实际只是数据格式旧。
    ///
    /// 所以：Key 有值就只认 Key（这才是可靠路径）；Key 为空才退回标题匹配。
    /// 标题匹配只覆盖升级前就存在的那批发现项，新代码不要再往里加。
    /// </summary>
    private static bool MatchesAnyKey(AdFinding finding, params string[] keys)
    {
        if (finding.Key.Length > 0)
        {
            return keys.Contains(finding.Key, StringComparer.Ordinal);
        }

        return keys.Any(key => LegacyTitleMatches(finding.Title, key));
    }

    /// <summary>
    /// 升级前的中文标题 → 稳定标识的对应关系。
    ///
    /// 只用于没有 Key 的旧快照。新增发现项一律走 <see cref="AdFindingKeys"/>，
    /// 不要在这里补条目。
    /// </summary>
    private static bool LegacyTitleMatches(string title, string key) => key switch
    {
        AdFindingKeys.CannotReadDomainObject => title == "无法读取域对象",
        AdFindingKeys.CannotReadDomainPasswordPolicy => title == "无法读取域密码策略",
        AdFindingKeys.CannotReadMinPasswordLength => title == "无法读取最小密码长度",
        AdFindingKeys.MinPasswordLengthTooShort => title.StartsWith("最小密码长度", StringComparison.Ordinal),
        AdFindingKeys.CannotReadPasswordComplexity => title == "无法读取密码复杂性设置",
        AdFindingKeys.PasswordComplexityDisabled => title.Contains("未启用密码复杂性", StringComparison.Ordinal),
        AdFindingKeys.CannotReadPasswordHistory => title == "无法读取密码历史长度",
        AdFindingKeys.PasswordHistoryTooShort => title.StartsWith("密码历史仅记录", StringComparison.Ordinal),
        AdFindingKeys.CannotReadMaxPasswordAge => title == "无法读取密码最长使用期",
        AdFindingKeys.DomainPasswordNeverExpires => title == "域策略配置密码永不过期",
        AdFindingKeys.AccountsPasswordNeverExpires => title.Contains("密码永不过期", StringComparison.Ordinal),
        AdFindingKeys.CannotReadLockoutThreshold => title == "无法读取账户锁定阈值",
        AdFindingKeys.LockoutThresholdNotSet => title == "未设置账户锁定阈值",
        AdFindingKeys.LockoutThresholdTooHigh => title.StartsWith("账户锁定阈值偏高", StringComparison.Ordinal),
        AdFindingKeys.CannotEnumerateDomainUsers => title == "无法枚举域用户",
        AdFindingKeys.CannotCountComputers => title == "无法统计计算机数量",
        AdFindingKeys.AccountsWithoutPreauth => title.Contains("AS-REP Roastable", StringComparison.Ordinal),
        AdFindingKeys.SpnKerberoastable => title.Contains("Kerberoastable", StringComparison.Ordinal),
        AdFindingKeys.StaleAccounts => title.Contains("未登录", StringComparison.Ordinal),
        AdFindingKeys.AccountsNeverLoggedOn => title.Contains("从未登录", StringComparison.Ordinal),
        AdFindingKeys.AccountsWithUnknownPasswordOrLogon => title.Contains("登录历史", StringComparison.Ordinal),
        AdFindingKeys.OrphanedAdminCount => title.Contains("adminCount", StringComparison.Ordinal),
        AdFindingKeys.AccountsUnconstrainedDelegation => title.Contains("非约束委派", StringComparison.Ordinal),
        AdFindingKeys.ComputersUnconstrainedDelegation => title.Contains("非约束委派", StringComparison.Ordinal),
        _ => false
    };
}