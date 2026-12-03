using System;
using System.Collections.Generic;
using System.Linq;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// C：策略差距分析。把 AD 体检结果对照 CIS / 等保 2.0 常见基线要求，
/// 输出符合项与差距项。只做规则映射，不连接任何目标。
/// </summary>
public sealed class PolicyGapService
{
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
            Requirement = "密码历史不少于 24 次",
            Reference = "CIS 1.1.6",
            Recommendation = "提高历史记录数量，避免口令循环复用。"
        },
        new PolicyRule
        {
            Id = "POL-04",
            Category = "锁定策略",
            Requirement = "设置账户锁定阈值（不超过 10 次）",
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
        List<PolicyGapResult> results = new();
        Dictionary<string, AdFinding> findings = audit.Findings
            .GroupBy(item => item.Title)
            .ToDictionary(group => group.Key, group => group.First());

        results.Add(EvaluateMinLength(findings));
        results.Add(EvaluateComplexity(findings));
        results.Add(EvaluateHistory(findings));
        results.Add(EvaluateLockout(findings));
        results.Add(EvaluateNeverExpires(findings));
        results.Add(EvaluateNoPreauth(findings));
        results.Add(EvaluateSpn(findings));
        results.Add(EvaluateStale(findings));
        results.Add(EvaluateAdminCount(findings));
        results.Add(EvaluateDelegation(findings));
        return results;
    }

    private static PolicyGapResult Result(string id, bool passed, string evidence)
    {
        PolicyRule rule = Rules.First(item => item.Id == id);
        return new PolicyGapResult { Rule = rule, Passed = passed, Evidence = evidence };
    }

    private static PolicyGapResult EvaluateMinLength(Dictionary<string, AdFinding> findings)
    {
        AdFinding? finding = FindByPrefix(findings, "最小密码长度");
        if (finding is null)
        {
            return Result("POL-01", true, "未发现长度不足的告警（或策略读取失败）。");
        }

        return Result("POL-01", false, finding.Title);
    }

    private static PolicyGapResult EvaluateComplexity(Dictionary<string, AdFinding> findings)
    {
        bool failed = findings.Keys.Any(key => key.Contains("未启用密码复杂性", StringComparison.Ordinal));
        return Result("POL-02", !failed, failed ? "域策略未启用复杂性要求。" : "复杂性要求已启用。");
    }

    private static PolicyGapResult EvaluateHistory(Dictionary<string, AdFinding> findings)
    {
        AdFinding? finding = findings.Keys
            .Where(key => key.StartsWith("密码历史仅记录", StringComparison.Ordinal))
            .Select(key => findings[key])
            .FirstOrDefault();
        return Result("POL-03", finding is null, finding?.Title ?? "密码历史长度符合要求。");
    }

    private static PolicyGapResult EvaluateLockout(Dictionary<string, AdFinding> findings)
    {
        bool none = findings.ContainsKey("未设置账户锁定阈值");
        bool tooHigh = findings.Keys.Any(key => key.StartsWith("账户锁定阈值偏高", StringComparison.Ordinal));
        bool passed = !none && !tooHigh;
        string evidence = none ? "未配置锁定阈值。"
            : tooHigh ? "锁定阈值超过 10 次。"
            : "锁定策略符合要求。";
        return Result("POL-04", passed, evidence);
    }

    private static PolicyGapResult EvaluateNeverExpires(Dictionary<string, AdFinding> findings)
    {
        AdFinding? finding = findings.Keys
            .Where(key => key.Contains("密码永不过期", StringComparison.Ordinal))
            .Select(key => findings[key])
            .FirstOrDefault();
        return Result("POL-05", finding is null, finding?.Title ?? "未发现密码永不过期的启用账号。");
    }

    private static PolicyGapResult EvaluateNoPreauth(Dictionary<string, AdFinding> findings)
    {
        AdFinding? finding = findings.Keys
            .Where(key => key.Contains("AS-REP Roastable", StringComparison.Ordinal))
            .Select(key => findings[key])
            .FirstOrDefault();
        return Result("POL-06", finding is null, finding?.Title ?? "所有启用账号均要求 Kerberos 预认证。");
    }

    private static PolicyGapResult EvaluateSpn(Dictionary<string, AdFinding> findings)
    {
        AdFinding? finding = findings.Keys
            .Where(key => key.Contains("Kerberoastable", StringComparison.Ordinal))
            .Select(key => findings[key])
            .FirstOrDefault();
        return Result("POL-07", finding is null, finding?.Title ?? "未发现可 Kerberoast 的 SPN 账号。");
    }

    private static PolicyGapResult EvaluateStale(Dictionary<string, AdFinding> findings)
    {
        AdFinding? finding = findings.Keys
            .Where(key => key.Contains("未登录", StringComparison.Ordinal))
            .Select(key => findings[key])
            .FirstOrDefault();
        return Result("POL-08", finding is null, finding?.Title ?? "未发现长期未登录的启用账号。");
    }

    private static PolicyGapResult EvaluateAdminCount(Dictionary<string, AdFinding> findings)
    {
        AdFinding? finding = findings.Keys
            .Where(key => key.Contains("adminCount", StringComparison.Ordinal))
            .Select(key => findings[key])
            .FirstOrDefault();
        return Result("POL-09", finding is null, finding?.Title ?? "未发现 adminCount 标记残留。");
    }

    private static PolicyGapResult EvaluateDelegation(Dictionary<string, AdFinding> findings)
    {
        AdFinding? finding = findings.Keys
            .Where(key => key.Contains("委派", StringComparison.Ordinal))
            .Select(key => findings[key])
            .FirstOrDefault();
        return Result("POL-10", finding is null, finding?.Title ?? "未发现委派配置。");
    }

    private static AdFinding? FindByPrefix(Dictionary<string, AdFinding> findings, string prefix) =>
        findings.Keys
            .Where(key => key.StartsWith(prefix, StringComparison.Ordinal))
            .Select(key => findings[key])
            .FirstOrDefault();
}