using System;
using System.Collections.Generic;
using System.Linq;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 策略差距分析测试。
///
/// 守的是两条容易出错的方向：
/// 1. 「读不到」不能算符合 —— 原实现把所有"没找到告警"一律当符合，
///    于是权限不足读不到域策略时，10 条基线全部显示绿色，用户以为策略没问题。
/// 2. 基线标准必须与 AD 审计的告警阈值一致 —— 原来 POL-04 要求阈值 ≤10 次，
///    而 AD 只在 &gt;20 次才告警，11~20 次被判为符合。
/// </summary>
public class PolicyGapServiceTests
{
    private static AdFinding Warn(string title, FindingSeverity severity = FindingSeverity.High) => new()
    {
        Category = "密码策略",
        Title = title,
        Severity = severity,
        IsUnknown = false,
    };

    private static AdFinding Unknown(string title) => new()
    {
        Category = "密码策略",
        Title = title,
        Severity = FindingSeverity.Info,
        IsUnknown = true,
    };

    private static AdAuditResult Audit(params AdFinding[] findings) => new()
    {
        DomainName = "corp.test",
        Findings = findings.ToList(),
    };

    private static PolicyGapResult Get(List<PolicyGapResult> results, string id) =>
        results.Single(item => item.Rule.Id == id);

    // ---------- 核心：读不到不等于符合 ----------

    [Fact]
    public void 域策略整体读不到时_密码与锁定类基线全部为无法判定()
    {
        foreach (string title in new[] { "无法读取域密码策略", "无法读取域对象" })
        {
            List<PolicyGapResult> results = new PolicyGapService().Evaluate(Audit(Unknown(title)));

            foreach (string id in new[] { "POL-01", "POL-02", "POL-03", "POL-04", "POL-05" })
            {
                PolicyGapResult result = Get(results, id);
                Assert.Equal(PolicyGapStatus.Unknown, result.Status);
                Assert.False(result.Passed);   // 关键：不能算符合
                Assert.True(result.IsUnknown);

                // 显示文本走资源字典，不能写死中文——
                // 否则切到英文后这里会失败。
                Assert.Equal(
                    Core.LocalizationService.Get("L.Common.Gap.Unknown"),
                    result.StatusText);
            }
        }
    }

    [Fact]
    public void 无法枚举域用户时_所有账号与委派类基线均为无法判定()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Unknown("无法枚举域用户")));

        foreach (string id in new[] { "POL-05", "POL-06", "POL-07", "POL-08", "POL-09", "POL-10" })
        {
            Assert.Equal(PolicyGapStatus.Unknown, Get(results, id).Status);
        }
    }

    [Fact]
    public void 无法统计计算机时_非约束委派基线为无法判定()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Unknown("无法统计计算机数量")));

        Assert.Equal(PolicyGapStatus.Unknown, Get(results, "POL-10").Status);
    }

    [Fact]
    public void 部分账号无法判断登录历史时_POL08为无法判定()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Unknown("3 个账号无法判断密码或登录历史")));

        Assert.Equal(PolicyGapStatus.Unknown, Get(results, "POL-08").Status);
    }

    [Fact]
    public void 仅有当前特权组成员提示时_POL09不误报不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Warn("发现 2 个当前特权组成员账号", FindingSeverity.Info)));

        Assert.Equal(PolicyGapStatus.Passed, Get(results, "POL-09").Status);
    }

    [Fact]
    public void 成员服务器非约束委派也判POL10不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Warn("1 台非域控计算机配置了非约束委派", FindingSeverity.Critical)));

        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-10").Status);
    }

    [Fact]
    public void 用户主动取消勾选模块时_对应基线为无法判定而非符合()
    {
        AdAuditResult audit = Audit();
        audit.SkippedScopes.Add(AdAuditService.ScopePasswordPolicy);
        audit.SkippedScopes.Add(AdAuditService.ScopeComputers);

        List<PolicyGapResult> results = new PolicyGapService().Evaluate(audit);

        Assert.Equal(PolicyGapStatus.Unknown, Get(results, "POL-01").Status);
        Assert.Equal(PolicyGapStatus.Unknown, Get(results, "POL-04").Status);
        Assert.Equal(PolicyGapStatus.Unknown, Get(results, "POL-10").Status);
        // 未跳过的用户类基线（如 POL-06）仍正常判定为符合
        Assert.Equal(PolicyGapStatus.Passed, Get(results, "POL-06").Status);
    }

    [Fact]
    public void 自定义闲置天数阈值反映在POL08通过证据中()
    {
        AdAuditResult audit = Audit();
        audit.StaleDaysThreshold = 90;

        List<PolicyGapResult> results = new PolicyGapService().Evaluate(audit);

        Assert.Contains("90 天", Get(results, "POL-08").Evidence);
    }

    [Fact]
    public void 单项属性读不到时只影响对应基线()
    {
        // 只读不到 minPwdLength，其余可读且正常
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Unknown("无法读取最小密码长度")));

        Assert.Equal(PolicyGapStatus.Unknown, Get(results, "POL-01").Status);
        // 其余密码类基线没有读不到的证据，应判为符合
        Assert.Equal(PolicyGapStatus.Passed, Get(results, "POL-02").Status);
        Assert.Equal(PolicyGapStatus.Passed, Get(results, "POL-03").Status);
    }

    [Fact]
    public void 锁定阈值读不到时_POL04为无法判定()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Unknown("无法读取账户锁定阈值")));

        Assert.Equal(PolicyGapStatus.Unknown, Get(results, "POL-04").Status);
    }

    [Fact]
    public void 完全无发现项时才算全部符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(Audit());

        Assert.Equal(10, results.Count);
        Assert.All(results, item => Assert.Equal(PolicyGapStatus.Passed, item.Status));
    }

    // ---------- 不符合的判定 ----------

    [Theory]
    [InlineData("最小密码长度仅为 6 位")]
    [InlineData("最小密码长度仅为 7 位")]
    public void 最小长度不足时判不符合(string title)
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(Audit(Warn(title)));
        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-01").Status);
    }

    [Fact]
    public void 未启用复杂性时判不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(Audit(Warn("未启用密码复杂性要求")));
        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-02").Status);
    }

    [Fact]
    public void 密码历史不足时判不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(Audit(Warn("密码历史仅记录 5 次")));
        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-03").Status);
    }

    [Fact]
    public void 未设置锁定阈值时判不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(Audit(Warn("未设置账户锁定阈值")));
        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-04").Status);
    }

    [Fact]
    public void 锁定阈值偏高时判不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(Audit(Warn("账户锁定阈值偏高（25 次）")));
        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-04").Status);
    }

    // ---------- 阈值一致性（回归点） ----------

    [Fact]
    public void 基线阈值必须与AD审计阈值一致()
    {
        // 这条断言守的是"两边各写一套阈值"的老问题：
        // AD 在 >20 次时告警，基线要求 ≤20 次，两者必须是同一个数字。
        Assert.Equal(20, PolicyGapService.BaselineMaxLockoutThreshold);
        Assert.Equal(10, PolicyGapService.BaselineMinHistory);
        Assert.Equal(8, PolicyGapService.BaselineMinPasswordLength);
    }

    // ---------- 账号类 ----------

    [Fact]
    public void 密码永不过期_账号级与策略级都要判不符合()
    {
        List<PolicyGapResult> accountLevel = new PolicyGapService().Evaluate(
            Audit(Warn("3 个启用账号的密码永不过期")));
        Assert.Equal(PolicyGapStatus.Failed, Get(accountLevel, "POL-05").Status);

        List<PolicyGapResult> policyLevel = new PolicyGapService().Evaluate(
            Audit(Warn("域策略配置密码永不过期")));
        Assert.Equal(PolicyGapStatus.Failed, Get(policyLevel, "POL-05").Status);
    }

    [Fact]
    public void AS_REP可攻击账号判不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Warn("2 个启用账号未要求 Kerberos 预认证（AS-REP Roastable）")));
        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-06").Status);
    }

    [Fact]
    public void Kerberoastable账号判不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Warn("4 个账号配置了 SPN（Kerberoastable）")));
        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-07").Status);
    }

    [Fact]
    public void 长期未登录账号判不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Warn("7 个启用账号超过 180 天未登录")));
        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-08").Status);
    }

    [Fact]
    public void adminCount残留判不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Warn("12 个账号带有特权组特征（adminCount 或 memberOf）")));
        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-09").Status);
    }

    // ---------- 委派：只有"非约束"才算违规 ----------

    [Fact]
    public void 非约束委派判不符合()
    {
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Warn("2 个启用账号配置了非约束委派")));
        Assert.Equal(PolicyGapStatus.Failed, Get(results, "POL-10").Status);
    }

    [Fact]
    public void 约束委派不等于违规_不应误判不符合()
    {
        // 「配置了约束委派目标」是正常业务配置，原实现按 Contains("委派") 匹配，
        // 会把它也算成不受限委派。
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(
            Audit(Warn("3 个账号配置了约束委派目标")));
        Assert.Equal(PolicyGapStatus.Passed, Get(results, "POL-10").Status);
    }

    // ---------- Unknown 标记必须被尊重 ----------

    [Fact]
    public void 标记为Unknown的发现项不得被当成违规证据()
    {
        // 即使标题看起来像告警，IsUnknown=true 说明值没读到，不能据此判不符合。
        AdFinding suspicious = Unknown("最小密码长度仅为 0 位");
        List<PolicyGapResult> results = new PolicyGapService().Evaluate(Audit(suspicious));

        Assert.NotEqual(PolicyGapStatus.Failed, Get(results, "POL-01").Status);
    }
}