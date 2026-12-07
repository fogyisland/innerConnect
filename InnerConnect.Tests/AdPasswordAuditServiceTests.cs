using System;
using System.Reflection;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// AD 口令合规服务的回归测试。
///
/// 覆盖三处曾经出错、且出错方向都不安全的地方：
/// 1. "会话级去重"依赖实例字段，但服务每次操作都 new，集合恒为空，
///    用户连续点几次就能把账号推到锁定阈值。
/// 2. 锁定时长读不到时被当成 0（= 永不解锁），会误报账号仍在锁定中。
/// 3. pwdLastSet 读不到时被当成 0，会误报「下次登录须更改密码」。
/// </summary>
public class AdPasswordAuditServiceTests
{
    private static readonly MethodInfo IsStillLockedMethod =
        typeof(AdPasswordAuditService).GetMethod("IsStillLocked", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 IsStillLocked 方法");

    [Fact]
    public void 已尝试账号集合_是进程级的_不受实例生命周期影响()
    {
        FieldInfo field = typeof(AdPasswordAuditService)
            .GetField("AttemptedAccounts", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException("未找到 AttemptedAccounts 字段");

        Assert.True(field.IsStatic, "去重集合必须是静态的，否则服务每次 new 都会丢失记录");

        // 两次不同实例应共享同一份记录
        AdPasswordAuditService.ResetAttemptedAccounts();

        var set = (System.Collections.Generic.HashSet<string>)field.GetValue(null)!;
        Assert.Empty(set);
    }

    [Fact]
    public void ResetAttemptedAccounts_能清空记录()
    {
        AdPasswordAuditService.ResetAttemptedAccounts();

        FieldInfo field = typeof(AdPasswordAuditService)
            .GetField("AttemptedAccounts", BindingFlags.NonPublic | BindingFlags.Static)!;
        var set = (System.Collections.Generic.HashSet<string>)field.GetValue(null)!;

        Assert.Empty(set);
    }

    [Fact]
    public void 锁定时长为零_判定为锁定直到管理员解锁()
    {
        var policy = new AdPasswordPolicy
        {
            LockoutDurationMinutes = 0,
            LockoutDurationReadable = true
        };

        bool locked = InvokeIsStillLocked(DateTime.UtcNow.AddMinutes(-5), policy);

        Assert.True(locked);
    }

    [Fact]
    public void 锁定时长可读且未超期_判定为仍在锁定()
    {
        var policy = new AdPasswordPolicy
        {
            LockoutDurationMinutes = 30,
            LockoutDurationReadable = true
        };

        Assert.True(InvokeIsStillLocked(DateTime.UtcNow.AddMinutes(-5), policy));
        Assert.False(InvokeIsStillLocked(DateTime.UtcNow.AddMinutes(-45), policy));
    }

    [Fact]
    public void 锁定时长读不到_退回用观察窗口判断_而不是当成永久锁定()
    {
        var policy = new AdPasswordPolicy
        {
            LockoutDurationMinutes = 0,
            LockoutDurationReadable = false,
            LockoutObservationMinutes = 15
        };

        // 观察窗口内：保守认为仍锁定（拒绝验证是安全的）
        Assert.True(InvokeIsStillLocked(DateTime.UtcNow.AddMinutes(-5), policy));

        // 超出观察窗口：不能报"永久锁定"，否则账号永远被标成锁定中
        Assert.False(InvokeIsStillLocked(DateTime.UtcNow.AddMinutes(-30), policy));
    }

    [Fact]
    public void 时间间隔为longMinValue时不抛溢出异常()
    {
        Assert.Null(AdPasswordAuditService.FileTimeToDays(long.MinValue));
        Assert.Null(AdPasswordAuditService.FileTimeToMinutes(long.MinValue));
        Assert.Null(AdPasswordAuditService.FileTimeToDays(0));
        Assert.Null(AdPasswordAuditService.FileTimeToMinutes(0));
    }

    [Theory]
    [InlineData("TRUE", true)]
    [InlineData("true", true)]
    [InlineData("1", true)]
    [InlineData("FALSE", false)]
    [InlineData("false", false)]
    [InlineData("0", false)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void ParseLdapBool_正确解析PSO布尔字符串(string? raw, bool? expected)
    {
        Assert.Equal(expected, AdPasswordAuditService.ParseLdapBool(raw));
    }

    [Fact]
    public void BuildCanonicalAccountKey_优先使用DN避免同账号不同写法绕过去重()
    {
        string key1 = AdPasswordAuditService.BuildCanonicalAccountKey(
            "CN=Alice,CN=Users,DC=corp,DC=local", "alice", "alice");
        string key2 = AdPasswordAuditService.BuildCanonicalAccountKey(
            "CN=Alice,CN=Users,DC=corp,DC=local", "alice", "alice@corp.local");

        Assert.Equal(key1, key2);
    }

    [Fact]
    public void 域密码策略属性读不到时_显示未知而非零或关闭()
    {
        var policy = new AdPasswordPolicy
        {
            MinLengthReadable = false,
            ComplexityReadable = false,
            HistoryLengthReadable = false,
            MaxAgeReadable = false,
            LockoutThresholdReadable = false,
            LockoutDurationReadable = false
        };

        Assert.Equal(
            Core.LocalizationService.Get("L.AdAudit.Policy.Unknown"),
            policy.MinLengthText);
        Assert.Equal(
            Core.LocalizationService.Get("L.AdAudit.Policy.Unknown"),
            policy.ComplexityText);
        Assert.Equal(
            Core.LocalizationService.Get("L.AdAudit.Policy.Unknown"),
            policy.HistoryLengthText);
        Assert.Equal(
            Core.LocalizationService.Get("L.AdAudit.Policy.Unknown"),
            policy.MaxAgeText);
        Assert.Equal(
            Core.LocalizationService.Get("L.AdAudit.Policy.Unknown"),
            policy.LockoutThresholdText);
        Assert.Equal(
            Core.LocalizationService.Get("L.AdAudit.Policy.LockDurationUnknown"),
            policy.LockoutDurationText);

        // 「读不到」不能显示成具体数值或状态——
        // 那会让用户以为配置真的是 0 天、永不过期。
        Assert.DoesNotContain(
            Core.LocalizationService.Get("L.AdAudit.Policy.NeverExpires"),
            policy.Summary);
        Assert.DoesNotContain(
            Core.LocalizationService.Get("L.AdAudit.Policy.NotEnabled"),
            policy.Summary);
    }

    private static bool InvokeIsStillLocked(DateTime lockedAtUtc, AdPasswordPolicy policy) =>
        (bool)IsStillLockedMethod.Invoke(null, new object[] { lockedAtUtc, policy })!;
}
