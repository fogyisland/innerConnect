using System.Collections;
using System.Reflection;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// AD 审计回归测试。
///
/// 重点覆盖复查中发现的 P0/P1：
/// - whenCreated 是 GeneralizedTime 字符串，不是 FILETIME；解析失败会让两条检测永久失效。
/// - 锁定阈值必须与观察窗口一起评估；时间属性读不到要区分"未知"与"配置差"。
/// - FormatSamples 显示的必须是实际命中数，不是样本数。
///
/// 这些成员是 private static，用反射调用，与 SchemaMigrationTests 的做法一致。
/// </summary>
public class AdAuditServiceTests
{
    private static readonly MethodInfo ParseGeneralizedTimeMethod =
        typeof(AdAuditService).GetMethod("ParseGeneralizedTime", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 ParseGeneralizedTime 方法");

    private static readonly MethodInfo AddPasswordPolicyFindingsMethod =
        typeof(AdAuditService).GetMethod("AddPasswordPolicyFindings", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 AddPasswordPolicyFindings 方法");

    private static readonly MethodInfo FormatSamplesMethod =
        typeof(AdAuditService).GetMethod("FormatSamples", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 FormatSamples 方法");

    #region whenCreated 解析（P0）

    [Fact]
    public void ParseGeneralizedTime_AD标准格式_解析为UTC()
    {
        DateTime? value = InvokeParse("20241201123456.0Z");

        Assert.NotNull(value);
        Assert.Equal(DateTimeKind.Utc, value.Value.Kind);
        Assert.Equal(new DateTime(2024, 12, 1, 12, 34, 56, DateTimeKind.Utc), value.Value);
    }

    [Fact]
    public void ParseGeneralizedTime_无小数位格式_仍可解析()
    {
        DateTime? value = InvokeParse("20241201123456Z");

        Assert.NotNull(value);
        Assert.Equal(new DateTime(2024, 12, 1, 12, 34, 56, DateTimeKind.Utc), value.Value);
    }

    [Fact]
    public void ParseGeneralizedTime_空值或非法_返回null()
    {
        Assert.Null(InvokeParse(null));
        Assert.Null(InvokeParse(string.Empty));
        Assert.Null(InvokeParse("not-a-time"));
        // FILETIME 整数不是合法 GeneralizedTime，这正是老实现的错误输入。
        Assert.Null(InvokeParse("133456789012345678"));
    }

    #endregion

    #region 锁定观察窗口与时间属性（P1）

    [Fact]
    public void AddPasswordPolicy_观察窗口过大_报中风险()
    {
        object reading = NewPolicyReading();
        Set(reading, "LockoutThreshold", 5);
        Set(reading, "LockoutObservationMinutes", 2880);
        Set(reading, "MaxAgeReadable", true);
        Set(reading, "LockoutDurationReadable", true);

        List<AdFinding> findings = InvokePolicyFindings(reading);

        Assert.Contains(findings, f => f.Category == "锁定策略" && f.Title.Contains("观察窗口")
            && f.Severity == FindingSeverity.Medium);
    }

    [Fact]
    public void AddPasswordPolicy_阈值正常但观察窗口读不到_报未知()
    {
        object reading = NewPolicyReading();
        Set(reading, "LockoutThreshold", 5);
        Set(reading, "MaxAgeReadable", true);
        Set(reading, "LockoutDurationReadable", true);

        List<AdFinding> findings = InvokePolicyFindings(reading);

        Assert.Contains(findings, f => f.IsUnknown && f.Title.Contains("观察窗口"));
    }

    [Fact]
    public void AddPasswordPolicy_maxPwdAge读不到_报未知而非静默通过()
    {
        object reading = NewPolicyReading();
        Set(reading, "LockoutDurationReadable", true);

        List<AdFinding> findings = InvokePolicyFindings(reading);

        Assert.Contains(findings, f => f.IsUnknown && f.Title.Contains("最长使用期"));
    }

    [Fact]
    public void AddPasswordPolicy_lockoutDuration读不到_报未知()
    {
        object reading = NewPolicyReading();
        Set(reading, "MaxAgeReadable", true);

        List<AdFinding> findings = InvokePolicyFindings(reading);

        Assert.Contains(findings, f => f.IsUnknown && f.Title.Contains("锁定时长"));
    }

    [Fact]
    public void AddPasswordPolicy_永不过期且观察窗口合理_不误报未知()
    {
        object reading = NewPolicyReading();
        Set(reading, "PasswordNeverExpires", true);
        Set(reading, "MaxAgeReadable", true);
        Set(reading, "LockoutThreshold", 5);
        Set(reading, "LockoutObservationMinutes", 15);
        Set(reading, "LockoutDurationReadable", true);
        Set(reading, "LockoutUntilAdmin", true);

        List<AdFinding> findings = InvokePolicyFindings(reading);

        Assert.Contains(findings, f => f.Title.Contains("永不过期"));
        // 只断言新补的两个时间类判定没有误报；长度/复杂性等属性未设置仍会报 Unknown，属预期。
        Assert.DoesNotContain(findings, f => f.IsUnknown &&
            (f.Title.Contains("最长使用期") || f.Title.Contains("锁定时长") || f.Title.Contains("观察窗口")));
    }

    #endregion

    #region 采样展示（P2）

    [Fact]
    public void FormatSamples_总数大于样本_按总数显示剩余()
    {
        IList users = NewUserList();
        // 真实契约：样本最多 30 条。总数 100 时样本会有 30 条，展示前 8 条。
        for (int i = 1; i <= 30; i++)
        {
            users.Add(NewUser($"user{i}"));
        }

        string text = (string)FormatSamplesMethod.Invoke(null, new object[] { users, 100 })!;

        Assert.Contains("user1", text);
        Assert.Contains("另有 92 个", text);
    }

    [Fact]
    public void FormatSamples_总数不超过8_不显示剩余()
    {
        IList users = NewUserList();
        users.Add(NewUser("user1"));

        string text = (string)FormatSamplesMethod.Invoke(null, new object[] { users, 5 })!;

        Assert.DoesNotContain("另有", text);
    }

    #endregion

    #region 反射辅助

    private static DateTime? InvokeParse(string? raw) =>
        (DateTime?)ParseGeneralizedTimeMethod.Invoke(null, new object?[] { raw });

    private static object NewPolicyReading()
    {
        Type type = typeof(AdAuditService).GetNestedType("PolicyReading", BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("未找到 PolicyReading 类型");
        return Activator.CreateInstance(type, nonPublic: true)!;
    }

    private static void Set(object target, string property, object value)
    {
        target.GetType().GetProperty(property, BindingFlags.Public | BindingFlags.Instance)!
            .SetValue(target, value);
    }

    private static List<AdFinding> InvokePolicyFindings(object reading)
    {
        List<AdFinding> findings = new();
        AddPasswordPolicyFindingsMethod.Invoke(null, new object[] { findings, reading });
        return findings;
    }

    private static IList NewUserList()
    {
        Type userType = typeof(AdAuditService).GetNestedType("UserRecord", BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("未找到 UserRecord 类型");
        Type listType = typeof(List<>).MakeGenericType(userType);
        return (IList)Activator.CreateInstance(listType)!;
    }

    private static object NewUser(string samAccountName)
    {
        Type userType = typeof(AdAuditService).GetNestedType("UserRecord", BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("未找到 UserRecord 类型");
        object user = Activator.CreateInstance(userType, nonPublic: true)!;
        Set(user, "SamAccountName", samAccountName);
        return user;
    }

    #endregion
}
