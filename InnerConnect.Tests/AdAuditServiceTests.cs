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

    private static readonly MethodInfo IsInfiniteIntervalMethod =
        typeof(AdAuditService).GetMethod("IsInfiniteInterval", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 IsInfiniteInterval 方法");

    private static readonly MethodInfo FileTimeToDaysMethod =
        typeof(AdAuditService).GetMethod("FileTimeToDays", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 FileTimeToDays 方法");

    private static readonly MethodInfo FileTimeToMinutesMethod =
        typeof(AdAuditService).GetMethod("FileTimeToMinutes", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 FileTimeToMinutes 方法");

    private static readonly MethodInfo AnalyzeUsersMethod =
        typeof(AdAuditService).GetMethods(BindingFlags.NonPublic | BindingFlags.Static)
            .Single(m => m.Name == "AnalyzeUsers" && m.GetParameters().Length == 4);

    private static readonly MethodInfo AnalyzeUsersWithThresholdsMethod =
        typeof(AdAuditService).GetMethods(BindingFlags.NonPublic | BindingFlags.Static)
            .Single(m => m.Name == "AnalyzeUsers" && m.GetParameters().Length == 7);

    private static readonly MethodInfo AnalyzeComputersMethod =
        typeof(AdAuditService).GetMethod("AnalyzeComputers", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 AnalyzeComputers 方法");

    private static readonly MethodInfo EvaluateFunctionalLevelsMethod =
        typeof(AdAuditService).GetMethod("EvaluateFunctionalLevels", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 EvaluateFunctionalLevels 方法");

    private static readonly MethodInfo EvaluateMachineAccountQuotaMethod =
        typeof(AdAuditService).GetMethod("EvaluateMachineAccountQuota", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 EvaluateMachineAccountQuota 方法");

    private static readonly MethodInfo EvaluateDomainControllersMethod =
        typeof(AdAuditService).GetMethod("EvaluateDomainControllers", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 EvaluateDomainControllers 方法");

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

    #region long.MinValue 溢出防护与新增策略/账号/计算机检测

    [Fact]
    public void 无限时间间隔_longMinValue不抛溢出异常()
    {
        Assert.True((bool)IsInfiniteIntervalMethod.Invoke(null, new object[] { long.MinValue })!);
        Assert.True((bool)IsInfiniteIntervalMethod.Invoke(null, new object[] { 0L })!);
        Assert.Equal(0L, (long)FileTimeToDaysMethod.Invoke(null, new object[] { long.MinValue })!);
        Assert.Equal(0L, (long)FileTimeToMinutesMethod.Invoke(null, new object[] { long.MinValue })!);
    }

    [Fact]
    public void AddPasswordPolicy_启用可逆加密与零最短使用期_分别告警()
    {
        object reading = NewPolicyReading();
        Set(reading, "MinLength", 12);
        Set(reading, "ComplexityEnabled", true);
        Set(reading, "StoreCleartext", true);
        Set(reading, "HistoryLength", 24);
        Set(reading, "MaxAgeReadable", true);
        Set(reading, "MaxAgeDays", 90L);
        Set(reading, "MinAgeReadable", true);
        Set(reading, "MinAgeDays", 0L);
        Set(reading, "LockoutThreshold", 5);
        Set(reading, "LockoutObservationMinutes", 15);
        Set(reading, "LockoutDurationReadable", true);
        Set(reading, "LockoutMinutes", 15);

        List<AdFinding> findings = InvokePolicyFindings(reading);

        Assert.Contains(findings, f => f.Severity == FindingSeverity.Critical && f.Title.Contains("可逆加密"));
        Assert.Contains(findings, f => f.Severity == FindingSeverity.Low && f.Title.Contains("最短使用期"));
    }

    [Fact]
    public void AnalyzeUsers_pwdLastSet读不到时_记为未知而不是误报密码从未设置()
    {
        IList users = NewUserList();
        object user = NewUser("alice");
        Set(user, "PasswordLastSet", null!);
        Set(user, "WhenCreated", DateTime.UtcNow.AddDays(-100));
        Set(user, "LastLogonTimestamp", DateTime.UtcNow.AddDays(-1).ToFileTimeUtc());
        users.Add(user);

        List<AdFinding> findings = InvokeAnalyzeUsers(users, NewPolicyReading());

        Assert.DoesNotContain(findings, f => f.Title.Contains("密码从未设置"));
        Assert.Contains(findings, f => f.IsUnknown && f.Title.Contains("无法判断密码或登录历史"));
    }

    [Fact]
    public void AnalyzeUsers_krbtgt即使禁用也检测轮换周期()
    {
        IList users = NewUserList();
        object krbtgt = NewUser("krbtgt");
        Set(krbtgt, "UserAccountControl", 0x0002); // Disabled
        Set(krbtgt, "PasswordLastSet", DateTime.UtcNow.AddDays(-400).ToFileTimeUtc());
        users.Add(krbtgt);

        List<AdFinding> findings = InvokeAnalyzeUsers(users, NewPolicyReading());

        Assert.Contains(findings, f => f.Severity == FindingSeverity.High && f.Title.Contains("krbtgt"));
    }

    [Fact]
    public void AnalyzeUsers_区分当前特权成员与残留adminCount()
    {
        IList users = NewUserList();

        object admin = NewUser("Administrator");
        Set(admin, "AdminCount", 1);
        Set(admin, "PrimaryGroupId", 512); // Domain Admins
        Set(admin, "PasswordLastSet", DateTime.UtcNow.AddDays(-10).ToFileTimeUtc());
        Set(admin, "LastLogonTimestamp", DateTime.UtcNow.AddDays(-1).ToFileTimeUtc());
        users.Add(admin);

        object orphan = NewUser("old_admin");
        Set(orphan, "AdminCount", 1);
        Set(orphan, "PasswordLastSet", DateTime.UtcNow.AddDays(-10).ToFileTimeUtc());
        Set(orphan, "LastLogonTimestamp", DateTime.UtcNow.AddDays(-1).ToFileTimeUtc());
        users.Add(orphan);

        List<AdFinding> findings = InvokeAnalyzeUsers(users, NewPolicyReading());

        Assert.Contains(findings, f => f.Severity == FindingSeverity.Info && f.Title.Contains("1 个当前特权组成员"));
        Assert.Contains(findings, f => f.Severity == FindingSeverity.Medium
            && f.Title.Contains("1 个账号残留 adminCount=1") && f.Detail.Contains("old_admin"));
    }

    [Fact]
    public void AnalyzeUsers_检测可逆加密_DES与协议转换委派并附示例()
    {
        IList users = NewUserList();
        object risky = NewUser("svc_legacy");
        Set(risky, "UserAccountControl", 0x0080 | 0x200000 | 0x1000000 | 0x10000);
        Set(risky, "ServicePrincipalNames", new List<string> { "MSSQLSvc/db01:1433" });
        Set(risky, "AllowedToDelegateTo", new List<string> { "cifs/dc01" });
        Set(risky, "PasswordLastSet", DateTime.UtcNow.AddDays(-10).ToFileTimeUtc());
        Set(risky, "LastLogonTimestamp", DateTime.UtcNow.AddDays(-1).ToFileTimeUtc());
        users.Add(risky);

        List<AdFinding> findings = InvokeAnalyzeUsers(users, NewPolicyReading());

        Assert.Contains(findings, f => f.Severity == FindingSeverity.Critical && f.Title.Contains("可逆加密") && f.Detail.Contains("svc_legacy"));
        Assert.Contains(findings, f => f.Severity == FindingSeverity.High && f.Title.Contains("DES") && f.Detail.Contains("svc_legacy"));
        Assert.Contains(findings, f => f.Severity == FindingSeverity.High && f.Title.Contains("协议转换委派") && f.Detail.Contains("svc_legacy"));
        Assert.Contains(findings, f => f.Title.Contains("Kerberoastable") && f.Detail.Contains("svc_legacy"));
        Assert.Contains(findings, f => f.Title.Contains("密码永不过期") && f.Detail.Contains("svc_legacy"));
    }

    [Fact]
    public void AnalyzeComputers_排除域控并检出成员服务器委派风险()
    {
        IList computers = NewComputerList();

        object dc = NewComputer("DC01$", 0x2000 | 0x80000); // ServerTrust + Unconstrained (正常域控)
        computers.Add(dc);

        object appServer = NewComputer("APP01$", 0x1000 | 0x80000);
        computers.Add(appServer);

        object webServer = NewComputer("WEB01$", 0x1000 | 0x1000000);
        Set(webServer, "HasResourceBasedDelegation", true);
        computers.Add(webServer);

        List<AdFinding> findings = InvokeAnalyzeComputers(computers);

        Assert.Contains(findings, f => f.Severity == FindingSeverity.Critical
            && f.Title.Contains("1 台非域控计算机配置了非约束委派")
            && f.Detail.Contains("APP01$") && !f.Detail.Contains("DC01$"));
        Assert.Contains(findings, f => f.Severity == FindingSeverity.High
            && f.Title.Contains("协议转换委派") && f.Detail.Contains("WEB01$"));
        Assert.Contains(findings, f => f.Severity == FindingSeverity.Medium
            && f.Title.Contains("基于资源的约束委派") && f.Detail.Contains("WEB01$"));
    }

    [Fact]
    public void 域基础设施_功能级别与MachineAccountQuota与停支域控检测()
    {
        List<AdFinding> levelFindings = new();
        EvaluateFunctionalLevelsMethod.Invoke(null, new object?[] { 6, 4, levelFindings });
        Assert.Contains(levelFindings, f => f.Title.Contains("域功能级别偏旧") && f.Severity == FindingSeverity.Medium);
        Assert.Contains(levelFindings, f => f.Title.Contains("林功能级别偏旧") && f.Severity == FindingSeverity.Medium);

        List<AdFinding> quotaFindings = new();
        EvaluateMachineAccountQuotaMethod.Invoke(null, new object?[] { 10, quotaFindings });
        Assert.Contains(quotaFindings, f => f.Severity == FindingSeverity.Medium && f.Title.Contains("MachineAccountQuota=10"));

        List<AdFinding> quotaUnknown = new();
        EvaluateMachineAccountQuotaMethod.Invoke(null, new object?[] { null, quotaUnknown });
        Assert.Contains(quotaUnknown, f => f.IsUnknown && f.Title.Contains("MachineAccountQuota"));

        List<AdFinding> dcFindings = new();
        List<AdDomainControllerInfo> dcs = new()
        {
            new() { Name = "DC01", DnsHostName = "dc01.corp.local", OperatingSystem = "Windows Server 2012 R2 Standard" },
            new() { Name = "DC02", DnsHostName = "dc02.corp.local", OperatingSystem = "Windows Server 2022 Datacenter" }
        };
        EvaluateDomainControllersMethod.Invoke(null, new object[] { dcs, dcFindings });
        Assert.Single(dcFindings);
        Assert.Equal(FindingSeverity.Critical, dcFindings[0].Severity);
        Assert.Contains("dc01.corp.local", dcFindings[0].Detail);
        Assert.DoesNotContain("dc02.corp.local", dcFindings[0].Detail);
    }

    [Fact]
    public void ADCS_ESC1高危模板静态特征判定()
    {
        // SAN=1, 无审批=0, 无授权签名=0, 含 ClientAuth EKU -> 命中
        Assert.True(AdAuditService.IsEsc1CandidateTemplate(
            0x1, 0x0, 0, new[] { "1.3.6.1.5.5.7.3.2" }));

        // 需要管理员审批 (0x2) -> 不命中
        Assert.False(AdAuditService.IsEsc1CandidateTemplate(
            0x1, 0x2, 0, new[] { "1.3.6.1.5.5.7.3.2" }));

        // 仅用于服务器认证，不含客户端认证 -> 不命中
        Assert.False(AdAuditService.IsEsc1CandidateTemplate(
            0x1, 0x0, 0, new[] { "1.3.6.1.5.5.7.3.1" }));
    }

    [Fact]
    public void AnalyzeUsers_检测内置Guest启用与特权账号未入ProtectedUsers()
    {
        IList users = NewUserList();

        object guest = NewUser("Guest");
        Set(guest, "UserAccountControl", 0x0200); // Enabled
        Set(guest, "PasswordLastSet", DateTime.UtcNow.AddDays(-10).ToFileTimeUtc());
        Set(guest, "LastLogonTimestamp", DateTime.UtcNow.AddDays(-1).ToFileTimeUtc());
        users.Add(guest);

        object admin = NewUser("sec_admin");
        Set(admin, "MemberOf", new List<string> { "CN=Domain Admins,CN=Users,DC=corp,DC=local" });
        Set(admin, "PasswordLastSet", DateTime.UtcNow.AddDays(-10).ToFileTimeUtc());
        Set(admin, "LastLogonTimestamp", DateTime.UtcNow.AddDays(-1).ToFileTimeUtc());
        users.Add(admin);

        List<AdFinding> findings = InvokeAnalyzeUsers(users, NewPolicyReading());

        Assert.Contains(findings, f => f.Severity == FindingSeverity.High && f.Title.Contains("Guest"));
        Assert.Contains(findings, f => f.Severity == FindingSeverity.Medium
            && f.Title.Contains("Protected Users") && f.AffectedItems.Contains("sec_admin"));
    }

    [Fact]
    public void AnalyzeUsers_自定义闲置与krbtgt阈值生效()
    {
        IList users = NewUserList();

        object user = NewUser("bob");
        Set(user, "PasswordLastSet", DateTime.UtcNow.AddDays(-10).ToFileTimeUtc());
        Set(user, "LastLogonTimestamp", DateTime.UtcNow.AddDays(-100).ToFileTimeUtc());
        users.Add(user);

        object krbtgt = NewUser("krbtgt");
        Set(krbtgt, "UserAccountControl", 0x0002);
        Set(krbtgt, "PasswordLastSet", DateTime.UtcNow.AddDays(-100).ToFileTimeUtc());
        users.Add(krbtgt);

        List<AdFinding> findings = new();
        AnalyzeUsersWithThresholdsMethod.Invoke(
            null, new object[] { users, NewPolicyReading(), findings, 90, 90, 7, System.Threading.CancellationToken.None });

        Assert.Contains(findings, f => f.Title.Contains("超过 90 天未登录") && f.AffectedItems.Contains("bob"));
        Assert.Contains(findings, f => f.Severity == FindingSeverity.High && f.Title.Contains("krbtgt"));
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

    private static void Set(object target, string property, object? value)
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

    private static List<AdFinding> InvokeAnalyzeUsers(IList users, object policy)
    {
        List<AdFinding> findings = new();
        AnalyzeUsersMethod.Invoke(null, new object[] { users, policy, findings, System.Threading.CancellationToken.None });
        return findings;
    }

    private static List<AdFinding> InvokeAnalyzeComputers(IList computers)
    {
        List<AdFinding> findings = new();
        AnalyzeComputersMethod.Invoke(null, new object[] { computers, findings });
        return findings;
    }

    private static IList NewComputerList()
    {
        Type computerType = typeof(AdAuditService).GetNestedType("ComputerRecord", BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("未找到 ComputerRecord 类型");
        Type listType = typeof(List<>).MakeGenericType(computerType);
        return (IList)Activator.CreateInstance(listType)!;
    }

    private static object NewComputer(string samAccountName, int uac)
    {
        Type computerType = typeof(AdAuditService).GetNestedType("ComputerRecord", BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("未找到 ComputerRecord 类型");
        object computer = Activator.CreateInstance(computerType, nonPublic: true)!;
        Set(computer, "SamAccountName", samAccountName);
        Set(computer, "UserAccountControl", uac);
        return computer;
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
