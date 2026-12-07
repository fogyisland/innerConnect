using System;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// AD 绑定账号的拼装规则。
///
/// ## 为什么需要这个测试
///
/// LDAP 的 simple bind 只认「账号字符串」，<c>NetworkCredential</c> 的
/// domain 参数在 <c>AuthType.Basic</c> 下不会被拼进去。原先两处都写成
/// <c>new NetworkCredential(user, pwd, domain)</c>，域名实际被丢掉了：
/// 只填账号、又填了域时，跨域绑定必然返回 LDAP 49，
/// 而界面提示是「账号或密码不正确」——排查方向完全被误导。
///
/// 这类问题在单测里没法用真实域验证，只能钉住拼装规则本身。
/// </summary>
public sealed class AdBindUserNameTests
{
    [Fact]
    public void 只给账号与域名时拼成UPN()
    {
        // 跨域/跨林绑定最可靠的形式。
        Assert.Equal("audit@corp.local",
            AdPasswordAuditService.BuildBindUserName("audit", "corp.local"));
    }

    [Fact]
    public void 域为NetBIOS短名时拼成反斜杠形式()
    {
        Assert.Equal(@"CORP\audit",
            AdPasswordAuditService.BuildBindUserName("audit", "CORP"));
        Assert.Equal(@"CORP\audit",
            AdPasswordAuditService.BuildBindUserName("audit", @"CORP\"));
    }

    [Fact]
    public void 账号已带反斜杠时原样使用()
    {
        // CORP\audit 已经指明了域，再拼一次会变成
        // CORP\audit@corp.local —— 服务器会当成不存在的账号。
        Assert.Equal(@"CORP\audit",
            AdPasswordAuditService.BuildBindUserName(@"CORP\audit", "corp.local"));
    }

    [Fact]
    public void 账号已带at符号时原样使用()
    {
        Assert.Equal("audit@other.local",
            AdPasswordAuditService.BuildBindUserName("audit@other.local", "corp.local"));
    }

    [Fact]
    public void 没填域时账号原样使用()
    {
        // 不能静默用本机域顶替：那会在跨域场景下给出
        // 一个看不出原因的「密码不正确」。
        Assert.Equal("audit",
            AdPasswordAuditService.BuildBindUserName("audit", string.Empty));
        Assert.Equal("audit",
            AdPasswordAuditService.BuildBindUserName("audit", null!));
    }

    [Fact]
    public void 域写成带符号的形式也能处理()
    {
        // 用户可能照着界面提示填成 CORP\ 或 @corp.local。
        Assert.Equal("audit@corp.local",
            AdPasswordAuditService.BuildBindUserName("audit", @"corp.local\"));
        Assert.Equal("audit@corp.local",
            AdPasswordAuditService.BuildBindUserName("audit", "@corp.local"));
    }

    [Fact]
    public void 首尾空格会被去掉()
    {
        Assert.Equal("audit@corp.local",
            AdPasswordAuditService.BuildBindUserName("  audit  ", "  corp.local  "));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void 账号为空时返回空字符串(string? userName)
    {
        // 调用方在更早的位置已经拦下空账号；
        // 这里返回空串而不是抛异常，避免绑定流程中途崩溃。
        Assert.Equal(string.Empty,
            AdPasswordAuditService.BuildBindUserName(userName, "corp.local"));
    }

    [Fact]
    public void 域只填了符号时退化为原样账号()
    {
        Assert.Equal("audit",
            AdPasswordAuditService.BuildBindUserName("audit", @"\"));
        Assert.Equal("audit",
            AdPasswordAuditService.BuildBindUserName("audit", "@"));
    }

    /// <summary>
    /// 两个 AD 服务的绑定方式必须一致。
    ///
    /// 一处拼 UPN、一处靠 NetworkCredential 的 domain 参数，
    /// 用户填同一套参数会得到两种结果：一个能连、一个报密码错。
    /// </summary>
    [Fact]
    public void 两个AD服务使用同一套账号拼装()
    {
        string audit = ReadSource("AdAuditService.cs");
        string password = ReadSource("AdPasswordAuditService.cs");

        Assert.Contains("BuildBindUserName", audit, StringComparison.Ordinal);
        Assert.Contains("BuildBindUserName", password, StringComparison.Ordinal);

        // 不能再出现把 domain 交给 NetworkCredential 的旧写法。
        Assert.DoesNotContain(
            "new NetworkCredential(_options.UserName, _options.Password, _options.Domain)",
            audit, StringComparison.Ordinal);
        Assert.DoesNotContain(
            "new NetworkCredential(normalizedAccount, candidatePassword, domain)",
            password, StringComparison.Ordinal);
    }

    private static string ReadSource(string fileName)
    {
        System.IO.DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = System.IO.Path.Combine(
                directory.FullName, "InnerConnect", "Services", fileName);
            if (System.IO.File.Exists(candidate))
            {
                return System.IO.File.ReadAllText(candidate);
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到源文件：{fileName}");
    }
}