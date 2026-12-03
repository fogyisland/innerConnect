using System;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// Windows 生命周期判定测试。
///
/// 这些用例守的是一个曾经真实存在的漏报：原实现只认 <c>6.1</c>（Win7/2008R2）
/// 与 <c>6.3</c>（Win8.1/2012R2），而 Windows 10 的 Version 是 <c>10.0.19045</c> 这类值，
/// 已于 2025-10-14 全系停支却永远不报。
///
/// 另一个约束：Win10 与 Win11 的 Version 前两段完全相同（都是 10.0），
/// 只能靠 BuildNumber + ProductType 区分，所以这里对 17763 / 26100 这类
/// 「同一 build 既是客户端又是服务器」的值单独设了用例。
/// </summary>
public class WindowsSupportPolicyTests
{
    private static readonly DateTime Now = new(2026, 12, 3);

    // ---------- 曾经漏报的 Windows 10 ----------

    [Theory]
    [InlineData("10.0.10240", "10240")]   // 1507
    [InlineData("10.0.17763", "17763")]   // LTSC 2019
    [InlineData("10.0.19044", "19044")]   // 21H2
    [InlineData("10.0.19045", "19045")]   // 22H2，最常见的版本
    public void Windows10_全部判定为已停支(string version, string build)
    {
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate(version, build, productType: 1, Now);

        Assert.True(verdict.Recognized);
        Assert.True(verdict.IsExpired);
        Assert.Equal(new DateTime(2025, 10, 14), verdict.EndOfSupport);
        // 停支一年多的系统，级别必须是 High 以上（Win7 那种更老的才是 Critical）。
        Assert.True(verdict.Severity >= SecuritySeverity.High);
        Assert.Contains("Windows 10", verdict.ProductName);
    }

    [Fact]
    public void Windows10_停支日期前一天仍算受支持()
    {
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate(
            "10.0.19045", "19045", 1, new DateTime(2025, 10, 13));
        Assert.False(verdict.IsExpired);
    }

    // ---------- 同一 build 既是客户端又是服务器 ----------

    [Fact]
    public void Build17763_工作站是Windows10LTSC_服务器是Server2019()
    {
        WindowsSupportVerdict workstation = WindowsSupportPolicy.Evaluate("10.0.17763", "17763", 1, Now);
        WindowsSupportVerdict server = WindowsSupportPolicy.Evaluate("10.0.17763", "17763", 3, Now);

        Assert.Contains("Windows 10", workstation.ProductName);
        Assert.True(workstation.IsExpired);

        Assert.Contains("Server 2019", server.ProductName);
        Assert.False(server.IsExpired);   // 2029-01-09 才停支
    }

    [Fact]
    public void Build26100_工作站是Win11_24H2_服务器是Server2025()
    {
        WindowsSupportVerdict workstation = WindowsSupportPolicy.Evaluate("10.0.26100", "26100", 1, Now);
        WindowsSupportVerdict server = WindowsSupportPolicy.Evaluate("10.0.26100", "26100", 3, Now);

        Assert.Contains("Windows 11 24H2", workstation.ProductName);
        Assert.Contains("Server 2025", server.ProductName);
        Assert.False(server.IsExpired);
    }

    [Fact]
    public void 域控按服务器产品线处理()
    {
        // ProductType = 2 是域控，走服务器分支。
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate("10.0.17763", "17763", 2, Now);
        Assert.Contains("Server 2019", verdict.ProductName);
    }

    // ---------- 早期版本（原有逻辑是对的，不能回归） ----------

    [Theory]
    [InlineData("6.1.7601", "7601", 1, "Windows 7")]
    [InlineData("6.1.7601", "7601", 3, "Windows Server 2008 R2")]
    [InlineData("6.3.9600", "9600", 1, "Windows 8.1")]
    [InlineData("6.3.9600", "9600", 3, "Windows Server 2012 R2")]
    public void 早期版本仍按产品线区分(string version, string build, int productType, string expectedName)
    {
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate(version, build, productType, Now);

        Assert.True(verdict.Recognized);
        Assert.True(verdict.IsExpired);
        Assert.Contains(expectedName, verdict.ProductName);
    }

    [Fact]
    public void Windows8_以前完全没报_现在能识别()
    {
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate("6.2.9200", "9200", 1, Now);
        Assert.True(verdict.Recognized);
        Assert.True(verdict.IsExpired);
    }

    // ---------- 版本内差异：不能武断报停支 ----------

    [Fact]
    public void Win11_23H2_落在专业版与企业版之间时报无法判定()
    {
        // 专业版 2025-11-12 停支，企业版 2026-11-11。Now = 2026-12-03 已全部过期。
        WindowsSupportVerdict after = WindowsSupportPolicy.Evaluate("10.0.22631", "22631", 1, Now);
        Assert.True(after.IsExpired);
        Assert.False(after.IsAmbiguous);

        // 2026-06-01 落在两个日期之间：不能断定。
        WindowsSupportVerdict between = WindowsSupportPolicy.Evaluate(
            "10.0.22631", "22631", 1, new DateTime(2026, 6, 1));
        Assert.True(between.IsAmbiguous);
        Assert.False(between.IsExpired);
        Assert.Contains("企业版", between.Evidence);
    }

    [Fact]
    public void Win11_24H2_在2026年10月正处于版本分歧区间()
    {
        // 专业版 2026-10-14 停支，企业版 2027-10-13。2026-12-03 落在中间。
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate("10.0.26100", "26100", 1, Now);

        Assert.True(verdict.IsAmbiguous);
        Assert.False(verdict.IsExpired);
        Assert.Equal(SecuritySeverity.High, verdict.Severity);
    }

    [Fact]
    public void Win11_25H2_仍在支持期内()
    {
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate("10.0.26200", "26200", 1, Now);
        Assert.True(verdict.Recognized);
        Assert.False(verdict.IsExpired);
        Assert.False(verdict.IsAmbiguous);
    }

    [Fact]
    public void Server2016_2027年才停支_现在仍受支持()
    {
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate("10.0.14393", "14393", 3, Now);
        Assert.True(verdict.Recognized);
        Assert.False(verdict.IsExpired);
        Assert.Contains("Server 2016", verdict.ProductName);
    }

    // ---------- 未知与容错 ----------

    [Theory]
    [InlineData("10.0.99999", "99999")]
    [InlineData("", "")]
    [InlineData("garbage", "garbage")]
    [InlineData(null, null)]
    public void 无法识别的版本必须明确说无法判定(string? version, string? build)
    {
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate(version, build, 1, Now);

        Assert.False(verdict.Recognized);
        Assert.False(verdict.IsExpired);   // 关键：不知道就不能说它停支了
        Assert.Contains("无法判定", verdict.Evidence);
    }

    [Fact]
    public void BuildNumber缺失时从Version末段取()
    {
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate("10.0.19045", null, 1, Now);
        Assert.True(verdict.Recognized);
        Assert.True(verdict.IsExpired);
    }

    [Fact]
    public void Version为主版本2段时退化为无法判定而不抛异常()
    {
        WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate("10.0", "0", 1, Now);
        Assert.False(verdict.Recognized);
    }
}
