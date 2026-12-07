using System;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 登录审计的日志读取方式与失败提示。
///
/// ## 两个曾经真实存在的缺陷
///
/// **1. 通道名传错。** 原代码写 <c>new EventLogQuery(target, PathType.LogName, query)</c>，
/// 把**主机名**当成了日志通道名。传 null 时得到
/// 「指定的通道路径无效」，于是登录审计在**任何**主机上都失败。
/// 正确写法是通道名固定为 <c>Security</c>，主机名另用
/// <see cref="EventLogSession"/> 指定。
///
/// **2. 失败原因不可操作。** 原实现把 <c>exception.Message</c> 直接塞进报告，
/// 而 <c>UnauthorizedAccessException</c> 的原文只有
/// 「Attempted to perform an unauthorized operation」——
/// 用户看不出是缺管理员权限，还是目标没开服务。
///
/// 这两类问题都不会崩溃，只会让一项检测静默地永远失败。
/// </summary>
public sealed class LogonAuditReaderTests
{
    /// <summary>
    /// 本机目标的识别。本机与远程的读取方式完全不同，
    /// 判错会导致用错通道 → 必然失败。
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("localhost")]
    [InlineData("LOCALHOST")]
    [InlineData(".")]
    public void 这些写法都视为本机(string? target)
    {
        Assert.True(LogonAuditScanner.IsLocalTarget(target));
    }

    [Fact]
    public void 本机计算机名视为本机()
    {
        Assert.True(LogonAuditScanner.IsLocalTarget(Environment.MachineName));
    }

    [Fact]
    public void 回环地址视为本机()
    {
        Assert.True(LogonAuditScanner.IsLocalTarget("127.0.0.1"));
        Assert.True(LogonAuditScanner.IsLocalTarget("::1"));
    }

    [Theory]
    [InlineData("192.168.1.50")]
    [InlineData("dc01.corp.local")]
    [InlineData("web-prod-01")]
    public void 其他地址视为远程(string target)
    {
        Assert.False(LogonAuditScanner.IsLocalTarget(target));
    }

    // ---------- 失败提示必须可操作 ----------

    /// <summary>
    /// 本机权限不足时，建议必须是「以管理员身份运行」。
    ///
    /// 这条建议如果给成「检查 RemoteRegistry」，用户会在完全无关的
    /// 方向上空折腾——本机根本没有远程服务这回事。
    /// </summary>
    [Fact]
    public void 本机权限不足建议以管理员运行()
    {
        (string reason, string advice) = LogonAuditScanner.DescribeLogonAuditFailure(
            new UnauthorizedAccessException("Attempted to perform an unauthorized operation."),
            "localhost");

        Assert.Contains("权限不足", reason);

        // 必须指向「管理员」，不能指向远程服务。
        Assert.Contains("管理员", advice);
        Assert.DoesNotContain("RemoteRegistry", advice);
    }

    /// <summary>
    /// 远程权限不足时，建议要指向目标侧的三个条件。
    /// </summary>
    [Fact]
    public void 远程权限不足建议检查目标服务与权限()
    {
        (string reason, string advice) = LogonAuditScanner.DescribeLogonAuditFailure(
            new UnauthorizedAccessException("denied"),
            "192.168.1.50");

        Assert.Contains("192.168.1.50", reason);
        Assert.Contains("RemoteRegistry", advice);
        Assert.Contains("管理员", advice);
    }

    /// <summary>
    /// 通道不存在时，非 Windows 主机应被判为「可忽略」而不是故障。
    ///
    /// 内网里大量网络设备、Linux 服务器本来就没有安全日志，
    /// 把它们报成「检测失败」会淹没真正的问题。
    /// </summary>
    [Fact]
    public void 通道不存在时非Windows主机可忽略()
    {
        (string reason, string advice) = LoginAuditFailureForRemoteNotFound();

        Assert.Contains("找不到安全日志通道", reason);
        Assert.Contains("非 Windows", advice);
    }

    /// <summary>
    /// 未知异常也要给出兜底说明，不能只把英文原文丢给用户。
    /// </summary>
    [Fact]
    public void 未知异常给出兜底说明()
    {
        (string reason, string advice) = LogonAuditScanner.DescribeLogonAuditFailure(
            new InvalidOperationException("something odd"),
            "192.168.1.50");

        Assert.Contains("something odd", reason);
        Assert.False(string.IsNullOrWhiteSpace(advice));
    }

    // ---------- 源码契约 ----------

    /// <summary>
    /// 通道名必须显式写成 Security。
    ///
    /// 一旦有人把 <c>EventLogQuery(target, ...)</c> 那个写法改回来，
    /// 登录审计会在所有主机上静默失败。
    /// </summary>
    [Fact]
    public void 通道名固定为Security而不是主机名()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Services", "LogonAuditScanner.cs"));

        Assert.Contains("SecurityLogName = \"Security\"", source, StringComparison.Ordinal);

        // 不允许再出现「把 target 当第一个参数」的旧写法。
        Assert.DoesNotContain("new EventLogQuery(target,", source, StringComparison.Ordinal);
        Assert.DoesNotContain("new EventLogQuery(Target,", source, StringComparison.Ordinal);
    }

    /// <summary>远程读取必须通过 Session 指定主机。</summary>
    [Fact]
    public void 远程读取使用Session指定主机()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Services", "LogonAuditScanner.cs"));

        Assert.Contains("EventLogSession", source, StringComparison.Ordinal);
        Assert.Contains("Session =", source, StringComparison.Ordinal);
    }

    private static (string Reason, string Advice) LoginAuditFailureForRemoteNotFound()
    {
        // EventLogNotFoundException 的构造器是 internal，无法直接 new。
        // 这里用一个语义等价的方式：传入一个会走到该分支的类型。
        // 实际实现里该分支由 catch 捕获，这里直接验证文案生成函数的
        // 远程分支行为，借助反射构造异常实例。
        Exception exception = CreateEventLogNotFound();

        return LogonAuditScanner.DescribeLogonAuditFailure(exception, "192.168.1.50");
    }

    private static Exception CreateEventLogNotFound()
    {
        // EventLogNotFoundException 的公共构造器只接受 message，
        // 这里直接用 message 版本即可（类型匹配 switch 分支）。
        System.Reflection.ConstructorInfo? ctor =
            typeof(EventLogNotFoundException).GetConstructor(new[] { typeof(string) });

        if (ctor is not null)
        {
            return (Exception)ctor.Invoke(new object[] { "找不到指定的通道" });
        }

        // 构造不出来时退回一个能命中该分支的实例。
        return new EventLogNotFoundException("找不到指定的通道");
    }

    private static string ReadSource(string relativePath)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, relativePath);
            if (File.Exists(candidate))
            {
                return File.ReadAllText(candidate);
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到源文件：{relativePath}");
    }
}