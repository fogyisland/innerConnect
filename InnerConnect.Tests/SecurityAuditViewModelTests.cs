using System;
using System.Collections.Generic;
using InnerConnect.Models;
using InnerConnect.Services;
using InnerConnect.ViewModels;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 安全审计页（原「AD 体检」+「密码与合规」合并后）的行为约定。
///
/// 这一页最容易出错的地方不是崩溃，而是**结论方向**：
/// 把「没读到」显示成「没问题」，用户就会以为域里配置达标。
/// 因此测试集中钉住三件事：连接参数校验、发现项筛选口径、
/// 以及 LDAPS 开关必须真的作用到连接上。
/// </summary>
public sealed class SecurityAuditViewModelTests
{
    // ---------- 连接参数校验 ----------

    [Fact]
    public void 端口非法时给出人话提示()
    {
        bool isOk = SecurityAuditViewModel.TryBuildOptions(
            "dc01.corp.local", "70000", true, "", "", "", false,
            out _, out string error);

        Assert.False(isOk);
        Assert.Contains("65535", error);
    }

    [Fact]
    public void 端口不是数字时给出人话提示()
    {
        bool isOk = SecurityAuditViewModel.TryBuildOptions(
            "dc01.corp.local", "abc", true, "", "", "", false,
            out _, out string error);

        Assert.False(isOk);
        // 不能把 FormatException 的英文原文丢给用户。
        Assert.Contains("1~65535", error);
        Assert.DoesNotContain("Format", error, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void 域控地址为空时拒绝执行(string? server)
    {
        bool isOk = SecurityAuditViewModel.TryBuildOptions(
            server!, "389", true, "", "", "", false,
            out _, out string error);

        Assert.False(isOk);
        Assert.Contains(Core.LocalizationService.Get("L.AdAudit.Status.NoServer"), error);
    }

    [Fact]
    public void 显式账号为空时提示改用当前账号()
    {
        bool isOk = SecurityAuditViewModel.TryBuildOptions(
            "dc01.corp.local", "389", false, "", "", "", false,
            out _, out string error);

        Assert.False(isOk);
        // 提示必须给出两条出路：只说"请填写账号"会让只有当前账号的人卡住。
        Assert.Contains(Core.LocalizationService.Get("L.AdAudit.Status.NoUser"), error);
    }

    [Fact]
    public void 合法参数能构造出选项并去掉首尾空格()
    {
        bool isOk = SecurityAuditViewModel.TryBuildOptions(
            "  dc01.corp.local  ", " 636 ", false, " audit ", "secret", " CORP ", true,
            out AuditLoginOptions options, out string error);

        Assert.True(isOk);
        Assert.Empty(error);
        Assert.Equal("dc01.corp.local", options.Server);
        Assert.Equal(636, options.Port);
        Assert.Equal("audit", options.UserName);
        Assert.Equal("CORP", options.Domain);
        Assert.True(options.UseSsl);
        Assert.False(options.UseCurrentWindowsAccount);
    }

    [Fact]
    public void 端口两端有空格也能解析()
    {
        // 用户从文档里复制端口时经常带上空格，不该因此被拒绝。
        bool isOk = SecurityAuditViewModel.TryBuildOptions(
            "dc01", " 389 ", true, "", "", "", false,
            out AuditLoginOptions options, out _);

        Assert.True(isOk);
        Assert.Equal(389, options.Port);
    }

    // ---------- 加密开关 ----------

    [Fact]
    public void 勾选加密传输时端口自动切到636()
    {
        SecurityAuditViewModel viewModel = new() { PortText = "389" };

        viewModel.UseSsl = true;

        Assert.Equal("636", viewModel.PortText);
    }

    [Fact]
    public void 取消加密传输时端口切回389()
    {
        SecurityAuditViewModel viewModel = new() { PortText = "389" };

        // 真实流程：先勾选（端口变 636），再取消（端口回 389）。
        viewModel.UseSsl = true;
        Assert.Equal("636", viewModel.PortText);

        viewModel.UseSsl = false;
        Assert.Equal("389", viewModel.PortText);
    }

    [Fact]
    public void 端口未改动时切换加密开关不误伤()
    {
        // 用户填的是非标准端口（不是 389/636），勾选与取消都不该改写它。
        SecurityAuditViewModel viewModel = new() { PortText = "1389" };

        viewModel.UseSsl = true;
        viewModel.UseSsl = false;

        Assert.Equal("1389", viewModel.PortText);
    }

    [Fact]
    public void 用户自定义端口不被加密开关覆盖()
    {
        // 用户显式填了 1389，说明他知道自己在做什么，不能被"贴心"地改成 636。
        SecurityAuditViewModel viewModel = new() { PortText = "1389" };

        viewModel.UseSsl = true;

        Assert.Equal("1389", viewModel.PortText);
    }

    // ---------- 账号上限 ----------

    [Fact]
    public void 账号上限越界时回落默认值()
    {
        SecurityAuditViewModel viewModel = new();

        viewModel.MaxAccounts = 0;
        Assert.Equal(300, viewModel.MaxAccounts);

        viewModel.MaxAccounts = 99999;
        Assert.Equal(300, viewModel.MaxAccounts);

        viewModel.MaxAccounts = 500;
        Assert.Equal(500, viewModel.MaxAccounts);
    }

    // ---------- 发现项筛选 ----------

    /// <summary>
    /// 取当前语言下某个筛选级别的显示文本。
    ///
    /// 筛选下拉里显示的是随语言变化的文字，测试不应写死中文——
    /// 否则切到英文后测试会误报失败。
    /// </summary>
    private static string FilterText(string resourceKey) =>
        Core.LocalizationService.Get(resourceKey);

    [Fact]
    public void 严重级别筛选列表包含未知()
    {
        // 「未知」不是严重级别，而是「这次没读到」。
        // 不能混在「提示」里，否则权限不足时用户看到一片"提示"以为没事。
        SecurityAuditViewModel viewModel = new();

        Assert.Contains(
            FilterText("L.Common.Severity.Unknown"),
            viewModel.SeverityFilters);
    }

    [Fact]
    public void 筛选未知时只返回读不到的项()
    {
        IReadOnlyList<AdFinding> filtered = SecurityAuditViewModel.FilterFindings(
            new List<AdFinding>
            {
                NewFinding("无法读取锁定策略", FindingSeverity.Info, isUnknown: true),
                NewFinding("密码永不过期", FindingSeverity.High),
                NewFinding("长期未登录", FindingSeverity.Low)
            },
            FilterText("L.Common.Severity.Unknown"));

        Assert.Single(filtered);
        Assert.True(filtered[0].IsUnknown);
    }

    [Fact]
    public void 筛选提示时不把未知项带出来()
    {
        // 读不到的项 Severity 也是 Info，若按 SeverityText 匹配会漏进「提示」。
        // 必须按 IsUnknown 显式排除，否则「提示」筛选里混着"没读到"。
        IReadOnlyList<AdFinding> filtered = SecurityAuditViewModel.FilterFindings(
            new List<AdFinding>
            {
                NewFinding("无法读取锁定策略", FindingSeverity.Info, isUnknown: true),
                NewFinding("小提示", FindingSeverity.Info)
            },
            FilterText("L.Common.Severity.Info"));

        Assert.Single(filtered);
        Assert.False(filtered[0].IsUnknown);
    }

    [Fact]
    public void 筛选全部时返回所有发现项()
    {
        IReadOnlyList<AdFinding> filtered = SecurityAuditViewModel.FilterFindings(
            new List<AdFinding>
            {
                NewFinding("无法读取锁定策略", FindingSeverity.Info, isUnknown: true),
                NewFinding("密码永不过期", FindingSeverity.High)
            },
            FilterText("L.Common.AllSeverities"));

        Assert.Equal(2, filtered.Count);
    }

    [Fact]
    public void 筛选高级别时只留高级别()
    {
        IReadOnlyList<AdFinding> filtered = SecurityAuditViewModel.FilterFindings(
            new List<AdFinding>
            {
                NewFinding("严重项", FindingSeverity.Critical),
                NewFinding("高级项", FindingSeverity.High),
                NewFinding("中级项", FindingSeverity.Medium)
            },
            FilterText("L.Common.Severity.High"));

        Assert.Single(filtered);
        Assert.Equal("高级项", filtered[0].Title);
    }

    /// <summary>
    /// 显示文本与判断值必须分开。
    ///
    /// 若拿显示文本（随语言变化）做筛选判断，切到英文后筛选会全部落空：
    /// 用户看到「严重」却筛不出严重项。这是最容易被忽略的一类问题，
    /// 因为在中文下一切正常。
    /// </summary>
    [Fact]
    public void 筛选判断使用稳定标识而不是显示文本()
    {
        // 显示文本是「严重」，稳定标识是 "Critical"。
        Assert.Equal("Critical", SecurityAuditViewModel.ResolveSeverityKey(
            FilterText("L.Common.Severity.Critical")));

        Assert.Equal("Unknown", SecurityAuditViewModel.ResolveSeverityKey(
            FilterText("L.Common.Severity.Unknown")));

        Assert.Equal("High", SecurityAuditViewModel.ResolveSeverityKey(
            FilterText("L.Common.Severity.High")));
    }

    // ---------- 源码契约：LDAPS 必须真的生效 ----------

    /// <summary>
    /// LDAPS 开关必须真的作用到连接上。
    ///
    /// 这是一次真实存在过的缺陷：<c>AdPasswordAuditService</c> 收到了
    /// <c>UseSsl</c> 却从未设置 <c>SessionOptions.SecureSocketLayer</c>，
    /// 于是界面勾选「加密传输」后仍走明文 Basic 绑定——
    /// 用户以为凭据已加密，实际在网络上明文传输。
    ///
    /// 真实 LDAP 连接无法在单测里建立，这里用源码断言钉住该分支存在。
    /// </summary>
    [Fact]
    public void 口令审计服务在勾选加密时启用TLS()
    {
        string source = ReadSourceFile(System.IO.Path.Combine("InnerConnect", "Services", "AdPasswordAuditService.cs"));

        Assert.Contains("if (_options.UseSsl)", source, StringComparison.Ordinal);
        Assert.Contains("SessionOptions.SecureSocketLayer = true", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 两个 AD 服务的 TLS 行为必须一致。
    ///
    /// 一处加密、一处不加密，用户在同一页填一次参数却得到两种安全等级，
    /// 这种不一致不会报错，只会在事故里才被发现。
    /// </summary>
    [Fact]
    public void 两个AD服务的加密处理保持一致()
    {
        string audit = ReadSourceFile(System.IO.Path.Combine("InnerConnect", "Services", "AdAuditService.cs"));
        string password = ReadSourceFile(System.IO.Path.Combine("InnerConnect", "Services", "AdPasswordAuditService.cs"));

        Assert.Contains("SessionOptions.SecureSocketLayer = true", audit, StringComparison.Ordinal);
        Assert.Contains("SessionOptions.SecureSocketLayer = true", password, StringComparison.Ordinal);
    }

    /// <summary>
    /// 视图必须同时订阅两个口令清空事件。
    ///
    /// 合并后有两个口令框（查询密码、验证口令），
    /// 漏掉一个就会出现「点了清除但输入框里还是原密码」。
    /// </summary>
    [Fact]
    public void 视图订阅了两个口令清空事件()
    {
        string source = ReadSourceFile(
            System.IO.Path.Combine("InnerConnect", "Views", "SecurityAuditView.xaml.cs"));

        Assert.Contains("PasswordCleared", source, StringComparison.Ordinal);
        Assert.Contains("VerifyPasswordCleared", source, StringComparison.Ordinal);
    }

    /// <summary>口令框必须是 PasswordBox，不能是绑定到属性的 TextBox。</summary>
    [Fact]
    public void 口令输入使用PasswordBox()
    {
        string xaml = ReadSourceFile(
            System.IO.Path.Combine("InnerConnect", "Views", "SecurityAuditView.xaml"));

        Assert.Contains("<PasswordBox", xaml, StringComparison.Ordinal);

        // TextBox 直接绑口令属性会以明文进入绑定系统。
        Assert.DoesNotContain("Text=\"{Binding Password", xaml, StringComparison.Ordinal);
        Assert.DoesNotContain("Text=\"{Binding VerifyPassword", xaml, StringComparison.Ordinal);
    }

    [Fact]
    public void 域密码策略表格使用有效绑定属性且不含错误列名LockoutMinutes()
    {
        string xaml = ReadSourceFile(
            System.IO.Path.Combine("InnerConnect", "Views", "SecurityAuditView.xaml"));

        Assert.DoesNotContain("{Binding LockoutMinutes}", xaml, StringComparison.Ordinal);
        Assert.Contains("{Binding LockoutDurationText}", xaml, StringComparison.Ordinal);
        Assert.Contains("{Binding TypeText}", xaml, StringComparison.Ordinal);
    }

    [Fact]
    public void 许可式验证连接也必须遵守LDAPS开关()
    {
        string source = ReadSourceFile(
            System.IO.Path.Combine("InnerConnect", "Services", "AdPasswordAuditService.cs"));

        Assert.Contains("userConnection.SessionOptions.SecureSocketLayer = true", source, StringComparison.Ordinal);
    }

    [Fact]
    public void 活动目录审计页右上角包含橙色审计要求问号入口()
    {
        string xaml = ReadSourceFile(
            System.IO.Path.Combine("InnerConnect", "Views", "SecurityAuditView.xaml"));

        Assert.Contains("BtnAuditRequirements", xaml, StringComparison.Ordinal);
        Assert.Contains("BrushCallToAction", xaml, StringComparison.Ordinal);
        Assert.Contains("L.AdAudit.Requirements", xaml, StringComparison.Ordinal);
        Assert.Contains("Text=\"?\"", xaml, StringComparison.Ordinal);
        Assert.Contains("ExpAuditConfig", xaml, StringComparison.Ordinal);
    }

    [Fact]
    public void 审计要求弹窗包含最小权限委派与范围阈值说明()
    {
        string xaml = ReadSourceFile(
            System.IO.Path.Combine("InnerConnect", "Views", "AdAuditRequirementsWindow.xaml"));

        // 可复制的授权命令留在弹窗里（命令本身不该翻译）。
        Assert.Contains("dsacls", xaml, StringComparison.Ordinal);
        Assert.Contains("Password Settings Container", xaml, StringComparison.Ordinal);

        // 说明文字已改为资源键，断言键名而不是中文文案。
        Assert.Contains("L.AdAudit.Req.ThresholdsTitle", xaml, StringComparison.Ordinal);
        Assert.Contains("L.AdAudit.Req.PermBody", xaml, StringComparison.Ordinal);
        Assert.Contains("L.AdAudit.Req.SafetyNotice", xaml, StringComparison.Ordinal);

        // LDAPS 是技术术语，不翻译：中英文都保留原样。
        // 内容搬到了资源里，所以这里查资源文件而不是 XAML。
        string resources = ReadSourceFile(
            System.IO.Path.Combine("InnerConnect", "Resources", "Strings.zh-CN.xaml"));

        Assert.Contains("LDAPS", resources, StringComparison.Ordinal);
    }

    [Fact]
    public void 审计模块全部取消勾选时拒绝执行()
    {
        bool isOk = SecurityAuditViewModel.TryBuildOptions(
            "dc01.corp.local", "389", true, "", "", "", false,
            false, false, false, false, false,
            "180", "180", "7",
            out _, out string error);

        Assert.False(isOk);
        Assert.Contains(Core.LocalizationService.Get("L.AdAudit.Error.NoModule"), error);
    }

    [Theory]
    [InlineData("3", "180", "7", "闲置未登录天数")]
    [InlineData("180", "10", "7", "krbtgt 轮换天数")]
    [InlineData("180", "180", "0", "新账号宽限天数")]
    [InlineData("abc", "180", "7", "闲置未登录天数")]
    public void 审计阈值非法时给出人话提示(string stale, string krbtgt, string grace, string expectedHint)
    {
        bool isOk = SecurityAuditViewModel.TryBuildOptions(
            "dc01.corp.local", "389", true, "", "", "", false,
            true, true, true, true, true,
            stale, krbtgt, grace,
            out _, out string error);

        Assert.False(isOk);
        Assert.Contains(expectedHint, error);
    }

    [Fact]
    public void 自定义审计范围与阈值写入选项且恢复默认有效()
    {
        bool isOk = SecurityAuditViewModel.TryBuildOptions(
            "dc01.corp.local", "636", true, "", "", "", true,
            true, true, false, true, false,
            "90", "120", "14",
            out AuditLoginOptions options, out string error);

        Assert.True(isOk);
        Assert.Empty(error);
        Assert.False(options.CheckComputers);
        Assert.False(options.CheckAdcs);
        Assert.Equal(90, options.StaleDays);
        Assert.Equal(120, options.KrbtgtRotationDays);
        Assert.Equal(14, options.NewAccountGraceDays);

        SecurityAuditViewModel vm = new()
        {
            CheckComputers = false,
            CheckAdcs = false,
            StaleDaysText = "90"
        };
        Assert.Contains("3/5", vm.AuditScopeSummary);

        vm.ResetAuditScopeCommand.Execute(null);
        Assert.True(vm.CheckComputers);
        Assert.True(vm.CheckAdcs);
        Assert.Equal("180", vm.StaleDaysText);
        Assert.Contains("5/5", vm.AuditScopeSummary);
    }

    private static AdFinding NewFinding(
        string title,
        FindingSeverity severity,
        bool isUnknown = false)
    {
        return new AdFinding
        {
            Category = "测试",
            Title = title,
            Severity = severity,
            IsUnknown = isUnknown
        };
    }

    /// <summary>
    /// 从构建产出目录回溯到源码目录读取文件。
    ///
    /// 单测要断言源码内容（例如「必须设置 SecureSocketLayer」），
    /// 而这类行为无法在单测里用真实 LDAP 连接验证。
    /// </summary>
    private static string ReadSourceFile(string relativePath)
    {
        System.IO.DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = System.IO.Path.Combine(directory.FullName, relativePath);
            if (System.IO.File.Exists(candidate))
            {
                return System.IO.File.ReadAllText(candidate);
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到源文件：{relativePath}");
    }
}