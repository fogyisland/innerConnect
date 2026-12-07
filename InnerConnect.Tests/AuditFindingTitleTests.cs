using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// AD 审计发现的「标题」是业务数据，不是界面文案。
///
/// ## 为什么标题不能翻译
///
/// <c>PolicyGapService</c> 用标题来识别发现项：
///
/// <code>
/// FindKnown(findings, title =&gt; title.StartsWith("最小密码长度"))
/// HasUnknown(findings, "无法读取域密码策略")
/// </code>
///
/// 这些标题由 <c>AdAuditService</c> 产生。如果把它们也做成资源，
/// 切到英文后标题变成 "Minimum password length only N characters"，
/// 基线比对就全部落空——而且不会报错，
/// 只表现为「10 条基线全部无法判定」或「静默判成符合」。
///
/// 这类失效极难发现：程序不崩、界面正常，只是结论错了。
///
/// ## 规则
///
/// 审计发现的 Title / Detail / Recommendation 保持中文硬编码；
/// 只有「用户界面上显示这个发现的表头、按钮、提示」才走资源字典。
/// </summary>
public sealed class AuditFindingTitleTests
{
    /// <summary>
    /// PolicyGapService 用到的这些标题必须保持中文硬编码。
    ///
    /// 任何一个被改成资源引用，基线比对就会在英文环境下失效。
    /// </summary>
    [Theory]
    [InlineData("最小密码长度")]
    [InlineData("未启用密码复杂性")]
    [InlineData("域策略配置密码永不过期")]
    [InlineData("无法读取域密码策略")]
    [InlineData("无法枚举域用户")]
    [InlineData("无法统计计算机数量")]
    public void 基线比对依赖的标题不得改为资源引用(string title)
    {
        string policyService = ReadSource(
            Path.Combine("InnerConnect", "Services", "PolicyGapService.cs"));

        // PolicyGapService 里必须仍然用中文字面量匹配这些标题。
        Assert.Contains(title, policyService, StringComparison.Ordinal);
    }

    /// <summary>
    /// 审计服务产生的标题不得引用资源字典。
    ///
    /// 这是上一条的前提：服务侧一旦改成资源，PolicyGapService 的
    /// 中文匹配就会失效。
    /// </summary>
    [Fact]
    public void 审计服务产生的标题不得引用资源字典()
    {
        string[] serviceFiles =
        {
            "AdAuditService.policy.cs",
            "AdAuditService.users.cs",
            "AdAuditService.cs",
            "AdAuditService.helpers.cs"
        };

        foreach (string file in serviceFiles)
        {
            string source = ReadSource(Path.Combine("InnerConnect", "Services", file));

            // 只看 Title 赋值附近：其他地方引用资源是允许的。
            foreach (Match match in Regex.Matches(
                         source, @"Title\s*=\s*[^;]*LocalizationService[^;]*;"))
            {
                Assert.Fail(
                    $"{file} 里发现项标题引用了资源字典：{match.Value.Trim()}。"
                    + "标题是 PolicyGapService 做基线比对的匹配依据，"
                    + "翻译后比对会静默失效。");
            }
        }
    }

    /// <summary>
    /// PolicyGapService 自己产出的结论文案（符合/不符合）可以走资源，
    /// 但它识别发现项用的中文标题必须保持不变。
    ///
    /// 这里钉住它的匹配方式：仍然用中文字面量。
    /// </summary>
    [Fact]
    public void 基线比对仍用中文标题匹配发现项()
    {
        string source = ReadSource(
            Path.Combine("InnerConnect", "Services", "PolicyGapService.cs"));

        // HasUnknown(findings, "...") 与 FindKnown(... title.StartsWith("..."))
        Assert.Contains("HasUnknown(findings,", source, StringComparison.Ordinal);
        Assert.Contains("title.StartsWith(", source, StringComparison.Ordinal);
        Assert.Contains("title.Contains(", source, StringComparison.Ordinal);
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