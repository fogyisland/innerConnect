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

/// <summary>
/// 安全检测的「模块名」是中文业务数据，不能翻译。
///
/// ## 为什么
///
/// 模块名（"基线"、"证书"、"暴露面"…）由各扫描器产生，
/// 直接进入 PDF 报告的表格，也用于界面筛选。
///
/// 如果把模块名做成资源，两处会同时失效：
/// - 报告里的模块列变成英文，与其它中文内容混排；
/// - 筛选按中文原值匹配，却匹配不到显示为英文的结果——筛出空的列表。
///
/// 规则与「审计发现标题」一致：数据保持原值，显示走映射。
/// </summary>
public sealed class SecurityModuleNameTests
{
    /// <summary>
    /// 各扫描器产生的模块名必须保持中文原值。
    /// </summary>
    [Theory]
    [InlineData("BaselineScanner.cs", "基线")]
    [InlineData("CertificateScanner.cs", "证书")]
    [InlineData("CertificateScanner.cs", "协议")]
    [InlineData("ExposureScanner.cs", "暴露面")]
    [InlineData("ExposureScanner.cs", "中间件")]
    [InlineData("FingerprintScanner.cs", "资产指纹")]
    [InlineData("LogonAuditScanner.cs", "登录审计")]
    public void 扫描器产生的模块名不得改为资源引用(string fileName, string module)
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Services", fileName));

        Assert.Contains($"Module = \"{module}\"", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 显示映射必须覆盖所有会出现在界面上的模块名。
    ///
    /// 少一个就会在英文界面里露出中文——不报错，只是混排。
    /// </summary>
    [Fact]
    public void 显示映射覆盖全部模块名()
    {
        string service = ReadSource(Path.Combine("InnerConnect", "Services", "LocalizationModules.cs"));

        foreach (string module in new[] { "基线", "证书", "协议", "暴露面", "登录审计", "资产指纹", "SMB", "中间件", "SNMP", "已知漏洞" })
        {
            Assert.Contains($"\"{module}\"", service, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// 报告按级别分组必须用枚举，不能用显示文本。
    ///
    /// 显示文本随语言变化，用它分组的话，切到英文后报告里
    /// 一条发现都不会出现——而且不报错。
    /// </summary>
    [Fact]
    public void 报告按枚举分组而非显示文本()
    {
        string report = ReadSource(Path.Combine("InnerConnect", "Services", "PdfReportService.cs"));
        string security = ReadSource(Path.Combine("InnerConnect", "Services", "PdfReportService.security.cs"));

        Assert.Contains("SecuritySeverity[] SeverityOrder", report, StringComparison.Ordinal);
        Assert.Contains("item.Severity == severity", security, StringComparison.Ordinal);

        // 不能再按显示文本过滤。
        Assert.DoesNotContain("item.SeverityText == severity", security, StringComparison.Ordinal);
    }

    /// <summary>
    /// AD 审计的分类显示映射必须覆盖 <c>AdAuditService</c> 产生的全部分类。
    ///
    /// 少一个就会在英文报告的分类小标题里露出中文——不报错，只是混排。
    /// 这里直接从服务源码里扫出所有 <c>Category = "…"</c> 与
    /// <c>UnknownFinding("…"</c>，避免新增检测项时忘记登记。
    /// </summary>
    [Fact]
    public void 分类显示映射覆盖全部AD分类()
    {
        string service = ReadSource(Path.Combine("InnerConnect", "Services", "LocalizationModules.cs"));

        HashSet<string> categories = new(StringComparer.Ordinal);
        foreach (string fileName in new[]
                 {
                     "AdAuditService.cs",
                     "AdAuditService.policy.cs",
                     "AdAuditService.users.cs",
                     "AdAuditService.helpers.cs",
                     "AdAuditService.infra.cs"
                 })
        {
            string source = ReadSource(Path.Combine("InnerConnect", "Services", fileName));

            foreach (Match match in Regex.Matches(source, "Category\\s*=\\s*\"([^\"]+)\""))
            {
                categories.Add(match.Groups[1].Value);
            }

            foreach (Match match in Regex.Matches(source, "UnknownFinding\\(\\s*\"([^\"]+)\""))
            {
                categories.Add(match.Groups[1].Value);
            }
        }

        Assert.NotEmpty(categories);

        foreach (string category in categories)
        {
            Assert.Contains($"(\"{category}\",", service, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// 分类是 <c>GroupBy</c> 的键，报告里只能按原值分组、显示走映射。
    /// </summary>
    [Fact]
    public void 报告按分类原值分组_显示走映射()
    {
        string report = ReadSource(Path.Combine("InnerConnect", "Services", "PdfReportService.ad.cs"));

        Assert.Contains("GroupBy(item => item.Category)", report, StringComparison.Ordinal);
        Assert.Contains("LocalizationAdCategories.DisplayText(group.Key)", report, StringComparison.Ordinal);
    }

    /// <summary>
    /// 漏洞条目的「需人工确认」是标题里的固定后缀（业务数据，不翻译）。
    /// 报告按它统计——若哪天把标题整体搬进资源字典，这个统计会静默变成 0。
    /// </summary>
    [Fact]
    public void 漏洞人工确认统计按业务数据标记而非资源()
    {
        string security = ReadSource(Path.Combine("InnerConnect", "Services", "PdfReportService.security.cs"));

        Assert.Contains("item.Item.Contains(\"需人工确认\"", security, StringComparison.Ordinal);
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