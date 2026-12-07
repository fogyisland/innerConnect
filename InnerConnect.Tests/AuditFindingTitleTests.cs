using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// AD 审计发现的「标题」与「稳定标识」的分工。
///
/// ## 背景
///
/// <c>PolicyGapService</c> 原本靠标题里的中文字面量识别发现项：
///
/// <code>
/// FindKnown(findings, title =&gt; title.StartsWith("最小密码长度"))
/// HasUnknown(findings, "无法读取域密码策略")
/// </code>
///
/// 标题是**要随语言变化的显示文本**，两者绑在一起的结果是：
/// 标题一旦本地化，基线比对静默失效——表现为「10 条基线全部无法判定」
/// 或「全部判成符合」，程序不崩、界面正常，只是结论错了。
///
/// ## 现在的规则
///
/// - <c>AdFinding.Key</c> 存 <see cref="InnerConnect.Models.AdFindingKeys"/> 的常量，
///   **永不翻译**，基线比对一律按它匹配；
/// - <c>Title</c> / <c>Detail</c> / <c>Recommendation</c> 是显示文本，可以本地化；
/// - <c>Key</c> 为空说明是升级前落盘的旧快照，<c>PolicyGapService</c> 退回按标题匹配，
///   以免旧数据全部变成「无法判定」。
/// </summary>
public sealed class AuditFindingTitleTests
{
    /// <summary>
    /// 基线比对必须按稳定标识匹配，不能再拿标题当依据。
    /// </summary>
    [Fact]
    public void 基线比对按稳定标识匹配而非标题()
    {
        string source = ReadSource(
            Path.Combine("InnerConnect", "Services", "PolicyGapService.cs"));

        // 匹配入口必须收 Key，不收 Func&lt;string, bool&gt;。
        Assert.Contains("FindKnown(findings, AdFindingKeys.", source, StringComparison.Ordinal);
        Assert.Contains("HasUnknown(findings, AdFindingKeys.", source, StringComparison.Ordinal);
        Assert.Contains("MatchesAnyKey", source, StringComparison.Ordinal);

        // 判定逻辑里不能再出现按标题条件查找的写法。
        Assert.DoesNotContain(
            "FindKnown(findings, title =>", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 旧快照（Key 为空）必须有标题兜底，否则升级后旧报告会全部变成「无法判定」。
    /// </summary>
    [Fact]
    public void 旧快照保留标题兜底()
    {
        string source = ReadSource(
            Path.Combine("InnerConnect", "Services", "PolicyGapService.cs"));

        Assert.Contains("LegacyTitleMatches", source, StringComparison.Ordinal);
        Assert.Contains("finding.Key.Length > 0", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 审计服务产生的每一条发现项都必须带稳定标识。
    ///
    /// 漏一条，那一条在基线比对里就永远匹配不上——
    /// 该判不符合的会判成符合，且不报错。
    /// </summary>
    [Fact]
    public void 审计服务产生的发现项必须带稳定标识()
    {
        string[] serviceFiles =
        {
            "AdAuditService.policy.cs",
            "AdAuditService.users.cs",
            "AdAuditService.infra.cs"
        };

        foreach (string file in serviceFiles)
        {
            string source = ReadSource(Path.Combine("InnerConnect", "Services", file));

            // 每个 new AdFinding { ... } 里都要有 Key = AdFindingKeys.xxx
            foreach (Match match in Regex.Matches(source, @"new AdFinding\s*\{(.*?)\n\s*\}", RegexOptions.Singleline))
            {
                Assert.True(
                    match.Groups[1].Value.Contains("AdFindingKeys.", StringComparison.Ordinal),
                    $"{file} 里有发现项没带稳定标识：\n{match.Value.Trim()}");
            }

            // 每个 UnknownFinding(...) 的第一个实参都必须是 AdFindingKeys 常量
            foreach (Match match in Regex.Matches(source, @"UnknownFinding\(\s*([^,\n]+),", RegexOptions.Multiline))
            {
                Assert.True(
                    match.Groups[1].Value.Contains("AdFindingKeys.", StringComparison.Ordinal),
                    $"{file} 里有 UnknownFinding 没带稳定标识：{match.Value.Trim()}");
            }
        }
    }

    /// <summary>
    /// 稳定标识常量必须都真的被用到。
    ///
    /// 只声明不使用的常量意味着有一条发现项忘了赋 Key，
    /// 或者某个标识是复制粘贴时留下的死代码。
    /// </summary>
    [Fact]
    public void 稳定标识常量都必须被使用()
    {
        string keys = ReadSource(
            Path.Combine("InnerConnect", "Models", "AdFindingKeys.cs"));

        string services = string.Join(
            "\n",
            new[]
            {
                "AdAuditService.policy.cs",
                "AdAuditService.users.cs",
                "AdAuditService.infra.cs",
                "PolicyGapService.cs"
            }.Select(file => ReadSource(Path.Combine("InnerConnect", "Services", file))));

        List<string> unused = new();
        foreach (Match match in Regex.Matches(keys, @"public const string (\w+) ="))
        {
            if (!services.Contains($"AdFindingKeys.{match.Groups[1].Value}", StringComparison.Ordinal))
            {
                unused.Add(match.Groups[1].Value);
            }
        }

        Assert.True(unused.Count == 0, "这些稳定标识没有被任何服务使用：\n  " + string.Join("\n  ", unused));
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
    /// 「需人工确认」条数的统计必须走 <c>SecurityFinding.IsUncertain</c> 这个机器可读标记。
    ///
    /// 原本它只是 <c>Item</c> 里的一个中文后缀，报告靠
    /// <c>item.Item.Contains("需人工确认")</c> 计数。<c>Item</c> 现在是随语言变化的
    /// 显示文本，一旦本地化，英文报告里这个统计会**静默变成 0**——
    /// 读者会以为没有需要核实的条目，而实际上可能有几百条。
    ///
    /// 产生方（<c>VulnScanScanner</c> / <c>ReportSnapshotStore</c>）必须显式赋值，
    /// 否则统计同样会漏。
    /// </summary>
    [Fact]
    public void 漏洞人工确认统计按机器可读标记而非显示文本()
    {
        string security = ReadSource(
            Path.Combine("InnerConnect", "Services", "PdfReportService.security.cs"));
        string scanner = ReadSource(
            Path.Combine("InnerConnect", "Services", "VulnScanScanner.cs"));
        string snapshot = ReadSource(
            Path.Combine("InnerConnect", "Services", "ReportSnapshotStore.cs"));

        // 统计入口必须优先用 IsUncertain。
        Assert.Contains("item.IsUncertain ??", security, StringComparison.Ordinal);

        // 两个产生方都要显式赋值。
        Assert.Contains("IsUncertain = !match.IsReliable", scanner, StringComparison.Ordinal);
        Assert.Contains("IsUncertain = !match.IsReliable", snapshot, StringComparison.Ordinal);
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