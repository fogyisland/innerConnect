using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 落库中文业务数据的「显示映射」必须覆盖完整。
///
/// ## 为什么单独测
///
/// 扫描类型、系统类型、启用模块名都是**会落库或进报告的中文原值**——
/// 筛选、导入导出、报告分组都按原值工作，所以不能翻译。
/// 界面上要显示成当前语言，只能靠映射表转换。
///
/// 映射表少登记一项的后果是**静默的**：程序不报错、界面正常，
/// 只是英文界面或英文报告里会露出一截中文。靠人眼扫是扫不出来的，
/// 所以这里直接从源头扫出所有取值，断言映射表全部覆盖。
/// </summary>
public sealed class LocalizationDisplayMapTests
{
    /// <summary>
    /// <c>ScanHistoryService</c> 里定义的所有扫描类型常量都必须登记。
    ///
    /// 类型会写进 <c>ScanHistory.ScanType</c> 并落库，
    /// 「安全报告」页按原值筛选——翻译它会让筛选一条都选不出来。
    /// </summary>
    [Fact]
    public void 显示映射覆盖全部扫描类型()
    {
        string source = ReadSource(
            Path.Combine("InnerConnect", "Services", "ScanHistoryService.cs"));

        HashSet<string> types = new(StringComparer.Ordinal);
        foreach (Match match in Regex.Matches(source, "Type\\w+\\s*=\\s*\"([^\"]+)\""))
        {
            types.Add(match.Groups[1].Value);
        }

        Assert.NotEmpty(types);

        foreach (string type in types)
        {
            Assert.Contains(type, LocalizationScanTypes.KnownValues);
        }
    }

    /// <summary>
    /// <c>SystemTypes.All</c> 的五个取值必须全部登记。
    ///
    /// 系统类型会落库：分组页按原值筛选、右键菜单按原值写回、
    /// CSV 导入导出按原值往返。漏登记时英文界面会露出中文。
    /// </summary>
    [Fact]
    public void 显示映射覆盖全部系统类型()
    {
        Assert.NotEmpty(SystemTypes.All);

        foreach (string systemType in SystemTypes.All)
        {
            Assert.Contains(systemType, LocalizationSystemTypes.KnownValues);
        }
    }

    /// <summary>
    /// 未登记的值必须原样返回，不能丢也不能猜。
    ///
    /// 「全部系统」「全部类型」这类已经是本地化文案的下拉项也要走这里，
    /// 原样返回才不会把它们二次处理成空串。
    /// </summary>
    [Fact]
    public void 未登记的值原样返回()
    {
        Assert.Equal("全部系统", LocalizationSystemTypes.DisplayText("全部系统"));
        Assert.Equal("全部类型", LocalizationScanTypes.DisplayText("全部类型"));
        Assert.Equal(string.Empty, LocalizationSystemTypes.DisplayText(null));
        Assert.Equal(string.Empty, LocalizationScanTypes.DisplayText("   "));
    }

    /// <summary>
    /// 「启用模块清单」里的模块名必须登记。
    ///
    /// 这份清单的写法（"暴露面检测"）与发现项的 <c>Module</c>（"暴露面"）不同，
    /// 但都会进 <c>ReportSnapshot.SecurityModules</c> 并写进 PDF。
    /// 登记在 <c>LocalizationModules</c> 里，所以扫源码断言。
    /// </summary>
    [Fact]
    public void 显示映射覆盖启用模块清单()
    {
        string map = ReadSource(
            Path.Combine("InnerConnect", "Services", "LocalizationModules.cs"));

        HashSet<string> modules = new(StringComparer.Ordinal);
        foreach (string fileName in new[]
                 {
                     "SecurityScanViewModel.cs",
                     "McpToolDispatcher.cs"
                 })
        {
            string source = ReadSource(
                Path.Combine("InnerConnect", fileName is "SecurityScanViewModel.cs"
                    ? Path.Combine("ViewModels", fileName)
                    : Path.Combine("Services", fileName)));

            foreach (Match match in Regex.Matches(source, "modules\\.Add\\(\"([^\"]+)\"\\)"))
            {
                modules.Add(match.Groups[1].Value);
            }
        }

        Assert.NotEmpty(modules);

        foreach (string module in modules)
        {
            Assert.Contains($"\"{module}\"", map, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// 报告里的模块名拼接必须走显示映射，不能直接输出原值。
    ///
    /// 直接 <c>string.Join("、", …Module)</c> 会让英文报告的
    /// 「涉及检测模块」列整列变成中文，而且不报错。
    /// </summary>
    [Fact]
    public void 报告模块名拼接走显示映射()
    {
        string report = ReadSource(
            Path.Combine("InnerConnect", "Services", "PdfReportService.cs"));
        string security = ReadSource(
            Path.Combine("InnerConnect", "Services", "PdfReportService.security.cs"));

        // 三处拼接都必须经过映射。
        Assert.Contains(
            "g.Select(x => LocalizationModules.DisplayText(x.Module))",
            report,
            StringComparison.Ordinal);
        Assert.Contains(
            "snapshot.SecurityModules.Select(LocalizationModules.DisplayText)",
            report,
            StringComparison.Ordinal);
        Assert.Contains(
            "snapshot.SecurityModules.Select(LocalizationModules.DisplayText)",
            security,
            StringComparison.Ordinal);
        Assert.Contains(
            "LocalizationModules.DisplayText(stat.Module)",
            security,
            StringComparison.Ordinal);

        // 分隔符也必须本地化：英文报告里用顿号会显得突兀。
        Assert.DoesNotContain("string.Join(\"、\", snapshot.SecurityModules)", report, StringComparison.Ordinal);
        Assert.DoesNotContain("string.Join(\"、\", snapshot.SecurityModules)", security, StringComparison.Ordinal);
    }

    /// <summary>
    /// 产品名与副标题必须随语言变化。
    ///
    /// 它们出现在窗口标题、关于窗口与 PDF 页眉页脚；
    /// 保持常量的话，英文界面下标题栏会是一串中文。
    /// </summary>
    [Fact]
    public void 产品名与副标题走本地化()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Core", "ProductInfo.cs"));

        Assert.Contains("LocalizationService.Get(\"L.Product.DisplayName\"", source, StringComparison.Ordinal);
        Assert.Contains("LocalizationService.Get(\"L.Product.Tagline\"", source, StringComparison.Ordinal);

        // 不能退回成常量，否则改名要全库搜、且无法本地化。
        Assert.DoesNotContain("public const string DisplayName", source, StringComparison.Ordinal);
        Assert.DoesNotContain("public const string Tagline", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 命令审计状态：写入方保持中文原值，显示走映射。
    ///
    /// 状态会落库，翻译写入方会让历史审计记录变成中英混合。
    /// 退出码那一条是「前缀 + 数字」，数字不能进映射表，只能按前缀识别。
    /// </summary>
    [Fact]
    public void 命令审计状态原值稳定显示走映射()
    {
        Assert.Contains("已执行", LocalizationCommandStatuses.KnownValues);
        Assert.Contains("MCP 已执行", LocalizationCommandStatuses.KnownValues);
        Assert.Contains("MCP 执行失败", LocalizationCommandStatuses.KnownValues);

        // 退出码按前缀识别后格式化。
        Assert.Equal(
            Core.LocalizationService.Format("L.CommandLog.McpExitCode", 3),
            LocalizationCommandStatuses.DisplayText("MCP 退出码 3"));

        // 未登记的原样返回。
        Assert.Equal("别的状态", LocalizationCommandStatuses.DisplayText("别的状态"));

        // 界面与导出都必须走显示文本，不能直接绑落库原值。
        string view = ReadSource(Path.Combine("InnerConnect", "Views", "AuditView.xaml"));
        string viewModel = ReadSource(
            Path.Combine("InnerConnect", "ViewModels", "AuditViewModel.cs"));

        Assert.Contains("Binding=\"{Binding StatusText}\"", view, StringComparison.Ordinal);
        Assert.Contains("Escape(log.StatusText)", viewModel, StringComparison.Ordinal);

        // 模型默认值必须是稳定的落库原值，不能是随语言变化的文案。
        string model = ReadSource(Path.Combine("InnerConnect", "Models", "CommandLog.cs"));
        Assert.Contains("Status { get; set; } = \"已执行\"", model, StringComparison.Ordinal);
    }

    /// <summary>
    /// MCP 使用示例的换行必须原样保留。
    ///
    /// XAML 会裁掉元素文本的首尾空白，示例末尾的换行一旦被吃掉，
    /// 粘进 AI 对话框的提示词就会连成一行——不报错，只是示例变得难读。
    /// </summary>
    [Fact]
    public void MCP使用示例保留换行()
    {
        string expected =
            "# 健康检查\nGET http://127.0.0.1:18920/health\n\n"
            + "# 给 AI 的典型对话示例：\n"
            + "1. 「连接 财务服务器，用户名 administrator，密码 xxx」（自动从主机库识别 IP、协议与端口并打开内嵌远程连接）\n"
            + "2. 「用凭据「生产Linux」连接 web-prod-01 并查看磁盘占用 df -h」（本机 DPAPI 解密，密码不外泄给 AI）\n"
            + "3. 「扫描 10.0.0.15 的 22,80,443,445,3389 端口，执行只读安全检测并生成正式 PDF 报告」";

        Assert.Equal(
            expected,
            McpServerService.BuildUsagePromptExample("127.0.0.1", 18920));
    }

    /// <summary>
    /// 漏洞条目来源：原值落库（手动 / NVD），显示走映射。
    /// </summary>
    [Fact]
    public void 漏洞来源原值稳定显示走映射()
    {
        VulnEntry manual = new() { Source = VulnEntry.SourceManual };
        VulnEntry nvd = new() { Source = VulnEntry.SourceNvd };

        Assert.Equal("手动", manual.Source);
        Assert.Equal("手动", manual.SourceText);
        Assert.Equal("NVD", nvd.SourceText);

        // 列表必须绑显示文本，不能直接绑落库原值。
        string view = ReadSource(Path.Combine("InnerConnect", "Views", "VulnDatabaseView.xaml"));
        Assert.Contains("Binding=\"{Binding SourceText}\"", view, StringComparison.Ordinal);

        // 写入方必须用常量，不能各写一份字面量。
        string service = ReadSource(
            Path.Combine("InnerConnect", "Services", "VulnDatabaseService.cs"));
        Assert.DoesNotContain("Source = \"NVD\"", service, StringComparison.Ordinal);
    }

    /// <summary>
    /// 连接审计的「方式」与「结果」：写入稳定原值，显示走映射。
    ///
    /// 这两个字段会落库。更早一版曾按当时语言直接写库，
    /// 所以库里可能已有英文行——它们也要能按当前语言显示。
    /// </summary>
    [Fact]
    public void 连接审计方式与结果原值稳定显示走映射()
    {
        // 稳定原值必须全部登记。
        foreach (string mode in new[]
                 {
                     LocalizationConnectionAudit.ModeExternal,
                     LocalizationConnectionAudit.ModeRdpBuiltIn,
                     LocalizationConnectionAudit.ModeSshBuiltIn,
                     LocalizationConnectionAudit.ModeMcpRdp,
                     LocalizationConnectionAudit.ModeMcpSsh,
                     LocalizationConnectionAudit.ModeMcpExternal,
                     LocalizationConnectionAudit.ModeMcpConnect
                 })
        {
            Assert.Contains(mode, LocalizationConnectionAudit.KnownModes);
        }

        foreach (string result in new[]
                 {
                     LocalizationConnectionAudit.ResultStarted,
                     LocalizationConnectionAudit.ResultFailed,
                     LocalizationConnectionAudit.ResultCreated,
                     LocalizationConnectionAudit.ResultReconnect
                 })
        {
            Assert.Contains(result, LocalizationConnectionAudit.KnownResults);
        }

        // 历史遗留的英文行也要能映射回当前语言。
        Assert.Equal("外部连接", LocalizationConnectionAudit.DisplayMode("External"));
        Assert.Equal("已发起", LocalizationConnectionAudit.DisplayResult("Started"));

        // 未登记的原样返回。
        Assert.Equal("别的方式", LocalizationConnectionAudit.DisplayMode("别的方式"));
        Assert.Equal(string.Empty, LocalizationConnectionAudit.DisplayResult(null));

        // 界面与导出都绑显示文本。
        string view = ReadSource(Path.Combine("InnerConnect", "Views", "AuditView.xaml"));
        string viewModel = ReadSource(
            Path.Combine("InnerConnect", "ViewModels", "AuditViewModel.cs"));

        Assert.Contains("Binding=\"{Binding ModeText}\"", view, StringComparison.Ordinal);
        Assert.Contains("Binding=\"{Binding ResultText}\"", view, StringComparison.Ordinal);
        Assert.Contains("Escape(log.ModeText)", viewModel, StringComparison.Ordinal);
        Assert.Contains("Escape(log.ResultText)", viewModel, StringComparison.Ordinal);

        // 写入方不得再按当前语言取文案写库。
        string remote = ReadSource(
            Path.Combine("InnerConnect", "ViewModels", "RemoteViewModel.cs"));
        Assert.DoesNotContain("L.Remote.Audit.", remote, StringComparison.Ordinal);
    }

    /// <summary>
    /// 指纹文案必须全部登记，且映射不得改动数据段。
    ///
    /// 指纹摘要是漏洞比对的解析输入，写入层一个中文字都不能动；
    /// 显示层映射只允许替换固定标签与外壳，原始 banner / 版本 / 页面标题
    /// 必须原样保留——否则「显示」会变成「篡改」。
    /// </summary>
    [Fact]
    public void 指纹展示映射覆盖全部中文标签且不改动数据()
    {
        string source = ReadSource(
            Path.Combine("InnerConnect", "Services", "ServiceFingerprintService.cs"));

        // 先剔除整行注释：文档注释里也会出现带引号的中文（如"未识别"），
        // 那不是要显示的文案，扫进去会得到假失败。
        string code = string.Join(
            "\n",
            source.Split('\n')
                .Where(line => !line.TrimStart().StartsWith("//", StringComparison.Ordinal)));

        int checkedLiterals = 0;

        foreach (Match match in Regex.Matches(code, "\"((?:[^\"\\\\]|\\\\.)*)\""))
        {
            string literal = match.Groups[1].Value;

            if (!Regex.IsMatch(literal, "[\u4e00-\u9fff]"))
            {
                continue;
            }

            // 诊断日志不上屏，不参与映射。
            if (literal.Contains("指纹探测异常", StringComparison.Ordinal))
            {
                continue;
            }

            checkedLiterals++;

            // 把插值占位换成占位标记，再按摘要分隔符逐段检查。
            string normalized = Regex.Replace(literal, "\\{[^}]+\\}", "\u0001");

            foreach (string segment in normalized.Split(" / ", StringSplitOptions.None))
            {
                if (!Regex.IsMatch(segment, "[\u4e00-\u9fff]"))
                {
                    continue;
                }

                Assert.True(
                    LocalizationFingerprints.IsCovered(segment),
                    $"指纹文案未登记显示映射：{segment}");
            }
        }

        Assert.True(checkedLiterals > 10, $"扫描到的中文文案过少（{checkedLiterals}），扫描逻辑可能失效");

        // 数据段必须原样返回：翻译它们等于篡改漏洞比对的输入。
        Assert.Equal(
            "SSH 2.0 / OpenSSH 8.9p1 / Ubuntu",
            LocalizationFingerprints.DisplayText("SSH 2.0 / OpenSSH 8.9p1 / Ubuntu"));
        Assert.Equal("nginx/1.24.0", LocalizationFingerprints.DisplayText("nginx/1.24.0"));
        Assert.Equal(string.Empty, LocalizationFingerprints.DisplayText(null));

        // 外壳替换后数据必须保留。
        Assert.Equal(
            "标题「登录页」",
            LocalizationFingerprints.DisplayText("标题「登录页」"));
        Assert.Equal(
            "协议 0x1F",
            LocalizationFingerprints.DisplayText("协议 0x1F"));

        // 写入层不得被翻译：Product / Detail 必须是字面量，不能是资源引用。
        Assert.DoesNotContain(
            "LocalizationService.Get(\"L.Fingerprint.",
            source,
            StringComparison.Ordinal);
    }

    /// <summary>
    /// 指纹列与详情窗口必须绑显示文本，不能直接绑落库原值。
    /// </summary>
    [Fact]
    public void 指纹展示位置全部走显示映射()
    {
        string groups = ReadSource(Path.Combine("InnerConnect", "Views", "GroupsView.xaml"));
        string scan = ReadSource(Path.Combine("InnerConnect", "Views", "ScanView.xaml"));
        string detail = ReadSource(
            Path.Combine("InnerConnect", "Views", "HostDetailWindow.xaml.cs"));

        Assert.Contains("Binding=\"{Binding FingerprintText}\"", groups, StringComparison.Ordinal);
        Assert.Contains("Binding=\"{Binding FingerprintText}\"", scan, StringComparison.Ordinal);

        // 详情窗口两条路径（结构化明细与摘要回退）都要映射。
        Assert.Contains(
            "LocalizationFingerprints.DisplayText(item.Detail)",
            detail,
            StringComparison.Ordinal);
        Assert.Contains(
            "LocalizationFingerprints.DisplayText(item.RawBanner)",
            detail,
            StringComparison.Ordinal);
        Assert.Contains(
            "LocalizationFingerprints.DisplayText(protocol)",
            detail,
            StringComparison.Ordinal);
    }

    /// <summary>
    /// 指纹标签的中英资源值必须齐备且真的不同。
    ///
    /// 中文资源值必须与扫描器里的字面量**逐字一致**——否则中文界面会变样；
    /// 英文值必须与中文不同——否则这条映射等于没做（英文界面仍露出中文）。
    /// 这两条都不需要切换全局语言就能验证，避免测试去改用户的语言设置。
    /// </summary>
    [Fact]
    public void 指纹标签的中英资源值齐备且不同()
    {
        Dictionary<string, string> zh = ReadResourceValues("Strings.zh-CN.xaml");
        Dictionary<string, string> en = ReadResourceValues("Strings.en-US.xaml");

        foreach ((string value, string resourceKey) in LocalizationFingerprints.KnownEntries)
        {
            Assert.True(zh.TryGetValue(resourceKey, out string? zhValue), $"中文缺键：{resourceKey}");
            Assert.Equal(value, zhValue);

            Assert.True(en.TryGetValue(resourceKey, out string? enValue), $"英文缺键：{resourceKey}");
            Assert.False(
                string.IsNullOrWhiteSpace(enValue),
                $"英文值为空：{resourceKey}");
            Assert.NotEqual(zhValue, enValue);
        }

        foreach ((string _, string _, string resourceKey) in LocalizationFingerprints.KnownPatterns)
        {
            Assert.True(zh.TryGetValue(resourceKey, out string? zhValue), $"中文缺键：{resourceKey}");
            Assert.True(en.TryGetValue(resourceKey, out string? enValue), $"英文缺键：{resourceKey}");

            // 外壳模式必须保留数据占位符，否则内嵌的真实数据会丢。
            Assert.Contains("{0}", zhValue);
            Assert.Contains("{0}", enValue);
        }
    }

    /// <summary>
    /// 分段里的外壳模式也要翻译：摘要用 <c>" / "</c> 拼接，
    /// <c>协议 0x1F</c>、<c>提示「login:」</c> 只会以分段形式出现。
    /// </summary>
    [Fact]
    public void 分段里的外壳模式不被漏译()
    {
        Assert.Equal(
            "RDP / 协议 0x1F",
            LocalizationFingerprints.DisplayText("RDP / 协议 0x1F"));
        Assert.Equal(
            "Telnet / 提示「login:」",
            LocalizationFingerprints.DisplayText("Telnet / 提示「login:」"));

        // 整串先套外壳：页面标题自带 " / " 时不能被切碎。
        Assert.Equal(
            "标题「A / B」",
            LocalizationFingerprints.DisplayText("标题「A / B」"));

        // 数据段仍然原样。
        Assert.Equal(
            "SMB 协商成功 / SMB 3.1.1",
            LocalizationFingerprints.DisplayText("SMB 协商成功 / SMB 3.1.1"));
    }

    private static Dictionary<string, string> ReadResourceValues(string fileName)
    {
        string content = ReadSource(Path.Combine("InnerConnect", "Resources", fileName));

        Dictionary<string, string> values = new(StringComparer.Ordinal);

        foreach (Match match in Regex.Matches(
                     content,
                     @"<s:String x:Key=""([^""]+)""([^>]*)>(.*?)</s:String>",
                     RegexOptions.Singleline))
        {
            values[match.Groups[1].Value] = match.Groups[3].Value;
        }

        return values;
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
