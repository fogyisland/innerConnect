using System;
using System.IO;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 设置页 MCP 区的可读性。
///
/// ## 背景
///
/// MCP 区展示的两段只读文本是「拿去就能用」的东西：
/// AI 客户端接入配置 JSON 与典型调用示例。
/// 原先写死 MaxHeight 140 / 110，只够显示一半——
/// 用户复制配置前根本确认不了内容对不对。
///
/// 这类问题不会报错，只是让人得在一个小框里反复滚动，
/// 所以用静态断言守住「不许再给这两处加高度上限」。
/// </summary>
public sealed class McpSettingsLayoutTests
{
    /// <summary>
    /// MCP 区的两段只读文本不能有高度上限。
    ///
    /// 有上限就意味着内容被截断，需要在小框里滚动才能看全。
    /// </summary>
    [Fact]
    public void MCP配置与示例文本框不设高度上限()
    {
        string xaml = ReadSource(Path.Combine("InnerConnect", "Views", "SettingsView.xaml"));

        // 定位到两个 MCP 文本框所在的片段。
        int configIndex = xaml.IndexOf("TbMcpConfigExample", StringComparison.Ordinal);
        Assert.True(configIndex > 0, "找不到 TbMcpConfigExample，控件可能被改名了");

        // 取该元素开始到下一个 <TextBlock 之间的属性片段。
        int configStart = xaml.LastIndexOf('<', configIndex);
        int configEnd = xaml.IndexOf("/>", configIndex, StringComparison.Ordinal);
        string configTag = xaml[configStart..(configEnd + 2)];

        Assert.DoesNotContain("MaxHeight", configTag, StringComparison.Ordinal);
        Assert.Contains("MinHeight", configTag, StringComparison.Ordinal);

        // 第二个框没有 x:Name，按绑定的 McpUsageExample 定位。
        int usageIndex = xaml.IndexOf("McpUsageExample", StringComparison.Ordinal);
        Assert.True(usageIndex > 0, "找不到 McpUsageExample 绑定");

        int usageStart = xaml.LastIndexOf('<', usageIndex);
        int usageEnd = xaml.IndexOf("/>", usageIndex, StringComparison.Ordinal);
        string usageTag = xaml[usageStart..(usageEnd + 2)];

        Assert.DoesNotContain("MaxHeight", usageTag, StringComparison.Ordinal);
        Assert.Contains("MinHeight", usageTag, StringComparison.Ordinal);
    }

    /// <summary>
    /// 配置 JSON 的内容要能整段放进 MinHeight。
    ///
    /// 这里按生成器的实际输出来估算：约 8 行、每行 18px 行高、加 12px 内边距。
    /// 若生成器以后增加了字段导致行数变多，这条会失败，提醒同步调高 MinHeight。
    /// </summary>
    [Fact]
    public void 配置示例的行数在最小高度内可完整显示()
    {
        string json = InnerConnect.Services.McpServerService.BuildClientConfigExample(
            "127.0.0.1", 18920, "test-key");

        int lines = json.Split('\n').Length;

        // 每行约 18px（11.5pt 等宽字体含行距），加 12px padding。
        double needed = lines * 18 + 12;

        // SettingsView.xaml 里 TbMcpConfigExample 的 MinHeight 是 215。
        // 带密钥时 JSON 多一个 headers 节点，共 11 行，需要约 210px。
        const double MinHeight = 215;

        Assert.True(needed <= MinHeight,
            $"配置 JSON 有 {lines} 行，需要约 {needed:F0}px，"
            + $"但 MinHeight 只有 {MinHeight}px，用户得滚动才能看全");
    }

    /// <summary>
    /// 设置窗口要有足够高度，否则 MCP 区在默认窗口里几乎看不到。
    /// </summary>
    [Fact]
    public void 设置窗口默认高度足够展开MCP区()
    {
        string xaml = ReadSource(Path.Combine("InnerConnect", "Views", "SettingsWindow.xaml"));

        int index = xaml.IndexOf("Height=", StringComparison.Ordinal);
        Assert.True(index > 0, "找不到 Height 属性");

        int end = xaml.IndexOf('"', index + 8);
        string value = xaml[(index + 8)..end];

        Assert.True(double.TryParse(value, out double height),
            $"无法解析窗口高度：{value}");

        // 640 是原始值，MCP 区在那种高度下要滚很久才能看到。
        Assert.True(height >= 760, $"设置窗口高度只有 {height}，MCP 区会很难看到");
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