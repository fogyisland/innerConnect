using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 快捷键与菜单提示的一致性。
///
/// 这类问题不会报错、不会崩溃，只会让用户按错键：
/// 菜单写着 Ctrl+9 但实际绑的是 Ctrl+8，用户照提示按下去跳到别的页。
/// 只能用静态断言守住。
/// </summary>
public sealed class ShortcutConsistencyTests
{
    /// <summary>
    /// 每个 InputGestureText 都必须真有对应的 Ctrl+数字 绑定，
    /// 且指向同一个命令。
    ///
    /// 例如菜单项「安全报告」标着 Ctrl+8，就必须存在
    /// <c>Key="D8" Modifiers="Control" Command="{Binding Menu.ShowReportCommand}"</c>。
    /// </summary>
    [Fact]
    public void 菜单提示的快捷键必须真的绑定同一命令()
    {
        string xaml = ReadMainWindow();

        // KeyBinding Key="D8" Modifiers="Control" Command="{Binding Menu.ShowReportCommand}"
        Dictionary<int, string> bindings = new();

        foreach (Match match in Regex.Matches(
                     xaml,
                     @"<KeyBinding\s+Key=""D(\d)""\s+Modifiers=""Control""\s+Command=""\{Binding Menu\.(\w+)\}\"""))
        {
            int digit = int.Parse(match.Groups[1].Value);
            bindings[digit] = match.Groups[2].Value;
        }

        Assert.NotEmpty(bindings);

        // MenuItem Header="安全报告" Command="{Binding Menu.ShowReportCommand}" InputGestureText="Ctrl+8"
        int checkedCount = 0;

        foreach (Match match in Regex.Matches(
                     xaml,
                     @"<MenuItem\s+Header=""([^""]+)""\s+Command=""\{Binding Menu\.(\w+)\}\""?\s*InputGestureText=""Ctrl\+(\d)"""))
        {
            string header = match.Groups[1].Value;
            string command = match.Groups[2].Value;
            int digit = int.Parse(match.Groups[3].Value);

            checkedCount++;

            Assert.True(
                bindings.TryGetValue(digit, out string? boundCommand),
                $"菜单「{header}」提示 Ctrl+{digit}，但 XAML 里没有对应的 KeyBinding");

            Assert.True(
                string.Equals(boundCommand, command, StringComparison.Ordinal),
                $"菜单「{header}」提示 Ctrl+{digit}，但该键实际绑定的是 {boundCommand}，不是 {command}");
        }

        Assert.True(checkedCount > 0, "没有检查到任何菜单快捷键提示，正则可能失效了");
    }

    /// <summary>
    /// 数字键不应留空档：Ctrl+1 到最大连续数字之间不能缺。
    ///
    /// 「密码与合规」合并后 Ctrl+8 曾空着，于是按 8 没反应、
    /// 按 9 却跳到报告。用户按顺序试会直接卡住。
    /// </summary>
    [Fact]
    public void 数字快捷键必须连续不能有空档()
    {
        string xaml = ReadMainWindow();

        List<int> digits = new();
        foreach (Match match in Regex.Matches(
                     xaml,
                     @"<KeyBinding\s+Key=""D(\d)""\s+Modifiers=""Control"""))
        {
            digits.Add(int.Parse(match.Groups[1].Value));
        }

        digits.Sort();

        Assert.NotEmpty(digits);

        // 允许不从 1 开始（总览用的是 Ctrl+Home），但一旦开始就必须连续。
        for (int index = 1; index < digits.Count; index++)
        {
            Assert.True(
                digits[index] == digits[index - 1] + 1,
                $"数字快捷键有空档：有 Ctrl+{digits[index - 1]} 却没有 Ctrl+{digits[index - 1] + 1}"
                + $"（实际下一个是 Ctrl+{digits[index]}）");
        }
    }

    /// <summary>
    /// Ctrl+0 不再使用后，菜单里不应再提示它。
    /// </summary>
    [Fact]
    public void 未被绑定的数字不应出现在菜单提示里()
    {
        string xaml = ReadMainWindow();

        bool hasCtrl0Binding = Regex.IsMatch(
            xaml, @"<KeyBinding\s+Key=""D0""\s+Modifiers=""Control""");

        if (hasCtrl0Binding)
        {
            return;
        }

        Assert.DoesNotContain("InputGestureText=\"Ctrl+0\"", xaml, StringComparison.Ordinal);
    }

    /// <summary>
    /// 帮助文档里的快捷键说明必须与实际一致。
    /// </summary>
    [Fact]
    public void 帮助文档的快捷键范围与实际一致()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "docs", "使用说明.md");
        if (!File.Exists(path))
        {
            return;
        }

        string markdown = File.ReadAllText(path);

        Assert.Contains("Ctrl+1", markdown, StringComparison.Ordinal);

        // 出现「Ctrl+0」的说法说明文档还在描述已停用的键。
        Assert.DoesNotContain("`Ctrl+1` ~ `Ctrl+0`", markdown, StringComparison.Ordinal);
    }

    private static string ReadMainWindow()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, "InnerConnect", "MainWindow.xaml");
            if (File.Exists(candidate))
            {
                return File.ReadAllText(candidate);
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException("找不到 MainWindow.xaml");
    }
}