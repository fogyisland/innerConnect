using System;
using System.IO;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 页签栏必须可换行。
///
/// ## 为什么需要盯着这个
///
/// 默认 TabControl 模板把页签排成一行，放不下时只在右侧显示两个滚动箭头。
/// 本程序有 11 个页签，自然宽度约 1300 逻辑像素，而窗口最小宽度只有 1040——
/// 非最大化时实测只显示 6 个，剩下一半完全看不见，用户根本不知道有那些页面。
///
/// 改用 WrapPanel 后放不下的页签折到第二行，全部可见。
/// 这类回归不会报错、不会崩溃，只会让页面「消失」，只能用断言守住。
/// </summary>
public sealed class TabBarLayoutTests
{
    [Fact]
    public void 页签栏使用可换行的面板()
    {
        string xaml = ReadTheme(nameof(TabBarLayoutTests));

        Assert.Contains("IsItemsHost=\"True\"", xaml, StringComparison.Ordinal);
        Assert.Contains("WrapPanel", xaml, StringComparison.Ordinal);
    }

    /// <summary>
    /// WrapPanel 不能显式设为纵向。
    ///
    /// 纵向 WrapPanel 会先纵向排满再换列，于是所有页签竖着堆成一列，
    /// 页签区高度撑满整个窗口——比原来的滚动箭头更糟。
    /// </summary>
    [Fact]
    public void 换行面板不能是纵向()
    {
        string xaml = ReadTheme(nameof(TabBarLayoutTests));

        // 找真正的 <WrapPanel ...> 开始标签，不是注释里提到的字样：
        // 注释中也写了 IsItemsHost="True"，直接按它定位会取到注释里的文本。
        int tagStart = xaml.IndexOf("<WrapPanel", StringComparison.Ordinal);
        Assert.True(tagStart > 0, "没找到 WrapPanel，模板可能被改掉了");

        int tagEnd = xaml.IndexOf('>', tagStart);
        string tag = xaml[tagStart..(tagEnd + 1)];

        Assert.Contains("IsItemsHost=\"True\"", tag, StringComparison.Ordinal);
        Assert.DoesNotContain("Orientation=\"Vertical\"", tag, StringComparison.Ordinal);
    }

    /// <summary>
    /// 主窗口的页签数量必须与 TabIndexes.Count 一致。
    ///
    /// 页签索引是四处引用的唯一来源，一旦 XAML 里多一个或少一个，
    /// 菜单跳转就会错位——不报错，但点「安全报告」可能跳到别的页。
    /// </summary>
    [Fact]
    public void 页签数量与索引常量一致()
    {
        string mainWindow = ReadSource(
            Path.Combine("InnerConnect", "MainWindow.xaml"));

        int count = 0;
        int position = 0;

        while ((position = mainWindow.IndexOf("<TabItem x:Name=\"Tab", position,
                   StringComparison.Ordinal)) >= 0)
        {
            count++;
            position += 10;
        }

        Assert.Equal(Core.TabIndexes.Count, count);
    }

    private static string ReadTheme(string caller)
    {
        _ = caller;
        return ReadSource(Path.Combine("InnerConnect", "Themes", "Controls.xaml"));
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