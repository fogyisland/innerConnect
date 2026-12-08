using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Xml.Linq;
using InnerConnect.Views;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 对话框的 XAML 运行时可加载性。
///
/// ## 为什么需要它
///
/// XAML 编译期通过、**运行时才炸**的错误是本项目反复踩到的坑
/// （例如 <c>Modifiers="Control,Shift"</c> 的写法会让程序启动即崩）。
/// 这类错误不会让构建失败，也不会被"视图逐个实例化"的测试覆盖到——
/// 只有真正把窗口创建出来才会暴露。
///
/// 这里做两件事：
/// 1. 结构关：Panel 类元素里不允许出现文本节点。文本会被当成子元素加入
///    <c>UIElementCollection</c>，编译期不报错、运行时抛异常。
///    一次批量替换留下的"游离属性行"就是这样变成启动即崩的窗口。
/// 2. 加载关：所有能无参构造的窗口都要能真正创建出来。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class DialogXamlLoadTests
{
    /// <summary>不能直接容纳文本的元素（Panel / Decorator）。</summary>
    private static readonly HashSet<string> NoTextElements = new(StringComparer.Ordinal)
    {
        "StackPanel", "Grid", "Border", "WrapPanel", "Canvas", "DockPanel", "UniformGrid",
        "ScrollViewer", "ItemsControl", "DataGrid", "TabControl", "Menu", "ToolBar"
    };

    [Fact]
    public void Panel类元素里不得出现文本节点()
    {
        List<string> problems = new();

        foreach (string file in EnumerateXamlFiles())
        {
            XDocument document = XDocument.Load(file, LoadOptions.None);

            foreach (XElement element in document.Descendants())
            {
                if (!NoTextElements.Contains(element.Name.LocalName))
                {
                    continue;
                }

                foreach (XText text in element.Nodes().OfType<XText>())
                {
                    if (string.IsNullOrWhiteSpace(text.Value))
                    {
                        continue;
                    }

                    problems.Add(
                        $"{Path.GetFileName(file)}: <{element.Name.LocalName}> 内出现文本节点"
                        + $"「{text.Value.Trim()}」");
                }
            }
        }

        Assert.True(
            problems.Count == 0,
            "以下位置在 Panel 类元素里出现了文本节点（编译期不报错、运行时抛异常）：\n"
            + string.Join("\n", problems));
    }

    /// <summary>
    /// 无参构造的窗口必须能真正创建出来。
    ///
    /// 覆盖不到的是那些必须传参的窗口（如主机详情），
    /// 它们由各自的专项测试负责。
    /// </summary>
    [Fact]
    public void 无参窗口可运行时加载()
    {
        List<string> failures = new();
        int loaded = 0;

        foreach (Type type in typeof(AdAuditRequirementsWindow).Assembly
                     .GetTypes()
                     .Where(t => typeof(Window).IsAssignableFrom(t)
                                 && !t.IsAbstract
                                 && t.GetConstructor(Type.EmptyTypes) is not null)
                     .OrderBy(t => t.Name, StringComparer.Ordinal))
        {
            Exception? error = StaTestContext.Current.Invoke(() =>
            {
                StaTestContext.Current.EnsureResourcesLoaded();

                Window window = (Window)Activator.CreateInstance(type)!;
                window.UpdateLayout();
                window.Close();
            });

            if (error is null)
            {
                loaded++;
            }
            else
            {
                failures.Add($"{type.Name}: {error.GetType().Name} {error.Message}");
            }
        }

        Assert.True(loaded > 0, "没有扫描到任何无参窗口，扫描逻辑可能失效");
        Assert.True(
            failures.Count == 0,
            "以下窗口运行时加载失败：\n" + string.Join("\n", failures));
    }

    private static IEnumerable<string> EnumerateXamlFiles()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, "InnerConnect");
            if (Directory.Exists(candidate))
            {
                return Directory
                    .EnumerateFiles(candidate, "*.xaml", SearchOption.AllDirectories)
                    .Where(path => !path.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                                   && !path.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal));
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException("找不到 InnerConnect 源码目录");
    }
}
