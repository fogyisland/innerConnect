using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 双语文案资源的完整性。
///
/// ## 为什么必须自动检查
///
/// 7026 处中文要逐个抽成资源，靠人工核对必然漏。
/// 漏掉的后果分两种，都不能接受：
///   1. XAML 里写了 <c>{DynamicResource L.Xxx}</c> 但资源里没有这个键
///      → 界面显示成「L.Xxx」这种键名
///   2. 中文包里加了键、英文包里忘了加
///      → 英文界面显示中文，用户以为切换没生效
///
/// 这里把两种都挡在编译期之后。
/// </summary>
public sealed class LocalizationResourceTests
{
    /// <summary>
    /// 两个语言包的键必须完全一致。
    ///
    /// 允许英文包多出键（例如英文独有的说明），但不允许少——
    /// 少了就是漏翻。
    /// </summary>
    [Fact]
    public void 中英文语言包的键必须一一对应()
    {
        HashSet<string> zh = ReadKeys("Strings.zh-CN.xaml");
        HashSet<string> en = ReadKeys("Strings.en-US.xaml");

        Assert.NotEmpty(zh);

        List<string> missingInEnglish = zh.Except(en).OrderBy(k => k).ToList();

        Assert.True(missingInEnglish.Count == 0,
            "英文语言包缺少这些键：\n  " + string.Join("\n  ", missingInEnglish));
    }

    /// <summary>
    /// 资源里不能有重复键。
    ///
    /// XAML 资源字典遇到重复键时，后一个会覆盖前一个，
    /// 且不报错——典型后果是某个文案永远是错的，排查很久才发现。
    /// </summary>
    [Fact]
    public void 同语言包内不得有重复键()
    {
        foreach (string file in new[] { "Strings.zh-CN.xaml", "Strings.en-US.xaml" })
        {
            List<string> keys = ReadKeyList(file);
            List<string> duplicates = keys
                .GroupBy(k => k, StringComparer.Ordinal)
                .Where(g => g.Count() > 1)
                .Select(g => $"{g.Key}（{g.Count()} 次）")
                .ToList();

            Assert.True(duplicates.Count == 0,
                $"{file} 里有重复键：\n  " + string.Join("\n  ", duplicates));
        }
    }

    /// <summary>
    /// XAML 里引用的每个 L.* 键都必须存在于资源中。
    ///
    /// 这是最容易出的错：先在界面里写 <c>{DynamicResource L.Tab.Foo}</c>，
    /// 忘了去资源包里加。WPF 不会报错，只在界面上显示键名。
    /// </summary>
    [Fact]
    public void 界面引用的资源键都必须存在()
    {
        HashSet<string> zh = ReadKeys("Strings.zh-CN.xaml");

        List<string> missing = new();
        int referenceCount = 0;

        foreach (string file in EnumerateXamlFiles())
        {
            string content = File.ReadAllText(file);

            foreach (Match match in Regex.Matches(
                         content, @"\{DynamicResource\s+(L\.[A-Za-z0-9_.]+)\}"))
            {
                referenceCount++;
                string key = match.Groups[1].Value;

                if (!zh.Contains(key))
                {
                    missing.Add($"{Path.GetFileName(file)} → {key}");
                }
            }
        }

        Assert.True(referenceCount > 0, "没找到任何 DynamicResource 引用，正则可能失效了");

        Assert.True(missing.Count == 0,
            "这些键在界面上被引用但资源里不存在：\n  " + string.Join("\n  ", missing));
    }

    /// <summary>
    /// 语言包必须能被 WPF 正常加载。
    ///
    /// 语法错误（比如键名带空格、&amp; 没转义）会导致整个字典加载失败，
    /// 那时所有界面文字都会退化成键名，比缺几条文案严重得多。
    /// </summary>
    [Fact]
    public void 语言包能被WPF解析()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            foreach (string name in new[] { "Strings.zh-CN.xaml", "Strings.en-US.xaml" })
            {
                ResourceDictionary dictionary = new()
                {
                    Source = new Uri(
                        $"pack://application:,,,/InnerConnect;component/Resources/{name}")
                };

                Assert.True(dictionary.Count > 0, $"{name} 加载后是空的");
            }
        });

        Assert.Null(error);
    }

    /// <summary>
    /// 键名规范：L.区域.名称，不允许空格。
    ///
    /// 带空格的键在 XAML 属性里会被截断（<c>{DynamicResource L.A B}</c> 解析成两段），
    /// 这个错误在编译期不报，运行时静默失效。
    /// </summary>
    [Fact]
    public void 键名不含空格且带L前缀()
    {
        foreach (string key in ReadKeys("Strings.zh-CN.xaml"))
        {
            Assert.StartsWith("L.", key, StringComparison.Ordinal);
            Assert.DoesNotContain(" ", key, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// 值首尾带空白的资源键必须声明 <c>xml:space="preserve"</c>。
    ///
    /// ## 为什么
    ///
    /// XAML 默认会裁掉元素文本内容首尾的空白。
    /// <c>&lt;s:String x:Key="X"&gt;约 &lt;/s:String&gt;</c> 加载后变成 <c>"约"</c>——
    /// 不报错、不警告，只是那个空格消失了。
    ///
    /// 后果都是「看起来没生效」：
    ///   - 「约 10 万条」变成「约10 万条」
    ///   - 「第 1 / 2 页」变成「第1/2页」
    ///   - 「事实依据：xxx」变成「事实依据：xxx」但英文版少了词间空格
    ///
    /// 这类错误在测试里表现为「字符串差一个空格」，很容易被当成测试写错。
    /// </summary>
    [Fact]
    public void 首尾带空白的资源值必须声明preserve()
    {
        foreach (string file in new[] { "Strings.zh-CN.xaml", "Strings.en-US.xaml" })
        {
            string content = File.ReadAllText(FindResourceFile(file));
            List<string> offenders = new();

            foreach (Match match in Regex.Matches(
                         content,
                         @"<s:String x:Key=""([^""]+)""([^>]*)>(.*?)</s:String>",
                         RegexOptions.Singleline))
            {
                string key = match.Groups[1].Value;
                string attributes = match.Groups[2].Value;
                string value = match.Groups[3].Value;

                if (value.Length == 0 || value == value.Trim())
                {
                    continue;
                }

                if (attributes.Contains("xml:space", StringComparison.Ordinal))
                {
                    continue;
                }

                offenders.Add(key);
            }

            Assert.True(offenders.Count == 0,
                $"{file} 里这些键的值首尾带空白但没有 xml:space=\"preserve\"，"
                + "加载后空白会被 XAML 裁掉：\n  " + string.Join("\n  ", offenders));
        }
    }

    // ---------- 辅助 ----------

    private static HashSet<string> ReadKeys(string fileName) =>
        ReadKeyList(fileName).ToHashSet(StringComparer.Ordinal);

    private static List<string> ReadKeyList(string fileName)
    {
        string content = File.ReadAllText(FindResourceFile(fileName));

        return Regex.Matches(content, @"x:Key=""(L\.[^""]+)""")
            .Select(m => m.Groups[1].Value)
            .ToList();
    }

    private static string FindResourceFile(string fileName)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(
                directory.FullName, "InnerConnect", "Resources", fileName);

            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到资源文件：{fileName}");
    }

    private static IEnumerable<string> EnumerateXamlFiles()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string root = Path.Combine(directory.FullName, "InnerConnect");

            if (Directory.Exists(root))
            {
                return Directory
                    .EnumerateFiles(root, "*.xaml", SearchOption.AllDirectories)
                    .Where(path => !path.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}",
                        StringComparison.Ordinal)
                        && !path.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}",
                            StringComparison.Ordinal))
                    .ToList();
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException("找不到 InnerConnect 工程目录");
    }
}