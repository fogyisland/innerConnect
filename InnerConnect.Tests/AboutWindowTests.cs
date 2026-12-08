using System;
using System.Linq;
using System.Reflection;
using System.Windows;
using InnerConnect.Views;
using Xunit;

using TextBlock = System.Windows.Controls.TextBlock;

namespace InnerConnect.Tests;

/// <summary>
/// 关于窗口。
///
/// 这里有对外发布的信息（版本号、作者、邮箱、仓库地址），
/// 写错会让使用者找不到来源或联系不到作者，因此逐项断言。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class AboutWindowTests
{
    private sealed class Snapshot
    {
        public string Product { get; init; } = string.Empty;
        public string Version { get; init; } = string.Empty;
        public string Description { get; init; } = string.Empty;
        public string Features { get; init; } = string.Empty;
        public string Author { get; init; } = string.Empty;
        public string Email { get; init; } = string.Empty;
        public string Repository { get; init; } = string.Empty;
        public string Notice { get; init; } = string.Empty;
        public string StarHint { get; init; } = string.Empty;
        public System.Windows.Media.Color StarHintColor { get; init; }
    }

    private static Snapshot Read()
    {
        Snapshot? snapshot = null;

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            AboutWindow window = new();
            window.UpdateLayout();

            snapshot = new Snapshot
            {
                Product = Text(window, "TbProduct"),
                Version = Text(window, "TbVersion"),
                Description = Text(window, "TbDescription"),
                Features = Text(window, "TbFeatures"),
                Author = Text(window, "TbAuthor"),
                Email = Text(window, "TbEmail"),
                Repository = Text(window, "TbRepository"),
                Notice = Text(window, "TbNotice"),
                StarHint = Text(window, "TbStarHint"),
                StarHintColor = (window.FindName("TbStarHint") is TextBlock star
                    && star.Foreground is System.Windows.Media.SolidColorBrush starBrush)
                    ? starBrush.Color
                    : default
            };

            window.Close();
        });

        Assert.Null(error);
        Assert.NotNull(snapshot);
        return snapshot!;
    }

    private static string Text(AboutWindow window, string name)
    {
        TextBlock? block = window.FindName(name) as TextBlock;
        Assert.NotNull(block);
        return block!.Text;
    }

    /// <summary>按文件名定位仓库里的源文件（测试运行在构建输出目录）。</summary>
    private static string FindSource(string fileName)
    {
        System.IO.DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = System.IO.Path.Combine(
                directory.FullName, "InnerConnect", "Views", fileName);

            if (System.IO.File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到源文件：{fileName}");
    }

    // ===== 作者与联系方式 =====

    [Fact]
    public void 显示作者姓名()
    {
        Assert.Equal("徐鹏", Read().Author);
    }

    [Fact]
    public void 显示邮箱地址()
    {
        Assert.Equal("10853913@qq.com", Read().Email);
    }

    [Fact]
    public void 显示GitHub仓库地址()
    {
        Assert.Equal("https://github.com/fogyisland/innerConnect", Read().Repository);
    }

    // ===== Star 邀请 =====

    [Fact]
    public void 显示Star邀请文案()
    {
        Snapshot s = Read();

        Assert.False(string.IsNullOrWhiteSpace(s.StarHint));
        Assert.Contains("Star", s.StarHint, StringComparison.Ordinal);
    }

    /// <summary>
    /// Star 邀请必须是橙色。
    ///
    /// 不能用 BrushWarning：那个是暗橙褐（#A8712A），语义是「出问题了」，
    /// 一句正面邀请被染成警示色会让人以为哪里出错。
    /// </summary>
    [Fact]
    public void Star邀请用橙色而不是警示色()
    {
        System.Windows.Media.Color color = Read().StarHintColor;

        // 橙色的特征：红分量高、绿居中、蓝很低。
        Assert.True(color.R > 150, $"红分量偏低（{color}），读起来不像橙色");
        Assert.True(color.B < 100, $"蓝分量偏高（{color}），读起来不像橙色");
        Assert.True(color.R > color.G && color.G > color.B,
            $"色相不是橙色（{color}），三个分量应满足 R > G > B");
    }

    /// <summary>
    /// 邀请文案不能写得太重。
    ///
    /// 「求 Star」变成道德绑架或反复催促，会让人反感。
    /// 这里限定必须是轻量的邀请语气，不出现强制/索要类措辞。
    /// </summary>
    [Fact]
    public void Star邀请语气保持轻量()
    {
        string hint = Read().StarHint;

        foreach (string word in new[] { "必须", "一定要", "务必", "求求你", "打赏" })
        {
            Assert.DoesNotContain(word, hint, StringComparison.Ordinal);
        }
    }

    // ===== 版本与产品信息 =====

    /// <summary>
    /// 产品名与说明必须走本地化资源，不能再读程序集元数据。
    ///
    /// 程序集元数据（csproj 的 Product / Description）是编译期常量，
    /// 无法随界面语言变化——英文环境下关于窗口会整块露出中文。
    /// </summary>
    [Fact]
    public void 产品名与说明来自本地化资源而非程序集元数据()
    {
        Snapshot s = Read();

        Assert.Equal(Core.ProductInfo.DisplayName, s.Product);
        Assert.Equal(
            Core.LocalizationService.Get("L.About.Description"),
            s.Description);

        // 源码层面也要钉住：防止以后"为了不写两份"又退回读元数据。
        string source = System.IO.File.ReadAllText(FindSource("AboutWindow.xaml.cs"));
        Assert.DoesNotContain("AssemblyProductAttribute", source, StringComparison.Ordinal);
        Assert.DoesNotContain("AssemblyDescriptionAttribute", source, StringComparison.Ordinal);
    }

    [Fact]
    public void 产品名非空且带产品标识()
    {
        Snapshot s = Read();

        Assert.False(string.IsNullOrWhiteSpace(s.Product));
        Assert.Contains("InnerConnect", s.Product, StringComparison.Ordinal);
    }

    [Fact]
    public void 产品名与ProductInfo一致()
    {
        // 关于窗口与 PDF 报告必须显示同一个名字，否则用户会以为装了两个程序。
        Assert.Equal(Core.ProductInfo.DisplayName, Read().Product);
    }

    [Fact]
    public void 产品名体现资产与安全两个定位()
    {
        // 「通联」看不出这是资产管理 + 安全工具，改名后要能一眼看出用途。
        string product = Core.ProductInfo.DisplayName;

        Assert.Contains("资产", product);
        Assert.Contains("安全", product);
        Assert.DoesNotContain("通联", product);
    }

    [Fact]
    public void 显示版本号()
    {
        Snapshot s = Read();

        Assert.StartsWith("版本 ", s.Version);
        // 版本号必须能解析出来，不能是空壳。
        Assert.Matches(@"版本 \d+\.\d+\.\d+", s.Version);
    }

    [Fact]
    public void 版本号与程序集一致()
    {
        Assembly assembly = typeof(AboutWindow).Assembly;
        string expected = "版本 " + (assembly.GetName().Version?.ToString(3) ?? "1.0.0");

        Assert.Equal(expected, Read().Version);
    }

    [Fact]
    public void 显示功能简介且覆盖主要模块()
    {
        string features = Read().Features;

        Assert.Contains("终端扫描", features);
        Assert.Contains("远程连接", features);
        Assert.Contains("安全检测", features);
        Assert.Contains("漏洞", features);
        Assert.Contains("安全报告", features);
    }

    /// <summary>
    /// 功能列表不能残留已改名的页面。
    ///
    /// 「AD 体检」与「密码与合规」已合并为「AD 活动目录问题审计」。
    /// 关于窗口是用户确认「这东西能干什么」的地方，
    /// 列着两个已经不存在的页面会让人以为自己下错了版本。
    /// </summary>
    [Fact]
    public void 功能列表不残留已合并的旧页名()
    {
        string features = Read().Features;

        Assert.DoesNotContain("密码与合规", features, StringComparison.Ordinal);
        Assert.DoesNotContain("AD 体检", features, StringComparison.Ordinal);

        // 合并后的新名字必须在。
        Assert.Contains("AD 活动目录问题审计", features, StringComparison.Ordinal);
    }

    // ===== 声明 =====

    [Fact]
    public void 声明包含授权使用提醒()
    {
        string notice = Read().Notice;

        Assert.Contains("授权", notice);
    }

    [Fact]
    public void 声明说明密码处理方式()
    {
        // 「密码怎么存」是使用者最关心的问题之一，必须在关于里说清楚。
        string notice = Read().Notice;

        Assert.Contains("密码", notice);
        Assert.Contains("不写入日志", notice.Replace("不写入", "不写入"));
    }

    [Fact]
    public void 声明说明凭据加密范围()
    {
        string notice = Read().Notice;

        Assert.Contains("加密", notice);
        Assert.Contains("当前用户", notice);
    }

    // ===== 窗口本身 =====

    [Fact]
    public void 窗口能成功加载布局()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            AboutWindow window = new();
            window.UpdateLayout();

            Assert.NotNull(window.FindName("TbProduct"));
            Assert.NotNull(window.FindName("TbEmail"));
            Assert.NotNull(window.FindName("TbRepository"));
            Assert.NotNull(window.FindName("BtnCopyEmail"));
            Assert.NotNull(window.FindName("BtnCopyRepo"));

            window.Close();
        });

        Assert.Null(error);
    }

    [Fact]
    public void 窗口标题为关于()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            AboutWindow window = new();

            Assert.Contains("关于", window.Title);
            Assert.Contains("InnerConnect", window.Title);

            window.Close();
        });

        Assert.Null(error);
    }
}