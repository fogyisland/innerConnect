using System;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Views;
using Xunit;

using Image = System.Windows.Controls.Image;
using TextBlock = System.Windows.Controls.TextBlock;

namespace InnerConnect.Tests;

/// <summary>
/// 捐赠窗口。
///
/// 两个必须守住的点：
/// 1. 收款码是**嵌入资源**——不能依赖程序目录里的外部图片，
///    否则换个目录运行就白屏；
/// 2. 金额与防骗提示必须存在且醒目，这是窗口的实际约束力所在。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class DonationWindowTests
{
    private sealed class Snapshot
    {
        public bool ImageLoaded { get; init; }
        public int ImagePixelWidth { get; init; }
        public string AmountNotice { get; init; } = string.Empty;
        public string FraudNotice { get; init; } = string.Empty;
        public string Contact { get; init; } = string.Empty;
    }

    private static Snapshot Read()
    {
        Snapshot? snapshot = null;

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            DonationWindow window = new();
            window.UpdateLayout();

            Image image = (Image)window.FindName("ImgReceiveCode")!;

            snapshot = new Snapshot
            {
                ImageLoaded = image.Source is not null,
                ImagePixelWidth = image.Source is System.Windows.Media.Imaging.BitmapSource bitmap
                    ? bitmap.PixelWidth
                    : 0,
                AmountNotice = ((TextBlock)window.FindName("TbAmountNotice")!).Text,
                FraudNotice = ((TextBlock)window.FindName("TbFraudNotice")!).Text,
                Contact = ((TextBlock)window.FindName("TbContact")!).Text
            };

            window.Close();
        });

        Assert.Null(error);
        Assert.NotNull(snapshot);
        return snapshot!;
    }

    [Fact]
    public void 收款码作为嵌入资源能加载()
    {
        Snapshot s = Read();

        // 关键：Source 来自程序集资源，不依赖外部文件。
        Assert.True(s.ImageLoaded);
        Assert.True(s.ImagePixelWidth > 0);
    }

    [Fact]
    public void 收款码尺寸合理()
    {
        // 图片是竖版收款码；尺寸异常通常说明资源被打包坏了。
        int width = Read().ImagePixelWidth;

        Assert.InRange(width, 200, 4000);
    }

    [Fact]
    public void 显示小额打赏提示()
    {
        string notice = Read().AmountNotice;

        Assert.Contains("100", notice);
        Assert.Contains("小额", notice);
    }

    [Fact]
    public void 显示防骗提示()
    {
        // 大额转账的风险要如实说明，而不是写一句"报警"（个人无法履行）。
        string notice = Read().FraudNotice;

        Assert.Contains("大额", notice);
        Assert.Contains("确认", notice);
    }

    [Fact]
    public void 提示里不出现无法履行的承诺()
    {
        // 「报警」「追究」这类表述对个人开发者站不住脚，
        // 还可能被理解为恐吓，不该出现在界面上。
        Snapshot s = Read();

        string[] forbidden = { "报警", "追究", "起诉", "法律制裁" };

        foreach (string word in forbidden)
        {
            Assert.DoesNotContain(word, s.AmountNotice);
            Assert.DoesNotContain(word, s.FraudNotice);
        }
    }

    [Fact]
    public void 联系方式与产品信息一致()
    {
        // 避免关于窗口与捐赠窗口出现两个不同的邮箱。
        Assert.Equal(ProductInfo.AuthorEmail, Read().Contact);
    }

    [Fact]
    public void 窗口能成功加载布局()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            DonationWindow window = new();
            window.UpdateLayout();

            Assert.NotNull(window.FindName("ImgReceiveCode"));
            Assert.NotNull(window.FindName("TbAmountNotice"));
            Assert.NotNull(window.FindName("TbFraudNotice"));

            window.Close();
        });

        Assert.Null(error);
    }

    /// <summary>
    /// 安全报告页能加载，且包含「生成报告」与「历史记录」两个子页。
    ///
    /// 该页构造时会连数据库读历史记录；测试里不碰数据库断言，
    /// 只验证 XAML 能解析、资源引用有效、两个子页都在。
    /// </summary>
    [Fact]
    public void 安全报告页包含生成与历史两个子页()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            Views.ReportView view = new();
            view.UpdateLayout();

            // 关键控件必须存在：生成区的按钮与历史区的表格。
            Assert.NotNull(view.FindName("BtnGenerate"));
            Assert.NotNull(view.FindName("BtnRefresh"));
            Assert.NotNull(view.FindName("DgHistory"));
        });

        Assert.Null(error);
    }

    [Fact]
    public void 报告与历史合并后页签索引已登记()
    {
        // 「安全历史」页并入「安全报告」后，页签从 12 个减为 11 个；
        // 新增「口令审计」后回到 12 个。
        Assert.Equal(8, Core.TabIndexes.Report);
        Assert.Equal(9, Core.TabIndexes.NetworkTools);
        Assert.Equal(10, Core.TabIndexes.VulnDatabase);
        Assert.Equal(11, Core.TabIndexes.PasswordAudit);
        Assert.Equal(12, Core.TabIndexes.Count);
    }

    /// <summary>
    /// 手动生成的报告也必须进历史记录。
    ///
    /// 原先只有扫描完成时的自动归档会写库，「安全报告」页手动生成的 PDF
    /// 不进历史，用户会遇到「我明明生成过，历史里怎么没有」。
    /// 这里断言 ReportViewModel 确实调用了归档。
    /// </summary>
    [Fact]
    public void 手动生成报告会写入历史记录()
    {
        string source = System.IO.File.ReadAllText(
            System.IO.Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..",
                "InnerConnect", "ViewModels", "ReportViewModel.cs"));

        Assert.Contains("ArchiveManualReport", source, StringComparison.Ordinal);
    }

    [Fact]
    public void 安全审计页签索引已登记()
    {
        // 合并前是 AD 体检(6) + 密码与合规(8)，现在是单个 AD 活动目录问题审计(6)。
        Assert.Equal(6, Core.TabIndexes.SecurityAudit);
        Assert.Equal(7, Core.TabIndexes.Security);
        Assert.Equal(8, Core.TabIndexes.Report);
        Assert.Equal(9, Core.TabIndexes.NetworkTools);
        Assert.Equal(10, Core.TabIndexes.VulnDatabase);
    }

    /// <summary>
    /// 页签名必须是「AD 活动目录问题审计」，与菜单、页面标题一致。
    ///
    /// 叫「安全审计」会让人以为主机侧的补丁/端口也归这页管，
    /// 实际那一块在「安全检测」。三处文字必须同源，否则用户点菜单
    /// 找的是另一个名字。
    /// </summary>
    [Fact]
    public void 页签名与菜单项使用同一资源键()
    {
        string mainWindow = System.IO.File.ReadAllText(
            System.IO.Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..",
                "InnerConnect", "MainWindow.xaml"));

        // 界面文案已改为资源引用：页签与菜单必须指向同一个键，
        // 否则同一页面在两处的名字会不一样。
        const string Key = "L.Tab.SecurityAudit";

        Assert.Contains($"Text=\"{{DynamicResource {Key}}}\"", mainWindow, StringComparison.Ordinal);
        Assert.Contains($"Header=\"{{DynamicResource {Key}}}\"", mainWindow, StringComparison.Ordinal);

        // 旧名字不应残留在任何用户可见位置。
        Assert.DoesNotContain("Text=\"安全审计\"", mainWindow, StringComparison.Ordinal);
        Assert.DoesNotContain("Header=\"安全审计\"", mainWindow, StringComparison.Ordinal);
    }

    [Fact]
    public void 窗口标题体现支持作者()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            DonationWindow window = new();

            Assert.Contains("支持作者", window.Title);

            window.Close();
        });

        Assert.Null(error);
    }
}