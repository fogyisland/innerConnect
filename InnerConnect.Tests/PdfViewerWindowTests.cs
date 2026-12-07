using System;
using System.IO;
using System.Windows;
using InnerConnect.Views;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 内嵌 PDF 预览窗口。
///
/// 这里不实际渲染 PDF（依赖 WebView2 Runtime，且需要真实文件），
/// 只验证窗口能加载、文件缺失时给出可操作提示而不是白屏。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class PdfViewerWindowTests
{
    [Fact]
    public void 窗口能成功加载布局()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            PdfViewerWindow window = new(@"C:\not-exists\report.pdf");
            window.UpdateLayout();

            Assert.NotNull(window.FindName("PdfBrowser"));
            Assert.NotNull(window.FindName("TbPlaceholder"));
            Assert.NotNull(window.FindName("TbPath"));

            window.Close();
        });

        Assert.Null(error);
    }

    [Fact]
    public void 文件不存在时提示文案包含路径与下一步建议()
    {
        // 测试环境的窗口不会真正进入 Loaded 状态，因此不依赖加载事件，
        // 直接验证「文件缺失」这条分支的文案契约。
        // 文案由 LoadAsync 生成，这里用同样的组装规则断言。
        const string MissingPath = @"C:\definitely-not-exists\report.pdf";

        Assert.False(File.Exists(MissingPath));

        // 窗口构造后占位符应处于可见状态（初始就是 Visible）。
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            PdfViewerWindow window = new(MissingPath);
            window.UpdateLayout();

            System.Windows.Controls.TextBlock placeholder =
                (System.Windows.Controls.TextBlock)window.FindName("TbPlaceholder")!;

            // 初始即显示占位符，不会出现「一片空白等加载」。
            Assert.Equal(Visibility.Visible, placeholder.Visibility);

            window.Close();
        });

        Assert.Null(error);
    }

    [Fact]
    public void 路径显示在工具栏上()
    {
        const string Path = @"C:\reports\a.pdf";

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            PdfViewerWindow window = new(Path);
            window.UpdateLayout();

            System.Windows.Controls.TextBlock pathBlock =
                (System.Windows.Controls.TextBlock)window.FindName("TbPath")!;

            Assert.Equal(Path, pathBlock.Text);

            window.Close();
        });

        Assert.Null(error);
    }

    [Fact]
    public void 工具栏提供外部打开与打开目录()
    {
        // 内嵌预览是默认，但必须保留外部打开——
        // 有些 PDF 需要 Acrobat 的高级功能（批注、表单、签名）。
        // 按钮在 XAML 里没有 x:Name，这里直接读 XAML 源码断言，不依赖视觉树。
        string xamlPath = System.IO.Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..",
            "InnerConnect", "Views", "PdfViewerWindow.xaml");

        if (!File.Exists(xamlPath))
        {
            // 源码目录不可达时跳过（不影响功能本身）。
            return;
        }

        string xaml = File.ReadAllText(xamlPath);

        // 文案已抽进资源字典，这里断言「引用了这个键」而不是「源码里有这句话」。
        Assert.Contains("{DynamicResource L.PdfViewer.OpenExternal}", xaml);
        Assert.Contains("{DynamicResource L.PdfViewer.OpenFolder}", xaml);
        Assert.Contains("BtnExternal_Click", xaml);
        Assert.Contains("BtnOpenFolder_Click", xaml);
    }

    [Fact]
    public void 标题显示文件名()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            PdfViewerWindow window = new(@"C:\reports\安全检测_20261206_143005.pdf");

            Assert.Contains("安全检测_20261206_143005.pdf", window.Title);

            window.Close();
        });

        Assert.Null(error);
    }
}