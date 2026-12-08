using System;
using System.IO;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 窗口尺寸在低分辨率 / 高缩放比下的表现。
///
/// ## 背景
///
/// 初始尺寸按工作区比例算，但原先的钳制写反了：
/// <c>Math.Max(MinWidth, Math.Min(target, workWidth))</c> 在工作区比
/// MinWidth/MinHeight（1040×660）还小时会强行回到设计下限——
/// 窗口比屏幕还大，底部状态栏被裁掉。
/// 175% 缩放的 1080p（逻辑工作区约 1097×577）就会触发。
///
/// 纯函数 <c>MainWindow.ResolveInitialSize</c> 覆盖三种情形：
/// 工作区宽裕、工作区比设计下限小、工作区比绝对下限还小。
/// </summary>
public sealed class WindowSizeTests
{
    private const double DesignMinWidth = 1040;
    private const double DesignMinHeight = 660;
    private const double UsageRatio = 0.8;

    [Fact]
    public void 工作区宽裕时用设计下限且不超出工作区()
    {
        (double width, double height, double minWidth, double minHeight) =
            MainWindow.ResolveInitialSize(1920, 1040, DesignMinWidth, DesignMinHeight, UsageRatio);

        Assert.Equal(DesignMinWidth, minWidth);
        Assert.Equal(DesignMinHeight, minHeight);
        Assert.Equal(1920 * UsageRatio, width);
        Assert.Equal(1040 * UsageRatio, height);
        Assert.True(width <= 1920);
        Assert.True(height <= 1040);
    }

    /// <summary>
    /// 工作区比设计下限小：下限必须跟着压低，窗口绝不能超出屏幕。
    /// </summary>
    [Fact]
    public void 工作区小于设计下限时下限跟随工作区()
    {
        // 175% 缩放的 1080p：逻辑工作区约 1097×577，高度比设计下限 660 小。
        (double width, double height, double minWidth, double minHeight) =
            MainWindow.ResolveInitialSize(1097, 577, DesignMinWidth, DesignMinHeight, UsageRatio);

        Assert.True(minHeight <= 577, $"下限 {minHeight} 超过工作区高度 577，窗口会溢出屏幕");
        Assert.True(height <= 577, $"高度 {height} 超过工作区高度 577");
        Assert.True(minWidth <= 1097);
        Assert.True(width <= 1097);

        // 宽度方向工作区够宽，下限保持设计值。
        Assert.Equal(DesignMinWidth, minWidth);
    }

    /// <summary>
    /// 工作区比绝对下限还小（极小窗口/远程桌面）：允许溢出，但不能让窗口小到不可用。
    /// </summary>
    [Fact]
    public void 工作区极小时守住绝对下限()
    {
        (double width, double height, double minWidth, double minHeight) =
            MainWindow.ResolveInitialSize(640, 400, DesignMinWidth, DesignMinHeight, UsageRatio);

        Assert.Equal(760, minWidth);
        Assert.Equal(520, minHeight);
        Assert.Equal(760, width);
        Assert.Equal(520, height);
    }

    /// <summary>
    /// 标题栏副标题不得用 x:Static：它只在加载时求值一次，切换语言后不刷新。
    /// </summary>
    [Fact]
    public void 标题栏副标题不得使用xStatic()
    {
        string xaml = File.ReadAllText(FindMainWindowXaml());

        Assert.DoesNotContain("x:Static core:ProductInfo.Tagline", xaml, StringComparison.Ordinal);
        Assert.Contains("{DynamicResource L.Product.Tagline}", xaml, StringComparison.Ordinal);
    }

    /// <summary>
    /// 必须声明每显示器 DPI 感知。
    ///
    /// 不声明时进程是「系统级」感知（实测值为 1），Windows 会在缩放比不同的屏幕上
    /// 直接拉伸窗口位图，文字发虚。这条声明很容易在整理清单时被顺手删掉，
    /// 而删掉之后不会有任何报错——只是画面变糊。
    /// </summary>
    [Fact]
    public void 清单必须声明每显示器DPI感知()
    {
        string manifest = File.ReadAllText(FindProjectFile("app.manifest"));

        Assert.Contains("PerMonitorV2", manifest, StringComparison.Ordinal);
        Assert.Contains("dpiAwareness", manifest, StringComparison.Ordinal);
        Assert.Contains("dpiAware", manifest, StringComparison.Ordinal);
    }

    private static string FindProjectFile(string fileName)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, "InnerConnect", fileName);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到项目文件：{fileName}");
    }

    private static string FindMainWindowXaml()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, "InnerConnect", "MainWindow.xaml");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException("找不到 MainWindow.xaml");
    }
}
