using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 本轮界面与功能增强的回归护栏。
///
/// 这一批改动修的都是「不报错、不崩溃，只是界面不对」的缺陷：
/// 列头整体错位、某块界面永远折叠、两个控件叠在一起、全屏时标签栏没藏起来。
/// 这类问题只能靠断言守住，靠人眼看是守不住的。
/// </summary>
public sealed class UiRegressionTests
{
    // ---------------------------------------------------------------- 列头错位

    /// <summary>
    /// 列头必须按**列对象**登记，不能按列序号。
    ///
    /// 早期版本按序号绑定，分组页的主机表第 0 列是勾选框，
    /// 序号表却从 IP 开始写——整体错位一格，
    /// 表现是「IP 地址」顶在勾选框上、同时出现两个「备注」列。
    /// 而且**不会报任何错**。
    /// </summary>
    [Fact]
    public void 列头登记按列对象而不是列序号()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Core", "LocalizedColumns.cs"));

        Assert.Contains("DataGridColumn Column", source, StringComparison.Ordinal);

        // 不能再有按序号取列的写法
        Assert.DoesNotContain("grid.Columns[column.ColumnIndex]", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 每一处列头登记都必须传列对象，不能传数字。
    ///
    /// 传数字就可能错位，而错位不会报错。
    /// </summary>
    [Fact]
    public void 各视图的列头登记都按列对象()
    {
        foreach (string file in new[]
        {
            "GroupsView.xaml.cs",
            "ScanView.xaml.cs",
            "PortScanView.xaml.cs",
            "RemoteView.xaml.cs",
            "AuditView.xaml.cs",
            "SecurityScanView.xaml.cs",
            "SecurityAuditView.xaml.cs",
            "ReportView.xaml.cs",
            "VulnDatabaseView.xaml.cs",
            "PasswordAuditView.xaml.cs",
            "NetworkToolsView.xaml.cs",
            "SettingsView.xaml.cs",
            "VulnScanResultWindow.xaml.cs"
        })
        {
            string source = ReadSource(Path.Combine("InnerConnect", "Views", file));

            if (!source.Contains("LocalizedColumns.Bind", StringComparison.Ordinal))
            {
                continue;
            }

            foreach (Match match in Regex.Matches(source, @"LocalizedColumns\.Binding\(""[^""]+"",\s*([^)]*)\)"))
            {
                string column = match.Groups[1].Value.Trim();

                Assert.False(int.TryParse(column, out _),
                    $"{file} 的列头登记用的是列序号（{column}），必须改成列对象");
            }
        }
    }

    /// <summary>
    /// 分组页的主机表：第 0 列是勾选框，IP 从第 1 列开始。
    ///
    /// 这条断言是为了在有人调整列顺序时立刻发现「列头又错位了」。
    /// </summary>
    [Fact]
    public void 分组页主机表第一列是勾选框()
    {
        string xaml = ReadSource(Path.Combine("InnerConnect", "Views", "GroupsView.xaml"));

        int gridStart = xaml.IndexOf("<DataGrid.Columns>", StringComparison.Ordinal);
        Assert.True(gridStart > 0, "没找到主机表的列定义");

        int gridEnd = xaml.IndexOf("</DataGrid.Columns>", gridStart, StringComparison.Ordinal);
        string columns = xaml[gridStart..gridEnd];

        int firstTemplate = columns.IndexOf("DataGridTemplateColumn", StringComparison.Ordinal);
        int ipColumn = columns.IndexOf("L.Groups.Column.Ip", StringComparison.Ordinal);

        Assert.True(firstTemplate >= 0, "主机表第一列应当是勾选框（模板列）");
        Assert.True(firstTemplate < ipColumn, "IP 列必须排在勾选框之后");
    }

    // ---------------------------------------------------------------- 全屏标签栏

    /// <summary>
    /// 全屏远程桌面靠折叠标签栏实现，标签栏容器必须**有名字**。
    ///
    /// 自定义 TabControl 模板里的页签容器没有名字时，
    /// <c>FindName("HeaderPanel")</c> 返回 null，折叠全屏就静默跳过——
    /// 标签栏留在全屏画面上方，而全屏的整个目的就是「只剩远程画面」。
    /// </summary>
    [Fact]
    public void 页签栏容器有名字供全屏折叠()
    {
        string theme = ReadSource(Path.Combine("InnerConnect", "Themes", "Controls.xaml"));

        Assert.Contains("x:Name=\"HeaderPanel\"", theme, StringComparison.Ordinal);

        string mainWindow = ReadSource(Path.Combine("InnerConnect", "MainWindow.xaml.cs"));
        Assert.Contains("FindName(\"HeaderPanel\"", mainWindow, StringComparison.Ordinal);
    }

    // ---------------------------------------------------------------- 永远折叠的界面块

    /// <summary>
    /// 报告页「选中记录的报告路径」必须用「有值即显示」的转换器。
    ///
    /// SelectedEntry 是对象（可为 null），套 bool 转换器的话
    /// <c>value is true</c> 恒为 false，这一栏永远折叠——
    /// 用户选了历史记录也不知道是哪一个。
    /// </summary>
    [Fact]
    public void 报告路径栏用有值即显示的转换器()
    {
        string xaml = ReadSource(Path.Combine("InnerConnect", "Views", "ReportView.xaml"));

        Assert.Contains("SelectedEntry, Converter={StaticResource NullToVisibility}", xaml, StringComparison.Ordinal);
        Assert.DoesNotContain("SelectedEntry, Converter={StaticResource BoolToVisibility}", xaml, StringComparison.Ordinal);
    }

    /// <summary>
    /// 「有值即显示」的转换器必须真的能区分 null 与非 null。
    /// </summary>
    [Fact]
    public void 空值转换器区分空与非空()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Converters", "NullToVisibilityConverter.cs"));

        Assert.Contains("null => false", source, StringComparison.Ordinal);
        Assert.Contains("string text => !string.IsNullOrEmpty(text)", source, StringComparison.Ordinal);
    }

    // ---------------------------------------------------------------- 控件重叠

    /// <summary>
    /// 解锁窗口里「错误提示」与「忘记密码的出路」不能在同一行。
    ///
    /// 两段文字都写在 Grid.Row="3" 会叠在一起显示成重影，
    /// 密码输错时用户看到的是两行字糊在一起。
    /// </summary>
    [Fact]
    public void 解锁窗口的错误提示与提示语不在同一行()
    {
        string xaml = ReadSource(Path.Combine("InnerConnect", "Views", "UnlockWindow.xaml"));

        Match error = Regex.Match(xaml, @"<TextBlock x:Name=""TbError""[^>]*Grid\.Row=""(\d+)""", RegexOptions.Singleline);
        Match hint = Regex.Match(xaml, @"<TextBlock Grid\.Row=""(\d+)""[^>]*L\.Unlock\.ResetHint", RegexOptions.Singleline);

        Assert.True(error.Success, "没找到错误提示");
        Assert.True(hint.Success, "没找到「忘记密码」的提示");

        Assert.NotEqual(error.Groups[1].Value, hint.Groups[1].Value);
    }

    /// <summary>
    /// SSH 凭据窗口的端口标签与端口输入框不能占同一个格子。
    ///
    /// 两者都落在 Grid.Column="2" 时，输入框会把标签字压住。
    /// </summary>
    [Fact]
    public void 跳板端口标签与输入框不在同一格()
    {
        string xaml = ReadSource(Path.Combine("InnerConnect", "Views", "SshCredentialWindow.xaml"));

        Match label = Regex.Match(xaml, @"<TextBlock Grid\.Column=""(\d+)""\s+Text=""{DynamicResource L\.SshCredential\.Port}""", RegexOptions.Singleline);
        Match box = Regex.Match(xaml, @"<TextBox x:Name=""TbJumpPort""\s+Grid\.Column=""(\d+)""", RegexOptions.Singleline);

        Assert.True(label.Success, "没找到端口标签");
        Assert.True(box.Success, "没找到端口输入框");

        Assert.NotEqual(label.Groups[1].Value, box.Groups[1].Value);
    }

    // ---------------------------------------------------------------- 星号列

    /// <summary>
    /// 复选框列不能当星号列。
    ///
    /// 星号列必须排在最后（AGENTS.md §14），把复选框放最后时
    /// GridFill 会把它拉成星号宽度，一个勾选框横跨整张表。
    /// </summary>
    [Fact]
    public void 星号列不会落到复选框上()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Core", "GridFill.cs"));

        Assert.Contains("DataGridCheckBoxColumn", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 设置页的自定义工具表：复选框列不能排在最后。
    /// </summary>
    [Fact]
    public void 自定义工具表的复选框列不在末尾()
    {
        string xaml = ReadSource(Path.Combine("InnerConnect", "Views", "SettingsView.xaml"));

        int enabled = xaml.IndexOf("L.Settings.CustomTools.ColEnabled", StringComparison.Ordinal);
        int arguments = xaml.IndexOf("L.Settings.CustomTools.ColArguments", StringComparison.Ordinal);

        Assert.True(enabled > 0 && arguments > 0, "没找到自定义工具表的列定义");
        Assert.True(enabled < arguments, "「启用」列必须排在「参数」列之前，星号列才能落在文本列上");
    }

    // ---------------------------------------------------------------- 空状态

    /// <summary>
    /// 两张主机表必须有空状态。
    ///
    /// 新装程序时这两张表是空的，只有一块带边框的空白，
    /// 用户分不清是「没有数据」还是「界面坏了」。
    /// </summary>
    [Fact]
    public void 两张主机表都有空状态()
    {
        foreach (string file in new[] { "GroupsView.xaml", "RemoteView.xaml" })
        {
            string xaml = ReadSource(Path.Combine("InnerConnect", "Views", file));

            Assert.Contains("EmptyState", xaml, StringComparison.Ordinal);
        }
    }

    // ---------------------------------------------------------------- 长文本截断

    /// <summary>
    /// 可能很长的列必须能看全文。
    ///
    /// 安全检测页的「证据」「处置建议」都是整句话，
    /// 硬截断会把关键信息切掉（AGENTS.md §13.15）。
    /// </summary>
    [Fact]
    public void 安全检测的长文本列带截断与提示()
    {
        string xaml = ReadSource(Path.Combine("InnerConnect", "Views", "SecurityScanView.xaml"));

        int evidence = xaml.IndexOf("L.Security.Column.Evidence", StringComparison.Ordinal);
        int recommendation = xaml.IndexOf("L.Security.Column.Recommendation", StringComparison.Ordinal);

        Assert.True(evidence > 0 && recommendation > 0, "没找到安全检测的列定义");

        string columns = xaml[evidence..];
        Assert.Contains("GridCellText", columns, StringComparison.Ordinal);
    }

    /// <summary>
    /// 截断样式的提示框要显示全文。
    ///
    /// 截断只影响显示，TextBlock.Text 里仍是完整内容，
    /// 所以提示框直接绑自己的 Text 就够。
    /// </summary>
    [Fact]
    public void 单元格截断样式带全文提示()
    {
        string theme = ReadSource(Path.Combine("InnerConnect", "Themes", "Controls.xaml"));

        Assert.Contains("x:Key=\"GridCellText\"", theme, StringComparison.Ordinal);
        Assert.Contains("RelativeSource Self", theme, StringComparison.Ordinal);
    }

    // ---------------------------------------------------------------- 状态栏忙碌

    /// <summary>
    /// 状态栏不能永远显示「就绪」。
    ///
    /// 跑 AD 体检、生成 PDF、同步漏洞库时也是「就绪」，
    /// 用户会以为程序卡死了。
    /// </summary>
    [Fact]
    public void 状态栏有忙碌状态()
    {
        string mainWindow = ReadSource(Path.Combine("InnerConnect", "MainWindow.xaml.cs"));

        Assert.Contains("AppEvents.BusyChanged", mainWindow, StringComparison.Ordinal);
        Assert.Contains("L.Status.Busy", mainWindow, StringComparison.Ordinal);

        string resources = ReadSource(Path.Combine("InnerConnect", "Resources", "Strings.zh-CN.xaml"));
        Assert.Contains("L.Status.Busy", resources, StringComparison.Ordinal);
    }

    /// <summary>
    /// 耗时操作必须占用忙碌名额，否则状态栏不会变。
    /// </summary>
    [Fact]
    public void 耗时操作占用忙碌名额()
    {
        foreach (string file in new[]
        {
            "ScanViewModel.cs",
            "PortScanViewModel.cs",
            "SecurityScanViewModel.cs",
            "SecurityAuditViewModel.cs",
            "ReportViewModel.cs",
            "VulnDatabaseViewModel.cs"
        })
        {
            string source = ReadSource(Path.Combine("InnerConnect", "ViewModels", file));

            Assert.True(source.Contains("AppEvents.EnterBusy()", StringComparison.Ordinal),
                $"{file} 没有占用忙碌名额");
        }
    }

    // ---------------------------------------------------------------- Ctrl+F

    /// <summary>
    /// Ctrl+F 必须能定位到当前页的搜索框。
    /// </summary>
    [Fact]
    public void 有定位搜索框的快捷键()
    {
        string xaml = ReadSource(Path.Combine("InnerConnect", "MainWindow.xaml"));

        Assert.Contains("Key=\"F\" Modifiers=\"Control\"", xaml, StringComparison.Ordinal);
        Assert.Contains("FocusSearchCommand", xaml, StringComparison.Ordinal);
    }

    /// <summary>
    /// 搜索框由主题统一打标记，所以所有搜索框自动支持 Ctrl+F。
    /// </summary>
    [Fact]
    public void 搜索框样式带搜索标记()
    {
        string theme = ReadSource(Path.Combine("InnerConnect", "Themes", "Controls.xaml"));

        Assert.Contains("PlaceholderService.IsSearchBox", theme, StringComparison.Ordinal);
    }

    // ---------------------------------------------------------------- 详情窗口可滚动

    /// <summary>
    /// 主机详情窗口的内容必须能滚，操作按钮固定在底部。
    ///
    /// 六张卡片直排且没有滚动容器时，屏高不够会把底部的
    /// 「编辑 / 关闭」顶出窗口，用户既关不掉窗口也点不到按钮。
    /// </summary>
    [Fact]
    public void 主机详情窗口可滚动且操作栏固定()
    {
        string xaml = ReadSource(Path.Combine("InnerConnect", "Views", "HostDetailWindow.xaml"));

        Assert.Contains("ScrollViewer", xaml, StringComparison.Ordinal);
        Assert.Contains("BtnEdit", xaml, StringComparison.Ordinal);

        // 只看窗口自身的属性：注释里提到过 SizeToContent，不能算。
        Match window = Regex.Match(xaml, @"<Window\b[^>]*>", RegexOptions.Singleline);
        Assert.True(window.Success, "没找到窗口定义");
        Assert.DoesNotContain("SizeToContent", window.Value, StringComparison.Ordinal);
    }

    // ---------------------------------------------------------------- 本地化文案

    /// <summary>
    /// 主窗口的提示语必须走资源字典。
    ///
    /// 写死中文的话，英文界面下会露出中文。
    /// </summary>
    [Fact]
    public void 主窗口提示语走资源字典()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "MainWindow.xaml.cs"));

        Assert.Contains("L.Main.OpenBrowserFailed", source, StringComparison.Ordinal);
        Assert.Contains("L.Main.OpenSettingsFailed", source, StringComparison.Ordinal);
        Assert.Contains("L.Main.LockNotConfiguredBody", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 新增的资源键必须在两个语言包里都存在。
    /// </summary>
    [Theory]
    [InlineData("L.Groups.Empty")]
    [InlineData("L.Groups.EmptyHint")]
    [InlineData("L.Groups.Filter.SearchHint")]
    [InlineData("L.Groups.Btn.Telnet")]
    [InlineData("L.Groups.Btn.DeleteHostTip")]
    [InlineData("L.Groups.Btn.DeleteGroupTip")]
    [InlineData("L.Groups.Btn.DeleteCredentialTip")]
    [InlineData("L.Remote.EmptyHostsHint")]
    [InlineData("L.Status.Busy")]
    [InlineData("L.Main.OpenBrowserFailed")]
    [InlineData("L.Main.OpenSettingsFailed")]
    [InlineData("L.Main.LockNotConfiguredBody")]
    [InlineData("L.Main.LockNotConfiguredTitle")]
    public void 新增键在两个语言包里都有(string key)
    {
        foreach (string fileName in new[] { "Strings.zh-CN.xaml", "Strings.en-US.xaml" })
        {
            string resources = ReadSource(Path.Combine("InnerConnect", "Resources", fileName));

            Assert.Contains($"\"{key}\"", resources, StringComparison.Ordinal);
        }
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
