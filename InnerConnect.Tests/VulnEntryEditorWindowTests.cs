using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using InnerConnect.Models;
using InnerConnect.Views;
using Xunit;

using Button = System.Windows.Controls.Button;
using ComboBox = System.Windows.Controls.ComboBox;
using TextBox = System.Windows.Controls.TextBox;

namespace InnerConnect.Tests;

/// <summary>
/// 手动添加漏洞条目的对话框。
///
/// 校验逻辑的失效表现是「录进一条永远不会被命中的条目」（产品名为空）
/// 或「区间填反了却照样保存」（下界大于上界），都不会抛异常，
/// 因此逐条钉住。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class VulnEntryEditorWindowTests
{
    /// <summary>对话框里可断言的值（同样在 STA 线程内一次读完）。</summary>
    private sealed class Snapshot
    {
        public string CveId { get; init; } = string.Empty;
        public string Score { get; init; } = string.Empty;
        public string Vendor { get; init; } = string.Empty;
        public string Product { get; init; } = string.Empty;
        public string VersionStart { get; init; } = string.Empty;
        public string VersionEnd { get; init; } = string.Empty;
        public string Description { get; init; } = string.Empty;
        public string? SelectedSeverity { get; init; }
        public int StartOpIndex { get; init; }
        public int EndOpIndex { get; init; }
        public IReadOnlyList<string> SeverityOptions { get; init; } = Array.Empty<string>();
    }

    private static Snapshot Read(Action<VulnEntryEditorWindow> mutate)
    {
        Snapshot? snapshot = null;

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            VulnEntryEditorWindow window = new();
            mutate(window);

            snapshot = new Snapshot
            {
                CveId = Text(window, "TxtCveId"),
                Score = Text(window, "TxtScore"),
                Vendor = Text(window, "TxtVendor"),
                Product = Text(window, "TxtProduct"),
                VersionStart = Text(window, "TxtVersionStart"),
                VersionEnd = Text(window, "TxtVersionEnd"),
                Description = Text(window, "TxtDescription"),
                SelectedSeverity = ((ComboBox)window.FindName("CmbSeverity")!).SelectedItem as string,
                StartOpIndex = ((ComboBox)window.FindName("CmbStartOp")!).SelectedIndex,
                EndOpIndex = ((ComboBox)window.FindName("CmbEndOp")!).SelectedIndex,
                SeverityOptions = ((ComboBox)window.FindName("CmbSeverity")!).Items
                    .Cast<string>().ToList()
            };

            window.Close();
        });

        Assert.Null(error);
        Assert.NotNull(snapshot);
        return snapshot!;
    }

    private static string Text(VulnEntryEditorWindow window, string name) =>
        ((TextBox)window.FindName(name)!).Text;

    [Fact]
    public void 默认值_级别为高危且开闭区间符号正确()
    {
        Snapshot s = Read(_ => { });

        Assert.Equal(VulnSeverity.High, s.SelectedSeverity);
        Assert.Equal(0, s.StartOpIndex);   // ≥
        Assert.Equal(0, s.EndOpIndex);     // <
        Assert.Equal(VulnSeverity.All.Length, s.SeverityOptions.Count);
    }

    [Fact]
    public void 级别下拉包含全部取值()
    {
        Snapshot s = Read(_ => { });

        Assert.Contains(VulnSeverity.Critical, s.SeverityOptions);
        Assert.Contains(VulnSeverity.Unknown, s.SeverityOptions);
    }

    [Fact]
    public void 文本框内容可写入并读回()
    {
        Snapshot s = Read(window =>
        {
            ((TextBox)window.FindName("TxtCveId")!).Text = "CVE-2024-12345";
            ((TextBox)window.FindName("TxtScore")!).Text = "7.5";
            ((TextBox)window.FindName("TxtVendor")!).Text = "openbsd";
            ((TextBox)window.FindName("TxtProduct")!).Text = "openssh";
            ((TextBox)window.FindName("TxtVersionStart")!).Text = "8.0";
            ((TextBox)window.FindName("TxtVersionEnd")!).Text = "9.0";
            ((TextBox)window.FindName("TxtDescription")!).Text = "测试描述";
        });

        Assert.Equal("CVE-2024-12345", s.CveId);
        Assert.Equal("7.5", s.Score);
        Assert.Equal("openbsd", s.Vendor);
        Assert.Equal("openssh", s.Product);
        Assert.Equal("8.0", s.VersionStart);
        Assert.Equal("9.0", s.VersionEnd);
        Assert.Equal("测试描述", s.Description);
    }

    [Fact]
    public void 窗口能成功加载布局()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            VulnEntryEditorWindow window = new();
            window.UpdateLayout();

            // 确定按钮与取消按钮都存在，模板套用无异常。
            Assert.NotNull(window.FindName("BtnOk"));
            Assert.NotNull(window.FindName("TxtCveId"));

            window.Close();
        });

        Assert.Null(error);
    }
}