using System;
using System.Collections.Generic;
using System.Windows;
using InnerConnect.Models;
using InnerConnect.Services;
using InnerConnect.Views;
using Xunit;

using FrameworkElement = System.Windows.FrameworkElement;
using ItemsControl = System.Windows.Controls.ItemsControl;

namespace InnerConnect.Tests;

/// <summary>
/// 主机详情窗口里的「详细资产」区块。
///
/// - 没扫过 → 显示提示条，资产页签收起来；
/// - 扫过 → 显示页签与条目，标签走本地化、值原样显示。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class HostDetailAssetTests
{
    private static HostInfo MakeHost() => new()
    {
        Id = 1,
        IpAddress = "10.0.0.1",
        Alias = "测试机"
    };

    private static HostAssetProfile MakeAssets() => new()
    {
        HostId = 1,
        ScannedAt = new DateTime(2026, 12, 9, 10, 30, 0),
        Scanner = "CORP\\admin",
        Hardware = new List<HostAssetItem>
        {
            new() { Key = "cpu.model", Value = "AMD Ryzen 9 8945HS" },
            new() { Key = "memory.total", Value = "32 GB" }
        },
        System = new List<HostAssetItem>
        {
            new() { Key = "os.name", Value = "Microsoft Windows 11 Pro" }
        },
        Software = new List<HostAssetItem>
        {
            new() { Key = "software", Value = "Git" }
        },
        Warnings = new List<string> { "软件读取失败：Access denied" }
    };

    [Fact]
    public void 没扫过时显示提示并收起页签()
    {
        bool hintVisible = false;
        bool tabsVisible = true;

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            HostDetailWindow window = new(
                MakeHost(),
                Array.Empty<ServiceFingerprint>(),
                assets: null);
            window.UpdateLayout();

            hintVisible = ((FrameworkElement)window.FindName("BdNoAsset")).Visibility == Visibility.Visible;
            tabsVisible = ((FrameworkElement)window.FindName("TcAssets")).Visibility == Visibility.Visible;

            window.Close();
        });

        Assert.Null(error);
        Assert.True(hintVisible, "没扫过时应显示提示");
        Assert.False(tabsVisible, "没扫过时不该显示资产页签");
    }

    [Fact]
    public void 扫过之后显示页签与条目()
    {
        bool hintVisible = true;
        bool tabsVisible = false;
        int hardwareCount = 0;
        int systemCount = 0;
        int softwareCount = 0;
        int warningCount = 0;

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            HostDetailWindow window = new(
                MakeHost(),
                Array.Empty<ServiceFingerprint>(),
                MakeAssets());
            window.UpdateLayout();

            hintVisible = ((FrameworkElement)window.FindName("BdNoAsset")).Visibility == Visibility.Visible;
            tabsVisible = ((FrameworkElement)window.FindName("TcAssets")).Visibility == Visibility.Visible;
            hardwareCount = ((ItemsControl)window.FindName("IcAssetHardware")).Items.Count;
            systemCount = ((ItemsControl)window.FindName("IcAssetSystem")).Items.Count;
            softwareCount = ((ItemsControl)window.FindName("IcAssetSoftware")).Items.Count;
            warningCount = ((ItemsControl)window.FindName("IcAssetWarnings")).Items.Count;

            window.Close();
        });

        Assert.Null(error);
        Assert.False(hintVisible, "扫过之后不该再显示「没扫过」提示");
        Assert.True(tabsVisible, "扫过之后应该显示资产页签");
        Assert.Equal(2, hardwareCount);
        Assert.Equal(1, systemCount);
        Assert.Equal(1, softwareCount);
        Assert.Equal(1, warningCount);
    }
}
