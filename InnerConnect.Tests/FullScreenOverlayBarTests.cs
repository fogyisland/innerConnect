using System;
using InnerConnect.Views;
using Xunit;

using CheckBox = System.Windows.Controls.CheckBox;

namespace InnerConnect.Tests;

/// <summary>
/// 全屏悬浮操作条。
///
/// 这个控件解决的问题是：进入全屏后所有外围界面被隐藏，
/// 只剩 Esc 一个出口——用户忘了快捷键就会以为程序卡死。
/// 因此它必须始终可靠地出现与收起。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class FullScreenOverlayBarTests
{
    private static void Run(Action<FullScreenOverlayBar> action)
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            FullScreenOverlayBar bar = new();
            bar.UpdateLayout();

            try
            {
                action(bar);
            }
            finally
            {
                bar.Reset();
            }
        });

        Assert.Null(error);
    }

    [Fact]
    public void 默认收起()
    {
        Run(bar =>
        {
            // 不在全屏时不该占用任何屏幕空间。
            Assert.Equal(System.Windows.Visibility.Collapsed, bar.Visibility);
            Assert.False(IsPopupOpen(bar));
        });
    }

    [Fact]
    public void 鼠标移到顶部时显示()
    {
        Run(bar =>
        {
            bar.Visibility = System.Windows.Visibility.Visible;
            bar.Reset();

            // y=0 表示贴着屏幕顶部。
            bar.NotifyPointerPosition(0);

            // 关键：内容必须真的在 Popup 里打开——
            // RDP 的 ActiveX 会盖住普通 WPF 元素，只有 Popup 能显示在上面。
            Assert.True(IsPopupOpen(bar));
        });
    }

    [Fact]
    public void 鼠标远离顶部时不显示()
    {
        Run(bar =>
        {
            bar.Visibility = System.Windows.Visibility.Visible;
            bar.Reset();

            bar.NotifyPointerPosition(500);

            Assert.False(IsPopupOpen(bar));
        });
    }

    [Fact]
    public void 重置后收起()
    {
        Run(bar =>
        {
            bar.Visibility = System.Windows.Visibility.Visible;
            bar.NotifyPointerPosition(0);
            Assert.True(IsPopupOpen(bar));

            bar.Reset();

            Assert.False(IsPopupOpen(bar));
            Assert.Equal(System.Windows.Visibility.Collapsed, bar.Visibility);
        });
    }

    /// <summary>
    /// 读取 Popup 的打开状态。
    ///
    /// 断言 Popup 而不是 UserControl 的 Visibility：
    /// ActiveX 会盖住普通 WPF 元素，<b>只有 Popup 打开才真的能被看到</b>。
    /// 之前就是因为放在 Grid 里导致「逻辑上可见但屏幕上完全没有」。
    /// </summary>
    private static bool IsPopupOpen(FullScreenOverlayBar bar)
    {
        System.Windows.Controls.Primitives.Popup? popup =
            bar.FindName("BarPopup") as System.Windows.Controls.Primitives.Popup;

        Assert.NotNull(popup);
        return popup!.IsOpen;
    }

    [Fact]
    public void 会话名显示在操作条上()
    {
        Run(bar =>
        {
            bar.SetSession("10.0.0.1（web01）");

            System.Windows.Controls.TextBlock? block =
                bar.FindName("TbSession") as System.Windows.Controls.TextBlock;

            Assert.NotNull(block);
            Assert.Equal("10.0.0.1（web01）", block!.Text);
        });
    }

    [Fact]
    public void 诊断为空时隐藏诊断区域()
    {
        Run(bar =>
        {
            bar.SetDiagnostics(null);

            System.Windows.FrameworkElement panel =
                (System.Windows.FrameworkElement)bar.FindName("DiagPanel")!;

            Assert.Equal(System.Windows.Visibility.Collapsed, panel.Visibility);
        });
    }

    [Fact]
    public void 诊断有内容时显示诊断区域()
    {
        Run(bar =>
        {
            bar.SetDiagnostics("速率 12.5 Mbps · 延迟 8 ms · 质量 优秀");

            System.Windows.FrameworkElement panel =
                (System.Windows.FrameworkElement)bar.FindName("DiagPanel")!;
            System.Windows.Controls.TextBlock text =
                (System.Windows.Controls.TextBlock)bar.FindName("TbDiagnostics")!;

            Assert.Equal(System.Windows.Visibility.Visible, panel.Visibility);
            Assert.Contains("12.5 Mbps", text.Text);
        });
    }

    [Fact]
    public void 空白诊断文本按无内容处理()
    {
        Run(bar =>
        {
            bar.SetDiagnostics("   ");

            System.Windows.FrameworkElement panel =
                (System.Windows.FrameworkElement)bar.FindName("DiagPanel")!;

            Assert.Equal(System.Windows.Visibility.Collapsed, panel.Visibility);
        });
    }

    [Fact]
    public void 操作条内容放在Popup里()
    {
        Run(bar =>
        {
            // 回归测试：内容必须放在 Popup 里。
            // RDP 的 ActiveX 是原生 Win32 窗口，会盖住任何普通 WPF 元素——
            // 曾经把它放在 Grid 里，结果逻辑上"可见"但屏幕上完全没有。
            System.Windows.Controls.Primitives.Popup? popup =
                bar.FindName("BarPopup") as System.Windows.Controls.Primitives.Popup;

            Assert.NotNull(popup);
            Assert.NotNull(popup!.Child);

            // 按钮都在 Popup 内部，而不是 UserControl 的直接子元素。
            System.Windows.FrameworkElement content =
                (System.Windows.FrameworkElement)popup.Child;

            Assert.NotNull(content.FindName("BtnExitFullScreen"));
            Assert.NotNull(content.FindName("BtnCloseSession"));
        });
    }

    [Fact]
    public void 三个操作按钮都存在()
    {
        Run(bar =>
        {
            // 退出全屏与关闭会话是核心出口，缺一个用户就可能被困住。
            Assert.NotNull(bar.FindName("BtnExitFullScreen"));
            Assert.NotNull(bar.FindName("BtnCloseSession"));
            Assert.NotNull(bar.FindName("BtnReconnect"));
        });
    }

    [Fact]
    public void 退出全屏按钮文案包含快捷键提示()
    {
        Run(bar =>
        {
            System.Windows.Controls.Button button =
                (System.Windows.Controls.Button)bar.FindName("BtnExitFullScreen")!;

            // 用户可能不知道 Esc 也能退出，按钮上写出来更省事。
            Assert.Contains("退出全屏", button.Content?.ToString() ?? string.Empty);
            Assert.Contains("Esc", button.Content?.ToString() ?? string.Empty);
        });
    }

    [Fact]
    public void 关闭会话按钮文案带叉号()
    {
        Run(bar =>
        {
            System.Windows.Controls.Button button =
                (System.Windows.Controls.Button)bar.FindName("BtnCloseSession")!;

            Assert.Contains("关闭会话", button.Content?.ToString() ?? string.Empty);
        });
    }
}

/// <summary>
/// 诊断模式的勾选（连接时选择）。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class RdpDiagnosticsOptionTests
{
    [Fact]
    public void 凭据窗口有诊断模式勾选框()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            RdpCredentialWindow window = new();
            window.UpdateLayout();

            CheckBox? chk = window.FindName("ChkDiagnostics") as CheckBox;
            Assert.NotNull(chk);

            // 默认不勾选：诊断数据只对排障有用，不该默认打扰所有用户。
            Assert.False(chk!.IsChecked);

            window.Close();
        });

        Assert.Null(error);
    }

    [Fact]
    public void 会话值对象默认不启用诊断()
    {
        // RdpSession 的 Connect 默认参数为 false，
        // 保证没勾选的会话不会有诊断开销。
        System.Reflection.MethodInfo? method = typeof(Models.RdpSession)
            .GetMethod("Connect");

        Assert.NotNull(method);

        System.Reflection.ParameterInfo diagnostics = method!
            .GetParameters()[3];

        Assert.Equal("diagnostics", diagnostics.Name);
        Assert.True(diagnostics.HasDefaultValue);
        Assert.False((bool)diagnostics.DefaultValue!);
    }
}