using System;
using System.Windows;
using InnerConnect.Views;
using Xunit;

using CheckBox = System.Windows.Controls.CheckBox;
using FrameworkElement = System.Windows.FrameworkElement;

namespace InnerConnect.Tests;

/// <summary>
/// RDP 凭据窗口的网关交互。
///
/// 这里最值得记住的一条：<c>ChkGatewaySameCreds</c> 的 <c>IsChecked="True"</c>
/// 会在 **XAML 解析期间**就触发 <c>Checked</c> 事件，此时它下面的
/// <c>GatewayCredPanel</c> 还没被创建。事件处理里若不判空，
/// 会抛 <c>NullReferenceException</c>，整个窗口打不开——
/// 而且这个异常发生在 <c>InitializeComponent()</c> 里，栈里看不出是哪个控件的问题。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class RdpCredentialWindowGatewayTests
{
    private static void Run(Action<RdpCredentialWindow> action)
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            RdpCredentialWindow window = new();
            window.UpdateLayout();

            try
            {
                action(window);
            }
            finally
            {
                window.Close();
            }
        });

        Assert.Null(error);
    }

    private static T Find<T>(RdpCredentialWindow window, string name) where T : FrameworkElement
    {
        T? element = window.FindName(name) as T;
        Assert.NotNull(element);
        return element!;
    }

    [Fact]
    public void 窗口能成功加载且网关控件齐全()
    {
        Run(window =>
        {
            Assert.NotNull(window.FindName("TbUserName"));
            Assert.NotNull(window.FindName("PbPassword"));

            // 网关相关控件必须都创建出来，少一个就会在绑定处 NRE。
            Find<CheckBox>(window, "ChkGateway");
            Find<FrameworkElement>(window, "GatewayPanel");
            Find<FrameworkElement>(window, "TbGatewayHost");
            Find<CheckBox>(window, "ChkGatewaySameCreds");
            Find<FrameworkElement>(window, "GatewayCredPanel");
            Find<FrameworkElement>(window, "PbGatewayPassword");
        });
    }

    [Fact]
    public void 构造窗口不抛异常_XAML初始化顺序正确()
    {
        // 回归测试：ChkGatewaySameCreds 的 IsChecked="True" 在解析期触发 Checked，
        // 事件处理不判空就会在这里炸掉。
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            // 连续创建两次，确认没有静态状态残留导致的偶发失败。
            new RdpCredentialWindow().Close();
            new RdpCredentialWindow().Close();
        });

        Assert.Null(error);
    }

    [Fact]
    public void 网关未勾选时输入区禁用()
    {
        Run(window =>
        {
            CheckBox chk = Find<CheckBox>(window, "ChkGateway");
            FrameworkElement panel = Find<FrameworkElement>(window, "GatewayPanel");

            Assert.False(chk.IsChecked);
            Assert.False(panel.IsEnabled);
            // 半透明是「当前不可用」的视觉提示，避免用户以为填了就会生效。
            Assert.True(panel.Opacity < 1.0);
        });
    }

    [Fact]
    public void 勾选网关后输入区启用()
    {
        Run(window =>
        {
            CheckBox chk = Find<CheckBox>(window, "ChkGateway");
            FrameworkElement panel = Find<FrameworkElement>(window, "GatewayPanel");

            chk.IsChecked = true;

            Assert.True(panel.IsEnabled);
            Assert.Equal(1.0, panel.Opacity);
        });
    }

    [Fact]
    public void 取消勾选网关后输入区重新禁用()
    {
        Run(window =>
        {
            CheckBox chk = Find<CheckBox>(window, "ChkGateway");
            FrameworkElement panel = Find<FrameworkElement>(window, "GatewayPanel");

            chk.IsChecked = true;
            Assert.True(panel.IsEnabled);

            chk.IsChecked = false;
            Assert.False(panel.IsEnabled);
        });
    }

    [Fact]
    public void 与目标机共用凭据时网关凭据区禁用()
    {
        Run(window =>
        {
            Find<CheckBox>(window, "ChkGateway").IsChecked = true;

            CheckBox sameCreds = Find<CheckBox>(window, "ChkGatewaySameCreds");
            FrameworkElement credPanel = Find<FrameworkElement>(window, "GatewayCredPanel");

            // 默认共用：不需要单独填网关账号。
            Assert.True(sameCreds.IsChecked);
            Assert.False(credPanel.IsEnabled);

            sameCreds.IsChecked = false;
            Assert.True(credPanel.IsEnabled);
        });
    }

    [Fact]
    public void 网关字段默认值符合预期()
    {
        Run(window =>
        {
            // 共用凭据是默认值：多数环境下网关与目标机是同一套域账号。
            Assert.True(Find<CheckBox>(window, "ChkGatewaySameCreds").IsChecked);

            // 网关默认不启用，保证现有直连用户零感知。
            Assert.False(Find<CheckBox>(window, "ChkGateway").IsChecked);
        });
    }
}