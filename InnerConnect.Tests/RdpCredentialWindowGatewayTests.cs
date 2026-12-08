using System;
using System.Windows;
using InnerConnect.Models;
using InnerConnect.Views;
using Xunit;

using CheckBox = System.Windows.Controls.CheckBox;
using ComboBox = System.Windows.Controls.ComboBox;
using FrameworkElement = System.Windows.FrameworkElement;

namespace InnerConnect.Tests;

/// <summary>
/// RDP 凭据窗口的网关交互。
///
/// ## 这一组的约定（网关库形态）
///
/// - 网关**只能从网关库里选**，窗口里不提供直接填写地址的地方；
/// - 没选网关时，网关那一块下面**不显示任何内容**
///   （下面全是网关库里的值，没有网关就没有内容可显示）；
/// - 选中的网关配置是**只读引用**：地址、账号、域、共用账号都不可改，
///   免得同一个网关在不同机器上连出来的行为不一样、出了问题很难查；
/// - 网关密码是例外：它根本不落在网关库里（设置文件是明文的），
///   每次连接都要重新输入。
///
/// 另外一条历史教训仍然成立：<c>ChkGatewaySameCreds</c> 的 <c>IsChecked="True"</c>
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

    /// <summary>带网关库地打开窗口，并选中第 index 项（第 0 项是「不使用网关」）。</summary>
    private static void RunWithGateway(Action<RdpCredentialWindow> action, bool sharedCredential = true)
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            RdpCredentialWindow window = new();

            window.LoadGateways(new[]
            {
                new RdpGatewayProfile
                {
                    Id = 1,
                    Name = "测试网关",
                    Hostname = "gw.local",
                    UserName = "gwuser",
                    Domain = "CORP",
                    UseSameCredential = sharedCredential
                }
            });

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

    [Fact]
    public void 窗口能成功加载且网关控件齐全()
    {
        Run(window =>
        {
            Assert.NotNull(window.FindName("TbUserName"));
            Assert.NotNull(window.FindName("PbPassword"));

            // 网关相关控件必须都创建出来，少一个就会在绑定处 NRE。
            Find<ComboBox>(window, "CmbGateway");
            Find<FrameworkElement>(window, "GatewayDetailPanel");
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

    /// <summary>没选网关时下面那块是收起来的：空着的输入框会让人以为可以在这里填。</summary>
    [Fact]
    public void 没选网关时下面不显示()
    {
        RunWithGateway(window =>
        {
            FrameworkElement panel = Find<FrameworkElement>(window, "GatewayDetailPanel");

            Assert.Equal(Visibility.Collapsed, panel.Visibility);
        });
    }

    [Fact]
    public void 选中网关后下面显示出来并带上配置()
    {
        RunWithGateway(window =>
        {
            ComboBox combo = Find<ComboBox>(window, "CmbGateway");
            FrameworkElement panel = Find<FrameworkElement>(window, "GatewayDetailPanel");
            FrameworkElement hostBox = Find<FrameworkElement>(window, "TbGatewayHost");

            combo.SelectedIndex = 1;
            window.UpdateLayout();

            Assert.Equal(Visibility.Visible, panel.Visibility);
            Assert.Equal("gw.local", ((System.Windows.Controls.TextBox)hostBox).Text);
        });
    }

    /// <summary>
    /// 网关配置是只读引用：地址、账号、域、共用账号都不能在这里改。
    /// </summary>
    [Fact]
    public void 网关配置是只读的()
    {
        RunWithGateway(window =>
        {
            ComboBox combo = Find<ComboBox>(window, "CmbGateway");
            combo.SelectedIndex = 1;
            window.UpdateLayout();

            Assert.True(Find<System.Windows.Controls.TextBox>(window, "TbGatewayHost").IsReadOnly);
            Assert.True(Find<System.Windows.Controls.TextBox>(window, "TbGatewayUser").IsReadOnly);
            Assert.True(Find<System.Windows.Controls.TextBox>(window, "TbGatewayDomain").IsReadOnly);
            Assert.False(Find<CheckBox>(window, "ChkGatewaySameCreds").IsEnabled);
        });
    }

    /// <summary>与目标机共用凭据时，网关账号密码区是禁用的（用不上）。</summary>
    [Fact]
    public void 与目标机共用凭据时网关凭据区禁用()
    {
        RunWithGateway(window =>
        {
            ComboBox combo = Find<ComboBox>(window, "CmbGateway");
            combo.SelectedIndex = 1;
            window.UpdateLayout();

            CheckBox sameCreds = Find<CheckBox>(window, "ChkGatewaySameCreds");
            FrameworkElement credPanel = Find<FrameworkElement>(window, "GatewayCredPanel");

            // 网关配置里写的是共用：不需要单独填网关账号。
            Assert.True(sameCreds.IsChecked);
            Assert.False(credPanel.IsEnabled);
        });
    }

    [Fact]
    public void 网关不共用凭据时凭据区可用()
    {
        RunWithGateway(window =>
        {
            ComboBox combo = Find<ComboBox>(window, "CmbGateway");
            combo.SelectedIndex = 1;
            window.UpdateLayout();

            CheckBox sameCreds = Find<CheckBox>(window, "ChkGatewaySameCreds");
            FrameworkElement credPanel = Find<FrameworkElement>(window, "GatewayCredPanel");

            Assert.False(sameCreds.IsChecked);
            Assert.True(credPanel.IsEnabled);
        }, sharedCredential: false);
    }

    [Fact]
    public void 网关字段默认值符合预期()
    {
        Run(window =>
        {
            // 共用凭据是默认值：多数环境下网关与目标机是同一套域账号。
            Assert.True(Find<CheckBox>(window, "ChkGatewaySameCreds").IsChecked);

            // 默认不使用网关，保证现有直连用户零感知。
            Assert.False(window.ReadGatewaySettings().IsEnabled);
        });
    }
}
