using System;
using InnerConnect.Services;
using InnerConnect.Views;
using Xunit;

using CheckBox = System.Windows.Controls.CheckBox;
using FrameworkElement = System.Windows.FrameworkElement;

namespace InnerConnect.Tests;

/// <summary>
/// SSH 跳板配置模型。
/// </summary>
public sealed class SshJumpSettingsTests
{
    [Fact]
    public void 默认不启用跳板()
    {
        // 没有跳板的环境不该被要求填任何东西。
        SshJumpSettings jump = new();

        Assert.False(jump.IsEnabled);
        Assert.True(jump.IsValid);
    }

    [Fact]
    public void 默认端口为22()
    {
        Assert.Equal(22, new SshJumpSettings().Port);
    }

    [Fact]
    public void 启用但地址为空时无效()
    {
        SshJumpSettings jump = new() { IsEnabled = true, UserName = "root" };

        Assert.False(jump.IsValid);
    }

    [Fact]
    public void 启用但账号为空时无效()
    {
        SshJumpSettings jump = new() { IsEnabled = true, Host = "jump.local" };

        Assert.False(jump.IsValid);
    }

    [Fact]
    public void 启用且地址账号齐全时有效()
    {
        SshJumpSettings jump = new()
        {
            IsEnabled = true,
            Host = "jump.local",
            UserName = "root"
        };

        Assert.True(jump.IsValid);
    }

    [Fact]
    public void 默认不与目标机共用凭据()
    {
        // 跳板与目标通常是两套凭据，默认不共用更安全。
        Assert.False(new SshJumpSettings().UseSameCredentialAsTarget);
    }

    [Fact]
    public void Clone_复制全部字段()
    {
        SshJumpSettings source = new()
        {
            IsEnabled = true,
            Host = "jump.local",
            Port = 2222,
            UserName = "admin",
            Password = "pass",
            UseSameCredentialAsTarget = true
        };

        SshJumpSettings clone = source.Clone();

        Assert.True(clone.IsEnabled);
        Assert.Equal("jump.local", clone.Host);
        Assert.Equal(2222, clone.Port);
        Assert.Equal("admin", clone.UserName);
        Assert.Equal("pass", clone.Password);
        Assert.True(clone.UseSameCredentialAsTarget);
    }

    [Fact]
    public void ClearPassword_只清密码()
    {
        SshJumpSettings jump = new() { Host = "jump.local", UserName = "admin", Password = "secret" };

        jump.ClearPassword();

        Assert.Equal(string.Empty, jump.Password);
        Assert.Equal("admin", jump.UserName);
    }

    // ===== 目标地址误配检查 =====

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("127.1.2.3")]
    [InlineData("localhost")]
    [InlineData("LOCALHOST")]
    public void 回环地址被判为可能的误配(string host)
    {
        // 经跳板时 127.x / localhost 指的是**跳板机自己**，
        // 不是用户的电脑。这个误配很常见且报错含糊。
        Assert.True(SshJumpService.IsLikelyWrongTargetForJump(host, out string hint));
        Assert.Contains("跳板机", hint);
    }

    [Theory]
    [InlineData("192.168.1.10")]
    [InlineData("10.0.0.5")]
    [InlineData("srv-db01")]
    [InlineData("")]
    public void 正常地址不误报(string host)
    {
        Assert.False(SshJumpService.IsLikelyWrongTargetForJump(host, out _));
    }
}

/// <summary>
/// SSH 凭据窗口的跳板交互。
///
/// 与 RDP 网关同类的初始化顺序陷阱：
/// XAML 里 IsChecked 变化会在解析期间触发事件，此时同级元素还没创建。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class SshCredentialWindowJumpTests
{
    private static void Run(Action<SshCredentialWindow> action)
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            SshCredentialWindow window = new();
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

    private static T Find<T>(SshCredentialWindow window, string name) where T : FrameworkElement
    {
        T? element = window.FindName(name) as T;
        Assert.NotNull(element);
        return element!;
    }

    [Fact]
    public void 窗口能加载且跳板控件齐全()
    {
        Run(window =>
        {
            Find<CheckBox>(window, "ChkJump");
            Find<FrameworkElement>(window, "JumpPanel");
            Find<FrameworkElement>(window, "TbJumpHost");
            Find<FrameworkElement>(window, "TbJumpPort");
            Find<FrameworkElement>(window, "TbJumpUser");
            Find<FrameworkElement>(window, "PbJumpPassword");
            Find<CheckBox>(window, "ChkJumpSameCreds");
        });
    }

    [Fact]
    public void 构造窗口不抛异常_XAML初始化顺序正确()
    {
        // 回归：勾选事件在 XAML 解析期间触发时同级元素可能还不存在。
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            new SshCredentialWindow().Close();
            new SshCredentialWindow().Close();
        });

        Assert.Null(error);
    }

    [Fact]
    public void 跳板默认不勾选且输入区禁用()
    {
        Run(window =>
        {
            CheckBox chk = Find<CheckBox>(window, "ChkJump");
            FrameworkElement panel = Find<FrameworkElement>(window, "JumpPanel");

            Assert.False(chk.IsChecked);
            Assert.False(panel.IsEnabled);
            Assert.True(panel.Opacity < 1.0);
        });
    }

    [Fact]
    public void 勾选跳板后输入区启用()
    {
        Run(window =>
        {
            Find<CheckBox>(window, "ChkJump").IsChecked = true;

            FrameworkElement panel = Find<FrameworkElement>(window, "JumpPanel");

            Assert.True(panel.IsEnabled);
            Assert.Equal(1.0, panel.Opacity);
        });
    }

    [Fact]
    public void 勾选同凭据后跳板账号密码禁用()
    {
        Run(window =>
        {
            Find<CheckBox>(window, "ChkJump").IsChecked = true;
            Find<CheckBox>(window, "ChkJumpSameCreds").IsChecked = true;

            Assert.False(Find<FrameworkElement>(window, "TbJumpUser").IsEnabled);

            Find<CheckBox>(window, "ChkJumpSameCreds").IsChecked = false;

            Assert.True(Find<FrameworkElement>(window, "TbJumpUser").IsEnabled);
        });
    }

    [Fact]
    public void 跳板端口默认22()
    {
        Run(window =>
        {
            System.Windows.Controls.TextBox port =
                Find<System.Windows.Controls.TextBox>(window, "TbJumpPort");

            Assert.Equal("22", port.Text);
        });
    }
}