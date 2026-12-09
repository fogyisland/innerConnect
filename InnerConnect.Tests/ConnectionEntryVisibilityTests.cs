using System;
using System.Collections.Generic;
using System.Windows;
using InnerConnect.Models;
using InnerConnect.Views;
using Xunit;

using FrameworkElement = System.Windows.FrameworkElement;

namespace InnerConnect.Tests;

/// <summary>
/// 连接入口按系统类型显示（用户明确要求）：
///
/// - 选中的是 **Windows** → 不显示 SSH；
/// - 选中的是 **Linux** → 不显示 RDP。
///
/// 原因很直接：Windows 机器基本不用 SSH，Linux 机器基本不用远程桌面，
/// 摆一个用不上的按钮只会让人白点一次。
///
/// 覆盖三处入口：分组页工具栏（按选中项）、远程连接页表格（按行）、
/// 主机详情窗口（按该主机）。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class ConnectionEntryVisibilityTests
{
    private static HostInfo MakeHost(string systemType, bool rdpOpen = true, bool sshOpen = true) => new()
    {
        IpAddress = "10.0.0.1",
        SystemType = systemType,
        IsPort3389Open = rdpOpen,
        IsPort22Open = sshOpen
    };

    /// <summary>系统类型变了，这两个标志要跟着变，否则按钮显示会停在旧值上。</summary>
    [Fact]
    public void 系统类型变化时标志跟着更新()
    {
        HostInfo host = MakeHost(SystemTypes.Unknown);

        Assert.False(host.IsWindowsSystem);
        Assert.False(host.IsLinuxSystem);

        host.SystemType = SystemTypes.Windows;
        Assert.True(host.IsWindowsSystem);
        Assert.False(host.IsLinuxSystem);

        host.SystemType = SystemTypes.Linux;
        Assert.False(host.IsWindowsSystem);
        Assert.True(host.IsLinuxSystem);
    }

    /// <summary>详情窗口：Windows 机器不给 SSH 按钮，Linux 机器不给 RDP 按钮。</summary>
    [Fact]
    public void 详情窗口按系统类型隐藏连接按钮()
    {
        bool windowsSshVisible = true;
        bool windowsRdpVisible = false;
        bool linuxRdpVisible = true;
        bool linuxSshVisible = false;

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            HostDetailWindow windowsWindow = new(
                MakeHost(SystemTypes.Windows),
                Array.Empty<InnerConnect.Services.ServiceFingerprint>());
            windowsWindow.UpdateLayout();
            windowsRdpVisible = ((FrameworkElement)windowsWindow.FindName("BtnConnectRdp")).Visibility == Visibility.Visible;
            windowsSshVisible = ((FrameworkElement)windowsWindow.FindName("BtnConnectSsh")).Visibility == Visibility.Visible;
            windowsWindow.Close();

            HostDetailWindow linuxWindow = new(
                MakeHost(SystemTypes.Linux),
                Array.Empty<InnerConnect.Services.ServiceFingerprint>());
            linuxWindow.UpdateLayout();
            linuxRdpVisible = ((FrameworkElement)linuxWindow.FindName("BtnConnectRdp")).Visibility == Visibility.Visible;
            linuxSshVisible = ((FrameworkElement)linuxWindow.FindName("BtnConnectSsh")).Visibility == Visibility.Visible;
            linuxWindow.Close();
        });

        Assert.Null(error);
        Assert.True(windowsRdpVisible, "Windows 机器应该保留 RDP 按钮");
        Assert.False(windowsSshVisible, "Windows 机器不该显示 SSH 按钮");
        Assert.False(linuxRdpVisible, "Linux 机器不该显示 RDP 按钮");
        Assert.True(linuxSshVisible, "Linux 机器应该保留 SSH 按钮");
    }

    /// <summary>
    /// 端口没开的照样不显示：系统类型只是第二道筛子。
    /// </summary>
    [Fact]
    public void 端口没开时连接按钮不显示()
    {
        bool rdpVisible = true;
        bool sshVisible = true;

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            HostDetailWindow window = new(
                MakeHost(SystemTypes.Unknown, rdpOpen: false, sshOpen: false),
                Array.Empty<InnerConnect.Services.ServiceFingerprint>());
            window.UpdateLayout();

            rdpVisible = ((FrameworkElement)window.FindName("BtnConnectRdp")).Visibility == Visibility.Visible;
            sshVisible = ((FrameworkElement)window.FindName("BtnConnectSsh")).Visibility == Visibility.Visible;

            window.Close();
        });

        Assert.Null(error);
        Assert.False(rdpVisible);
        Assert.False(sshVisible);
    }

    /// <summary>
    /// 主机列表某一行点「外部」时，起的客户端要跟机器类型对上：
    /// Windows 用远程桌面，Linux 用 ssh。
    ///
    /// 之前一律用快速连接面板里选的类型（默认 RDP），
    /// 于是 Linux 机器点「外部」会起 mstsc——连不上。
    /// </summary>
    [Fact]
    public void 外部连接按系统类型选客户端()
    {
        Assert.Equal(
            ConnectionKinds.Ssh,
            ViewModels.RemoteViewModel.ResolveExternalKind(MakeHost(SystemTypes.Linux), ConnectionKinds.Rdp));

        Assert.Equal(
            ConnectionKinds.Rdp,
            ViewModels.RemoteViewModel.ResolveExternalKind(MakeHost(SystemTypes.Windows), ConnectionKinds.Ssh));

        // 认不出系统类型时沿用用户在快速连接面板里选的类型。
        Assert.Equal(
            ConnectionKinds.Ssh,
            ViewModels.RemoteViewModel.ResolveExternalKind(MakeHost(SystemTypes.Unknown), ConnectionKinds.Ssh));

        // 面板里也没选过时，默认远程桌面。
        Assert.Equal(
            ConnectionKinds.Rdp,
            ViewModels.RemoteViewModel.ResolveExternalKind(MakeHost(SystemTypes.Unknown), null));
    }

    /// <summary>
    /// 分组页工具栏：选中 Windows 机器时没有 SSH 入口，选中 Linux 机器时没有 RDP 入口。
    ///
    /// 这条走的是 XAML 绑定（属性名写错不会报错，只是按钮该藏没藏），
    /// 所以必须真的把视图挂到窗口上——离屏的 UserControl 里绑定不会生效
    /// （BindingExpression.Status 是 Unattached）。
    /// </summary>
    [Fact]
    public void 分组页工具栏按选中主机的系统类型显示()
    {
        bool windowsSshHidden = false;
        bool linuxRdpHidden = false;
        bool unknownShowsBoth = false;

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            GroupsView view = new();
            ViewModels.GroupsViewModel viewModel = new();
            view.DataContext = viewModel;

            // 离屏窗口：绑定只有在元素真正加载过之后才会生效。
            // 放在屏幕外、不进任务栏，不打扰使用者的桌面。
            Window host = new()
            {
                Content = view,
                WindowStyle = WindowStyle.None,
                ShowInTaskbar = false,
                Left = -4000,
                Top = -4000,
                Width = 1400,
                Height = 900
            };
            host.Show();

            viewModel.SelectedHost = MakeHost(SystemTypes.Windows);
            windowsSshHidden = ((FrameworkElement)view.FindName("BtnConnectSsh")).Visibility == Visibility.Collapsed;

            viewModel.SelectedHost = MakeHost(SystemTypes.Linux);
            linuxRdpHidden = ((FrameworkElement)view.FindName("BtnConnectRdp")).Visibility == Visibility.Collapsed;

            viewModel.SelectedHost = MakeHost(SystemTypes.Unknown);
            unknownShowsBoth = ((FrameworkElement)view.FindName("BtnConnectRdp")).Visibility == Visibility.Visible
                && ((FrameworkElement)view.FindName("BtnConnectSsh")).Visibility == Visibility.Visible;

            host.Close();
        });

        Assert.Null(error);
        Assert.True(windowsSshHidden, "选中 Windows 机器时不该显示 SSH 按钮");
        Assert.True(linuxRdpHidden, "选中 Linux 机器时不该显示 RDP 按钮");
        Assert.True(unknownShowsBoth, "系统类型未知时两个入口都该显示");
    }
}
