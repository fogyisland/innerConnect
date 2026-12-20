using System;
using System.IO;
using System.Windows;
using InnerConnect.ViewModels;
using InnerConnect.Views;
using Xunit;

// 测试工程引用了 UseWindowsForms，Button / Application 等类型名会和 WPF 冲突，用别名消歧。
using Application = System.Windows.Application;
using DataGrid = System.Windows.Controls.DataGrid;

namespace InnerConnect.Tests;

/// <summary>
/// 凭据管理：工具菜单入口 + 两处共用同一份内容。
///
/// 凭据管理原本只在「分组管理」页右侧的抽屉里。
/// 现在「工具 → 凭据管理」也能打开，而两处**必须是同一套内容**——
/// 同一个面板控件、同一个 ViewModel 实例。
///
/// 这类问题不会报错，只会让用户觉得「两个地方的数据不一样」，
/// 所以专门钉住。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class CredentialManagementTests
{
    /// <summary>
    /// 工具菜单里有「凭据管理」入口。
    /// </summary>
    [Fact]
    public void 工具菜单里有凭据管理入口()
    {
        MenuViewModel menu = new();
        Assert.NotNull(menu.OpenCredentialsCommand);

        string xaml = ReadSource(Path.Combine("InnerConnect", "MainWindow.xaml"));
        Assert.Contains("L.Menu.Credentials", xaml, StringComparison.Ordinal);
        Assert.Contains("Menu.OpenCredentialsCommand", xaml, StringComparison.Ordinal);
    }

    /// <summary>
    /// 分组页的抽屉与凭据窗口引用**同一个** ViewModel 实例。
    ///
    /// 不是「各有一份但内容一样」，而是同一个对象——
    /// 否则在一处新增的凭据，另一处要等手动刷新才看得见。
    /// </summary>
    [Fact]
    public void 分组页与凭据窗口共用同一份数据()
    {
        GroupsViewModel groups = new();

        Assert.Same(CredentialsViewModel.Shared, groups.Credentials);
    }

    /// <summary>
    /// 凭据管理窗口能正常打开，且用的就是共享的那份数据。
    ///
    /// 绑定必须真的挂上去才会求值：离屏（没 Show 过）的窗口里
    /// BindingExpression.Status 是 Unattached，断言会假失败。
    /// </summary>
    [Fact]
    public void 凭据管理窗口能正常打开()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            CredentialsWindow window = new() { Left = -4000 };
            window.Show();
            window.UpdateLayout();

            Assert.Same(CredentialsViewModel.Shared, window.DataContext);

            CredentialsPanel? panel = window.FindName("CredentialsPanelHost") as CredentialsPanel;
            Assert.NotNull(panel);
            Assert.Same(CredentialsViewModel.Shared, panel.DataContext);

            DataGrid? grid = panel.FindName("DgCredentials") as DataGrid;
            Assert.NotNull(grid);
            Assert.Same(CredentialsViewModel.Shared.Credentials, grid.ItemsSource);

            window.Close();
        });

        Assert.Null(error);
    }

    /// <summary>
    /// 分组管理页里的抽屉也是同一个面板控件，而且拿到的也是同一份数据。
    /// </summary>
    [Fact]
    public void 分组页抽屉用的是同一个面板()
    {
        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            Window host = new() { Left = -4000, Width = 1200, Height = 700 };
            GroupsView view = new();
            host.Content = view;
            view.DataContext = new GroupsViewModel();
            host.Show();
            host.UpdateLayout();

            CredentialsPanel? panel = view.FindName("CredentialsPanelHost") as CredentialsPanel;
            Assert.NotNull(panel);
            Assert.Same(CredentialsViewModel.Shared, panel.DataContext);

            DataGrid? grid = panel.FindName("DgCredentials") as DataGrid;
            Assert.NotNull(grid);
            Assert.Same(CredentialsViewModel.Shared.Credentials, grid.ItemsSource);

            host.Close();
        });

        Assert.Null(error);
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

        throw new FileNotFoundException($"找不到源文件：{relativePath}");
    }
}
