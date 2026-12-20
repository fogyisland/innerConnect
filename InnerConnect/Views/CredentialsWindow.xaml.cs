using System.Windows;
using InnerConnect.ViewModels;

namespace InnerConnect.Views;

/// <summary>
/// 「工具 → 凭据管理」窗口。
///
/// 内容与分组管理页右侧的凭据抽屉是同一套（同一个面板控件），
/// 数据源也是同一份（<see cref="CredentialsViewModel.Shared"/>）。
/// </summary>
public partial class CredentialsWindow : Window
{
    public CredentialsWindow()
    {
        InitializeComponent();

        // 共享的那一份：分组页抽屉里刚加的凭据，这里立刻能看到。
        DataContext = CredentialsViewModel.Shared;
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
