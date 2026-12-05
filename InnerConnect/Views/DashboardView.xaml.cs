using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.ViewModels;

namespace InnerConnect.Views;

/// <summary>
/// 首页总览。
///
/// 只负责把用户的点击转成"跳到哪一页"，不做任何业务判断。
/// 页签索引统一取自 <see cref="TabIndexes"/>，不在这里写死数字。
/// </summary>
public partial class DashboardView : UserControl
{
    public DashboardView()
    {
        InitializeComponent();
    }

    private static void Go(int tabIndex) => AppEvents.RaiseTabRequested(tabIndex);

    private void MetricCard_Click(object sender, MouseButtonEventArgs e)
    {
        if (sender is not FrameworkElement element
            || element.DataContext is not DashboardMetric metric
            || !metric.TargetTab.HasValue)
        {
            return;
        }

        Go(metric.TargetTab.Value);
        e.Handled = true;
    }

    private void QuickScan_Click(object sender, RoutedEventArgs e) => Go(TabIndexes.Scan);

    private void QuickPorts_Click(object sender, RoutedEventArgs e) => Go(TabIndexes.Ports);

    private void QuickRemote_Click(object sender, RoutedEventArgs e) => Go(TabIndexes.Remote);

    private void QuickSecurity_Click(object sender, RoutedEventArgs e) => Go(TabIndexes.Security);

    private void QuickReport_Click(object sender, RoutedEventArgs e) => Go(TabIndexes.Report);

    private void OpenAudit_Click(object sender, RoutedEventArgs e) => Go(TabIndexes.Audit);
}