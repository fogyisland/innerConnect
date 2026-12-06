using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.ViewModels;

namespace InnerConnect.Views;

/// <summary>
/// 安全历史记录页：查看历次扫描的报告与结论摘要。
/// </summary>
public partial class ScanHistoryView : UserControl
{
    public ScanHistoryView()
    {
        // 星号列必须在布局完成后用代码设置，XAML 里的 Width="*" 会退化成 Auto。
        Loaded += (_, _) => Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));

        InitializeComponent();
    }

    /// <summary>
    /// 双击记录行预览报告。
    ///
    /// 与「分组管理」的双击行为保持一致：双击 = 打开这条记录的详情/内容，
    /// 而不是把双击当成编辑。
    ///
    /// 注意只对真实数据行响应：双击表头或空白处不该打开报告。
    /// </summary>
    private void DgHistory_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is not DependencyObject source)
        {
            return;
        }

        if (ItemsControl.ContainerFromElement(DgHistory, source) is not DataGridRow row)
        {
            return;
        }

        DgHistory.SelectedItem = row.Item;

        if (DataContext is not ScanHistoryViewModel viewModel)
        {
            return;
        }

        // 命令内部会处理「没有报告」「文件已不存在」两种情况并给出说明，
        // 这里不用重复判断。
        if (viewModel.OpenReportCommand.CanExecute(null))
        {
            viewModel.OpenReportCommand.Execute(null);
            e.Handled = true;
        }
    }
}