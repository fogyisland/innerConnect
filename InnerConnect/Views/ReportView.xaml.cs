using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.ViewModels;

namespace InnerConnect.Views;

/// <summary>
/// 安全报告视图：生成报告 + 查看历史记录。
/// </summary>
public partial class ReportView : UserControl
{
    public ReportView()
    {
        // 星号列必须在布局完成后用代码设置，XAML 里的 Width="*" 会退化成 Auto。
        Loaded += (_, _) => Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));

        InitializeComponent();

        // 列头不在可视化树里，DynamicResource 对它们无效，
        // 交给 LocalizedColumns 在语言切换时统一重设。
        // 绑定按**列对象**而不是列序号：序号错位一格就会整体错位，
        // 而且不会报任何错。
        LocalizedColumns.Bind(DgSnapshots, new[]
        {
            new LocalizedColumns.Binding("L.Report.Column.Include", DgSnapshotsCol1),
            new LocalizedColumns.Binding("L.Report.Column.CapturedAt", DgSnapshotsCol2),
            new LocalizedColumns.Binding("L.Report.Column.Kind", DgSnapshotsCol3),
            new LocalizedColumns.Binding("L.Report.Column.Title", DgSnapshotsCol4),
            new LocalizedColumns.Binding("L.Report.Column.Scope", DgSnapshotsCol5),
            new LocalizedColumns.Binding("L.Report.Column.RiskSummary", DgSnapshotsCol6),
        });
        LocalizedColumns.Bind(DgHistory, new[]
        {
            new LocalizedColumns.Binding("L.Report.Column.ScannedAt", DgHistoryCol1),
            new LocalizedColumns.Binding("L.Report.Column.ScanType", DgHistoryCol2),
            new LocalizedColumns.Binding("L.Report.Column.Target", DgHistoryCol3),
            new LocalizedColumns.Binding("L.Report.Column.Severity", DgHistoryCol4),
            new LocalizedColumns.Binding("L.Report.Column.Uncertain", DgHistoryCol5),
            new LocalizedColumns.Binding("L.Report.Column.VulnDb", DgHistoryCol6),
            new LocalizedColumns.Binding("L.Report.Column.ReportFile", DgHistoryCol7),
            new LocalizedColumns.Binding("L.Report.Column.Note", DgHistoryCol8),
        });
    }

    /// <summary>
    /// 双击记录行预览报告。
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

        if (DataContext is not ReportViewModel viewModel)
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