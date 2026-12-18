using System.Windows.Controls;

using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 命令审计视图。
/// </summary>
public partial class AuditView : UserControl
{
    public AuditView()
    {
        // WPF 的 DataGridColumn.Width 写 Width="*" 会被解析成 Auto，
        // 列不会伸展剩余空间，这里在加载后统一把末列改成星号宽度。
        // 延后到空闲时机再处理：此时布局已完成，列宽才会重新计算。
        Loaded += (_, _) => this.Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));
        InitializeComponent();

        // 列头不在可视化树里，DynamicResource 对它们无效，
        // 交给 LocalizedColumns 在语言切换时统一重设。
        // 绑定按**列对象**而不是列序号：序号错位一格就会整体错位，
        // 而且不会报任何错。
        LocalizedColumns.Bind(DgGrid1, new[]
        {
            new LocalizedColumns.Binding("L.Audit.ColId", DgGrid1Col1),
            new LocalizedColumns.Binding("L.Audit.ColHost", DgGrid1Col2),
            new LocalizedColumns.Binding("L.Audit.ColUserName", DgGrid1Col3),
            new LocalizedColumns.Binding("L.Audit.ColCommand", DgGrid1Col4),
            new LocalizedColumns.Binding("L.Audit.ColExecutedAt", DgGrid1Col5),
            new LocalizedColumns.Binding("L.Audit.ColStatus", DgGrid1Col6),
        });
        LocalizedColumns.Bind(DgGrid2, new[]
        {
            new LocalizedColumns.Binding("L.Audit.ColId", DgGrid2Col1),
            new LocalizedColumns.Binding("L.Audit.ColConnectedAt", DgGrid2Col2),
            new LocalizedColumns.Binding("L.Audit.ColProtocol", DgGrid2Col3),
            new LocalizedColumns.Binding("L.Audit.ColTarget", DgGrid2Col4),
            new LocalizedColumns.Binding("L.Audit.ColOperator", DgGrid2Col5),
            new LocalizedColumns.Binding("L.Audit.ColTargetAccount", DgGrid2Col6),
            new LocalizedColumns.Binding("L.Audit.ColMode", DgGrid2Col7),
            new LocalizedColumns.Binding("L.Audit.ColResult", DgGrid2Col8),
            new LocalizedColumns.Binding("L.Audit.ColNote", DgGrid2Col9),
        });
    }
}
