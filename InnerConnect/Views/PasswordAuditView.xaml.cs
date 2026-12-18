using System.Windows.Controls;
using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 口令审计视图：在本机调用 hashcat 评估已有哈希的强度。
/// </summary>
public partial class PasswordAuditView : UserControl
{
    public PasswordAuditView()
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
        LocalizedColumns.Bind(DgResults, new[]
        {
            new LocalizedColumns.Binding("L.PasswordAudit.ColAccount", DgResultsCol1),
            new LocalizedColumns.Binding("L.PasswordAudit.ColHashPrefix", DgResultsCol2),
            new LocalizedColumns.Binding("L.PasswordAudit.Recovered", DgResultsCol3),
            new LocalizedColumns.Binding("L.PasswordAudit.ColLength", DgResultsCol4),
            new LocalizedColumns.Binding("L.PasswordAudit.ColStrength", DgResultsCol5),
            new LocalizedColumns.Binding("L.PasswordAudit.ColPattern", DgResultsCol6),
        });
    }
}