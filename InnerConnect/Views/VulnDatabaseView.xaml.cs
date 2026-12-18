using System.Windows.Controls;

using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 漏洞库管理页。
///
/// 纯展示与命令转发，不含业务逻辑：同步、校验、增删都在
/// <see cref="InnerConnect.ViewModels.VulnDatabaseViewModel"/> 里。
/// </summary>
public partial class VulnDatabaseView : UserControl
{
    public VulnDatabaseView()
    {
        // 与其它表格页一致：XAML 里的 Width="*" 会被解析成 Auto，
        // 加载后等布局完成再把末列设为星号宽度。
        Loaded += (_, _) => this.Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));
        InitializeComponent();

        // 列头不在可视化树里，DynamicResource 对它们无效，
        // 交给 LocalizedColumns 在语言切换时统一重设。
        // 绑定按**列对象**而不是列序号：序号错位一格就会整体错位，
        // 而且不会报任何错。
        LocalizedColumns.Bind(DgVulns, new[]
        {
            new LocalizedColumns.Binding("L.VulnDb.Column.CveId", DgVulnsCol1),
            new LocalizedColumns.Binding("L.VulnDb.Column.Severity", DgVulnsCol2),
            new LocalizedColumns.Binding("L.VulnDb.Column.Product", DgVulnsCol4),
            new LocalizedColumns.Binding("L.VulnDb.Column.VersionRange", DgVulnsCol5),
            new LocalizedColumns.Binding("L.VulnDb.Column.Published", DgVulnsCol6),
            new LocalizedColumns.Binding("L.VulnDb.Column.Source", DgVulnsCol7),
            new LocalizedColumns.Binding("L.VulnDb.Column.Description", DgVulnsCol8),
        });
    }
}
