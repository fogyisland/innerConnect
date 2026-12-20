using System.Windows;
using System.Windows.Controls;
using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 凭据管理面板（分组管理页的抽屉与「工具 → 凭据管理」窗口共用）。
///
/// 数据源是 <see cref="ViewModels.CredentialsViewModel.Shared"/>，
/// 两处引用的是同一份内容。
/// </summary>
public partial class CredentialsPanel : UserControl
{
    public CredentialsPanel()
    {
        InitializeComponent();

        // 表格的最后一列（备注）要吃掉剩余宽度。
        // WPF 的 DataGridColumn.Width 在 XAML 里写 Width="*" 会被解析成 Auto，
        // 必须用代码设成星号宽度，而且要等 Dispatcher 跑到 ContextIdle 之后
        // 列宽才会重新计算（见 Core/GridFill 的说明）。
        Loaded += (_, _) => this.Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyLastColumn(DgCredentials)));

        // 表头是 DynamicResource：切换语言时要跟着变。
        // LocalizedColumns 按**列对象**登记，不按列序号——
        // 按序号登记会因为第 0 列是勾选框而整体错位。
        LocalizedColumns.Bind(DgCredentials, new[]
        {
            new LocalizedColumns.Binding("L.Groups.CredColumn.Name", ColCredName),
            new LocalizedColumns.Binding("L.Groups.CredColumn.Protocol", ColCredProtocol),
            new LocalizedColumns.Binding("L.Groups.CredColumn.UserName", ColCredUserName),
            new LocalizedColumns.Binding("L.Groups.CredColumn.Domain", ColCredDomain),
            new LocalizedColumns.Binding("L.Groups.Column.Note", ColCredNote)
        });
    }
}
