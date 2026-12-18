using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

using InnerConnect.Core;
using InnerConnect.Models;

namespace InnerConnect.Views;

/// <summary>
/// 分组管理与分页视图。
/// </summary>
public partial class GroupsView : UserControl
{
    public GroupsView()
    {
        // WPF 的 DataGridColumn.Width 写 Width="*" 会被解析成 Auto，
        // 列不会伸展剩余空间，这里在加载后统一把末列改成星号宽度。
        // 延后到空闲时机再处理：此时布局已完成，列宽才会重新计算。
        Loaded += (_, _) => this.Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));
        InitializeComponent();

        // 列头不在可视化树里，DynamicResource 对它们无效，交给
        // LocalizedColumns 在语言切换时统一重设。
        //
        // 按**列对象**绑定而不是列序号：序号一旦错位一格，列头会整体错位
        // （曾经出现过「IP 地址」顶在勾选框上、同时有两个「备注」列），
        // 而且不会报任何错。按对象绑定后加列、换序都不会再错。
        LocalizedColumns.Bind(DgHosts, new[]
        {
            new LocalizedColumns.Binding("L.Groups.Column.Ip", ColIp),
            new LocalizedColumns.Binding("L.Groups.Column.Alias", ColAlias),
            new LocalizedColumns.Binding("L.Groups.Column.Hostname", ColHostname),
            new LocalizedColumns.Binding("L.Groups.Column.System", ColSystem),
            new LocalizedColumns.Binding("L.Groups.Column.Fingerprint", ColFingerprint),
            new LocalizedColumns.Binding("L.Groups.Column.Mac", ColMac),
            new LocalizedColumns.Binding("L.Groups.Column.Group", ColGroup),
            new LocalizedColumns.Binding("L.Groups.Column.Expiry", ColExpiry),
            new LocalizedColumns.Binding("L.Groups.Column.Status", ColStatus),
            new LocalizedColumns.Binding("L.Groups.Column.Note", ColNote)
        });

        // 凭据抽屉里的那张表是另一张表，列头也要跟着语言走。
        LocalizedColumns.Bind(DgCredentials, new[]
        {
            new LocalizedColumns.Binding("L.Groups.CredColumn.Name", ColCredName),
            new LocalizedColumns.Binding("L.Groups.CredColumn.Protocol", ColCredProtocol),
            new LocalizedColumns.Binding("L.Groups.CredColumn.UserName", ColCredUserName),
            new LocalizedColumns.Binding("L.Groups.CredColumn.Domain", ColCredDomain),
            new LocalizedColumns.Binding("L.Groups.Column.Note", ColCredNote)
        });
        // 右键菜单经常在未选中行时触发，这里先确保右键点中的行成为当前选中项，
        // 否则“加入分组/移出分组”会作用到上一次选中的主机。
        DgHosts.PreviewMouseRightButtonDown += OnGridPreviewRightButtonDown;
    }

    private void CredentialOverlay_Click(object sender, MouseButtonEventArgs e)
    {
        if (DataContext is InnerConnect.ViewModels.GroupsViewModel viewModel)
        {
            viewModel.IsCredentialPanelVisible = false;
        }
    }

    /// <summary>
    /// 双击主机行打开详情窗口。点在空白区域不触发。
    ///
    /// 双击的语义是「我想看看这台机器是什么」，不是「我要改它」，
    /// 因此这里打开只读详情，改字段走详情窗口里的「编辑…」按钮。
    /// </summary>
    private void DgHosts_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is not DependencyObject source)
        {
            return;
        }

        // 只有双击落在真实的行上才响应，避免双击表头或空白处误开窗口。
        DataGridRow? row = ItemsControl.ContainerFromElement(DgHosts, source) as DataGridRow;
        if (row is null)
        {
            return;
        }

        // 把行对象直接作为命令参数传入。
        // 不能依赖「先设 SelectedItem 再 CanExecute」：SelectedItem 到 ViewModel 的
        // 绑定同步是异步的（排到 Dispatcher 队列），紧接着的 CanExecute 读到的
        // 仍是旧值，双击会静默不响应。
        if (DataContext is InnerConnect.ViewModels.GroupsViewModel viewModel)
        {
            viewModel.ShowHostDetailCommand.Execute(row.Item);
            e.Handled = true;
        }
    }

    private void OnGridPreviewRightButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is DependencyObject source)
        {
            DataGridRow? row = ItemsControl.ContainerFromElement(DgHosts, source) as DataGridRow;
            if (row is not null)
            {
                DgHosts.SelectedItem = row.Item;
            }
        }
    }

    /// <summary>
    /// 接管列头排序。
    ///
    /// DataGrid 内置排序只重排它绑定的集合（本页 30 条），翻页后顺序就乱了。
    /// 这里拦下事件交给 ViewModel 在**全量筛选结果**上排序，
    /// 再手动设置列头方向，让箭头与实际排序一致。
    /// </summary>
    private void DgHosts_Sorting(object sender, DataGridSortingEventArgs e)
    {
        e.Handled = true;

        if (DataContext is not InnerConnect.ViewModels.GroupsViewModel viewModel)
        {
            return;
        }

        viewModel.SortBy(e.Column.SortMemberPath);

        foreach (DataGridColumn column in DgHosts.Columns)
        {
            column.SortDirection = null;
        }

        e.Column.SortDirection = viewModel.SortAscending
            ? System.ComponentModel.ListSortDirection.Ascending
            : System.ComponentModel.ListSortDirection.Descending;
    }
}
