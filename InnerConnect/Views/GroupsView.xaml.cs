using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

using InnerConnect.Core;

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

    /// <summary>双击主机行打开编辑窗口。点在空白区域不触发。</summary>
    private void DgHosts_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is not DependencyObject source)
        {
            return;
        }

        // 只有双击落在真实的行上才响应，避免双击表头或空白处误开编辑框。
        DataGridRow? row = ItemsControl.ContainerFromElement(DgHosts, source) as DataGridRow;
        if (row is null)
        {
            return;
        }

        DgHosts.SelectedItem = row.Item;

        if (DataContext is InnerConnect.ViewModels.GroupsViewModel viewModel
            && viewModel.EditHostCommand.CanExecute(null))
        {
            viewModel.EditHostCommand.Execute(null);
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
}
