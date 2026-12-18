using System.Windows;
using System.Windows.Controls;
using InnerConnect.ViewModels;

using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 安全检测视图。密码框使用 PasswordBox，避免明文绑定。
/// 检测结束后由 ViewModel 通知清空控件，避免密码残留在界面上。
/// </summary>
public partial class SecurityScanView : UserControl
{
    private SecurityScanViewModel? _viewModel;

    public SecurityScanView()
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
            new LocalizedColumns.Binding("L.Security.Column.Severity", DgGrid1Col1),
            new LocalizedColumns.Binding("L.Security.Column.Module", DgGrid1Col2),
            new LocalizedColumns.Binding("L.Security.Column.Target", DgGrid1Col3),
            new LocalizedColumns.Binding("L.Security.Column.Item", DgGrid1Col4),
            new LocalizedColumns.Binding("L.Security.Column.Evidence", DgGrid1Col5),
            new LocalizedColumns.Binding("L.Security.Column.Recommendation", DgGrid1Col6),
        });
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (DataContext is not SecurityScanViewModel viewModel || ReferenceEquals(viewModel, _viewModel))
        {
            return;
        }

        Detach();
        _viewModel = viewModel;
        _viewModel.PasswordCleared += OnPasswordCleared;
    }

    private void OnUnloaded(object sender, RoutedEventArgs e) => Detach();

    private void Detach()
    {
        if (_viewModel is null)
        {
            return;
        }

        _viewModel.PasswordCleared -= OnPasswordCleared;
        _viewModel = null;
    }

    private void OnPasswordCleared()
    {
        if (PbPassword.Password.Length > 0)
        {
            PbPassword.Clear();
        }
    }

    private void PbPassword_OnPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (DataContext is SecurityScanViewModel viewModel)
        {
            viewModel.Password = PbPassword.Password;
        }
    }
}