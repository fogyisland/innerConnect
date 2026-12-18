using System.Windows;
using System.Windows.Controls;
using InnerConnect.Core;
using InnerConnect.ViewModels;

namespace InnerConnect.Views;

/// <summary>
/// 设置视图。保存或取消后通过 CloseRequested 关闭宿主窗口。
/// </summary>
public partial class SettingsView : UserControl
{
    public SettingsView()
    {
        // WPF 的 DataGridColumn.Width 写 Width="*" 会被解析成 Auto，
        // 列不会伸展剩余空间，这里在加载后统一把末列改成星号宽度。
        // 延后到空闲时机再处理：此时布局已完成，列宽才会重新计算。
        Loaded += (_, _) => Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));

        InitializeComponent();

        // 列头不在可视化树里，DynamicResource 对它们无效，
        // 交给 LocalizedColumns 在语言切换时统一重设。
        // 绑定按**列对象**而不是列序号：序号错位一格就会整体错位，
        // 而且不会报任何错。
        LocalizedColumns.Bind(DgGrid1, new[]
        {
            new LocalizedColumns.Binding("L.Settings.CustomTools.ColName", DgGrid1Col1),
            new LocalizedColumns.Binding("L.Settings.CustomTools.ColCommand", DgGrid1Col2),
            new LocalizedColumns.Binding("L.Settings.CustomTools.ColEnabled", DgGrid1Col3),
            new LocalizedColumns.Binding("L.Settings.CustomTools.ColArguments", DgGrid1Col4),
        });

        SettingsViewModel viewModel = new();
        DataContext = viewModel;
        viewModel.CloseRequested += saved =>
        {
            Window? window = Window.GetWindow(this);
            if (window is not null)
            {
                window.DialogResult = saved;
            }
        };
    }
}
