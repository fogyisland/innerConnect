using System.Windows;
using System.Windows.Controls;
using InnerConnect.ViewModels;

using InnerConnect.Core;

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
        Loaded += (_, _) => this.Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));
        InitializeComponent();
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
