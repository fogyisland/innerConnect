using System.Windows;
using System.Windows.Controls;
using InnerConnect.ViewModels;

namespace InnerConnect.Views;

/// <summary>
/// 设置视图。保存或取消后通过 CloseRequested 关闭宿主窗口。
/// </summary>
public partial class SettingsView : UserControl
{
    public SettingsView()
    {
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
