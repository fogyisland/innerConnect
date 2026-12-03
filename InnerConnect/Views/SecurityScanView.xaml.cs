using System.Windows;
using System.Windows.Controls;
using InnerConnect.ViewModels;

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
        InitializeComponent();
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