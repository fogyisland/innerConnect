using System.Windows;
using System.Windows.Controls;
using InnerConnect.ViewModels;

namespace InnerConnect.Views;

/// <summary>
/// AD 安全体检视图。密码框使用 PasswordBox，避免密码以明文进入绑定系统。
/// “清除密码”与体检结束都需要由 ViewModel 通知视图清空控件内容。
/// </summary>
public partial class AdAuditView : UserControl
{
    private AdAuditViewModel? _viewModel;

    public AdAuditView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (DataContext is not AdAuditViewModel viewModel || ReferenceEquals(viewModel, _viewModel))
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
        if (DataContext is AdAuditViewModel viewModel)
        {
            viewModel.Password = PbPassword.Password;
        }
    }
}
