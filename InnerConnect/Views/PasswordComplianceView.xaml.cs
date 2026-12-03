using System.Windows;
using System.Windows.Controls;
using InnerConnect.ViewModels;

using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 弱口令合规检查视图（AD 许可式）。所有口令输入均使用 PasswordBox，不进入绑定系统；
/// 密码用完即由 ViewModel 通知清空控件内容。
/// </summary>
public partial class PasswordComplianceView : UserControl
{
    private PasswordComplianceViewModel? _viewModel;

    public PasswordComplianceView()
    {
        // WPF 的 DataGridColumn.Width 写 Width="*" 会被解析成 Auto，
        // 列不会伸展剩余空间，这里在加载后统一把末列改成星号宽度。
        // 延后到空闲时机再处理：此时布局已完成，列宽才会重新计算。
        Loaded += (_, _) => this.Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (DataContext is not PasswordComplianceViewModel viewModel || ReferenceEquals(viewModel, _viewModel))
        {
            return;
        }

        _viewModel = viewModel;
        _viewModel.AdminPasswordCleared += OnAdminPasswordCleared;
        _viewModel.VerifyPasswordCleared += OnVerifyPasswordCleared;
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        if (_viewModel is null)
        {
            return;
        }

        _viewModel.AdminPasswordCleared -= OnAdminPasswordCleared;
        _viewModel.VerifyPasswordCleared -= OnVerifyPasswordCleared;
        _viewModel = null;
    }

    private void OnAdminPasswordCleared()
    {
        if (PbAdminPassword.Password.Length > 0)
        {
            PbAdminPassword.Clear();
        }
    }

    private void OnVerifyPasswordCleared()
    {
        if (PbVerifyPassword.Password.Length > 0)
        {
            PbVerifyPassword.Clear();
        }
    }

    private void PbAdminPassword_OnPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (DataContext is PasswordComplianceViewModel viewModel)
        {
            viewModel.AdminPassword = PbAdminPassword.Password;
        }
    }

    private void PbVerifyPassword_OnPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (DataContext is PasswordComplianceViewModel viewModel)
        {
            viewModel.VerifyPassword = PbVerifyPassword.Password;
        }
    }
}