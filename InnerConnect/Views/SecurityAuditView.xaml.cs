using System.Windows;
using System.Windows.Controls;
using InnerConnect.Core;
using InnerConnect.ViewModels;

namespace InnerConnect.Views;

/// <summary>
/// AD 活动目录问题审计视图。
///
/// 所有口令输入都用 PasswordBox（密码不进入绑定系统），
/// 由 ViewModel 通过事件通知清空——仅改属性清不掉 PasswordBox 里的内容。
/// </summary>
public partial class SecurityAuditView : UserControl
{
    private SecurityAuditViewModel? _viewModel;

    public SecurityAuditView()
    {
        // WPF 的 DataGridColumn.Width 写 Width="*" 会被解析成 Auto，
        // 列不会伸展剩余空间。这里在加载后统一把末列改成星号宽度。
        // 延后到 ContextIdle：此时布局已完成，列宽才会重新计算。
        Loaded += (_, _) => this.Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));

        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (DataContext is not SecurityAuditViewModel viewModel || ReferenceEquals(viewModel, _viewModel))
        {
            return;
        }

        Detach();
        _viewModel = viewModel;
        _viewModel.PasswordCleared += OnPasswordCleared;
        _viewModel.VerifyPasswordCleared += OnVerifyPasswordCleared;
    }

    private void OnUnloaded(object sender, RoutedEventArgs e) => Detach();

    private void Detach()
    {
        if (_viewModel is null)
        {
            return;
        }

        _viewModel.PasswordCleared -= OnPasswordCleared;
        _viewModel.VerifyPasswordCleared -= OnVerifyPasswordCleared;
        _viewModel = null;
    }

    private void OnPasswordCleared()
    {
        if (PbPassword.Password.Length > 0)
        {
            PbPassword.Clear();
        }
    }

    private void OnVerifyPasswordCleared()
    {
        if (PbVerifyPassword.Password.Length > 0)
        {
            PbVerifyPassword.Clear();
        }
    }

    private void PbPassword_OnPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (DataContext is SecurityAuditViewModel viewModel)
        {
            viewModel.Password = PbPassword.Password;
        }
    }

    private void PbVerifyPassword_OnPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (DataContext is SecurityAuditViewModel viewModel)
        {
            viewModel.VerifyPassword = PbVerifyPassword.Password;
        }
    }
}