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

    /// <summary>
    /// 打开离线审计的详细操作说明。
    ///
    /// 这一页只放流程梗概，具体命令与工具出处放在帮助文档里——
    /// 那些内容较长且会随工具版本变化，塞进界面会把操作区挤没。
    /// 直接复用帮助窗口的第二个文档，不另开一套。
    /// </summary>
    private void BtnOpenOfflineGuide_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            HelpWindow window = new(OfflineGuideDocumentIndex)
            {
                Owner = System.Windows.Window.GetWindow(this)
            };
            window.ShowDialog();
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                $"无法打开说明窗口：{exception.Message}\r\n\r\n"
                + "说明文档需要 Microsoft WebView2 Runtime。\r\n"
                + "Windows 11 与较新的 Windows 10 通常已内置；\r\n"
                + "若缺失，请到微软官网下载「WebView2 Runtime（Evergreen）」。",
                "打开失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    /// <summary>打开「AD 活动目录审计配置与要求」说明窗口。</summary>
    private void BtnAuditRequirements_Click(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        AdAuditRequirementsWindow window = new()
        {
            Owner = System.Windows.Window.GetWindow(this)
        };
        window.ShowDialog();
    }

    /// <summary>「离线审计结果说明」在帮助窗口文档列表里的序号。</summary>
    private const int OfflineGuideDocumentIndex = 1;
}