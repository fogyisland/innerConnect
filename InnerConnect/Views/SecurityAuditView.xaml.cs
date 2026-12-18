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

        // 列头不在可视化树里，DynamicResource 对它们无效，
        // 交给 LocalizedColumns 在语言切换时统一重设。
        // 绑定按**列对象**而不是列序号：序号错位一格就会整体错位，
        // 而且不会报任何错。
        LocalizedColumns.Bind(DgGrid1, new[]
        {
            new LocalizedColumns.Binding("L.AdAudit.Column.Severity", DgGrid1Col1),
            new LocalizedColumns.Binding("L.AdAudit.Column.Category", DgGrid1Col2),
            new LocalizedColumns.Binding("L.AdAudit.Column.Title", DgGrid1Col3),
            new LocalizedColumns.Binding("L.AdAudit.Column.Detail", DgGrid1Col4),
            new LocalizedColumns.Binding("L.AdAudit.Column.Recommendation", DgGrid1Col5),
        });
        LocalizedColumns.Bind(DgGrid2, new[]
        {
            new LocalizedColumns.Binding("L.AdAudit.Column.PolicyName", DgGrid2Col1),
            new LocalizedColumns.Binding("L.AdAudit.Column.PolicyType", DgGrid2Col2),
            new LocalizedColumns.Binding("L.AdAudit.Column.Complexity", DgGrid2Col3),
            new LocalizedColumns.Binding("L.AdAudit.Column.MinLength", DgGrid2Col4),
            new LocalizedColumns.Binding("L.AdAudit.Column.HistoryLength", DgGrid2Col5),
            new LocalizedColumns.Binding("L.AdAudit.Column.MaxAge", DgGrid2Col6),
            new LocalizedColumns.Binding("L.AdAudit.Column.LockoutThreshold", DgGrid2Col7),
            new LocalizedColumns.Binding("L.AdAudit.Column.LockoutDuration", DgGrid2Col8),
        });
        LocalizedColumns.Bind(DgGrid3, new[]
        {
            new LocalizedColumns.Binding("L.AdAudit.Column.Account", DgGrid3Col1),
            new LocalizedColumns.Binding("L.AdAudit.Column.Status", DgGrid3Col2),
            new LocalizedColumns.Binding("L.AdAudit.Column.Enabled", DgGrid3Col3),
            new LocalizedColumns.Binding("L.AdAudit.Column.PasswordExpiry", DgGrid3Col4),
            new LocalizedColumns.Binding("L.AdAudit.Column.EffectivePolicy", DgGrid3Col5),
            new LocalizedColumns.Binding("L.AdAudit.Column.LockedOut", DgGrid3Col6),
            new LocalizedColumns.Binding("L.AdAudit.Column.BadPasswordCount", DgGrid3Col7),
            new LocalizedColumns.Binding("L.AdAudit.Column.Risks", DgGrid3Col8),
        });
        LocalizedColumns.Bind(DgGrid4, new[]
        {
            new LocalizedColumns.Binding("L.AdAudit.Column.RuleId", DgGrid4Col1),
            new LocalizedColumns.Binding("L.AdAudit.Column.Requirement", DgGrid4Col2),
            new LocalizedColumns.Binding("L.AdAudit.Column.Verdict", DgGrid4Col3),
            new LocalizedColumns.Binding("L.AdAudit.Column.Evidence", DgGrid4Col4),
        });
        LocalizedColumns.Bind(DgGrid5, new[]
        {
            new LocalizedColumns.Binding("L.AdAudit.Column.Account", DgGrid5Col1),
            new LocalizedColumns.Binding("L.AdAudit.Column.HashPrefix", DgGrid5Col2),
            new LocalizedColumns.Binding("L.AdAudit.Column.IsCracked", DgGrid5Col3),
            new LocalizedColumns.Binding("L.AdAudit.Column.Length", DgGrid5Col4),
            new LocalizedColumns.Binding("L.AdAudit.Column.Strength", DgGrid5Col5),
            new LocalizedColumns.Binding("L.AdAudit.Column.Pattern", DgGrid5Col6),
        });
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
                Core.LocalizationService.Format(
                    "L.SecurityAudit.GuideOpenFailed", exception.Message),
                Core.LocalizationService.Get("L.Common.OpenFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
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