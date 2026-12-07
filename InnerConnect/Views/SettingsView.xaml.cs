using System.Windows;
using System.Windows.Controls;
using InnerConnect.Core;
using InnerConnect.Services;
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

    /// <summary>
    /// 导入网关证书。
    ///
    /// 证书信任是操作系统层面的配置，不属于设置项本身——
    /// 所以这里立即导入，不等「保存设置」。
    /// 用户取消则不写任何东西。
    /// </summary>
    private void BtnImportGatewayCertificate_Click(object sender, RoutedEventArgs e)
    {
        Microsoft.Win32.OpenFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.Settings.GatewayCertDialogTitle"),
            Filter = Core.LocalizationService.Get("L.Settings.GatewayCertDialogFilter"),
            CheckFileExists = true
        };

        if (dialog.ShowDialog(Window.GetWindow(this)) != true)
        {
            return;
        }

        CertificateImportDialog certDialog = new(dialog.FileName)
        {
            Owner = Window.GetWindow(this)
        };

        if (certDialog.ShowDialog() != true || certDialog.Outcome is null)
        {
            return;
        }

        CertificateImportOutcome outcome = certDialog.Outcome;

        // 成功时不必打断：设置页本身有足够的反馈空间。
        // 失败必须弹窗——用户以为导入成功了却连不上，是最难排查的情况。
        if (outcome.Succeeded)
        {
            MessageBox.Show(Window.GetWindow(this)!, outcome.Message,
                Core.LocalizationService.Get("L.RdpCredential.CertImportedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        MessageBox.Show(Window.GetWindow(this)!, outcome.Message,
            Core.LocalizationService.Get("L.RdpCredential.CertImportFailedTitle"),
            MessageBoxButton.OK, MessageBoxImage.Warning);
    }
}