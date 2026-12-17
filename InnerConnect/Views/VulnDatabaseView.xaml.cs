using System.Windows.Controls;

using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 漏洞库管理页。
///
/// 纯展示与命令转发，不含业务逻辑：同步、校验、增删都在
/// <see cref="InnerConnect.ViewModels.VulnDatabaseViewModel"/> 里。
/// </summary>
public partial class VulnDatabaseView : UserControl
{
    public VulnDatabaseView()
    {
        // 与其它表格页一致：XAML 里的 Width="*" 会被解析成 Auto，
        // 加载后等布局完成再把末列设为星号宽度。
        Loaded += (_, _) => this.Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));
        InitializeComponent();
    }
}
