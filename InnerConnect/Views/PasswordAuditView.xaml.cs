using System.Windows.Controls;
using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 口令审计视图：在本机调用 hashcat 评估已有哈希的强度。
/// </summary>
public partial class PasswordAuditView : UserControl
{
    public PasswordAuditView()
    {
        // 星号列必须在布局完成后用代码设置，XAML 里的 Width="*" 会退化成 Auto。
        Loaded += (_, _) => Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));

        InitializeComponent();
    }
}