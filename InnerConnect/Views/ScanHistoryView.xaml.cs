using System.Windows.Controls;
using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 安全历史记录页：查看历次扫描的报告与结论摘要。
/// </summary>
public partial class ScanHistoryView : UserControl
{
    public ScanHistoryView()
    {
        // 星号列必须在布局完成后用代码设置，XAML 里的 Width="*" 会退化成 Auto。
        Loaded += (_, _) => Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));

        InitializeComponent();
    }
}