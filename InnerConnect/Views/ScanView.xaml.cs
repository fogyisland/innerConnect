using System.Windows.Controls;

using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 网卡扫描视图。
/// </summary>
public partial class ScanView : UserControl
{
    public ScanView()
    {
        // WPF 的 DataGridColumn.Width 写 Width="*" 会被解析成 Auto，
        // 列不会伸展剩余空间，这里在加载后统一把末列改成星号宽度。
        // 延后到空闲时机再处理：此时布局已完成，列宽才会重新计算。
        Loaded += (_, _) => this.Dispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.ContextIdle,
            new System.Action(() => GridFill.ApplyTo(this)));

        InitializeComponent();

        // 列头不在可视化树里，DynamicResource 对它们无效，必须登记到
        // LocalizedColumns 由语言切换时统一重设。
        // 注意：22/SSH 与 3389/RDP 是端口号，不是文案，不参与本地化。
        LocalizedColumns.Bind(DgScanResults, new[]
        {
            new LocalizedColumns.Binding("L.Scan.Column.Ip", ColIp),
            new LocalizedColumns.Binding("L.Scan.Column.Hostname", ColHostname),
            new LocalizedColumns.Binding("L.Scan.Column.Status", ColStatus),
            new LocalizedColumns.Binding("L.Scan.Column.SystemType", ColSystemType),
            new LocalizedColumns.Binding("L.Scan.Column.Fingerprint", ColFingerprint),
            new LocalizedColumns.Binding("L.Scan.Column.Connect", ColConnect)
        });
    }
}