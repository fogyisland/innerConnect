using System.Windows.Controls;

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
        InitializeComponent();
    }
}