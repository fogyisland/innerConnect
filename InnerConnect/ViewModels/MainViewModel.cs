using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;

namespace InnerConnect.ViewModels;

/// <summary>
/// 主窗口 ViewModel：组合首页 + 10 个功能页 + 设置菜单，并负责标签页切换。
/// </summary>
public sealed class MainViewModel : ObservableObject
{
    private int _selectedTabIndex;

    public MainViewModel()
    {
        Dashboard = new DashboardViewModel();
        Scan = new ScanViewModel();
        PortScan = new PortScanViewModel();
        Remote = new RemoteViewModel();
        Groups = new GroupsViewModel();
        Audit = new AuditViewModel();
        AdAudit = new AdAuditViewModel();
        SecurityScan = new SecurityScanViewModel();
        PasswordCompliance = new PasswordComplianceViewModel();
        Report = new ReportViewModel();
        NetworkTools = new NetworkToolsViewModel();
        VulnDatabase = new VulnDatabaseViewModel();
        ScanHistory = new ScanHistoryViewModel();
        Menu = new MenuViewModel();
        AppEvents.EmbeddedRdpRequested += OnEmbeddedRdpRequested;
        AppEvents.TabRequested += OnTabRequested;
    }

    public string Title => Core.ProductInfo.DisplayName;

    public DashboardViewModel Dashboard { get; }

    public ScanViewModel Scan { get; }

    public PortScanViewModel PortScan { get; }

    public RemoteViewModel Remote { get; }

    public GroupsViewModel Groups { get; }

    public AuditViewModel Audit { get; }

    public AdAuditViewModel AdAudit { get; }

    public SecurityScanViewModel SecurityScan { get; }

    public PasswordComplianceViewModel PasswordCompliance { get; }

    public ReportViewModel Report { get; }

    public NetworkToolsViewModel NetworkTools { get; }

    public VulnDatabaseViewModel VulnDatabase { get; }

    public ScanHistoryViewModel ScanHistory { get; }

    public MenuViewModel Menu { get; }

    public string DatabasePath => AppServices.Database.DatabasePath;

    public int SelectedTabIndex
    {
        get => _selectedTabIndex;
        set => Set(ref _selectedTabIndex, value);
    }

    /// <summary>解除所有静态事件订阅。主窗口关闭时调用。</summary>
    public void Detach()
    {
        // 用方法组退订，而不是 lambda：lambda 每次求值都是新委托，-= 无法移除。
        AppEvents.EmbeddedRdpRequested -= OnEmbeddedRdpRequested;
        AppEvents.TabRequested -= OnTabRequested;

        Dashboard.Detach();
        Groups.Detach();
        Remote.Detach();
        Audit.Detach();
        PasswordCompliance.Detach();
        VulnDatabase.Detach();
    }

    private void OnEmbeddedRdpRequested(HostInfo host) => SelectedTabIndex = TabIndexes.Remote;

    private void OnTabRequested(int index) => SelectedTabIndex = index;
}
