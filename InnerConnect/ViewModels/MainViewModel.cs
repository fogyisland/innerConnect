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
        SecurityAudit = new SecurityAuditViewModel();
        SecurityScan = new SecurityScanViewModel();
        Report = new ReportViewModel();
        NetworkTools = new NetworkToolsViewModel();
        VulnDatabase = new VulnDatabaseViewModel();
        PasswordAudit = new PasswordAuditViewModel();
        Menu = new MenuViewModel();
        AppEvents.EmbeddedRdpRequested += OnEmbeddedRdpRequested;
        AppEvents.EmbeddedSshRequested += OnEmbeddedSshRequested;
        AppEvents.TabRequested += OnTabRequested;
        AppEvents.ScanHistoryRequested += OnScanHistoryRequested;

        // 标题是代码算出来的（不是 DynamicResource），切换语言后必须自己重算，
        // 否则窗口标题会停留在切换前的语言。
        Core.LocalizationService.LanguageChanged += OnLanguageChanged;
    }

    public string Title => Core.ProductInfo.DisplayName;

    public DashboardViewModel Dashboard { get; }

    public ScanViewModel Scan { get; }

    public PortScanViewModel PortScan { get; }

    public RemoteViewModel Remote { get; }

    public GroupsViewModel Groups { get; }

    public AuditViewModel Audit { get; }

    /// <summary>AD 活动目录问题审计：域策略体检、账号合规、基线差距、离线审计与许可式验证。</summary>
    public SecurityAuditViewModel SecurityAudit { get; }

    public SecurityScanViewModel SecurityScan { get; }

    public ReportViewModel Report { get; }

    public NetworkToolsViewModel NetworkTools { get; }

    public VulnDatabaseViewModel VulnDatabase { get; }

    /// <summary>口令审计：在本机调用 hashcat 评估已有哈希的强度。</summary>
    public PasswordAuditViewModel PasswordAudit { get; }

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
        AppEvents.EmbeddedSshRequested -= OnEmbeddedSshRequested;
        AppEvents.TabRequested -= OnTabRequested;
        AppEvents.ScanHistoryRequested -= OnScanHistoryRequested;
        Core.LocalizationService.LanguageChanged -= OnLanguageChanged;

        Dashboard.Detach();
        Scan.Detach();
        PortScan.Detach();
        Groups.Detach();
        Remote.Detach();
        Audit.Detach();
        SecurityScan.Detach();
        VulnDatabase.Detach();
        Report.Detach();
        SecurityAudit.Detach();
    }

    private void OnLanguageChanged() => OnPropertyChanged(nameof(Title));

    private void OnEmbeddedRdpRequested(HostInfo host) => SelectedTabIndex = TabIndexes.Remote;

    /// <summary>内置 SSH 会话建好后要切到「远程连接」页，否则用户看不到会话。</summary>
    private void OnEmbeddedSshRequested(HostInfo host) => SelectedTabIndex = TabIndexes.Remote;

    private void OnTabRequested(int index) => SelectedTabIndex = index;

    /// <summary>
    /// 菜单里的「安全历史」：切到安全报告页，并选中历史记录子页。
    ///
    /// 只切页不够——用户点「安全历史」看到的是「生成报告」，还得自己再找一次。
    /// 刷新历史列表也是必要的：报告可能是在别的模块刚生成的。
    /// </summary>
    private void OnScanHistoryRequested()
    {
        SelectedTabIndex = TabIndexes.Report;
        Report.SelectedSectionIndex = ReportViewModel.SectionHistory;
        Report.RefreshHistory();
    }
}
