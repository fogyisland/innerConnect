using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// 功能四：固定分组管理 + 系统类型过滤 + 分页浏览 + 批量连接入口。

/// </summary>
/// <summary>
/// GroupsViewModel 分片 —— 字段、构造函数、通用属性与工具方法。
/// </summary>
public sealed partial class GroupsViewModel : ObservableObject
{
    /// <summary>
    /// 「全部系统」筛选值。
    ///
    /// 不用 const：它同时是下拉框的显示文本与筛选判断值，
    /// 必须随语言变化。用属性在访问时取当前语言即可两边一致。
    /// </summary>
    private static string AllSystems => Core.LocalizationService.Get("L.Groups.Filter.AllSystems");

    /// <summary>「全部状态」筛选值，同样兼作显示文本。</summary>
    private static string AllExpiry => Core.LocalizationService.Get("L.Groups.Filter.AllExpiry");

    /// <summary>
    /// 「系统」筛选当前是否停在「全部」。
    ///
    /// 筛选值同时是下拉框的显示文本，切换语言后旧文本不再等于新的「全部」，
    /// 必须记下语义状态才能在切换时正确换算——否则会拿旧语言的
    /// 「全部系统」去匹配系统类型，列表直接空掉。
    /// </summary>
    private bool _systemFilterIsAll = true;

    /// <summary>「状态」筛选的语义序号：0=全部 1=已过期 2=未过期 3=长期有效。</summary>
    private int _expiryFilterIndex;

    private readonly ObservableCollection<HostGroup> _groups = new();

    private readonly ObservableCollection<HostGroup> _filteredGroups = new();

    private readonly ObservableCollection<CredentialEntry> _credentials = new();

    private CredentialEntry? _selectedCredential;

    private bool _isCredentialPanelVisible;

    private string _groupFilter = string.Empty;

    private const int GroupFilterMinLength = 2;

    private readonly ObservableCollection<string> _systemFilters = new();

    private readonly ObservableCollection<string> _expiryFilters = new();

    private readonly ObservableCollection<CustomTool> _customTools = new();

    private readonly ObservableCollection<int> _pageSizeOptions = new(new[] { 10, 20, 30, 50, 100 });

    private readonly List<HostInfo> _allHosts = new();

    private readonly List<HostInfo> _filteredHosts = new();

    private readonly ObservableCollection<HostGroup> _assignableGroups = new();

    private readonly ObservableCollection<string> _groupOptions = new();

    private string _systemSummary = string.Empty;

    private ObservableCollection<HostInfo> _currentPageHosts = new();

    private HostGroup? _selectedGroup;

    private HostInfo? _selectedHost;

    private string _searchText = string.Empty;

    private string _systemFilter = AllSystems;

    private string _expiryFilter = AllExpiry;

    private int _pageSize = 30;

    private int _currentPage = 1;

    private int _totalPages = 1;

    private int _totalCount;

    private string _statusMessage = Core.LocalizationService.Get("L.Groups.Status.Ready");

    private string _sortColumn = "IpAddress";

    private bool _sortAscending = true;

    private CustomTool? _selectedCustomTool;

    public GroupsViewModel()
    {
        // “全部系统”必须作为一项出现在下拉框里，否则用户选了某个系统后
        // 无法再切回全部：SelectedItem 不在 ItemsSource 中时 ComboBox 显示空。
        _systemFilters.Add(AllSystems);
        foreach (string system in SystemTypes.All)
        {
            _systemFilters.Add(system);
        }

        foreach (string expiry in new[]
            {
                AllExpiry,
                Core.LocalizationService.Get("L.Groups.Filter.Expired"),
                Core.LocalizationService.Get("L.Groups.Filter.NotExpired"),
                Core.LocalizationService.Get("L.Groups.Filter.Permanent")
            })
        {
            _expiryFilters.Add(expiry);
        }

        AddGroupCommand = new RelayCommand(_ => AddGroup());
        AddSubGroupCommand = new RelayCommand(_ => AddSubGroup(), _ => SelectedGroup is not null);
        RenameGroupCommand = new RelayCommand(_ => RenameGroup(), _ => SelectedGroup is not null);
        DeleteGroupCommand = new RelayCommand(_ => DeleteGroup(), _ => SelectedGroup is not null);
        AddHostCommand = new RelayCommand(_ => AddHost());
        EditHostCommand = new RelayCommand(_ => EditHost(), _ => SelectedHost is not null);
        DeleteHostCommand = new RelayCommand(_ => DeleteHost(), _ => SelectedHost is not null);
        ConnectRdpCommand = new RelayCommand(_ => ConnectEmbeddedRdp());
        ConnectSshCommand = new RelayCommand(_ => ConnectEmbeddedSsh());
        ConnectTelnetCommand = new RelayCommand(_ => Connect(ConnectionKinds.Telnet));
        ConnectCustomCommand = new RelayCommand(_ => ConnectCustom());
        FirstPageCommand = new RelayCommand(_ => GoToPage(1));
        PrevPageCommand = new RelayCommand(_ => GoToPage(CurrentPage - 1));
        NextPageCommand = new RelayCommand(_ => GoToPage(CurrentPage + 1));
        LastPageCommand = new RelayCommand(_ => GoToPage(TotalPages));
        RefreshCommand = new RelayCommand(_ => RefreshData());
        ShowAllGroupCommand = new RelayCommand(_ => SelectedGroup = null);
        AssignGroupCommand = new RelayCommand(parameter => AssignGroup(parameter as HostGroup));
        RemoveFromGroupCommand = new RelayCommand(_ => RemoveFromGroup(), _ => SelectedHost is not null);
        SetSystemTypeCommand = new RelayCommand(parameter => SetSystemType(parameter as string));
        SetAliasCommand = new RelayCommand(_ => SetAlias());
        SetExpiryCommand = new RelayCommand(_ => SetExpiry());
        SetNoteCommand = new RelayCommand(_ => SetNote());
        ClearExpiryCommand = new RelayCommand(_ => ClearExpiry());
        ToggleAliveCommand = new RelayCommand(_ => ToggleAlive());
        WakeOnLanCommand = new RelayCommand(_ => WakeOnLan(), _ => SelectedHost is not null);
        ShowHostDetailCommand = new RelayCommand(parameter => ShowHostDetail(parameter as HostInfo), _ => SelectedHost is not null);
        AddCredentialCommand = new RelayCommand(_ => AddCredential());
        EditCredentialCommand = new RelayCommand(_ => EditCredential(), _ => SelectedCredential is not null);
        DeleteCredentialCommand = new RelayCommand(_ => DeleteCredential(), _ => SelectedCredential is not null);
        ShowCredentialPanelCommand = new RelayCommand(_ => IsCredentialPanelVisible = true);
        HideCredentialPanelCommand = new RelayCommand(_ => IsCredentialPanelVisible = false);
        InitializeAssetCommands();
        InitializeVulnCommands();
        InitializePowerCommands();
        LoadCredentials();

        AppEvents.HostsChanged += OnHostsChanged;
        AppEvents.SettingsChanged += OnSettingsChanged;
        Core.LocalizationService.LanguageChanged += OnLanguageChanged;

        _pageSize = AppServices.Settings.Current.PageSize;
        OnSettingsChanged();
        RefreshData();
    }

    public ObservableCollection<HostGroup> Groups => _groups;

    /// <summary>右键菜单用的系统类型选项。</summary>
    public IReadOnlyList<string> SystemTypeOptions => SystemTypes.All;

    public string StatusMessage
    {
        get => _statusMessage;
        private set => Set(ref _statusMessage, value);
    }

    /// <summary>解除静态事件订阅。主窗口关闭时调用，避免重复响应。</summary>
    public void Detach()
    {
        AppEvents.HostsChanged -= OnHostsChanged;
        AppEvents.SettingsChanged -= OnSettingsChanged;
        Core.LocalizationService.LanguageChanged -= OnLanguageChanged;
    }

    /// <summary>
    /// 切换语言后重算本页所有代码拼出来的文案。
    ///
    /// 本页有三类内容不会随 <c>DynamicResource</c> 自动刷新：
    /// 1. 两个筛选下拉框的选项（构造时按当时语言填的）；
    /// 2. 选中值——筛选值**同时是显示文本**，旧语言的「全部系统」不再等于新的
    ///    「全部」，不换算就会拿它去匹配系统类型，列表直接空掉；
    /// 3. 列表行与状态栏（模型上的显示属性、转换器都要重新求值）。
    ///
    /// 重建集合期间绑定可能把选中项写回 null，所以语义状态要先记下来再重建。
    /// </summary>
    private void OnLanguageChanged()
    {
        bool wasAllSystems = _systemFilterIsAll;
        int expiryIndex = _expiryFilterIndex;
        string previousSystem = _systemFilter;

        _systemFilters.Clear();
        _systemFilters.Add(AllSystems);
        foreach (string system in SystemTypes.All)
        {
            _systemFilters.Add(system);
        }

        _expiryFilters.Clear();
        foreach (string expiry in new[]
                 {
                     AllExpiry,
                     Core.LocalizationService.Get("L.Groups.Filter.Expired"),
                     Core.LocalizationService.Get("L.Groups.Filter.NotExpired"),
                     Core.LocalizationService.Get("L.Groups.Filter.Permanent")
                 })
        {
            _expiryFilters.Add(expiry);
        }

        // 「全部」换成新语言的文本；具体系统是稳定原值，保持不变。
        _systemFilter = wasAllSystems ? AllSystems : previousSystem;
        _systemFilterIsAll = wasAllSystems;
        _expiryFilter = ExpiryText(expiryIndex);
        _expiryFilterIndex = expiryIndex;

        OnPropertyChanged(nameof(SystemFilter));
        OnPropertyChanged(nameof(ExpiryFilter));
        // 右键菜单的选项靠转换器显示，重新求值才会换成新语言。
        OnPropertyChanged(nameof(SystemTypeOptions));

        // 上一条状态消息是旧语言拼的，无法回译，回到就绪文案。
        StatusMessage = Core.LocalizationService.Get("L.Groups.Status.Ready");

        // 重建行与凭据列表，让模型上的显示属性（状态 / 指纹 / 过期 / 凭据提示）重新求值。
        RefreshData();
    }

    /// <summary>
    /// 判断分组能否挂主机。
    ///
    /// 规则：叶子分组（没有子分组）可以挂主机；父分组不行。
    /// 这样既保证层级清晰，也避免"父分组里有主机、子分组里也有主机"导致数量统计混乱。
    /// </summary>
    private static bool CanHoldHosts(HostGroup group) => !group.HasChildren;

    private static uint IpSortKey(string value)
    {
        if (!System.Net.IPAddress.TryParse(value, out System.Net.IPAddress? address))
        {
            return 0;
        }

        byte[] bytes = address.GetAddressBytes();
        return bytes.Length == 4
            ? ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3]
            : 0;
    }

}
