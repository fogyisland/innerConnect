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
public sealed class GroupsViewModel : ObservableObject
{
    private const string AllSystems = "全部系统";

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
    private ObservableCollection<HostInfo> _currentPageHosts = new();
    private HostGroup? _selectedGroup;
    private HostInfo? _selectedHost;
    private string _searchText = string.Empty;
    private string _systemFilter = AllSystems;
    private string _expiryFilter = "全部状态";
    private int _pageSize = 30;
    private int _currentPage = 1;
    private int _totalPages = 1;
    private int _totalCount;
    private string _statusMessage = "分组数据已就绪。";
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

        foreach (string expiry in new[] { "全部状态", "已过期", "未过期", "长期有效" })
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
        ConnectSshCommand = new RelayCommand(_ => Connect(ConnectionKinds.Ssh));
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
        AddCredentialCommand = new RelayCommand(_ => AddCredential());
        EditCredentialCommand = new RelayCommand(_ => EditCredential(), _ => SelectedCredential is not null);
        DeleteCredentialCommand = new RelayCommand(_ => DeleteCredential(), _ => SelectedCredential is not null);
        ShowCredentialPanelCommand = new RelayCommand(_ => IsCredentialPanelVisible = true);
        HideCredentialPanelCommand = new RelayCommand(_ => IsCredentialPanelVisible = false);
        LoadCredentials();

        AppEvents.HostsChanged += OnHostsChanged;
        AppEvents.SettingsChanged += OnSettingsChanged;

        _pageSize = AppServices.Settings.Current.PageSize;
        OnSettingsChanged();
        RefreshData();
    }

    public ObservableCollection<HostGroup> Groups => _groups;

    /// <summary>右键菜单用的系统类型选项。</summary>
    public IReadOnlyList<string> SystemTypeOptions => SystemTypes.All;

    public ObservableCollection<CredentialEntry> Credentials => _credentials;

    public CredentialEntry? SelectedCredential
    {
        get => _selectedCredential;
        set
        {
            if (Set(ref _selectedCredential, value))
            {
                EditCredentialCommand.RaiseCanExecuteChanged();
                DeleteCredentialCommand.RaiseCanExecuteChanged();
            }
        }
    }

    /// <summary>凭据面板是否展开。</summary>
    public bool IsCredentialPanelVisible
    {
        get => _isCredentialPanelVisible;
        set => Set(ref _isCredentialPanelVisible, value);
    }

    public RelayCommand AddCredentialCommand { get; }

    public RelayCommand EditCredentialCommand { get; }

    public RelayCommand DeleteCredentialCommand { get; }

    public RelayCommand ShowCredentialPanelCommand { get; }

    public RelayCommand HideCredentialPanelCommand { get; }

    private void LoadCredentials()
    {
        _credentials.Clear();
        foreach (CredentialEntry entry in AppServices.Credentials.GetAll())
        {
            _credentials.Add(entry);
        }

        SelectedCredential = _credentials.FirstOrDefault();
    }

    private void AddCredential()
    {
        CredentialEditorWindow window = new(null) { Owner = Application.Current.MainWindow };
        if (window.ShowDialog() != true || window.Result is null)
        {
            return;
        }

        if (AppServices.Credentials.Save(window.Result, out string error))
        {
            StatusMessage = $"已保存凭据：{window.Result.Name}";
            LoadCredentials();
        }
        else
        {
            MessageBox.Show(error, "保存失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void EditCredential()
    {
        if (SelectedCredential is null)
        {
            return;
        }

        CredentialEditorWindow window = new(SelectedCredential.Clone())
        {
            Owner = Application.Current.MainWindow
        };
        if (window.ShowDialog() != true || window.Result is null)
        {
            return;
        }

        if (AppServices.Credentials.Save(window.Result, out string error))
        {
            StatusMessage = $"已更新凭据：{window.Result.Name}";
            LoadCredentials();
        }
        else
        {
            MessageBox.Show(error, "保存失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void DeleteCredential()
    {
        if (SelectedCredential is null)
        {
            return;
        }

        MessageBoxResult confirm = MessageBox.Show(
            $"确定删除凭据“{SelectedCredential.Name}”吗？此操作不可撤销。",
            "确认删除", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            AppServices.Credentials.Delete(SelectedCredential.Id);
            StatusMessage = "凭据已删除。";
            LoadCredentials();
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "删除失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    /// <summary>按筛选框过滤后的分组，供列表绑定。</summary>
    public ObservableCollection<HostGroup> FilteredGroups => _filteredGroups;

    public int VisibleGroupCount => _filteredGroups.Count;

    /// <summary>分组名称筛选，输入 2 个及以上字符才生效。</summary>
    public string GroupFilter
    {
        get => _groupFilter;
        set
        {
            if (Set(ref _groupFilter, value))
            {
                ApplyGroupFilter();
            }
        }
    }

    private void ApplyGroupFilter()
    {
        string keyword = GroupFilter.Trim();
        _filteredGroups.Clear();

        IEnumerable<HostGroup> source = string.IsNullOrEmpty(keyword) || keyword.Length < GroupFilterMinLength
            ? _groups
            : _groups.Where(group => group.Name.Contains(keyword, StringComparison.OrdinalIgnoreCase));

        foreach (HostGroup group in source)
        {
            _filteredGroups.Add(group);
        }

        OnPropertyChanged(nameof(VisibleGroupCount));
    }

    public ObservableCollection<string> SystemFilters => _systemFilters;

    public ObservableCollection<string> ExpiryFilters => _expiryFilters;

    /// <summary>右键菜单「加入分组」的可选项：只包含叶子分组。</summary>
    public ObservableCollection<HostGroup> AssignableGroups =>
        new(_groups.Where(CanHoldHosts));

    public ObservableCollection<string> GroupOptions
    {
        get
        {
            ObservableCollection<string> options = new() { string.Empty };
            foreach (HostGroup group in _groups.Where(CanHoldHosts))
            {
                options.Add(group.Name);
            }

            return options;
        }
    }

    public ObservableCollection<int> PageSizeOptions => _pageSizeOptions;

    public ObservableCollection<CustomTool> CustomTools => _customTools;

    public CustomTool? SelectedCustomTool
    {
        get => _selectedCustomTool;
        set => Set(ref _selectedCustomTool, value);
    }

    public HostGroup? SelectedGroup
    {
        get => _selectedGroup;
        set
        {
            if (Set(ref _selectedGroup, value))
            {
                CurrentPage = 1;
                ApplyFilter();
                RenameGroupCommand.RaiseCanExecuteChanged();
                DeleteGroupCommand.RaiseCanExecuteChanged();
                // 新增子分组依赖"已选中分组"，这里必须一起刷新，
                // 否则按钮在选中分组后依然是禁用状态，点不动。
                AddSubGroupCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public HostInfo? SelectedHost
    {
        get => _selectedHost;
        set
        {
            if (Set(ref _selectedHost, value))
            {
                EditHostCommand.RaiseCanExecuteChanged();
                DeleteHostCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public ObservableCollection<HostInfo> CurrentPageHosts
    {
        get => _currentPageHosts;
        private set => Set(ref _currentPageHosts, value);
    }

    public string SearchText
    {
        get => _searchText;
        set
        {
            if (Set(ref _searchText, value))
            {
                CurrentPage = 1;
                ApplyFilter();
            }
        }
    }

    public string SystemFilter
    {
        get => _systemFilter;
        set
        {
            if (Set(ref _systemFilter, value))
            {
                CurrentPage = 1;
                ApplyFilter();
            }
        }
    }

    public string ExpiryFilter
    {
        get => _expiryFilter;
        set
        {
            if (Set(ref _expiryFilter, value))
            {
                CurrentPage = 1;
                ApplyFilter();
            }
        }
    }

    public int PageSize
    {
        get => _pageSize;
        set
        {
            if (Set(ref _pageSize, value) && value > 0)
            {
                CurrentPage = 1;
                ApplyFilter();
            }
        }
    }

    public int CurrentPage
    {
        get => _currentPage;
        set => Set(ref _currentPage, Math.Max(1, value));
    }

    public int TotalPages
    {
        get => _totalPages;
        private set => Set(ref _totalPages, value);
    }

    public int TotalCount
    {
        get => _totalCount;
        private set => Set(ref _totalCount, value);
    }

    public string PageInfo => $"第 {CurrentPage} / {TotalPages} 页，共 {TotalCount} 台";

    public string SystemSummary
    {
        get
        {
            if (_allHosts.Count == 0)
            {
                return string.Empty;
            }

            List<string> parts = new();
            foreach (string system in SystemTypes.All)
            {
                int count = _allHosts.Count(host => host.SystemType == system);
                if (count > 0)
                {
                    parts.Add($"{system} {count}");
                }
            }

            return parts.Count == 0 ? string.Empty : "系统分布：" + string.Join("   ", parts);
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => Set(ref _statusMessage, value);
    }

    public RelayCommand AddGroupCommand { get; }

    /// <summary>在选中分组下新建子分组。</summary>
    public RelayCommand AddSubGroupCommand { get; }

    public RelayCommand RenameGroupCommand { get; }

    public RelayCommand DeleteGroupCommand { get; }

    public ICommand AddHostCommand { get; }

    public RelayCommand EditHostCommand { get; }

    public RelayCommand DeleteHostCommand { get; }

    public ICommand ConnectRdpCommand { get; }

    public ICommand ConnectSshCommand { get; }

    public ICommand ConnectTelnetCommand { get; }

    public ICommand ConnectCustomCommand { get; }

    public ICommand FirstPageCommand { get; }

    public ICommand PrevPageCommand { get; }

    public ICommand NextPageCommand { get; }

    public ICommand LastPageCommand { get; }

    public ICommand RefreshCommand { get; }

    public ICommand ShowAllGroupCommand { get; }

    public ICommand AssignGroupCommand { get; }

    public RelayCommand RemoveFromGroupCommand { get; }

    public RelayCommand SetSystemTypeCommand { get; }

    public RelayCommand SetAliasCommand { get; }

    public RelayCommand SetExpiryCommand { get; }

    public RelayCommand SetNoteCommand { get; }

    public RelayCommand ClearExpiryCommand { get; }

    public RelayCommand ToggleAliveCommand { get; }

    /// <summary>解除静态事件订阅。主窗口关闭时调用，避免重复响应。</summary>
    public void Detach()
    {
        AppEvents.HostsChanged -= OnHostsChanged;
        AppEvents.SettingsChanged -= OnSettingsChanged;
    }

    /// <summary>
    /// 判断分组能否挂主机。
    ///
    /// 规则：叶子分组（没有子分组）可以挂主机；父分组不行。
    /// 这样既保证层级清晰，也避免"父分组里有主机、子分组里也有主机"导致数量统计混乱。
    /// </summary>
    private static bool CanHoldHosts(HostGroup group) => !group.HasChildren;

    private void AssignGroup(HostGroup? group)
    {
        if (SelectedHost is null || group is null)
        {
            MessageBox.Show("请先选中一台服务器，再从右键菜单选择分组。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        // 父分组只用于归类其下的子分组，不能直接挂主机。
        if (!CanHoldHosts(group))
        {
            MessageBox.Show(
                $"「{group.Name}」是父分组，它下面还有 {_groups.Count(item => item.ParentId == group.Id)} 个子分组，不能直接挂主机。\r\n\r\n"
                + "请选择它的子分组（叶子分组），或先删除它的子分组。",
                "无法挂到父分组", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            AppServices.Database.SetHostGroup(SelectedHost.Id, group.Name);
            StatusMessage = $"已将 {SelectedHost.DisplayName} 加入分组：{group.Name}";
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = $"加入分组失败：{exception.Message}";
            MessageBox.Show(exception.Message, "加入分组失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    /// <summary>可用于挂主机的分组名称（仅叶子分组）。</summary>
    private List<string> GetLeafGroupNames() =>
        _groups.Where(CanHoldHosts).Select(group => group.Name).ToList();

    private void RemoveFromGroup()
    {
        if (SelectedHost is null)
        {
            return;
        }

        try
        {
            AppServices.Database.SetHostGroup(SelectedHost.Id, string.Empty);
            StatusMessage = $"已将 {SelectedHost.DisplayName} 移出分组。";
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = $"移出分组失败：{exception.Message}";
            MessageBox.Show(exception.Message, "移出分组失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void SetSystemType(string? systemType)
    {
        if (SelectedHost is null || string.IsNullOrWhiteSpace(systemType))
        {
            return;
        }

        ApplyHostField("SystemType", systemType, $"系统类型设为 {systemType}");
    }

    private void SetAlias()
    {
        if (SelectedHost is null)
        {
            return;
        }

        InputDialogWindow dialog = new("修改别名", "请输入别名（留空表示清除）：", SelectedHost.Alias)
        {
            Owner = Application.Current.MainWindow
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        ApplyHostField("Alias", dialog.ResultText, "别名已更新");
    }

    private void SetNote()
    {
        if (SelectedHost is null)
        {
            return;
        }

        InputDialogWindow dialog = new("修改备注", "请输入备注（留空表示清除）：", SelectedHost.Note)
        {
            Owner = Application.Current.MainWindow
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        ApplyHostField("Note", dialog.ResultText, "备注已更新");
    }

    private void SetExpiry()
    {
        if (SelectedHost is null)
        {
            return;
        }

        InputDialogWindow dialog = new(
            "设置过期日期",
            "请输入过期日期（格式 yyyy-MM-dd，留空表示长期有效）：",
            SelectedHost.ExpiryDate?.ToString("yyyy-MM-dd") ?? string.Empty)
        {
            Owner = Application.Current.MainWindow
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        string text = dialog.ResultText;
        if (text.Length == 0)
        {
            ApplyHostField("ExpiryDate", null, "已设为长期有效");
            return;
        }

        if (!DateTime.TryParse(text, out DateTime expiry))
        {
            MessageBox.Show("日期格式不正确，请使用 yyyy-MM-dd。", "输入无效",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        ApplyHostField("ExpiryDate", expiry.Date.ToString("o"), $"过期日期设为 {expiry:yyyy-MM-dd}");
    }

    private void ClearExpiry() => ApplyHostField("ExpiryDate", null, "已设为长期有效");

    private void ToggleAlive()
    {
        if (SelectedHost is null)
        {
            return;
        }

        try
        {
            bool target = !SelectedHost.IsAlive;
            AppServices.Database.SetHostAlive(SelectedHost.Id, target);
            SelectedHost.IsAlive = target;
            StatusMessage = $"{SelectedHost.DisplayName} 标记为{(target ? "在线" : "离线")}";
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = "更新状态失败：" + exception.Message;
        }
    }

    /// <summary>统一的主机字段更新入口，保证刷新与提示一致。</summary>
    private void ApplyHostField(string field, string? value, string statusText)
    {
        if (SelectedHost is null)
        {
            return;
        }

        try
        {
            AppServices.Database.UpdateHostField(SelectedHost.Id, field, value);
            StatusMessage = $"{SelectedHost.DisplayName}：{statusText}";
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = "更新失败：" + exception.Message;
            MessageBox.Show(exception.Message, "更新失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnHostsChanged()
    {
        RefreshData();
    }

    private void OnSettingsChanged()
    {
        _customTools.Clear();
        foreach (CustomTool tool in AppServices.Settings.Tools.Where(item => item.IsEnabled))
        {
            _customTools.Add(tool.Clone());
        }

        SelectedCustomTool = _customTools.FirstOrDefault();
        if (_pageSize != AppServices.Settings.Current.PageSize)
        {
            _pageSize = AppServices.Settings.Current.PageSize;
            OnPropertyChanged(nameof(PageSize));
        }
    }

    private void RefreshData()
    {
        int? previousHostId = SelectedHost?.Id;
        int? previousGroupId = SelectedGroup?.Id;

        _groups.Clear();

        // 按树形结构展开：父分组在前、子分组紧随，并带缩进层级。
        // 这样用一个普通 ListBox 就能呈现多级分组。
        List<HostGroup> tree = HostGroup.BuildTree(AppServices.Database.GetAllGroups());
        foreach (HostGroup group in tree)
        {
            _groups.Add(group);
        }

        OnPropertyChanged(nameof(GroupOptions));
        OnPropertyChanged(nameof(AssignableGroups));

        _allHosts.Clear();

        // 「全部主机」只收可远程连接的主机（3389 / 22 / 23 至少一个可达）。
        // 扫描发现但三个端口全关的主机没有可用操作，也不该出现在分组里。
        // 人工新增 / 导入的主机不受此限制（DiscoveredByScan = false）。
        _allHosts.AddRange(AppServices.Database.GetAllHosts()
            .Where(host => !host.DiscoveredByScan || host.HasConnectablePort));

        ApplyGroupFilter();

        if (previousGroupId.HasValue)
        {
            HostGroup? updated = _groups.FirstOrDefault(group => group.Id == previousGroupId.Value);
            _selectedGroup = updated;
            OnPropertyChanged(nameof(SelectedGroup));
        }

        ApplyFilter();

        // 刷新后按 Id 找回原选中行：直接重建列表会让 DataGrid 选中项归零，
        // 右键菜单与批量操作就会丢失目标。
        if (previousHostId.HasValue)
        {
            SelectedHost = CurrentPageHosts.FirstOrDefault(host => host.Id == previousHostId.Value);
        }

        OnPropertyChanged(nameof(SystemSummary));
    }

    /// <summary>
    /// 收集指定分组及其所有子孙分组的名称。
    /// 选中父分组时用它把子孙分组的主机一起纳入结果。
    /// </summary>
    private HashSet<string> CollectGroupNames(HostGroup root)
    {
        HashSet<string> names = new(StringComparer.OrdinalIgnoreCase) { root.Name };
        HashSet<int> visited = new();
        Queue<HostGroup> pending = new();
        pending.Enqueue(root);

        while (pending.Count > 0)
        {
            HostGroup current = pending.Dequeue();
            if (!visited.Add(current.Id))
            {
                continue;
            }

            foreach (HostGroup child in _groups.Where(group => group.ParentId == current.Id))
            {
                names.Add(child.Name);
                pending.Enqueue(child);
            }
        }

        return names;
    }

    private void ApplyFilter()
    {
        string keyword = SearchText.Trim();
        IEnumerable<HostInfo> query = _allHosts;

        if (SelectedGroup is not null)
        {
            // 选中父分组时，把其所有子孙分组的主机一并列出，
            // 否则点「某某集团」只看到直接挂在它下面的主机（通常为 0）。
            HashSet<string> groupNames = CollectGroupNames(SelectedGroup);
            query = query.Where(host => groupNames.Contains(host.GroupName));
        }

        if (!string.IsNullOrEmpty(keyword))
        {
            query = query.Where(host =>
                host.IpAddress.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || host.Alias.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || host.Hostname.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || host.Note.Contains(keyword, StringComparison.OrdinalIgnoreCase));
        }

        if (SystemFilter != AllSystems && !string.IsNullOrEmpty(SystemFilter))
        {
            query = query.Where(host => host.SystemType == SystemFilter);
        }

        query = ExpiryFilter switch
        {
            "已过期" => query.Where(host => host.IsExpired),
            "未过期" => query.Where(host => host.ExpiryDate.HasValue && !host.IsExpired),
            "长期有效" => query.Where(host => !host.ExpiryDate.HasValue),
            _ => query
        };

        _filteredHosts.Clear();
        _filteredHosts.AddRange(query.OrderBy(host => IpSortKey(host.IpAddress)).ToList());

        TotalCount = _filteredHosts.Count;
        TotalPages = Math.Max(1, (int)Math.Ceiling(TotalCount / (double)PageSize));
        if (CurrentPage > TotalPages)
        {
            _currentPage = TotalPages;
            OnPropertyChanged(nameof(CurrentPage));
        }

        UpdatePage();
    }

    private void UpdatePage()
    {
        int skip = (CurrentPage - 1) * PageSize;
        CurrentPageHosts = new ObservableCollection<HostInfo>(_filteredHosts.Skip(skip).Take(PageSize));
        OnPropertyChanged(nameof(PageInfo));
    }

    private void GoToPage(int page)
    {
        int target = Math.Clamp(page, 1, TotalPages);
        if (CurrentPage != target)
        {
            CurrentPage = target;
            UpdatePage();
        }
    }

    private void AddSubGroup()
    {
        if (SelectedGroup is null)
        {
            MessageBox.Show("请先选中一个分组，再新建子分组。", "提示",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        string levelHint = SelectedGroup.Depth switch
        {
            0 => "二级分组（如业务线）",
            1 => "三级分组（如系统类型）",
            _ => "下级分组"
        };

        InputDialogWindow dialog = new(
            $"在「{SelectedGroup.Name}」下新增子分组",
            $"请输入{levelHint}名称：",
            string.Empty)
        {
            Owner = Application.Current.MainWindow
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        string name = dialog.ResultText.Trim();
        if (name.Length == 0)
        {
            return;
        }

        try
        {
            AppServices.Database.AddGroup(new HostGroup
            {
                Name = name,
                ParentId = SelectedGroup.Id
            });

            StatusMessage = $"已在「{SelectedGroup.Name}」下新增子分组：{name}";
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = $"新增子分组失败：{exception.Message}";
            MessageBox.Show(exception.Message, "新增子分组失败",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void AddGroup()
    {
        InputDialogWindow dialog = new("新增一级分组", "请输入分组名称（如公司名）：", string.Empty)
        {
            Owner = Application.Current.MainWindow
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        string name = dialog.ResultText.Trim();
        if (name.Length == 0)
        {
            return;
        }

        try
        {
            AppServices.Database.AddGroup(new HostGroup { Name = name, ParentId = null });
            StatusMessage = $"已新增一级分组：{name}";
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = $"新增分组失败：{exception.Message}";
            MessageBox.Show(exception.Message, "新增分组失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void RenameGroup()
    {
        if (SelectedGroup is null)
        {
            return;
        }

        InputDialogWindow dialog = new("重命名分组", "请输入新的分组名称：", SelectedGroup.Name) { Owner = Application.Current.MainWindow };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        string name = dialog.ResultText.Trim();
        if (name.Length == 0 || name == SelectedGroup.Name)
        {
            return;
        }

        try
        {
            AppServices.Database.RenameGroup(SelectedGroup.Id, name);
            StatusMessage = $"已将分组重命名为：{name}";
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = $"重命名失败：{exception.Message}";
            MessageBox.Show(exception.Message, "重命名失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void DeleteGroup()
    {
        if (SelectedGroup is null)
        {
            return;
        }

        MessageBoxResult confirm = MessageBox.Show(
            $"确定删除分组“{SelectedGroup.Name}”吗？该分组下的主机将变为未分组，主机本身不会被删除。",
            "确认删除", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            AppServices.Database.DeleteGroup(SelectedGroup.Id);
            SelectedGroup = null;
            StatusMessage = "分组已删除。";
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = $"删除分组失败：{exception.Message}";
            MessageBox.Show(exception.Message, "删除分组失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void AddHost()
    {
        // 只列出叶子分组：父分组不能直接挂主机。
        HostEditorWindow window = new(null, GetLeafGroupNames()) { Owner = Application.Current.MainWindow };
        if (window.ShowDialog() != true || window.Result is null)
        {
            return;
        }

        try
        {
            HostInfo host = window.Result;
            host.Id = AppServices.Database.InsertHost(host);
            StatusMessage = $"已添加服务器：{host.IpAddress}";
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = $"添加服务器失败：{exception.Message}";
            MessageBox.Show(exception.Message, "添加服务器失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void EditHost()
    {
        if (SelectedHost is null)
        {
            return;
        }

        // 只列出叶子分组。但如果这台主机当前就挂在一个"已变为父分组"的分组上
        // （例如先挂了主机、之后又在它下面建了子分组），也要把它保留在选项里，
        // 否则打开编辑窗口时分组选择会变成空白，一保存就把归属清掉了。
        List<string> groupNames = GetLeafGroupNames();
        if (!string.IsNullOrWhiteSpace(SelectedHost.GroupName)
            && !groupNames.Contains(SelectedHost.GroupName, StringComparer.OrdinalIgnoreCase))
        {
            groupNames.Insert(0, SelectedHost.GroupName);
        }

        HostEditorWindow window = new(SelectedHost.Clone(), groupNames)
        {
            Owner = Application.Current.MainWindow
        };
        if (window.ShowDialog() != true || window.Result is null)
        {
            return;
        }

        try
        {
            HostInfo edited = window.Result;
            edited.Id = SelectedHost.Id;
            AppServices.Database.UpdateHost(edited);
            StatusMessage = $"已更新服务器：{edited.IpAddress}";
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = $"更新服务器失败：{exception.Message}";
            MessageBox.Show(exception.Message, "更新服务器失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void DeleteHost()
    {
        if (SelectedHost is null)
        {
            return;
        }

        MessageBoxResult confirm = MessageBox.Show(
            $"确定从清单中删除 {SelectedHost.DisplayName} 吗？",
            "确认删除", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            AppServices.Database.DeleteHost(SelectedHost.Id);
            SelectedHost = null;
            StatusMessage = "服务器已从清单中删除。";
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = $"删除服务器失败：{exception.Message}";
            MessageBox.Show(exception.Message, "删除服务器失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ConnectEmbeddedRdp()
    {
        if (SelectedHost is null)
        {
            MessageBox.Show("请先选中一台服务器。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        AppEvents.RaiseEmbeddedRdpRequested(SelectedHost);
        StatusMessage = $"正在打开嵌入式 RDP：{SelectedHost.DisplayName}";
    }

    private void Connect(string kind)
    {
        if (SelectedHost is null)
        {
            MessageBox.Show("请先选中一台服务器。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            AppServices.Remote.Connect(SelectedHost, kind);
            StatusMessage = $"已发起连接：{kind} {SelectedHost.DisplayName}";
        }
        catch (Exception exception)
        {
            StatusMessage = exception.Message;
            MessageBox.Show(exception.Message, "连接失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ConnectCustom()
    {
        if (SelectedHost is null)
        {
            MessageBox.Show("请先选中一台服务器。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (SelectedCustomTool is null)
        {
            MessageBox.Show("请先在“设置”中添加自定义工具。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            AppServices.Remote.Connect(SelectedHost, SelectedCustomTool.Name);
            StatusMessage = $"已启动工具：{SelectedCustomTool.Name}";
        }
        catch (Exception exception)
        {
            StatusMessage = exception.Message;
            MessageBox.Show(exception.Message, "启动工具失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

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
