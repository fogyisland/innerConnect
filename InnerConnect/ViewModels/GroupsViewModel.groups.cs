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
/// GroupsViewModel 分片 —— 分组树、筛选、分组 CRUD 与数据刷新。
/// </summary>
public sealed partial class GroupsViewModel : ObservableObject
{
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

    /// <summary>
    /// 右键菜单「加入分组」的可选项：只包含叶子分组。
    ///
    /// 缓存实例而不是每次 get 都 new：ContextMenu 的 ItemsSource 绑定与
    /// "可加入分组"判断都依赖同一份列表，频繁重建既浪费对象也会让展开位置跳变。
    /// 分组树变化后由 <see cref="RebuildGroupDerived"/> 原地更新。
    /// </summary>
    public ObservableCollection<HostGroup> AssignableGroups => _assignableGroups;

    /// <summary>分组名称下拉选项（含空项表示"未分组"）。</summary>
    public ObservableCollection<string> GroupOptions => _groupOptions;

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

    public RelayCommand AddGroupCommand { get; }

    /// <summary>在选中分组下新建子分组。</summary>
    public RelayCommand AddSubGroupCommand { get; }

    public RelayCommand RenameGroupCommand { get; }

    public RelayCommand DeleteGroupCommand { get; }

    public ICommand ShowAllGroupCommand { get; }

    public ICommand AssignGroupCommand { get; }

    public RelayCommand RemoveFromGroupCommand { get; }

    private void AssignGroup(HostGroup? group)
    {
        if (SelectedHost is null || group is null)
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Groups.SelectHostFirst"), Core.LocalizationService.Get("L.Groups.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        // 父分组只用于归类其下的子分组，不能直接挂主机。
        if (!CanHoldHosts(group))
        {
            MessageBox.Show(
                Core.LocalizationService.Format(
                    "L.Groups.ParentGroupCannotHoldHosts",
                    group.Name,
                    _groups.Count(item => item.ParentId == group.Id)),
                Core.LocalizationService.Get("L.Groups.ParentGroupCannotHoldHostsTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            AppServices.Database.SetHostGroup(SelectedHost.Id, group.Name);
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.AddedToGroup", SelectedHost.DisplayName, group.Name);
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.AddToGroupFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Groups.AddToGroupFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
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
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.RemovedFromGroup", SelectedHost.DisplayName);
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.RemoveFromGroupFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Groups.RemoveFromGroupFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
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

        // 分组树变了，先重建派生集合，再通知绑定，避免拿到旧内容。
        RebuildGroupDerived();
        OnPropertyChanged(nameof(GroupOptions));
        OnPropertyChanged(nameof(AssignableGroups));

        // 旧列表的主机要退订：否则它们被 GC 前仍会回调 OnHostPropertyChanged，
        // 触发一次无意义的 RefreshSelectionState。
        DetachSelectionHandlers(_allHosts);
        _allHosts.Clear();

        // 「全部主机」只收可远程连接的主机（3389 / 22 / 23 至少一个可达）。
        // 扫描发现但三个端口全关的主机没有可用操作，也不该出现在分组里。
        // 人工新增 / 导入的主机不受此限制（DiscoveredByScan = false）。
        _allHosts.AddRange(AppServices.Database.GetAllHosts()
            .Where(host => !host.DiscoveredByScan || host.HasConnectablePort));

        // 新列表的主机要订阅勾选变化，「扫描选中」按钮的可用性才跟得上。
        AttachSelectionHandlers(_allHosts);
        RefreshSelectionState();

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

        RebuildSystemSummary();
        OnPropertyChanged(nameof(SystemSummary));
    }

    /// <summary>
    /// 重建由分组树派生的两个集合：可挂主机的叶子分组、分组名称下拉选项。
    /// 原地 Clear/Add 而不是替换实例，绑定在 XAML 上的集合引用因此保持有效。
    /// </summary>
    private void RebuildGroupDerived()
    {
        _assignableGroups.Clear();
        _groupOptions.Clear();

        // 空字符串代表"未分组"，必须留在首位。
        _groupOptions.Add(string.Empty);

        foreach (HostGroup group in _groups)
        {
            if (!CanHoldHosts(group))
            {
                continue;
            }

            _assignableGroups.Add(group);
            _groupOptions.Add(group.Name);
        }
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

    private void AddSubGroup()
    {
        if (SelectedGroup is null)
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Groups.SelectGroupFirst"), Core.LocalizationService.Get("L.Groups.Tip.Title"),
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        string levelHint = SelectedGroup.Depth switch
        {
            0 => Core.LocalizationService.Get("L.Groups.LevelHint.Second"),
            1 => Core.LocalizationService.Get("L.Groups.LevelHint.Third"),
            _ => Core.LocalizationService.Get("L.Groups.LevelHint.Lower")
        };

        InputDialogWindow dialog = new(
            Core.LocalizationService.Format("L.Groups.AddChildTitle", SelectedGroup.Name),
            Core.LocalizationService.Format("L.Groups.AddChildPrompt", levelHint),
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

            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.SubGroupAdded", SelectedGroup.Name, name);
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.SubGroupAddFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Groups.SubGroupAddFailed.Title"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void AddGroup()
    {
        InputDialogWindow dialog = new(
            Core.LocalizationService.Get("L.Groups.AddRootTitle"),
            Core.LocalizationService.Get("L.Groups.AddRootPrompt"),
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
            AppServices.Database.AddGroup(new HostGroup { Name = name, ParentId = null });
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.RootGroupAdded", name);
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.GroupAddFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Groups.GroupAddFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void RenameGroup()
    {
        if (SelectedGroup is null)
        {
            return;
        }

        InputDialogWindow dialog = new(
            Core.LocalizationService.Get("L.Groups.RenameTitle"),
            Core.LocalizationService.Get("L.Groups.RenamePrompt"),
            SelectedGroup.Name)
        {
            Owner = Application.Current.MainWindow
        };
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
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.Renamed", name);
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.RenameFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Groups.RenameFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void DeleteGroup()
    {
        if (SelectedGroup is null)
        {
            return;
        }

        MessageBoxResult confirm = MessageBox.Show(
            Core.LocalizationService.Format("L.Groups.DeleteConfirm", SelectedGroup.Name),
            Core.LocalizationService.Get("L.Groups.DeleteConfirm.Title"),
            MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            AppServices.Database.DeleteGroup(SelectedGroup.Id);
            SelectedGroup = null;
            StatusMessage = Core.LocalizationService.Get("L.Groups.Status.GroupDeleted");
            AppEvents.RaiseHostsChanged();
            RefreshData();
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.GroupDeleteFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Groups.GroupDeleteFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

}
