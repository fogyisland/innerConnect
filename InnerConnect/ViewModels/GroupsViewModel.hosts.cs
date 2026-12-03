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
/// GroupsViewModel 分片 —— 主机列表、分页、字段编辑与主机 CRUD。
/// </summary>
public sealed partial class GroupsViewModel : ObservableObject
{
    public ObservableCollection<int> PageSizeOptions => _pageSizeOptions;

    public ObservableCollection<CustomTool> CustomTools => _customTools;

    public CustomTool? SelectedCustomTool
    {
        get => _selectedCustomTool;
        set => Set(ref _selectedCustomTool, value);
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

    /// <summary>
    /// 系统分布摘要。
    ///
    /// 以前是 getter 里遍历 <c>_allHosts</c> 并按每个系统类型各扫一遍，
    /// WPF 每次布局读取都会重算（主机上万时是一次几十万次比较的开销）。
    /// 现在改为在刷新数据时算一次、缓存结果，getter 只读字段。
    /// </summary>
    public string SystemSummary => _systemSummary;

    private void RebuildSystemSummary()
    {
        if (_allHosts.Count == 0)
        {
            _systemSummary = string.Empty;
            return;
        }

        // 一次遍历分组统计，避免「每个系统类型一次 Count()」的 O(n × 类型数)。
        // 用显式默认值而不是 TryGetValue 的 out 兜底，避免依赖字典的 0 值语义。
        Dictionary<string, int> counts = new(StringComparer.Ordinal);
        foreach (HostInfo host in _allHosts)
        {
            counts[host.SystemType] = counts.GetValueOrDefault(host.SystemType, 0) + 1;
        }

        List<string> parts = new();
        foreach (string system in SystemTypes.All)
        {
            if (counts.TryGetValue(system, out int count) && count > 0)
            {
                parts.Add($"{system} {count}");
            }
        }

        _systemSummary = parts.Count == 0 ? string.Empty : "系统分布：" + string.Join("   ", parts);
    }

    public ICommand AddHostCommand { get; }

    public RelayCommand EditHostCommand { get; }

    public RelayCommand DeleteHostCommand { get; }

    public ICommand FirstPageCommand { get; }

    public ICommand PrevPageCommand { get; }

    public ICommand NextPageCommand { get; }

    public ICommand LastPageCommand { get; }

    public ICommand RefreshCommand { get; }

    public RelayCommand SetSystemTypeCommand { get; }

    public RelayCommand SetAliasCommand { get; }

    public RelayCommand SetExpiryCommand { get; }

    public RelayCommand SetNoteCommand { get; }

    public RelayCommand ClearExpiryCommand { get; }

    public RelayCommand ToggleAliveCommand { get; }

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

}
