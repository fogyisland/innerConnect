using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// GroupsViewModel 分片 —— 漏洞扫描入口（单机 / 全部主机）。
///
/// 与安全检测页的「已知漏洞比对」模块的区别：
/// - 安全检测页面向**任意目标**（可以是资产库外的 IP），需要手工输入；
/// - 这里面向**已在资产库里的主机**，一键扫完并按主机聚合展示。
///
/// 两条路径共用 <see cref="VulnMatcher"/>，比对规则只有一份。
/// </summary>
public sealed partial class GroupsViewModel
{
    private bool _isVulnScanning;
    private double _vulnScanPercent;
    private string _vulnScanMessage = string.Empty;
    private CancellationTokenSource? _vulnCancellation;

    /// <summary>是否正在扫描漏洞。</summary>
    public bool IsVulnScanning
    {
        get => _isVulnScanning;
        private set
        {
            if (Set(ref _isVulnScanning, value))
            {
                ScanHostVulnsCommand.RaiseCanExecuteChanged();
                ScanAllVulnsCommand.RaiseCanExecuteChanged();
                StopVulnScanCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public double VulnScanPercent
    {
        get => _vulnScanPercent;
        private set => Set(ref _vulnScanPercent, value);
    }

    public string VulnScanMessage
    {
        get => _vulnScanMessage;
        private set => Set(ref _vulnScanMessage, value);
    }

    /// <summary>扫描当前选中主机的漏洞。</summary>
    public RelayCommand ScanHostVulnsCommand { get; private set; } = null!;

    /// <summary>扫描资产库里全部主机的漏洞。</summary>
    public RelayCommand ScanAllVulnsCommand { get; private set; } = null!;

    /// <summary>扫描列表里勾选的主机。</summary>
    public RelayCommand ScanSelectedVulnsCommand { get; private set; } = null!;

    /// <summary>勾选当前页全部主机。</summary>
    public RelayCommand SelectCurrentPageCommand { get; private set; } = null!;

    /// <summary>取消全部勾选。</summary>
    public RelayCommand ClearSelectionCommand { get; private set; } = null!;

    public RelayCommand StopVulnScanCommand { get; private set; } = null!;

    /// <summary>漏洞库状态提示（扫描按钮旁边显示）。</summary>
    public string VulnDatabaseStatus
    {
        get
        {
            int count = AppServices.Database.GetVulnEntryCount();
            return count == 0 ? "漏洞库为空" : $"漏洞库 {count} 条";
        }
    }

    /// <summary>
    /// 当前勾选的主机。
    ///
    /// 从**全量列表**里筛而不是从当前页：翻页后勾选不能丢，
    /// 否则用户勾了 3 页主机再点扫描会只扫到最后一页。
    /// </summary>
    public IReadOnlyList<HostInfo> SelectedHosts => _allHosts.Where(host => host.IsSelected).ToList();

    public int SelectedHostCount => _allHosts.Count(host => host.IsSelected);

    public string SelectionSummary => SelectedHostCount == 0
        ? "未勾选主机"
        : $"已勾选 {SelectedHostCount} 台";

    /// <summary>当前页是否全部勾选（表头复选框的状态）。</summary>
    public bool IsCurrentPageAllSelected =>
        CurrentPageHosts.Count > 0 && CurrentPageHosts.All(host => host.IsSelected);

    private void InitializeVulnCommands()
    {
        ScanHostVulnsCommand = new RelayCommand(
            _ => _ = ScanVulnsAsync(BuildSingleHostTargets()),
            _ => SelectedHost is not null && !IsVulnScanning);

        ScanSelectedVulnsCommand = new RelayCommand(
            _ => _ = ScanVulnsAsync(SelectedHosts),
            _ => SelectedHostCount > 0 && !IsVulnScanning);

        ScanAllVulnsCommand = new RelayCommand(
            _ => _ = ScanVulnsAsync(_allHosts.ToList()),
            _ => _allHosts.Count > 0 && !IsVulnScanning);

        StopVulnScanCommand = new RelayCommand(
            _ => _vulnCancellation?.Cancel(),
            _ => IsVulnScanning);

        SelectCurrentPageCommand = new RelayCommand(
            _ => SetCurrentPageSelection(true),
            _ => CurrentPageHosts.Count > 0);

        ClearSelectionCommand = new RelayCommand(
            _ => SetCurrentPageSelection(false),
            _ => SelectedHostCount > 0);
    }

    /// <summary>
    /// 订阅主机的勾选变化。
    ///
    /// 勾选状态在 <see cref="HostInfo"/> 上，行内复选框直接绑它，
    /// 因此 ViewModel 收不到通知——必须在主机被载入列表时逐个订阅，
    /// 否则「扫描选中」按钮的可用性与选中数量永远不会更新。
    /// </summary>
    private void AttachSelectionHandlers(IEnumerable<HostInfo> hosts)
    {
        foreach (HostInfo host in hosts)
        {
            host.PropertyChanged -= OnHostPropertyChanged;
            host.PropertyChanged += OnHostPropertyChanged;
        }
    }

    private void DetachSelectionHandlers(IEnumerable<HostInfo> hosts)
    {
        foreach (HostInfo host in hosts)
        {
            host.PropertyChanged -= OnHostPropertyChanged;
        }
    }

    private void OnHostPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(HostInfo.IsSelected))
        {
            RefreshSelectionState();
        }
    }

    private List<HostInfo> BuildSingleHostTargets() =>
        SelectedHost is null ? new List<HostInfo>() : new List<HostInfo> { SelectedHost };

    /// <summary>勾选或取消勾选当前页全部主机。</summary>
    private void SetCurrentPageSelection(bool selected)
    {
        if (!selected)
        {
            // 取消勾选时清**全部**（不只当前页）：否则翻页后残留的勾选会让用户误判。
            foreach (HostInfo host in _allHosts)
            {
                host.IsSelected = false;
            }
        }
        else
        {
            foreach (HostInfo host in CurrentPageHosts)
            {
                host.IsSelected = true;
            }
        }

        RefreshSelectionState();
    }

    /// <summary>勾选状态变化后刷新派生属性与命令可用性。</summary>
    public void RefreshSelectionState()
    {
        OnPropertyChanged(nameof(SelectedHostCount));
        OnPropertyChanged(nameof(SelectionSummary));
        OnPropertyChanged(nameof(IsCurrentPageAllSelected));
        ScanSelectedVulnsCommand.RaiseCanExecuteChanged();
        ClearSelectionCommand.RaiseCanExecuteChanged();
        SelectCurrentPageCommand.RaiseCanExecuteChanged();
    }

    /// <summary>
    /// 执行漏洞扫描。
    ///
    /// 逐台主机比对而不是一次性把全量主机塞给匹配器：
    /// 全量扫描可能有上千台主机，需要给用户进度反馈与取消能力。
    /// </summary>
    private async Task ScanVulnsAsync(IReadOnlyList<HostInfo> targets)
    {
        if (IsVulnScanning)
        {
            return;
        }

        // 库为空时先明确告知，而不是扫完给出"未发现漏洞"的假结论。
        if (AppServices.Database.GetVulnEntryCount() == 0)
        {
            MessageBox.Show(
                "漏洞库为空，无法比对。\r\n\r\n"
                + "请先前往「漏洞库」页（Ctrl+Shift+V）同步 NVD 数据或手动录入条目。\r\n\r\n"
                + "在漏洞库同步之前，任何「未发现漏洞」的结论都不可信。",
                "漏洞库为空", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (targets.Count == 0)
        {
            StatusMessage = "没有可扫描的主机。";
            return;
        }

        _vulnCancellation?.Dispose();
        _vulnCancellation = new CancellationTokenSource();
        IsVulnScanning = true;
        VulnScanPercent = 0;
        VulnScanMessage = "准备扫描…";

        List<VulnMatch> matches = new();
        int skippedNoFingerprint = 0;
        int completed = 0;
        bool canceled = false;

        try
        {
            VulnMatcher matcher = new();

            // 后台线程跑比对：单台 Windows 主机可能命中数千条，
            // 在 UI 线程做会让界面假死。
            await Task.Run(() =>
            {
                foreach (HostInfo host in targets)
                {
                    _vulnCancellation.Token.ThrowIfCancellationRequested();

                    List<SoftwareIdentity> identities = VulnMatcher.ExtractIdentities(host);
                    if (identities.Count == 0)
                    {
                        Interlocked.Increment(ref skippedNoFingerprint);
                    }
                    else
                    {
                        foreach (SoftwareIdentity identity in identities)
                        {
                            List<VulnMatch> hostMatches = matcher.Match(identity);

                            // 把主机地址写进证据里，窗口才能反查主机名。
                            foreach (VulnMatch match in hostMatches)
                            {
                                matches.Add(new VulnMatch
                                {
                                    Entry = match.Entry,
                                    Identity = new SoftwareIdentity
                                    {
                                        Vendor = match.Identity.Vendor,
                                        Product = match.Identity.Product,
                                        Version = match.Identity.Version,
                                        Evidence = $"{host.IpAddress}｜{match.Identity.Evidence}",
                                        HasReliableVersion = match.Identity.HasReliableVersion
                                    },
                                    IsReliable = match.IsReliable,
                                    UncertaintyReason = match.UncertaintyReason
                                });
                            }
                        }
                    }

                    int done = Interlocked.Increment(ref completed);
                    VulnScanPercent = targets.Count == 0 ? 100 : done * 100.0 / targets.Count;
                    VulnScanMessage = $"正在比对 {done}/{targets.Count}：{host.DisplayName}";
                }
            }, _vulnCancellation.Token).ConfigureAwait(true);
        }
        catch (OperationCanceledException)
        {
            canceled = true;
        }
        catch (Exception exception)
        {
            StatusMessage = $"漏洞扫描失败：{exception.Message}";
            MessageBox.Show(exception.Message, "漏洞扫描失败",
                MessageBoxButton.OK, MessageBoxImage.Error);
            IsVulnScanning = false;
            _vulnCancellation?.Dispose();
            _vulnCancellation = null;
            return;
        }
        finally
        {
            IsVulnScanning = false;
        }

        _vulnCancellation?.Dispose();
        _vulnCancellation = null;

        // 按严重级别排序：最需要处理的排最前。
        List<VulnMatch> ordered = matches
            .OrderBy(match => VulnSeverity.Rank(match.Severity))
            .ThenByDescending(match => match.Entry.CvssScore)
            .ThenBy(match => match.CveId, StringComparer.Ordinal)
            .ToList();

        string scope = targets.Count == 1
            ? $"目标：{targets[0].DisplayName}（{targets[0].IpAddress}）"
            : $"目标：选定的 {targets.Count} 台主机";

        if (skippedNoFingerprint > 0)
        {
            scope += $"；其中 {skippedNoFingerprint} 台没有可用指纹，未参与比对";
        }

        if (canceled)
        {
            scope += $"；扫描被中断（已完成 {completed}/{targets.Count} 台），结果不完整";
        }

        StatusMessage = $"漏洞扫描完成：{ordered.Count} 项命中（{scope}）。";

        Dictionary<string, HostInfo> hostMap = targets.ToDictionary(
            host => host.IpAddress, host => host, StringComparer.OrdinalIgnoreCase);

        // 归档：生成 PDF 并写入历史记录。
        // 失败只写状态栏，不弹窗打断——结果已经在窗口里给用户看过了。
        try
        {
            ScanHistoryService historyService = new();
            ScanArchiveResult archived = historyService.ArchiveVulnScan(ordered, targets);

            if (archived.Succeeded)
            {
                StatusMessage += $" 报告：{archived.ReportPath}";
            }
            else
            {
                StatusMessage += " " + archived.Message;
            }
        }
        catch (Exception exception)
        {
            // 归档是次要动作，任何异常都不能让扫描结果丢失。
            System.Diagnostics.Debug.WriteLine("漏洞扫描归档失败：" + exception.Message);
        }

        VulnScanResultWindow window = new(ordered, scope, hostMap)
        {
            Owner = Application.Current?.MainWindow
        };
        window.ShowDialog();
    }
}