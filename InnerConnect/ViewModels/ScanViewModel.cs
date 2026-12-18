using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;

namespace InnerConnect.ViewModels;

/// <summary>
/// 功能一：选择网卡扫描同网段主机（Ping 不通则探测 22/3389）。
/// </summary>
public sealed class ScanViewModel : ObservableObject
{
    private readonly ObservableCollection<NetworkAdapterInfo> _adapters = new();
    private ObservableCollection<HostInfo> _hosts = new();
    private NetworkAdapterInfo? _selectedAdapter;
    private bool _isScanning;
    private double _progressPercent;
    private string _statusMessage = Core.LocalizationService.Get("L.Scan.Status.SelectAdapter");
    private CancellationTokenSource? _cancellation;

    public ScanViewModel()
    {
        RefreshAdaptersCommand = new RelayCommand(_ => RefreshAdapters());
        ScanCommand = new RelayCommand(_ => _ = ScanAsync(), _ => !IsScanning);
        StopCommand = new RelayCommand(_ => Stop(), _ => IsScanning);
        ConnectRdpCommand = new RelayCommand(parameter => ConnectEmbeddedRdp(parameter as HostInfo));
        ConnectSshCommand = new RelayCommand(parameter => Connect(parameter as HostInfo, ConnectionKinds.Ssh));

        // 网卡概要等提示是现拼的字符串，语言切换后要重算并通知界面。
        Core.LocalizationService.LanguageChanged += OnLanguageChanged;

        RefreshAdapters();
    }

    private void OnLanguageChanged()
    {
        OnPropertyChanged(nameof(NetworkSummary));
        OnPropertyChanged(nameof(StatusMessage));
    }

    /// <summary>
    /// 解除静态事件订阅。主窗口关闭时调用。
    ///
    /// 不解除的话，LocalizationService 会一直持有这个 ViewModel，
    /// 程序运行期间每切一次语言就会多泄漏一个实例。
    /// </summary>
    public void Detach() => Core.LocalizationService.LanguageChanged -= OnLanguageChanged;

    public ObservableCollection<NetworkAdapterInfo> Adapters => _adapters;

    public ObservableCollection<HostInfo> Hosts
    {
        get => _hosts;
        private set => Set(ref _hosts, value);
    }

    public NetworkAdapterInfo? SelectedAdapter
    {
        get => _selectedAdapter;
        set
        {
            if (Set(ref _selectedAdapter, value))
            {
                OnPropertyChanged(nameof(NetworkSummary));
            }
        }
    }

    public string NetworkSummary => SelectedAdapter is null
        ? Core.LocalizationService.Get("L.Scan.Status.NoAdapter")
        : Core.LocalizationService.Format("L.Scan.AdapterInfo",
                SelectedAdapter.Name, SelectedAdapter.Address, SelectedAdapter.Mask,
                SelectedAdapter.RangeText, SelectedAdapter.HostCount);

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (Set(ref _isScanning, value))
            {
                ScanCommand.RaiseCanExecuteChanged();
                StopCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public double ProgressPercent
    {
        get => _progressPercent;
        private set => Set(ref _progressPercent, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => Set(ref _statusMessage, value);
    }

    public ICommand RefreshAdaptersCommand { get; }

    public RelayCommand ScanCommand { get; }

    public RelayCommand StopCommand { get; }

    public ICommand ConnectRdpCommand { get; }

    public ICommand ConnectSshCommand { get; }

    private void RefreshAdapters()
    {
        _adapters.Clear();
        foreach (NetworkAdapterInfo adapter in AppServices.Adapters.GetAdapters())
        {
            _adapters.Add(adapter);
        }

        SelectedAdapter = _adapters.FirstOrDefault();
        StatusMessage = Core.LocalizationService.Format("L.Scan.Status.AdaptersFound", _adapters.Count);
    }

    /// <summary>单次扫描的地址上限。超过后探测耗时以小时计，先让用户换小网段。</summary>
    private const int MaxScanAddresses = 4096;

    private async Task ScanAsync()
    {
        // 状态栏显示「正在执行…」：扫描时界面没有别的反馈。
        using Core.AppEvents.BusyScope _busy = Core.AppEvents.EnterBusy();
        if (SelectedAdapter is null)
        {
            StatusMessage = Core.LocalizationService.Get("L.Scan.Status.PickAdapter");
            return;
        }

        long hostCount = SelectedAdapter.HostCount;
        if (hostCount <= 0)
        {
            StatusMessage = Core.LocalizationService.Get("L.Scan.Status.NoAddress");
            return;
        }

        // 先按掩码算出规模再判断，避免对 /16 这种网段直接枚举 6 万多个地址。
        if (hostCount > MaxScanAddresses)
        {
            string hint = Core.LocalizationService.Format(
                "L.Scan.TooLarge.Body", SelectedAdapter.RangeText, hostCount, MaxScanAddresses);
            StatusMessage = Core.LocalizationService.Format("L.Scan.Status.TooLarge", hostCount, MaxScanAddresses);
            MessageBox.Show(hint, Core.LocalizationService.Get("L.Scan.TooLarge.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        List<string> addresses = AppServices.Adapters.EnumerateHostAddresses(SelectedAdapter).ToList();
        if (addresses.Count == 0)
        {
            StatusMessage = Core.LocalizationService.Get("L.Scan.Status.NoAddress");
            return;
        }

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        IsScanning = true;
        ProgressPercent = 0;

        // 扫描过程中边发现边显示：先清空旧结果，再按批次追加。
        // 若等全部结束才刷新，用户在几千个地址的扫描里会盯着空表格好几分钟。
        Hosts = new ObservableCollection<HostInfo>();
        StatusMessage = Core.LocalizationService.Format("L.Scan.Status.Scanning", addresses.Count);

        Progress<ScanProgress> progress = new(update =>
        {
            ProgressPercent = update.Percent;
            StatusMessage = update.Message;

            // NewHosts 是本次节流窗口内新发现的主机，逐条追加到表格。
            // 追加时按 IP 排序会打乱后续追加顺序，因此这里只追加、不排序，
            // 扫描结束后再用最终结果整体替换成排好序的列表。
            foreach (HostInfo host in update.NewHosts)
            {
                Hosts.Add(host);
            }
        });

        try
        {
            ScanOutcome<HostInfo> outcome = await AppServices.Scanner.ScanHostsAsync(
                addresses, progress, _cancellation.Token);

            // 取消时也保留已探测到的结果并落库，避免一次误点“停止”白扫一遍。
            Hosts = new ObservableCollection<HostInfo>(outcome.Items);
            int saved = outcome.Items.Count == 0 ? 0 : AppServices.Database.SaveScanResults(outcome.Items);
            if (saved > 0)
            {
                AppEvents.RaiseHostsChanged();
            }

            if (outcome.IsCanceled)
            {
                ProgressPercent = outcome.TotalCount == 0
                    ? 0
                    : (double)outcome.ScannedCount / outcome.TotalCount * 100;
                StatusMessage = Core.LocalizationService.Format(
                    "L.Scan.Status.Stopped",
                    outcome.ScannedCount, outcome.TotalCount, outcome.Items.Count, saved);
            }
            else
            {
                ProgressPercent = 100;
                StatusMessage = Core.LocalizationService.Format(
                    "L.Scan.Status.Completed", outcome.Items.Count, saved);
            }
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Scan.Status.Failed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Scan.Failed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsScanning = false;
            _cancellation?.Dispose();
            _cancellation = null;
        }
    }

    private void Stop()
    {
        _cancellation?.Cancel();
        StatusMessage = Core.LocalizationService.Get("L.Scan.Status.Stopping");
    }

    private static void ConnectEmbeddedRdp(HostInfo? host)
    {
        if (host is null)
        {
            return;
        }

        AppEvents.RaiseEmbeddedRdpRequested(host);
    }

    private static void Connect(HostInfo? host, string kind)
    {
        if (host is null)
        {
            return;
        }

        try
        {
            AppServices.Remote.Connect(host, kind);
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Scan.ConnectFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}
