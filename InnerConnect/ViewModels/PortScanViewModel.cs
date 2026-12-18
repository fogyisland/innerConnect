using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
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
/// 功能二：针对指定主机与端口（支持范围）进行扫描。
/// </summary>
public sealed class PortScanViewModel : ObservableObject
{
    private ObservableCollection<PortScanResult> _results = new();
    private string _hostsInput = string.Empty;
    private string _portsInput = "22,80,3389";
    private bool _isScanning;
    private double _progressPercent;
    private string _statusMessage = Core.LocalizationService.Get("L.Ports.Status.Ready");
    private CancellationTokenSource? _cancellation;

    public PortScanViewModel()
    {
        ScanCommand = new RelayCommand(_ => _ = ScanAsync(), _ => !IsScanning);
        StopCommand = new RelayCommand(_ => Stop(), _ => IsScanning);
        ConnectCommand = new RelayCommand(parameter => Connect(parameter as PortScanResult));
        ImportHostsCsvCommand = new RelayCommand(_ => ImportHostsFromCsv());

        // 规模提示里的「约 3 分钟」等文字是现拼的，语言切换后要重算。
        Core.LocalizationService.LanguageChanged += OnLanguageChanged;

        // 初始输入为空，但端口有默认值；算一次保证状态一致。
        UpdateScaleHint();
    }

    private void OnLanguageChanged()
    {
        UpdateScaleHint();
        OnPropertyChanged(nameof(StatusMessage));
    }

    /// <summary>
    /// 解除静态事件订阅。主窗口关闭时调用。
    ///
    /// 不解除会让 LocalizationService 长期持有这个实例。
    /// </summary>
    public void Detach() => Core.LocalizationService.LanguageChanged -= OnLanguageChanged;

    public string HostsInput
    {
        get => _hostsInput;
        set
        {
            if (Set(ref _hostsInput, value))
            {
                UpdateScaleHint();
            }
        }
    }

    public string PortsInput
    {
        get => _portsInput;
        set
        {
            if (Set(ref _portsInput, value))
            {
                UpdateScaleHint();
            }
        }
    }

    /// <summary>实时规模提示：输入网段后立刻告诉用户会展开多少个目标、大约多久。</summary>
    private string _scaleHint = string.Empty;

    public string ScaleHint
    {
        get => _scaleHint;
        private set => Set(ref _scaleHint, value);
    }

    /// <summary>当前提示是否为错误（用于界面显示红色而非橙色）。</summary>
    private bool _isScaleHintError;

    public bool IsScaleHintError
    {
        get => _isScaleHintError;
        private set => Set(ref _isScaleHintError, value);
    }

    /// <summary>
    /// 根据当前输入预估扫描规模。
    ///
    /// 用户输入 10.0.0.0/16 或 /8 时，界面上会立即显示"将展开 N 个目标、预计耗时"，
    /// 不用等到点「开始扫描」才发现范围过大。
    /// 网段本身超限（如 /8）时直接显示错误，避免用户填完才发现不可用。
    /// </summary>
    private void UpdateScaleHint()
    {
        try
        {
            List<string> hosts = ParseHosts(HostsInput);
            List<int> ports = ParsePorts(PortsInput);

            if (hosts.Count == 0 || ports.Count == 0)
            {
                ScaleHint = string.Empty;
                IsScaleHintError = false;
                return;
            }

            long combinations = (long)hosts.Count * ports.Count;
            if (combinations < LargeScanThreshold)
            {
                ScaleHint = string.Empty;
                IsScaleHintError = false;
                return;
            }

            ScaleHint = Core.LocalizationService.Format("L.Ports.ScaleHint",
                hosts.Count.ToString("N0"), ports.Count.ToString("N0"),
                combinations.ToString("N0"), EstimateDuration(combinations));
            IsScaleHintError = false;
        }
        catch (FormatException exception)
        {
            // 输入含网段但超出上限 / 格式错误时，直接把原因显示出来，
            // 比等到点「开始扫描」才弹窗更及时。
            bool show = NeedsInlineHint(HostsInput);
            ScaleHint = show ? exception.Message : string.Empty;
            IsScaleHintError = show;
        }
        catch (ArgumentOutOfRangeException)
        {
            ScaleHint = string.Empty;
            IsScaleHintError = false;
        }
    }

    /// <summary>
    /// 是否需要把解析错误直接显示在输入框下方。
    /// 只在输入里含斜杠（说明是网段写法）时提示，避免用户打字途中频繁报错。
    /// </summary>
    private static bool NeedsInlineHint(string input) =>
        !string.IsNullOrWhiteSpace(input) && input.Contains('/');

    /// <summary>按当前并发与超时估算扫描耗时文本。</summary>
    private static string EstimateDuration(long combinations)
    {
        int concurrency = Math.Max(1, AppServices.Settings.Current.MaxConcurrency);
        int timeoutMs = Math.Max(50, AppServices.Settings.Current.PortTimeoutMs);
        double perSecond = concurrency * 1000.0 / timeoutMs;
        double seconds = combinations / perSecond;

        return seconds < 60
            ? Core.LocalizationService.Format("L.Ports.Duration.Seconds", seconds.ToString("F0"))
            : seconds < 3600
                ? Core.LocalizationService.Format("L.Ports.Duration.Minutes", (seconds / 60).ToString("F0"))
                : Core.LocalizationService.Format("L.Ports.Duration.Hours", (seconds / 3600).ToString("F1"));
    }

    public ObservableCollection<PortScanResult> Results
    {
        get => _results;
        private set => Set(ref _results, value);
    }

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

    public RelayCommand ScanCommand { get; }

    public RelayCommand StopCommand { get; }

    public ICommand ConnectCommand { get; }

    public ICommand ImportHostsCsvCommand { get; }

    /// <summary>
    /// 从 CSV 导入待扫描主机，追加到现有输入框（去重）。
    /// 复用共享解析器，规则与终端扫描、安全检测一致。
    /// </summary>
    private void ImportHostsFromCsv()
    {
        OpenFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.Ports.ImportDialog.Title"),
            Filter = Core.LocalizationService.Get("L.Ports.ImportDialog.Filter"),
            CheckFileExists = true
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            string[] lines = TargetListParser.ReadAllLines(dialog.FileName);
            (List<string> imported, string description) = TargetListParser.ParseFile(lines);

            if (imported.Count == 0)
            {
                StatusMessage = Core.LocalizationService.Get("L.Ports.Status.ImportNone");
                return;
            }

            // 与已有输入合并去重
            List<string> existing = ParseHostsSafe(HostsInput);
            List<string> merged = existing.ToList();
            foreach (string host in imported)
            {
                if (!merged.Contains(host, StringComparer.OrdinalIgnoreCase))
                {
                    merged.Add(host);
                }
            }

            HostsInput = string.Join(Environment.NewLine, merged);
            StatusMessage = Core.LocalizationService.Format(
                    "L.Ports.Status.Imported", imported.Count, description, merged.Count);
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Ports.Status.ImportFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Ports.ImportFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    /// <summary>解析当前输入框中的主机，忽略空白与格式问题，用于合并去重。</summary>
    private static List<string> ParseHostsSafe(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return new List<string>();
        }

        try
        {
            return ParseHosts(input);
        }
        catch (FormatException)
        {
            // 输入框内容不完整时，退化为按分隔符拆分
            return TargetListParser.ParseInputText(input);
        }
    }

    private async Task ScanAsync()
    {
        // 状态栏显示「正在执行…」：大范围端口扫描要跑很久。
        using Core.AppEvents.BusyScope _busy = Core.AppEvents.EnterBusy();
        List<string> hosts;
        List<int> ports;
        try
        {
            hosts = ParseHosts(HostsInput);
            ports = ParsePorts(PortsInput);
        }
        catch (FormatException exception)
        {
            StatusMessage = exception.Message;
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Ports.InvalidInput.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        // 1. 硬上限：超过直接拒绝，避免误操作把程序卡死。
        long combinations = (long)hosts.Count * ports.Count;
        if (combinations > 500_000)
        {
            StatusMessage = Core.LocalizationService.Format("L.Ports.Status.TooMany", combinations);
            MessageBox.Show(
                Core.LocalizationService.Format(
                    "L.Ports.TooMany.Body", hosts.Count, ports.Count, combinations),
                Core.LocalizationService.Get("L.Ports.TooMany.Title"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        // 2. 大网段二次确认：数量到一定规模时先告知预计耗时，由用户决定是否继续。
        //    否则输入 /16 或 /8 会直接开始扫描，长时间无响应，用户以为程序卡死。
        if (!ConfirmLargeScan(hosts.Count, ports.Count, combinations))
        {
            StatusMessage = Core.LocalizationService.Get("L.Ports.Status.Cancelled");
            return;
        }

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        IsScanning = true;
        ProgressPercent = 0;
        Results = new ObservableCollection<PortScanResult>();
        StatusMessage = Core.LocalizationService.Format(
                    "L.Ports.Status.Scanning", hosts.Count, ports.Count);

        Progress<ScanProgress> progress = new(update =>
        {
            ProgressPercent = update.Percent;
            StatusMessage = update.Message;
        });

        try
        {
            ScanOutcome<PortScanResult> outcome = await AppServices.Scanner.ScanPortsAsync(
                hosts, ports, progress, _cancellation.Token);

            // 取消时同样保留已完成的检测结果。
            Results = new ObservableCollection<PortScanResult>(outcome.Items);
            PersistPortResults(hosts, outcome.Items);
            AppEvents.RaiseHostsChanged();

            int openCount = outcome.Items.Count(item => item.IsOpen);
            if (outcome.IsCanceled)
            {
                ProgressPercent = outcome.TotalCount == 0
                    ? 0
                    : (double)outcome.ScannedCount / outcome.TotalCount * 100;
                StatusMessage = Core.LocalizationService.Format(
                    "L.Ports.Status.Stopped", outcome.ScannedCount, outcome.TotalCount, openCount);
            }
            else
            {
                ProgressPercent = 100;
                StatusMessage = Core.LocalizationService.Format(
                    "L.Ports.Status.Completed", outcome.Items.Count, openCount);
            }
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Ports.Status.Failed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Ports.Failed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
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
        StatusMessage = Core.LocalizationService.Get("L.Ports.Status.Stopping");
    }

    /// <summary>
    /// 把 22/3389 的开放状态回写主机记录。
    /// 只对能解析为 IP 的目标回写：输入框允许填主机名，而 Hosts 表以 IP 为唯一键，
    /// 用主机名写入会凭空插入一条无法连接的空记录。
    ///
    /// 注意：必须先按主机分组再回写。原实现对每台主机全表过滤一次结果集，
    /// 是 O(n²)；扫描 /16 这类大网段（6 万多地址）时会产生数十亿次比较，界面会卡死。
    /// </summary>
    private static void PersistPortResults(IReadOnlyCollection<string> hosts, IReadOnlyCollection<PortScanResult> results)
    {
        // 一次遍历，按 IP 归并各端口状态。
        Dictionary<string, (bool? Port22, bool? Port3389)> statusByHost =
            new(StringComparer.OrdinalIgnoreCase);

        foreach (PortScanResult result in results)
        {
            if (result.Port != 22 && result.Port != 3389)
            {
                continue;
            }

            statusByHost.TryGetValue(result.IpAddress, out (bool? Port22, bool? Port3389) current);

            if (result.Port == 22)
            {
                current.Port22 = (current.Port22 ?? false) || result.IsOpen;
            }
            else
            {
                current.Port3389 = (current.Port3389 ?? false) || result.IsOpen;
            }

            statusByHost[result.IpAddress] = current;
        }

        List<(string IpAddress, bool? Port22, bool? Port3389)> pending = new();
        foreach (string host in hosts)
        {
            // 只回写能解析为 IP 的目标。
            if (!System.Net.IPAddress.TryParse(host, out _))
            {
                continue;
            }

            if (!statusByHost.TryGetValue(host, out (bool? Port22, bool? Port3389) status))
            {
                continue;
            }

            if (status.Port22.HasValue || status.Port3389.HasValue)
            {
                pending.Add((host, status.Port22, status.Port3389));
            }
        }

        if (pending.Count == 0)
        {
            return;
        }

        // 一次性事务写入：数万个目标逐个提交会非常慢且长时间占锁。
        AppServices.Database.UpdatePortStatusBatch(pending);
    }

    private static void Connect(PortScanResult? result)
    {
        if (result is null || !result.IsOpen)
        {
            return;
        }

        string kind = result.Port switch
        {
            3389 => ConnectionKinds.Rdp,
            22 => ConnectionKinds.Ssh,
            // 只有 23 端口才是 telnet。
            // 之前对其他所有开放端口（如 80/443/1433）都回落到 telnet，
            // 点“连接”会打开一个连不上的 telnet 窗口，纯属误导。
            23 => ConnectionKinds.Telnet,
            _ => string.Empty
        };

        if (kind.Length == 0)
        {
            MessageBox.Show(
                Core.LocalizationService.Format(
                    "L.Ports.NoConnector.Body", result.Port, result.Service),
                Core.LocalizationService.Get("L.Ports.NoConnector.Title"),
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            AppServices.Remote.Connect(result.IpAddress, kind, result.Port);
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Ports.ConnectFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    /// <summary>单次端口扫描允许的最大目标数量，防止误输入巨大网段。</summary>
    private const int MaxExpandTargets = 65536;

    internal static List<string> ParseHosts(string input)
    {
        // 主机不应按空格切分：Windows 计算机名、带空格的备注都可能出现，
        // 而且一旦切分，后半段会被当成另一个主机去扫描。
        string[] separators = { ",", ";", "\r", "\n", "\t" };
        List<string> tokens = input.Split(separators, StringSplitOptions.RemoveEmptyEntries)
            .Select(item => item.Trim())
            .Where(item => item.Length > 0)
            .ToList();

        if (tokens.Count == 0)
        {
            throw new FormatException(Core.LocalizationService.Get("L.Ports.Error.NoHost"));
        }

        // 展开 CIDR 网段，普通 IP / 主机名原样保留。
        List<string> hosts = new();
        foreach (string token in tokens)
        {
            if (CidrParser.IsCidr(token))
            {
                hosts.AddRange(CidrParser.Expand(token));
                continue;
            }

            // 形如 10.0.0.0/40 或 10.0.0.0/abc：斜杠前是合法 IP，说明用户想写网段但写错了，
            // 必须报错而不是当成主机名。否则用户以为扫了整个网段，实际只发了一个无效请求。
            if (LooksLikeMalformedCidr(token))
            {
                throw new FormatException(
                    Core.LocalizationService.Format("L.Ports.Error.CidrFormat", token));
            }

            hosts.Add(token);
        }

        if (hosts.Count > MaxExpandTargets)
        {
            throw new FormatException(
                Core.LocalizationService.Format(
                    "L.Ports.Error.TooManyTargets", hosts.Count, MaxExpandTargets));
        }

        return hosts
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>触发二次确认的目标数量阈值。超过就提示预计耗时。</summary>
    private const int LargeScanThreshold = 1000;

    /// <summary>
    /// 大范围扫描前二次确认。
    ///
    /// 输入 /16（6.5 万地址）或 /8（1600 万地址，会先被上限拦下）时，
    /// 直接开扫会让界面长时间无进展，用户容易以为程序卡死。
    /// 这里先算出预计耗时，让用户确认后再开始。
    /// </summary>
    private bool ConfirmLargeScan(int hostCount, int portCount, long combinations)
    {
        if (combinations < LargeScanThreshold)
        {
            return true;
        }

        int concurrency = Math.Max(1, AppServices.Settings.Current.MaxConcurrency);
        string estimate = EstimateDuration(combinations);

        string advice = hostCount > 4096
            ? Core.LocalizationService.Get("L.Ports.Confirm.MaskHint")
            : string.Empty;

        MessageBoxResult choice = MessageBox.Show(
            Core.LocalizationService.Format(
                "L.Ports.Confirm.Body",
                hostCount.ToString("N0"), portCount.ToString("N0"),
                combinations.ToString("N0"), concurrency, estimate, advice),
            Core.LocalizationService.Get("L.Ports.Confirm.Title"),
            MessageBoxButton.YesNo, MessageBoxImage.Question,
            MessageBoxResult.No);

        return choice == MessageBoxResult.Yes;
    }

    /// <summary>
    /// 判断是否为"想写网段但写错了"的输入：斜杠前是合法 IP。
    /// 这种输入必须报错；而 www.example.com/path 之类的主机名不应被误判。
    /// </summary>
    private static bool LooksLikeMalformedCidr(string token)
    {
        int slash = token.IndexOf('/');
        if (slash <= 0)
        {
            return false;
        }

        return System.Net.IPAddress.TryParse(token[..slash], out _);
    }

    internal static List<int> ParsePorts(string input)
    {
        SortedSet<int> ports = new();
        string[] separators = { ",", ";", " ", "\r", "\n", "\t" };
        foreach (string token in input.Split(separators, StringSplitOptions.RemoveEmptyEntries))
        {
            if (token.Contains('-'))
            {
                string[] parts = token.Split('-');
                if (parts.Length != 2 || !int.TryParse(parts[0], out int start) || !int.TryParse(parts[1], out int end))
                {
                    throw new FormatException(Core.LocalizationService.Format("L.Ports.Error.PortRangeFormat", token));
                }

                if (start > end)
                {
                    (start, end) = (end, start);
                }

                ValidatePort(start);
                ValidatePort(end);
                for (int port = start; port <= end; port++)
                {
                    ports.Add(port);
                }
            }
            else if (int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out int port))
            {
                ValidatePort(port);
                ports.Add(port);
            }
            else
            {
                throw new FormatException(Core.LocalizationService.Format("L.Ports.Error.PortFormat", token));
            }
        }

        if (ports.Count == 0)
        {
            throw new FormatException(Core.LocalizationService.Get("L.Ports.Error.NoPort"));
        }

        return ports.ToList();
    }

    private static void ValidatePort(int port)
    {
        if (port is < 1 or > 65535)
        {
            throw new FormatException(Core.LocalizationService.Format(
                "L.Ports.Error.PortOutOfRange", port.ToString(CultureInfo.InvariantCulture)));
        }
    }
}
