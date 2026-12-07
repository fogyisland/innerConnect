using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;

namespace InnerConnect.ViewModels;

/// <summary>
/// 安全检测页：暴露面、证书与协议、主机基线、登录审计、资产指纹。
/// 全部为只读检测，不含任何密码猜测或写操作。
/// </summary>
public sealed class SecurityScanViewModel : ObservableObject
{
    private readonly List<SecurityFinding> _allFindings = new();
    private IReadOnlyList<SecurityFinding> _findings = Array.Empty<SecurityFinding>();
    private IReadOnlyList<string> _targets = Array.Empty<string>();
    private string _targetsInput = string.Empty;
    private bool _checkExposure = true;
    private bool _checkCertificates = true;
    private bool _checkBaseline;
    private bool _checkLogonAudit;
    private bool _checkFingerprint = true;
    private bool _checkKnownVulnerabilities;
    private string _userName = string.Empty;
    private string _password = string.Empty;
    private string _domain = string.Empty;
    private bool _isRunning;
    private double _progressPercent;
    private string _statusMessage = "输入目标后开始只读安全检测。";
    private string _summaryText = "尚未检测";
    private string _moduleFilter = "全部";
    private CancellationTokenSource? _cancellation;

    /// <summary>请求视图清空密码框。仅改 ViewModel 属性清不掉 PasswordBox 里的内容。</summary>
    public event Action? PasswordCleared;

    public SecurityScanViewModel()
    {
        RunCommand = new RelayCommand(_ => _ = RunAsync(), _ => !IsRunning);
        CancelCommand = new RelayCommand(_ => _cancellation?.Cancel(), _ => IsRunning);
        LoadFromDatabaseCommand = new RelayCommand(_ => LoadTargetsFromDatabase());
        ImportCsvCommand = new RelayCommand(_ => ImportTargetsFromCsv());
        ClearCommand = new RelayCommand(_ => Clear());
        ExportCommand = new RelayCommand(_ => ExportCsv());
        ModuleFilters = new[]
        {
            "全部", "暴露面", "证书", "协议", "基线", "登录审计", "资产指纹",
            "SMB", "中间件", "SNMP", VulnScanScanner.ModuleName
        };
    }

    public IReadOnlyList<string> ModuleFilters { get; }

    public string TargetsInput
    {
        get => _targetsInput;
        set => Set(ref _targetsInput, value);
    }

    public bool CheckExposure
    {
        get => _checkExposure;
        set => Set(ref _checkExposure, value);
    }

    public bool CheckCertificates
    {
        get => _checkCertificates;
        set => Set(ref _checkCertificates, value);
    }

    public bool CheckBaseline
    {
        get => _checkBaseline;
        set => Set(ref _checkBaseline, value);
    }

    public bool CheckLogonAudit
    {
        get => _checkLogonAudit;
        set => Set(ref _checkLogonAudit, value);
    }

    public bool CheckFingerprint
    {
        get => _checkFingerprint;
        set => Set(ref _checkFingerprint, value);
    }

    /// <summary>
    /// 已知漏洞比对开关。
    ///
    /// 默认关闭：漏洞库需要先同步（体积大、且需要外网），默认打开会在库为空时
    /// 每次检测都产出一条"未执行比对"的提示，反而干扰其它模块的结果。
    /// </summary>
    public bool CheckKnownVulnerabilities
    {
        get => _checkKnownVulnerabilities;
        set
        {
            if (Set(ref _checkKnownVulnerabilities, value))
            {
                OnPropertyChanged(nameof(VulnDatabaseHint));
            }
        }
    }

    /// <summary>漏洞库状态提示，显示在开关旁边。</summary>
    public string VulnDatabaseHint
    {
        get
        {
            if (!CheckKnownVulnerabilities)
            {
                return string.Empty;
            }

            int count = AppServices.Database.GetVulnEntryCount();
            return count == 0
                ? "漏洞库为空：检测时会提示「未执行比对」，不会报「无漏洞」"
                : $"漏洞库 {count} 条";
        }
    }

    public string UserName
    {
        get => _userName;
        set => Set(ref _userName, value);
    }

    public string Password
    {
        get => _password;
        set => Set(ref _password, value);
    }

    public string Domain
    {
        get => _domain;
        set => Set(ref _domain, value);
    }

    public bool IsRunning
    {
        get => _isRunning;
        private set
        {
            if (Set(ref _isRunning, value))
            {
                RunCommand.RaiseCanExecuteChanged();
                CancelCommand.RaiseCanExecuteChanged();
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

    public string SummaryText
    {
        get => _summaryText;
        private set => Set(ref _summaryText, value);
    }

    public string ModuleFilter
    {
        get => _moduleFilter;
        set
        {
            if (Set(ref _moduleFilter, value))
            {
                ApplyFilter();
            }
        }
    }

    public IReadOnlyList<SecurityFinding> Findings
    {
        get => _findings;
        private set => Set(ref _findings, value);
    }

    public RelayCommand RunCommand { get; }

    public RelayCommand CancelCommand { get; }

    public ICommand LoadFromDatabaseCommand { get; }

    public ICommand ImportCsvCommand { get; }

    public ICommand ClearCommand { get; }

    public ICommand ExportCommand { get; }

    private void LoadTargetsFromDatabase()
    {
        List<string> addresses = AppServices.Database.GetAllHosts()
            .Select(host => host.IpAddress)
            .Where(address => !string.IsNullOrWhiteSpace(address))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        TargetsInput = string.Join(Environment.NewLine, addresses);
        StatusMessage = $"已从数据库载入 {addresses.Count} 个目标。";
    }

    /// <summary>
    /// 从 CSV 导入目标。支持以下情况：
    /// 1. 有表头：自动识别 IP/Host/Address/地址/主机 等列；
    /// 2. 无表头：取第一列；
    /// 3. 每行含多列时，取第一个能解析为 IP 的值，找不到则取首个非空列。
    /// 只提取目标地址，不导入任何凭据或备注。
    /// </summary>
    private void ImportTargetsFromCsv()
    {
        OpenFileDialog dialog = new()
        {
            Title = "导入目标列表（CSV）",
            Filter = "CSV 文件 (*.csv)|*.csv|文本文件 (*.txt)|*.txt|所有文件 (*.*)|*.*",
            CheckFileExists = true
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            string[] lines = TargetListParser.ReadAllLines(dialog.FileName);
            (List<string> targets, string description) = TargetListParser.ParseFile(lines);

            if (targets.Count == 0)
            {
                StatusMessage = "未从文件中识别出目标地址。";
                return;
            }

            TargetsInput = string.Join(Environment.NewLine, targets);
            StatusMessage = $"已从 {System.IO.Path.GetFileName(dialog.FileName)} 导入 {targets.Count} 个目标（{description}）";
        }
        catch (Exception exception)
        {
            StatusMessage = "导入失败：" + exception.Message;
            MessageBox.Show(exception.Message, "导入失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void Clear()
    {
        _allFindings.Clear();
        Findings = Array.Empty<SecurityFinding>();
        SummaryText = "尚未检测";
        ProgressPercent = 0;
        StatusMessage = "已清空结果。";
    }

    private async Task RunAsync()
    {
        // 复用共享解析器：与“导入 CSV”保持同一套规则，避免同一份输入在两条路径下解析结果不同。
        List<string> targets = TargetListParser.ParseInputText(TargetsInput);

        if (targets.Count == 0)
        {
            StatusMessage = "请输入至少一个目标地址。";
            return;
        }

        if (!CheckExposure && !CheckCertificates && !CheckBaseline && !CheckLogonAudit
            && !CheckFingerprint && !CheckKnownVulnerabilities)
        {
            StatusMessage = "请至少勾选一个检测模块。";
            return;
        }

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        IsRunning = true;
        ProgressPercent = 0;
        _allFindings.Clear();
        Findings = Array.Empty<SecurityFinding>();
        ModuleFilter = "全部";
        StatusMessage = $"正在对 {targets.Count} 个目标执行只读检测...";

        SecurityScanOptions options = new()
        {
            Targets = targets,
            CheckExposure = CheckExposure,
            CheckCertificates = CheckCertificates,
            CheckBaseline = CheckBaseline,
            CheckLogonAudit = CheckLogonAudit,
            CheckFingerprint = CheckFingerprint,
            CheckKnownVulnerabilities = CheckKnownVulnerabilities,
            // 并发与超时沿用设置页的全局值：Concurrency 之前定义了却没有任何地方使用，
            // 导致资产指纹等模块按 12 个端口串行探测，一台不可达主机要 24 秒。
            Concurrency = Math.Max(1, AppServices.Settings.Current.MaxConcurrency),
            TimeoutMs = Math.Max(50, AppServices.Settings.Current.PortTimeoutMs),
            UserName = UserName.Trim(),
            Password = Password,
            Domain = Domain.Trim()
        };

        Progress<SecurityProgress> progress = new(update =>
        {
            ProgressPercent = update.Percent;
            StatusMessage = $"{update.Phase}：{update.Current}（{update.Completed}/{update.Total}），发现 {update.Findings} 项";
        });

        try
        {
            SecurityScanRunner runner = new();
            List<SecurityFinding> results = await runner.RunAsync(
                options, targets, progress, _cancellation.Token);

            _allFindings.AddRange(results);
            ApplyFilter();
            ProgressPercent = 100;

            SummaryText = $"目标 {targets.Count} 个，发现 {results.Count} 项"
                + $"（严重 {Count(SecuritySeverity.Critical)}、高 {Count(SecuritySeverity.High)}、"
                + $"中 {Count(SecuritySeverity.Medium)}、低 {Count(SecuritySeverity.Low)}）";

            StatusMessage = results.Count == 0
                ? "检测完成，未发现明显风险。"
                : $"检测完成，共 {results.Count} 项发现。";

            ReportDataStore.LastSecurityFindings = results;
            ReportDataStore.LastSecurityAt = DateTime.Now;
            ReportDataStore.LastSecurityTargetCount = targets.Count;
            ReportDataStore.LastSecurityTargets = targets.ToList();
            ReportDataStore.LastSecurityModules = CollectEnabledModules(options);

            // 归档：生成 PDF 并写入历史记录。
            // 同样只写状态栏——报告存不下不该让用户以为检测失败。
            try
            {
                ScanHistoryService historyService = new();
                ScanArchiveResult archived = historyService.ArchiveSecurityScan(
                    results, targets, DescribeVulnDatabaseIfAny(), CollectEnabledModules(options));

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
                System.Diagnostics.Debug.WriteLine("安全检测归档失败：" + exception.Message);
            }
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "检测已取消。";
        }
        catch (Exception exception)
        {
            StatusMessage = "检测失败：" + exception.Message;
        }
        finally
        {
            IsRunning = false;
            Password = string.Empty;
            PasswordCleared?.Invoke();
            _cancellation.Dispose();
            _cancellation = null;
        }
    }

    private int Count(SecuritySeverity severity) =>
        _allFindings.Count(item => item.Severity == severity);

    /// <summary>
    /// 描述漏洞库规模，随历史记录一起存。
    ///
    /// 库越旧、条目越少，「没命中」就越不能说明「没漏洞」——
    /// 这个信息必须跟结论一起留档，否则几个月后回看会误判。
    /// </summary>
    private static string DescribeVulnDatabaseIfAny()
    {
        try
        {
            int count = AppServices.Database.GetVulnEntryCount();
            if (count == 0)
            {
                return "漏洞库为空";
            }

            VulnUpdatePolicy policy = AppServices.Database.GetVulnPolicy();
            return $"{count} 条，最后同步 {policy.LastUpdateText}";
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }

    private void ApplyFilter()
    {
        Findings = ModuleFilter == "全部"
            ? _allFindings.ToList()
            : _allFindings.Where(item => item.Module == ModuleFilter).ToList();
    }

    private void ExportCsv()
    {
        if (_allFindings.Count == 0)
        {
            StatusMessage = "没有可导出的结果。";
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = "导出安全检测结果",
            Filter = "CSV 文件 (*.csv)|*.csv",
            FileName = $"安全检测_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            System.Text.StringBuilder builder = new();
            builder.AppendLine("级别,模块,目标,问题,证据,建议");
            foreach (SecurityFinding finding in _allFindings)
            {
                builder.AppendLine(string.Join(",",
                    finding.SeverityText,
                    Escape(finding.Module),
                    Escape(finding.Target),
                    Escape(finding.Item),
                    Escape(finding.Evidence),
                    Escape(finding.Recommendation)));
            }

            // 写 BOM 供 Excel 正确识别中文。
            System.IO.File.WriteAllText(dialog.FileName, builder.ToString(), new System.Text.UTF8Encoding(true));
            StatusMessage = $"已导出到：{dialog.FileName}（共 {_allFindings.Count} 项）";
        }
        catch (Exception exception)
        {
            StatusMessage = "导出失败：" + exception.Message;
        }
    }

    private static List<string> CollectEnabledModules(SecurityScanOptions options)
    {
        List<string> modules = new();
        if (options.CheckExposure) modules.Add("暴露面检测");
        if (options.CheckCertificates) modules.Add("证书与协议");
        if (options.CheckBaseline) modules.Add("主机基线");
        if (options.CheckLogonAudit) modules.Add("登录审计");
        if (options.CheckFingerprint) modules.Add("资产指纹");
        if (options.CheckKnownVulnerabilities) modules.Add(VulnScanScanner.ModuleName);
        return modules;
    }

    private static string Escape(string value) =>
        $"\"{(value ?? string.Empty).Replace("\"", "\"\"")}\"";
}