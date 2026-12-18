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
    private string _statusMessage = Core.LocalizationService.Get("L.Security.Status.Ready");
    private string _summaryText = Core.LocalizationService.Get("L.Security.Status.NotScanned");
    private ModuleFilterOption _moduleFilter = null!;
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
        ModuleFilters = BuildModuleFilters();

        // 默认选中「全部」。必须在 ModuleFilters 建好之后赋，
        // 否则 _moduleFilter 还是 null，绑定时会抛。
        _moduleFilter = ModuleFilters[0];

        Core.LocalizationService.LanguageChanged += OnLanguageChanged;
    }

    /// <summary>解除静态事件订阅。主窗口关闭时调用。</summary>
    public void Detach() =>
        Core.LocalizationService.LanguageChanged -= OnLanguageChanged;

    /// <summary>
    /// 切换语言后重算本页的代码文案。
    ///
    /// 模块筛选项的显示文本是属性（不是 DynamicResource），已加载的发现项也要重新生成
    /// 才会让模型上的显示属性重新求值；选中项按**原值**找回，避免筛选错位。
    /// </summary>
    private void OnLanguageChanged()
    {
        // 按原值找回选中项：原值是稳定的中文业务数据，不会因语言变化而错位。
        string selectedValue = _moduleFilter.Value;

        ModuleFilters = BuildModuleFilters();
        OnPropertyChanged(nameof(ModuleFilters));

        _moduleFilter = ModuleFilters.FirstOrDefault(item => item.Value == selectedValue)
                        ?? ModuleFilters[0];
        OnPropertyChanged(nameof(ModuleFilter));

        // 上一条状态消息是旧语言拼的，无法回译，回到就绪文案。
        StatusMessage = Core.LocalizationService.Get("L.Security.Status.Ready");

        // 重建可见列表：模型上的显示属性（级别文本、模块显示名等）要重新求值。
        ApplyFilter();
    }

    /// <summary>
    /// 构造模块筛选项。
    ///
    /// 每项带两样东西：**原值**（用于筛选匹配，与扫描器产生的 Module 一致）
    /// 与 **显示文本**（随语言变化）。
    ///
    /// 两者必须分开：模块名是中文业务数据，直接进 PDF 报告，
    /// 翻译它会让报告里的模块列变英文、筛选按中文匹配却匹配不到英文结果。
    /// </summary>
    private static IReadOnlyList<ModuleFilterOption> BuildModuleFilters()
    {
        List<ModuleFilterOption> options = new()
        {
            new ModuleFilterOption("全部", "L.Security.Filter.All")
        };

        (string Value, string ResourceKey)[] modules =
        {
            ("暴露面", "L.Security.ModuleFilter.Exposure"),
            ("证书", "L.Security.ModuleFilter.Certificates"),
            ("协议", "L.Security.ModuleFilter.Protocols"),
            ("基线", "L.Security.ModuleFilter.Baseline"),
            ("登录审计", "L.Security.ModuleFilter.LogonAudit"),
            ("资产指纹", "L.Security.ModuleFilter.Fingerprint"),
            ("SMB", "L.Security.ModuleFilter.Smb"),
            ("中间件", "L.Security.ModuleFilter.Middleware"),
            ("SNMP", "L.Security.ModuleFilter.Snmp"),
            (Services.VulnScanScanner.ModuleName, "L.Security.ModuleFilter.KnownVuln")
        };

        foreach ((string value, string resourceKey) in modules)
        {
            options.Add(new ModuleFilterOption(value, resourceKey));
        }

        return options;
    }

    public IReadOnlyList<ModuleFilterOption> ModuleFilters { get; private set; }

    /// <summary>
    /// 模块筛选项：原值 + 显示文本。
    ///
    /// 原值用于匹配发现项（与扫描器产生的 Module 完全一致），
    /// 显示文本随语言变化。
    /// </summary>
    public sealed class ModuleFilterOption
    {
        public ModuleFilterOption(string value, string resourceKey)
        {
            Value = value;
            ResourceKey = resourceKey;
        }

        /// <summary>模块原值，用于筛选匹配。</summary>
        public string Value { get; }

        /// <summary>显示文本的资源键。</summary>
        public string ResourceKey { get; }

        /// <summary>是否为「全部」（不筛选）。</summary>
        public bool IsAll => Value == "全部";

        /// <summary>当前语言下的显示文本。</summary>
        public string DisplayText => Core.LocalizationService.Get(ResourceKey, Value);

        public override string ToString() => DisplayText;
    }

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
                ? Core.LocalizationService.Get("L.Security.Vuln.DbEmptyHint")
                : Core.LocalizationService.Format("L.Security.Vuln.DbCount", count);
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

    /// <summary>
    /// 当前选中的模块筛选项。
    ///
    /// 类型是对象而非字符串：显示文本随语言变化，判断必须用原值，
    /// 两者混在一个字符串里就会在切语言后失效。
    /// </summary>
    public ModuleFilterOption ModuleFilter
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
        StatusMessage = Core.LocalizationService.Format("L.Security.Status.LoadedFromDb", addresses.Count);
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
            Title = Core.LocalizationService.Get("L.Security.ImportDialog.Title"),
            Filter = Core.LocalizationService.Get("L.Security.ImportDialog.Filter"),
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
                StatusMessage = Core.LocalizationService.Get("L.Security.Status.NoTargetsInFile");
                return;
            }

            TargetsInput = string.Join(Environment.NewLine, targets);
            StatusMessage = Core.LocalizationService.Format("L.Security.Status.Imported",
                System.IO.Path.GetFileName(dialog.FileName), targets.Count, description);
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Security.Status.ImportFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Security.ImportFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void Clear()
    {
        _allFindings.Clear();
        Findings = Array.Empty<SecurityFinding>();
        SummaryText = Core.LocalizationService.Get("L.Security.Status.NotScanned");
        ProgressPercent = 0;
        StatusMessage = Core.LocalizationService.Get("L.Security.Status.Cleared");
    }

    private async Task RunAsync()
    {
        // 状态栏显示「正在执行…」：一轮安全检测要跑很久。
        using Core.AppEvents.BusyScope _busy = Core.AppEvents.EnterBusy();
        // 复用共享解析器：与“导入 CSV”保持同一套规则，避免同一份输入在两条路径下解析结果不同。
        List<string> targets = TargetListParser.ParseInputText(TargetsInput);

        if (targets.Count == 0)
        {
            StatusMessage = Core.LocalizationService.Get("L.Security.Status.NoTarget");
            return;
        }

        if (!CheckExposure && !CheckCertificates && !CheckBaseline && !CheckLogonAudit
            && !CheckFingerprint && !CheckKnownVulnerabilities)
        {
            StatusMessage = Core.LocalizationService.Get("L.Security.Status.NoModule");
            return;
        }

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        IsRunning = true;
        ProgressPercent = 0;
        _allFindings.Clear();
        Findings = Array.Empty<SecurityFinding>();
        ModuleFilter = ModuleFilters[0];
        StatusMessage = Core.LocalizationService.Format("L.Security.Status.Scanning", targets.Count);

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
            StatusMessage = Core.LocalizationService.Format("L.Security.Status.Progress",
                update.Phase, update.Current, update.Completed, update.Total, update.Findings);
        });

        try
        {
            SecurityScanRunner runner = new();
            List<SecurityFinding> results = await runner.RunAsync(
                options, targets, progress, _cancellation.Token);

            _allFindings.AddRange(results);
            ApplyFilter();
            ProgressPercent = 100;

            SummaryText = Core.LocalizationService.Format("L.Security.Summary",
                targets.Count, results.Count,
                Count(SecuritySeverity.Critical), Count(SecuritySeverity.High),
                Count(SecuritySeverity.Medium), Count(SecuritySeverity.Low));

            StatusMessage = results.Count == 0
                ? Core.LocalizationService.Get("L.Security.Status.CompletedNoRisk")
                : Core.LocalizationService.Format("L.Security.Status.Completed", results.Count);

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
                    StatusMessage += Core.LocalizationService.Format("L.Security.Status.ReportPath", archived.ReportPath);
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
            StatusMessage = Core.LocalizationService.Get("L.Security.Status.Cancelled");
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Security.Status.Failed", exception.Message);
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
                return Core.LocalizationService.Get("L.Security.Vuln.DbEmpty");
            }

            VulnUpdatePolicy policy = AppServices.VulnPolicy.Get();
            return Core.LocalizationService.Format("L.Security.Vuln.DbLastSync", count, policy.LastUpdateText);
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }

    private void ApplyFilter()
    {
        // 按原值匹配：模块名是中文业务数据，与扫描器产生的 Module 一致。
        Findings = ModuleFilter.IsAll
            ? _allFindings.ToList()
            : _allFindings.Where(item => item.Module == ModuleFilter.Value).ToList();
    }

    private void ExportCsv()
    {
        if (_allFindings.Count == 0)
        {
            StatusMessage = Core.LocalizationService.Get("L.Security.Status.NothingToExport");
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.Security.ExportDialog.Title"),
            Filter = Core.LocalizationService.Get("L.Security.ExportDialog.Filter"),
            FileName = Core.LocalizationService.Format("L.Security.ExportFileName", DateTime.Now.ToString("yyyyMMdd_HHmmss"))
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            System.Text.StringBuilder builder = new();
            builder.AppendLine(Core.LocalizationService.Get("L.Security.CsvHeader"));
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
            StatusMessage = Core.LocalizationService.Format("L.Security.Status.Exported", dialog.FileName, _allFindings.Count);
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Security.Status.ExportFailed", exception.Message);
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
