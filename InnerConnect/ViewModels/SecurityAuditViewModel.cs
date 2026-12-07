using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;

namespace InnerConnect.ViewModels;

/// <summary>
/// AD 活动目录问题审计页：域策略体检、账号合规、基线差距、离线审计结果与许可式口令验证。
///
/// ## 为什么不叫「安全审计」
///
/// 这一页只覆盖域（活动目录）环境：密码策略、账号状态、域内基线。
/// 主机侧的补丁、端口、暴露面在「安全检测」页。
/// 叫「安全审计」会让人以为两边都归这里管，实际点进来发现只看域。
///
/// ## 为什么合并了原「密码与合规」
///
/// 那一页的「域密码策略」「账号合规状态」与「AD 体检」读的是同两个服务、
/// 同一台域控，却要各填一次连接参数，同一个结论在两处显示，
/// 还可能因为参数不同而互相矛盾。
///
/// 现在共用一套连接参数，一次「开始审计」把四件事都做完：
/// 1. 只读体检（<see cref="AdAuditService"/>）：策略与账号风险发现项。
/// 2. 域密码策略与账号合规（<see cref="AdPasswordAuditService"/>）：逐项明细。
/// 3. 基线差距（<see cref="PolicyGapService"/>）：对照 CIS / 等保 2.0。
/// 4. 许可式验证与离线审计结果：独立的补充手段，不参与自动流程。
///
/// ## 单项失败不中断整轮
///
/// 体检能跑通、但读细粒度策略被拒（权限不足）很常见。这种情况必须
/// 保留已得到的发现项并如实说明「策略那部分没读到」——若整轮因为
/// 后一步失败而清空界面，用户会以为「域里什么问题都没有」。
///
/// ## 不做任何口令猜解
///
/// 自动流程只读取；唯一会真正发起绑定的是用户显式点击的
/// 「许可式口令验证」，且单账号、单次、失败即停。
/// </summary>
public sealed partial class SecurityAuditViewModel : ObservableObject
{
    private readonly List<AdFinding> _allFindings = new();

    /// <summary>请求视图清空查询账号的密码框。仅改属性清不掉 PasswordBox 里的内容。</summary>
    public event Action? PasswordCleared;

    // 连接参数
    private string _server = string.Empty;
    private string _portText = "389";
    private bool _useCurrentAccount = true;
    private bool _useSsl;
    private string _userName = string.Empty;
    private string _password = string.Empty;
    private string _domain = string.Empty;

    // 审计范围与阈值配置
    private bool _checkPasswordPolicy = true;
    private bool _checkUsers = true;
    private bool _checkComputers = true;
    private bool _checkInfrastructure = true;
    private bool _checkAdcs = true;
    private string _staleDaysText = "180";
    private string _krbtgtRotationDaysText = "180";
    private string _newAccountGraceDaysText = "7";

    // 体检发现
    private IReadOnlyList<AdFinding> _findings = Array.Empty<AdFinding>();
    private string _severityFilter = AllSeverities;
    private string _summaryText = "尚未审计";
    private string _statusMessage = "填写域控地址后开始审计。";

    // 运行状态
    private bool _isRunning;

    private const string AllSeverities = "全部";

    public SecurityAuditViewModel()
    {
        RunCommand = new RelayCommand(_ => _ = RunAsync(), _ => !IsRunning);
        CancelCommand = new RelayCommand(_ => _cancellation?.Cancel(), _ => IsRunning);
        ClearPasswordCommand = new RelayCommand(_ => ClearPassword());
        ResetAuditScopeCommand = new RelayCommand(_ => ResetAuditScope(), _ => !IsRunning);
        ClearVerifyCommand = new RelayCommand(_ => ClearVerify());
        VerifyCommand = new RelayCommand(_ => _ = VerifyAsync(), _ => !IsRunning);
        ImportOfflineCommand = new RelayCommand(_ => ImportOfflineAudit());
        ClearOfflineCommand = new RelayCommand(_ => ClearOfflineAudit(), _ => _offlineEntries.Count > 0);
        ExportOfflineCommand = new RelayCommand(_ => ExportOfflineAudit(), _ => _offlineEntries.Count > 0);
        AnalyzePolicyGapCommand = new RelayCommand(_ => AnalyzePolicyGap());

        // 「未知」必须能单独筛出来：读不到策略的发现项严重级别仍是 Info，
        // 混在「提示」里会被当成无关紧要的说明，而它其实是「这次没查出来」。
        SeverityFilters = new[] { AllSeverities, "严重", "高", "中", "低", "提示", "未知" };
    }

    public IReadOnlyList<string> SeverityFilters { get; }

    public string Server
    {
        get => _server;
        set => Set(ref _server, value);
    }

    public string PortText
    {
        get => _portText;
        set => Set(ref _portText, value);
    }

    public bool UseCurrentAccount
    {
        get => _useCurrentAccount;
        set => Set(ref _useCurrentAccount, value);
    }

    public bool UseSsl
    {
        get => _useSsl;
        set
        {
            if (!Set(ref _useSsl, value))
            {
                return;
            }

            // LDAPS 默认端口 636；只在用户没改过端口（389）时自动切换，
            // 避免覆盖用户显式指定的端口。
            if (value && PortText.Trim() == "389")
            {
                PortText = "636";
            }
            else if (!value && PortText.Trim() == "636")
            {
                PortText = "389";
            }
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

    public bool CheckPasswordPolicy
    {
        get => _checkPasswordPolicy;
        set
        {
            if (Set(ref _checkPasswordPolicy, value))
            {
                OnPropertyChanged(nameof(AuditScopeSummary));
            }
        }
    }

    public bool CheckUsers
    {
        get => _checkUsers;
        set
        {
            if (Set(ref _checkUsers, value))
            {
                OnPropertyChanged(nameof(AuditScopeSummary));
            }
        }
    }

    public bool CheckComputers
    {
        get => _checkComputers;
        set
        {
            if (Set(ref _checkComputers, value))
            {
                OnPropertyChanged(nameof(AuditScopeSummary));
            }
        }
    }

    public bool CheckInfrastructure
    {
        get => _checkInfrastructure;
        set
        {
            if (Set(ref _checkInfrastructure, value))
            {
                OnPropertyChanged(nameof(AuditScopeSummary));
            }
        }
    }

    public bool CheckAdcs
    {
        get => _checkAdcs;
        set
        {
            if (Set(ref _checkAdcs, value))
            {
                OnPropertyChanged(nameof(AuditScopeSummary));
            }
        }
    }

    public string StaleDaysText
    {
        get => _staleDaysText;
        set
        {
            if (Set(ref _staleDaysText, value))
            {
                OnPropertyChanged(nameof(AuditScopeSummary));
            }
        }
    }

    public string KrbtgtRotationDaysText
    {
        get => _krbtgtRotationDaysText;
        set
        {
            if (Set(ref _krbtgtRotationDaysText, value))
            {
                OnPropertyChanged(nameof(AuditScopeSummary));
            }
        }
    }

    public string NewAccountGraceDaysText
    {
        get => _newAccountGraceDaysText;
        set
        {
            if (Set(ref _newAccountGraceDaysText, value))
            {
                OnPropertyChanged(nameof(AuditScopeSummary));
            }
        }
    }

    public string AuditScopeSummary
    {
        get
        {
            int selected = (CheckPasswordPolicy ? 1 : 0)
                + (CheckUsers ? 1 : 0)
                + (CheckComputers ? 1 : 0)
                + (CheckInfrastructure ? 1 : 0)
                + (CheckAdcs ? 1 : 0);
            return $"审计范围与阈值配置：已选 {selected}/5 项 · 闲置 {StaleDaysText.Trim()} 天 · krbtgt {KrbtgtRotationDaysText.Trim()} 天 · 宽限 {NewAccountGraceDaysText.Trim()} 天";
        }
    }

    public RelayCommand ResetAuditScopeCommand { get; }

    private void ResetAuditScope()
    {
        CheckPasswordPolicy = true;
        CheckUsers = true;
        CheckComputers = true;
        CheckInfrastructure = true;
        CheckAdcs = true;
        StaleDaysText = "180";
        KrbtgtRotationDaysText = "180";
        NewAccountGraceDaysText = "7";
    }

    public bool IsRunning
    {
        get => _isRunning;
        private set
        {
            if (!Set(ref _isRunning, value))
            {
                return;
            }

            RunCommand.RaiseCanExecuteChanged();
            CancelCommand.RaiseCanExecuteChanged();
            VerifyCommand.RaiseCanExecuteChanged();
            ResetAuditScopeCommand.RaiseCanExecuteChanged();
        }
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

    public string SeverityFilter
    {
        get => _severityFilter;
        set
        {
            if (Set(ref _severityFilter, value))
            {
                ApplyFilter();
            }
        }
    }

    public IReadOnlyList<AdFinding> Findings
    {
        get => _findings;
        private set => Set(ref _findings, value);
    }

    public RelayCommand RunCommand { get; }

    public RelayCommand CancelCommand { get; }

    /// <summary>许可式口令验证（单账号、单次）。</summary>
    public RelayCommand VerifyCommand { get; }

    public ICommand ClearVerifyCommand { get; }

    public ICommand ClearPasswordCommand { get; }

    private void ClearPassword()
    {
        Password = string.Empty;
        PasswordCleared?.Invoke();
    }

    private CancellationTokenSource? _cancellation;

    /// <summary>
    /// 执行一整轮审计：先只读体检，再读策略与账号，最后对照基线。
    ///
    /// 三步各自兜底：体检失败就没有后续（无数据可读），
    /// 但体检成功、策略读取失败时必须保留发现项并说明原因。
    /// </summary>
    private async Task RunAsync()
    {
        if (!TryBuildOptions(out AuditLoginOptions options, out string validationError))
        {
            StatusMessage = validationError;
            return;
        }

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        CancellationToken token = _cancellation.Token;

        IsRunning = true;
        Findings = Array.Empty<AdFinding>();
        _allFindings.Clear();

        // Basic 绑定在明文 LDAP 上会暴露凭据。不阻断，但必须让用户看见风险。
        bool isPlaintextCredentials = !UseCurrentAccount && !UseSsl;
        StatusMessage = isPlaintextCredentials
            ? "警告：显式账号 + 非 LDAPS，凭据以明文传输。建议勾选 LDAPS；正在以只读方式查询..."
            : "正在以只读方式查询域信息...";

        try
        {
            bool isAuditOk = await RunDirectoryAuditAsync(options, token).ConfigureAwait(true);

            if (isAuditOk && !token.IsCancellationRequested)
            {
                StatusMessage = "体检完成，正在读取域密码策略与账号合规状态...";
                await ReadPoliciesAndAccountsAsync(options, token).ConfigureAwait(true);
            }
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "审计已取消。";
        }
        catch (Exception exception)
        {
            StatusMessage = "审计失败：" + exception.Message;
        }
        finally
        {
            // 密码只用于本次绑定。无论成功失败都必须清空，
            // 否则下一次审计会静默复用上一次的密码。
            Password = string.Empty;
            PasswordCleared?.Invoke();

            IsRunning = false;
            _cancellation?.Dispose();
            _cancellation = null;
        }
    }

    /// <summary>
    /// 第一步：只读体检。返回是否成功（失败时不再继续读策略——
    /// 连域都连不上，后面两步只会重复同一个错误）。
    /// </summary>
    private async Task<bool> RunDirectoryAuditAsync(AuditLoginOptions options, CancellationToken token)
    {
        try
        {
            AdAuditService service = new(options);
            AdAuditResult result = await Task.Run(() => service.Run(token), token);

            _allFindings.Clear();
            _allFindings.AddRange(result.Findings);
            ApplyFilter();

            int unknownCount = result.Findings.Count(item => item.IsUnknown);
            int infoCount = Count(result, FindingSeverity.Info);
            SummaryText = $"域：{result.DomainName}    域控：{result.DomainController}\n"
                + $"用户 {result.UserCount} · 组 {result.GroupCount} · 计算机 {result.ComputerCount}\n"
                + $"发现 {result.Findings.Count} 项（严重 {Count(result, FindingSeverity.Critical)}、"
                + $"高 {Count(result, FindingSeverity.High)}、中 {Count(result, FindingSeverity.Medium)}、"
                + $"低 {Count(result, FindingSeverity.Low)}、提示 {infoCount}"
                + (unknownCount > 0 ? $"、未知 {unknownCount}" : string.Empty)
                + "）";

            ReportDataStore.LastAdAudit = result;
            ReportDataStore.LastAdAuditAt = DateTime.Now;
            AppEvents.RaiseAdAuditCompleted(result);

            return true;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            // 体检本身失败：没有发现项可展示，如实说清楚。
            SummaryText = "体检未完成";
            StatusMessage = "体检失败：" + exception.Message;
            return false;
        }
    }

    /// <summary>
    /// 第二步：读域密码策略与账号合规明细。
    ///
    /// 这一步失败**不影响**上一步的发现项，只把原因写进对应子页的提示里——
    /// 「策略读不到」与「策略没问题」是两回事，不能因为失败就让界面看起来全绿。
    /// </summary>
    private async Task ReadPoliciesAndAccountsAsync(AuditLoginOptions options, CancellationToken token)
    {
        try
        {
            AdPasswordAuditService service = new(options);

            AdPolicyReadResult readResult = await Task.Run(
                () => service.ReadPolicies(token), token).ConfigureAwait(true);

            _policies.Clear();
            _policies.Add(readResult.Default);
            foreach (AdPasswordPolicy policy in readResult.FineGrained)
            {
                _policies.Add(policy);
            }

            PolicySummary = readResult.Default.Summary
                + (readResult.FineGrained.Count > 0
                    ? $"；另有 {readResult.FineGrained.Count} 条细粒度策略"
                    : readResult.FineGrainedAccessDenied ? "；细粒度策略读取受限" : "；无细粒度策略");

            PolicyNote = readResult.FineGrainedAccessDenied ? readResult.FineGrainedNote : string.Empty;

            AccountStatus = "策略读取完成，正在读取账号合规状态...";
            (List<AdAccountCompliance> accounts, bool accountsTruncated) = await Task.Run(
                () =>
                {
                    List<AdAccountCompliance> list = service.ReadAccounts(
                        readResult.Default, readResult.FineGrained, MaxAccounts, token, out bool truncated);
                    return (list, truncated);
                }, token).ConfigureAwait(true);

            _accounts.Clear();
            foreach (AdAccountCompliance account in accounts)
            {
                _accounts.Add(account);
            }

            int risky = accounts.Count(item => item.Risks.Count > 0 && item.Enabled);
            int locked = accounts.Count(item => item.LockedOut);
            AccountStatus = $"共读取 {accounts.Count} 个账号，{risky} 个存在风险项，{locked} 个当前锁定。"
                + (accountsTruncated ? $"（已达到上限 {MaxAccounts}，域内仍有未加载账号，统计不完整）" : string.Empty)
                + "（失败次数仅来自当前域控，不跨域控复制）";

            ReportDataStore.LastPolicyRead = readResult;
            ReportDataStore.LastAccounts = accounts;
            ReportDataStore.LastAccountReadAt = DateTime.Now;
            ReportDataStore.LastAccountsTruncated = accountsTruncated;

            // 第三步：有体检结果就有基线可对照，不算额外请求。
            AnalyzePolicyGap();

            // 持久化快照并归档专项 AD 报告（次要动作，失败不影响界面已呈现结果）。
            if (ReportDataStore.LastAdAudit is not null)
            {
                try
                {
                    new ScanHistoryService().ArchiveAdAudit(
                        ReportDataStore.LastAdAudit, readResult, accounts, accountsTruncated);
                }
                catch (Exception archiveException)
                {
                    System.Diagnostics.Debug.WriteLine("AD 审计归档失败：" + archiveException.Message);
                }
            }

            int unknown = _allFindings.Count(item => item.IsUnknown);
            StatusMessage = _allFindings.Count == 0
                ? "审计完成，未发现明显风险项。"
                : $"审计完成：{_allFindings.Count} 项发现"
                  + (unknown > 0 ? $"（其中 {unknown} 项因权限不足无法判定）" : string.Empty)
                  + "。";
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            PolicySummary = "域密码策略读取失败。";
            AccountStatus = "账号合规状态读取失败。";
            PolicyNote = string.Empty;

            // 即使第二步策略读取失败，也要把第一步成功的 AD 体检落盘快照，避免重启丢失。
            if (ReportDataStore.LastAdAudit is not null)
            {
                try
                {
                    new ScanHistoryService().ArchiveAdAudit(
                        ReportDataStore.LastAdAudit, null, Array.Empty<AdAccountCompliance>(), false);
                }
                catch
                {
                    // 忽略归档失败
                }
            }

            // 显式说明：策略那部分没读到，但上面的发现项依然有效。
            StatusMessage = $"审计部分完成：发现项已列出，但策略与账号明细读取失败（{exception.Message}）。"
                + "策略相关结论请勿视为「已符合」。";
        }
    }

    /// <summary>
    /// 构造连接与审计范围参数。失败时返回 false 并给出可直接显示的原因。
    /// </summary>
    private bool TryBuildOptions(out AuditLoginOptions options, out string error) =>
        TryBuildOptions(
            Server, PortText, UseCurrentAccount, UserName, Password, Domain, UseSsl,
            CheckPasswordPolicy, CheckUsers, CheckComputers, CheckInfrastructure, CheckAdcs,
            StaleDaysText, KrbtgtRotationDaysText, NewAccountGraceDaysText,
            out options, out error);

    /// <summary>
    /// 纯函数版本（基础连接校验）：不依赖视图状态，保持原有单测签名兼容。
    /// </summary>
    internal static bool TryBuildOptions(
        string server,
        string portText,
        bool useCurrentAccount,
        string userName,
        string password,
        string domain,
        bool useSsl,
        out AuditLoginOptions options,
        out string error) =>
        TryBuildOptions(
            server, portText, useCurrentAccount, userName, password, domain, useSsl,
            true, true, true, true, true, "180", "180", "7",
            out options, out error);

    /// <summary>
    /// 纯函数完整版本：校验连接参数、检查范围开关与判定阈值。
    /// 校验文案面向使用者，不能漏出异常类型名。
    /// </summary>
    internal static bool TryBuildOptions(
        string server,
        string portText,
        bool useCurrentAccount,
        string userName,
        string password,
        string domain,
        bool useSsl,
        bool checkPasswordPolicy,
        bool checkUsers,
        bool checkComputers,
        bool checkInfrastructure,
        bool checkAdcs,
        string staleDaysText,
        string krbtgtRotationDaysText,
        string newAccountGraceDaysText,
        out AuditLoginOptions options,
        out string error)
    {
        options = new AuditLoginOptions();
        error = string.Empty;

        if (!int.TryParse(portText?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int port)
            || port is < 1 or > 65535)
        {
            error = "端口必须是 1~65535 的整数。";
            return false;
        }

        if (string.IsNullOrWhiteSpace(server))
        {
            error = "请填写域控地址。";
            return false;
        }

        if (!useCurrentAccount && string.IsNullOrWhiteSpace(userName))
        {
            error = "请填写只读查询账号，或勾选“使用当前 Windows 账号”。";
            return false;
        }

        if (!checkPasswordPolicy && !checkUsers && !checkComputers && !checkInfrastructure && !checkAdcs)
        {
            error = "请至少勾选一个 AD 审计检查模块。";
            return false;
        }

        if (!int.TryParse(staleDaysText?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int staleDays)
            || staleDays is < 7 or > 3650)
        {
            error = "闲置未登录天数必须是 7~3650 的整数。";
            return false;
        }

        if (!int.TryParse(krbtgtRotationDaysText?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int krbtgtDays)
            || krbtgtDays is < 30 or > 3650)
        {
            error = "krbtgt 轮换天数必须是 30~3650 的整数。";
            return false;
        }

        if (!int.TryParse(newAccountGraceDaysText?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int graceDays)
            || graceDays is < 1 or > 365)
        {
            error = "新账号宽限天数必须是 1~365 的整数。";
            return false;
        }

        options = new AuditLoginOptions
        {
            Server = server.Trim(),
            Port = port,
            UseCurrentWindowsAccount = useCurrentAccount,
            UserName = (userName ?? string.Empty).Trim(),
            Password = password ?? string.Empty,
            Domain = (domain ?? string.Empty).Trim(),
            UseSsl = useSsl,
            CheckPasswordPolicy = checkPasswordPolicy,
            CheckUsers = checkUsers,
            CheckComputers = checkComputers,
            CheckInfrastructure = checkInfrastructure,
            CheckAdcs = checkAdcs,
            StaleDays = staleDays,
            KrbtgtRotationDays = krbtgtDays,
            NewAccountGraceDays = graceDays
        };
        return true;
    }

    private static int Count(AdAuditResult result, FindingSeverity severity) =>
        result.Findings.Count(item => !item.IsUnknown && item.Severity == severity);

    private void ApplyFilter() => Findings = FilterFindings(_allFindings, SeverityFilter);

    /// <summary>
    /// 按级别筛选发现项。
    ///
    /// 关键点：「未知」不是严重级别，而是「这次没读到」。
    /// 读不到的项 <see cref="AdFinding.Severity"/> 仍是 Info，
    /// 所以按 SeverityText 匹配会把它们混进「提示」——
    /// 用户看到一片"提示"，以为只是些无关紧要的说明，实际是没查出来。
    ///
    /// 因此「未知」按 IsUnknown 单独判定，「提示」等具体级别则必须排除 IsUnknown。
    /// </summary>
    internal static IReadOnlyList<AdFinding> FilterFindings(
        IReadOnlyList<AdFinding> findings,
        string severityFilter)
    {
        if (severityFilter == AllSeverities)
        {
            return findings.ToList();
        }

        if (severityFilter == "未知")
        {
            return findings.Where(item => item.IsUnknown).ToList();
        }

        return findings
            .Where(item => !item.IsUnknown && item.SeverityText == severityFilter)
            .ToList();
    }
}