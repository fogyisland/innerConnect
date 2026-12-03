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
/// 弱口令合规检查（AD 许可式）。
///
/// 三种能力：
/// 1. 离线审计结果导入：解析 hashcat potfile / “账号,哈希[,明文]” CSV，只保留强度特征，明文不落盘。
/// 2. 只读评估：读取域密码策略 + 逐账号合规状态。
/// 3. 许可式验证：单账号、单次口令绑定验证，前置检查 badPwdCount 以避免锁定。
/// </summary>
public sealed class PasswordComplianceViewModel : ObservableObject
{
    // 连接参数
    private string _server = string.Empty;
    private string _portText = "389";
    private bool _useCurrentAccount = true;
    private string _adminUser = string.Empty;
    private string _adminPassword = string.Empty;
    private string _domain = string.Empty;

    // 只读评估
    private readonly ObservableCollection<AdPasswordPolicy> _policies = new();
    private readonly ObservableCollection<AdAccountCompliance> _accounts = new();
    private string _policySummary = "尚未读取域策略";
    private string _policyNote = string.Empty;
    private string _accountStatus = "点击“读取策略与账号”开始只读评估。";
    private int _maxAccounts = 300;

    // 离线审计
    private readonly ObservableCollection<OfflineAuditEntry> _offlineEntries = new();
    private string _offlineStatus = "尚未导入离线审计结果。";
    private string _offlineSummary = string.Empty;

    // 策略差距
    private readonly ObservableCollection<PolicyGapResult> _policyGaps = new();
    private string _policyGapStatus = "先执行 AD 安全体检，再生成策略差距分析。";
    private string _policyGapSummary = string.Empty;

    // 许可式验证
    private string _verifyAccount = string.Empty;
    private string _verifyPassword = string.Empty;
    private string _verifyStatus = "填写账号与候选口令后执行验证。";
    private PasswordVerifyResult? _verifyResult;
    private bool _isBusy;

    public PasswordComplianceViewModel()
    {
        ReadAdCommand = new RelayCommand(_ => _ = ReadAdAsync(), _ => !IsBusy);
        VerifyCommand = new RelayCommand(_ => _ = VerifyAsync(), _ => !IsBusy);
        ClearVerifyCommand = new RelayCommand(_ => ClearVerify());
        CancelCommand = new RelayCommand(_ => _cancellation?.Cancel(), _ => IsBusy);
        ImportOfflineCommand = new RelayCommand(_ => ImportOfflineAudit());
        ClearOfflineCommand = new RelayCommand(_ => ClearOfflineAudit(), _ => _offlineEntries.Count > 0);
        ExportOfflineCommand = new RelayCommand(_ => ExportOfflineAudit(), _ => _offlineEntries.Count > 0);
        AnalyzePolicyGapCommand = new RelayCommand(_ => AnalyzePolicyGap());
        AppEvents.AdAuditCompleted += OnAdAuditCompleted;
    }

    public ObservableCollection<OfflineAuditEntry> OfflineEntries => _offlineEntries;

    public string OfflineStatus
    {
        get => _offlineStatus;
        private set => Set(ref _offlineStatus, value);
    }

    public string OfflineSummary
    {
        get => _offlineSummary;
        private set => Set(ref _offlineSummary, value);
    }

    public ObservableCollection<PolicyGapResult> PolicyGaps => _policyGaps;

    public string PolicyGapStatus
    {
        get => _policyGapStatus;
        private set => Set(ref _policyGapStatus, value);
    }

    public string PolicyGapSummary
    {
        get => _policyGapSummary;
        private set => Set(ref _policyGapSummary, value);
    }

    public ICommand ImportOfflineCommand { get; }

    public RelayCommand ClearOfflineCommand { get; }

    public RelayCommand ExportOfflineCommand { get; }

    public ICommand AnalyzePolicyGapCommand { get; }

    /// <summary>AD 体检结束后自动刷新策略差距，避免用户还要手动点一次。</summary>
    private void OnAdAuditCompleted(AdAuditResult result)
    {
        if (_policyGaps.Count == 0)
        {
            AnalyzePolicyGap();
        }
    }

    /// <summary>解除静态事件订阅。</summary>
    public void Detach() => AppEvents.AdAuditCompleted -= OnAdAuditCompleted;

    /// <summary>
    /// 导入离线审计结果（hashcat potfile 或“账号,哈希[,明文]”CSV）。
    /// 只解析文件、输出强度特征；明文不进入模型、不落盘、不上屏。
    /// </summary>
    private void ImportOfflineAudit()
    {
        OpenFileDialog dialog = new()
        {
            Title = "导入离线审计结果",
            Filter = "审计结果 (*.txt;*.csv;*.potfile)|*.txt;*.csv;*.potfile|所有文件 (*.*)|*.*",
            CheckFileExists = true
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            OfflineAuditService service = new();
            List<OfflineAuditEntry> entries = service.Parse(dialog.FileName);

            _offlineEntries.Clear();
            foreach (OfflineAuditEntry entry in entries)
            {
                _offlineEntries.Add(entry);
            }

            ClearOfflineCommand.RaiseCanExecuteChanged();
            ExportOfflineCommand.RaiseCanExecuteChanged();
            RefreshOfflineSummary();

            OfflineStatus = entries.Count == 0
                ? "文件中没有可识别的记录（支持 hashcat potfile 与“账号,哈希[,明文]”CSV）。"
                : $"已从 {System.IO.Path.GetFileName(dialog.FileName)} 解析 {entries.Count} 条记录。";
        }
        catch (Exception exception) when (exception is System.IO.IOException
                                              or UnauthorizedAccessException
                                              or InvalidOperationException)
        {
            OfflineStatus = "导入失败：" + exception.Message;
            MessageBox.Show(exception.Message, "导入失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void RefreshOfflineSummary()
    {
        int total = _offlineEntries.Count;
        if (total == 0)
        {
            OfflineSummary = string.Empty;
            return;
        }

        int critical = _offlineEntries.Count(item => item.Strength == PasswordStrength.Critical);
        int weak = _offlineEntries.Count(item => item.Strength == PasswordStrength.Weak);
        int medium = _offlineEntries.Count(item => item.Strength == PasswordStrength.Medium);
        int strong = _offlineEntries.Count(item => item.Strength == PasswordStrength.Strong);
        int notCracked = _offlineEntries.Count(item => !item.IsCracked);

        OfflineSummary = $"共 {total} 条：极弱 {critical}、弱 {weak}、中 {medium}、强 {strong}、未破解 {notCracked}";
    }

    private void ClearOfflineAudit()
    {
        _offlineEntries.Clear();
        ClearOfflineCommand.RaiseCanExecuteChanged();
        ExportOfflineCommand.RaiseCanExecuteChanged();
        OfflineSummary = string.Empty;
        OfflineStatus = "已清空离线审计结果。";
    }

    /// <summary>
    /// 导出离线审计结论为 CSV。导出内容只含强度特征与哈希前缀，不含明文与完整哈希。
    /// </summary>
    private void ExportOfflineAudit()
    {
        if (_offlineEntries.Count == 0)
        {
            OfflineStatus = "没有可导出的结果。";
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = "导出离线审计结果",
            Filter = "CSV 文件 (*.csv)|*.csv",
            FileName = $"离线审计结果_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            System.Text.StringBuilder builder = new();
            builder.AppendLine("账号,哈希前缀,是否已破解,口令长度,强度,字符模式");
            foreach (OfflineAuditEntry entry in _offlineEntries)
            {
                builder.AppendLine(string.Join(",",
                    Escape(entry.Account),
                    Escape(entry.HashPrefix),
                    entry.IsCracked ? "是" : "否",
                    entry.PasswordLength.ToString(CultureInfo.InvariantCulture),
                    Escape(entry.SeverityText),
                    Escape(entry.Pattern)));
            }

            System.IO.File.WriteAllText(
                dialog.FileName, builder.ToString(), new System.Text.UTF8Encoding(true));
            OfflineStatus = $"已导出 {_offlineEntries.Count} 条记录到：{dialog.FileName}";
        }
        catch (Exception exception) when (exception is System.IO.IOException or UnauthorizedAccessException)
        {
            OfflineStatus = "导出失败：" + exception.Message;
            MessageBox.Show(exception.Message, "导出失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static string Escape(string value) =>
        $"\"{(value ?? string.Empty).Replace("\"", "\"\"")}\"";

    /// <summary>把最近一次 AD 体检结果对照 CIS / 等保基线，输出符合项与差距项。</summary>
    private void AnalyzePolicyGap()
    {
        AdAuditResult? audit = ReportDataStore.LastAdAudit;
        if (audit is null)
        {
            PolicyGapStatus = "还没有可用的 AD 体检结果，请先到“AD 体检”页执行一次只读体检。";
            return;
        }

        PolicyGapService service = new();
        List<PolicyGapResult> results = service.Evaluate(audit);

        _policyGaps.Clear();
        foreach (PolicyGapResult result in results)
        {
            _policyGaps.Add(result);
        }

        // 注意：本类有一个同名属性 PolicyGapStatus（字符串，用于界面提示），
        // 会遮蔽枚举类型 PolicyGapStatus，所以这里必须用完全限定名。
        int passed = results.Count(item => item.Status == Models.PolicyGapStatus.Passed);
        int failed = results.Count(item => item.Status == Models.PolicyGapStatus.Failed);
        int unknown = results.Count(item => item.Status == Models.PolicyGapStatus.Unknown);

        // 「无法判定」必须单独列出。混进"不符合"会让人去改没问题的配置，
        // 混进"符合"则是最危险的 —— 权限不足读不到策略看起来像全部达标。
        PolicyGapSummary = $"共 {results.Count} 条基线：符合 {passed} 条，不符合 {failed} 条"
            + (unknown > 0 ? $"，无法判定 {unknown} 条（相关属性未读取到）" : string.Empty)
            + $"。（数据来自 {ReportDataStore.LastAdAuditAt:yyyy-MM-dd HH:mm} 的体检结果）";
        PolicyGapStatus = "策略差距分析已更新。";
    }

    /// <summary>清空界面上所有口令输入框（由视图订阅）。</summary>
    public event Action? AdminPasswordCleared;

    /// <summary>请求视图清空验证口令框。</summary>
    public event Action? VerifyPasswordCleared;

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

    public string AdminUser
    {
        get => _adminUser;
        set => Set(ref _adminUser, value);
    }

    public string AdminPassword
    {
        get => _adminPassword;
        set => Set(ref _adminPassword, value);
    }

    public string Domain
    {
        get => _domain;
        set => Set(ref _domain, value);
    }

    public ObservableCollection<AdPasswordPolicy> Policies => _policies;

    public ObservableCollection<AdAccountCompliance> Accounts => _accounts;

    public string PolicySummary
    {
        get => _policySummary;
        private set => Set(ref _policySummary, value);
    }

    public string AccountStatus
    {
        get => _accountStatus;
        private set => Set(ref _accountStatus, value);
    }

    public string PolicyNote
    {
        get => _policyNote;
        private set => Set(ref _policyNote, value);
    }

    public int MaxAccounts
    {
        get => _maxAccounts;
        set => Set(ref _maxAccounts, value is < 1 or > 5000 ? 300 : value);
    }

    public string VerifyAccount
    {
        get => _verifyAccount;
        set => Set(ref _verifyAccount, value);
    }

    public string VerifyPassword
    {
        get => _verifyPassword;
        set => Set(ref _verifyPassword, value);
    }

    public string VerifyStatus
    {
        get => _verifyStatus;
        private set => Set(ref _verifyStatus, value);
    }

    public PasswordVerifyResult? VerifyResult
    {
        get => _verifyResult;
        private set
        {
            if (Set(ref _verifyResult, value))
            {
                OnPropertyChanged(nameof(HasVerifyResult));
            }
        }
    }

    public bool HasVerifyResult => _verifyResult is not null;

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (Set(ref _isBusy, value))
            {
                ReadAdCommand.RaiseCanExecuteChanged();
                VerifyCommand.RaiseCanExecuteChanged();
                CancelCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public RelayCommand ReadAdCommand { get; }

    public RelayCommand VerifyCommand { get; }

    public ICommand ClearVerifyCommand { get; }

    public RelayCommand CancelCommand { get; }

    private CancellationTokenSource? _cancellation;

    private AuditLoginOptions BuildOptions()
    {
        if (string.IsNullOrWhiteSpace(Server))
        {
            throw new InvalidOperationException("请填写域控地址。");
        }

        if (!int.TryParse(PortText, NumberStyles.None, CultureInfo.InvariantCulture, out int port)
            || port is < 1 or > 65535)
        {
            throw new InvalidOperationException("端口必须是 1~65535 的整数。");
        }

        return new AuditLoginOptions
        {
            Server = Server.Trim(),
            Port = port,
            UseCurrentWindowsAccount = UseCurrentAccount,
            UserName = AdminUser.Trim(),
            Password = AdminPassword,
            Domain = Domain.Trim()
        };
    }

    private async Task ReadAdAsync()
    {
        AuditLoginOptions options;
        try
        {
            options = BuildOptions();
        }
        catch (Exception exception)
        {
            AccountStatus = exception.Message;
            return;
        }

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        IsBusy = true;
        AccountStatus = "正在读取域密码策略...";

        try
        {
            AdPasswordAuditService service = new(options);
            CancellationToken token = _cancellation.Token;

            AdPolicyReadResult readResult = await Task.Run(
                () => service.ReadPolicies(token), token);

            _policies.Clear();
            _policies.Add(readResult.Default);
            foreach (AdPasswordPolicy policy in readResult.FineGrained)
            {
                _policies.Add(policy);
            }

            PolicySummary = readResult.Default.Summary
                + (readResult.FineGrained.Count > 0
                    ? $"；另有 {readResult.FineGrained.Count} 条细粒度策略"
                    : readResult.FineGrainedAccessDenied ? "；PSO 读取受限" : "；无细粒度策略");

            PolicyNote = readResult.FineGrainedAccessDenied
                ? readResult.FineGrainedNote
                : string.Empty;

            AccountStatus = "策略读取完成，正在读取账号合规状态...";
            List<AdAccountCompliance> accounts = await Task.Run(
                () => service.ReadAccounts(readResult.Default, MaxAccounts, token), token);

            _accounts.Clear();
            foreach (AdAccountCompliance account in accounts)
            {
                _accounts.Add(account);
            }

            int risky = accounts.Count(item => item.Risks.Count > 0 && item.Enabled);
            int locked = accounts.Count(item => item.LockedOut);
            AccountStatus = $"共读取 {accounts.Count} 个账号，{risky} 个存在风险项，{locked} 个当前锁定。"
                + "（失败次数 badPwdCount 仅来自当前 DC，不跨 DC 复制）";

            ReportDataStore.LastPolicyRead = readResult;
            ReportDataStore.LastAccounts = accounts;
            ReportDataStore.LastAccountReadAt = DateTime.Now;
        }
        catch (OperationCanceledException)
        {
            AccountStatus = "已取消。";
        }
        catch (Exception exception)
        {
            AccountStatus = "读取失败：" + exception.Message;
        }
        finally
        {
            IsBusy = false;
            AdminPassword = string.Empty;
            AdminPasswordCleared?.Invoke();
            _cancellation.Dispose();
            _cancellation = null;
        }
    }

    private async Task VerifyAsync()
    {
        if (string.IsNullOrWhiteSpace(VerifyAccount))
        {
            VerifyStatus = "请填写要验证的账号。";
            return;
        }

        if (string.IsNullOrEmpty(VerifyPassword))
        {
            VerifyStatus = "请填写候选口令。";
            return;
        }

        AuditLoginOptions options;
        try
        {
            options = BuildOptions();
        }
        catch (Exception exception)
        {
            VerifyStatus = exception.Message;
            return;
        }

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        IsBusy = true;
        VerifyStatus = "正在执行许可式验证（单次，不重试）...";

        try
        {
            AdPasswordAuditService service = new(options);
            PasswordVerifyResult result = await Task.Run(
                () => service.VerifySingleAccount(VerifyAccount.Trim(), VerifyPassword, _cancellation.Token),
                _cancellation.Token);

            VerifyResult = result;
            VerifyStatus = result.Message
                + (result.Attempted
                    ? $"（验证前失败计数 {result.BadPasswordBefore}，锁定阈值 {(result.LockoutThreshold <= 0 ? "未启用" : result.LockoutThreshold.ToString())}）"
                    : string.Empty);
        }
        catch (OperationCanceledException)
        {
            VerifyStatus = "已取消。";
        }
        catch (Exception exception)
        {
            VerifyStatus = "验证失败：" + exception.Message;
        }
        finally
        {
            IsBusy = false;
            VerifyPassword = string.Empty;
            VerifyPasswordCleared?.Invoke();
            _cancellation.Dispose();
            _cancellation = null;
        }
    }

    private void ClearVerify()
    {
        VerifyAccount = string.Empty;
        VerifyPassword = string.Empty;
        VerifyResult = null;
        VerifyStatus = "已清除。";
        VerifyPasswordCleared?.Invoke();
    }
}