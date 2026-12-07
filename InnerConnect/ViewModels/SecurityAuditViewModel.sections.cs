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
/// AD 活动目录问题审计（续）：域密码策略、账号合规、基线差距、离线审计结果与许可式验证。
///
/// 拆成 partial 是为了让「连接 + 体检」与「明细 + 补充手段」各自成篇：
/// 两者失败语义完全不同——前者失败等于这一轮没跑，后者失败只是少一块明细。
/// </summary>
public sealed partial class SecurityAuditViewModel
{
    // 域密码策略与账号合规
    private readonly ObservableCollection<AdPasswordPolicy> _policies = new();
    private readonly ObservableCollection<AdAccountCompliance> _accounts = new();
    private string _policySummary = Core.LocalizationService.Get("L.AdAudit.Policy.NotRead");
    private string _policyNote = string.Empty;
    private string _accountStatus = Core.LocalizationService.Get("L.AdAudit.Account.WillRead");
    private int _maxAccounts = 300;

    // 基线差距
    private readonly ObservableCollection<PolicyGapResult> _policyGaps = new();
    private string _policyGapStatus = Core.LocalizationService.Get("L.AdAudit.PolicyGap.WillCompare");
    private string _policyGapSummary = string.Empty;

    // 离线审计结果
    private readonly ObservableCollection<OfflineAuditEntry> _offlineEntries = new();
    private string _offlineStatus = Core.LocalizationService.Get("L.AdAudit.Offline.NotImported");
    private string _offlineSummary = string.Empty;

    // 许可式验证
    private string _verifyAccount = string.Empty;
    private string _verifyPassword = string.Empty;
    private string _verifyStatus = Core.LocalizationService.Get("L.AdAudit.Verify.Hint");
    private PasswordVerifyResult? _verifyResult;

    /// <summary>请求视图清空验证口令框。</summary>
    public event Action? VerifyPasswordCleared;

    public ObservableCollection<AdPasswordPolicy> Policies => _policies;

    public ObservableCollection<AdAccountCompliance> Accounts => _accounts;

    public string PolicySummary
    {
        get => _policySummary;
        private set => Set(ref _policySummary, value);
    }

    public string PolicyNote
    {
        get => _policyNote;
        private set => Set(ref _policyNote, value);
    }

    public string AccountStatus
    {
        get => _accountStatus;
        private set => Set(ref _accountStatus, value);
    }

    /// <summary>
    /// 单次读取的账号上限。
    ///
    /// 域很大时逐账号读属性会很慢，这里允许用户自行收紧。
    /// 越界值直接回落默认值而不是抛异常——输入框失焦时抛异常会让界面卡住。
    /// </summary>
    public int MaxAccounts
    {
        get => _maxAccounts;
        set => Set(ref _maxAccounts, value is < 1 or > 5000 ? 300 : value);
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

    public ICommand ImportOfflineCommand { get; private set; } = null!;

    public RelayCommand ClearOfflineCommand { get; private set; } = null!;

    public RelayCommand ExportOfflineCommand { get; private set; } = null!;

    public ICommand AnalyzePolicyGapCommand { get; private set; } = null!;

    /// <summary>
    /// 把最近一次体检结果对照 CIS / 等保 2.0 基线。
    ///
    /// 没有体检结果时不算「全部符合」，而是明确说没有数据——
    /// 空列表加一句「请先体检」比十条绿色结论诚实。
    /// </summary>
    private void AnalyzePolicyGap()
    {
        AdAuditResult? audit = ReportDataStore.LastAdAudit;
        if (audit is null)
        {
            PolicyGapStatus = Core.LocalizationService.Get("L.AdAudit.Gap.NoResult");
            PolicyGapSummary = string.Empty;
            _policyGaps.Clear();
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

        // 「无法判定」必须单独列出。混进「不符合」会让人去改没问题的配置，
        // 混进「符合」则是最危险的——权限不足读不到策略看起来像全部达标。
            PolicyGapSummary = Core.LocalizationService.Format("L.AdAudit.Gap.Summary",
                results.Count, passed, failed,
                unknown > 0
                    ? Core.LocalizationService.Format("L.AdAudit.Gap.UnknownCount", unknown)
                    : string.Empty,
                ReportDataStore.LastAdAuditAt?.ToString("yyyy-MM-dd HH:mm") ?? string.Empty);
        PolicyGapStatus = Core.LocalizationService.Get("L.AdAudit.Gap.Updated");
    }

    /// <summary>
    /// 许可式口令验证：单账号、单次、失败即停。
    ///
    /// 真正的安全前置检查（badPwdCount、锁定阈值、账号状态、进程级去重）
    /// 在 <see cref="AdPasswordAuditService"/> 内部，这里只负责收集参数与呈现结果。
    /// 视图层不能自己判断「能不能试」——那会把安全规则复制一份到 UI 里。
    /// </summary>
    private async Task VerifyAsync()
    {
        if (IsRunning)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(VerifyAccount))
        {
            VerifyStatus = Core.LocalizationService.Get("L.AdAudit.Verify.NeedAccount");
            return;
        }

        if (string.IsNullOrEmpty(VerifyPassword))
        {
            VerifyStatus = Core.LocalizationService.Get("L.AdAudit.Verify.NeedPassword");
            return;
        }

        if (!TryBuildOptions(out AuditLoginOptions options, out string validationError))
        {
            VerifyStatus = validationError;
            return;
        }

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        IsRunning = true;
        VerifyStatus = Core.LocalizationService.Get("L.AdAudit.Verify.Running");

        try
        {
            AdPasswordAuditService service = new(options);
            CancellationToken token = _cancellation.Token;

            PasswordVerifyResult result = await Task.Run(
                () => service.VerifySingleAccount(VerifyAccount.Trim(), VerifyPassword, token), token)
                .ConfigureAwait(true);

            VerifyResult = result;
            VerifyStatus = result.Message
                + (result.Attempted
                    ? Core.LocalizationService.Format("L.AdAudit.Verify.LockThreshold",
                        result.BadPasswordBefore,
                        result.LockoutThreshold <= 0
                            ? Core.LocalizationService.Get("L.AdAudit.Policy.NotEnabled")
                            : result.LockoutThreshold.ToString(CultureInfo.InvariantCulture))
                    : string.Empty);
        }
        catch (OperationCanceledException)
        {
            VerifyStatus = Core.LocalizationService.Get("L.AdAudit.Verify.Cancelled");
        }
        catch (Exception exception)
        {
            VerifyStatus = Core.LocalizationService.Format("L.AdAudit.Verify.Failed", exception.Message);
        }
        finally
        {
            // 候选口令用完即清：它是一次性的，留在属性里等于留一份明文在内存。
            VerifyPassword = string.Empty;
            VerifyPasswordCleared?.Invoke();

            IsRunning = false;
            _cancellation?.Dispose();
            _cancellation = null;
        }
    }

    private void ClearVerify()
    {
        VerifyAccount = string.Empty;
        VerifyPassword = string.Empty;
        VerifyResult = null;
        VerifyStatus = Core.LocalizationService.Get("L.AdAudit.Verify.Cleared");
        VerifyPasswordCleared?.Invoke();
    }

    /// <summary>
    /// 导入离线审计结果（哈希破解工具的导出文件或「账号,哈希[,明文]」CSV）。
    ///
    /// 只解析文件、输出强度特征；明文不进入模型、不落盘、不上屏。
    /// </summary>
    private void ImportOfflineAudit()
    {
        OpenFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.AdAudit.Offline.ImportTitle"),
            Filter = Core.LocalizationService.Get("L.AdAudit.Offline.ImportFilter"),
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

            ReportDataStore.LastOfflineAuditEntries = entries;
            ReportDataStore.LastOfflineAuditAt = DateTime.Now;
            if (entries.Count > 0)
            {
                new ReportSnapshotStore().SavePasswordAudit(
                    entries, System.IO.Path.GetFileName(dialog.FileName));
            }

            ClearOfflineCommand.RaiseCanExecuteChanged();
            ExportOfflineCommand.RaiseCanExecuteChanged();
            RefreshOfflineSummary();

            OfflineStatus = entries.Count == 0
                ? Core.LocalizationService.Get("L.AdAudit.Offline.NoRecords")
                : Core.LocalizationService.Format("L.AdAudit.Offline.Parsed",
                    System.IO.Path.GetFileName(dialog.FileName), entries.Count);
        }
        catch (Exception exception) when (exception is System.IO.IOException
                                              or UnauthorizedAccessException
                                              or InvalidOperationException)
        {
            OfflineStatus = Core.LocalizationService.Format("L.AdAudit.Offline.ImportFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.AdAudit.Offline.ImportFailedTitle"), MessageBoxButton.OK, MessageBoxImage.Error);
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
        int isNotCracked = _offlineEntries.Count(item => !item.IsCracked);

            OfflineSummary = Core.LocalizationService.Format("L.AdAudit.Offline.Summary",
                total, critical, weak, medium, strong, isNotCracked);
    }

    private void ClearOfflineAudit()
    {
        _offlineEntries.Clear();
        ClearOfflineCommand.RaiseCanExecuteChanged();
        ExportOfflineCommand.RaiseCanExecuteChanged();
        OfflineSummary = string.Empty;
        OfflineStatus = Core.LocalizationService.Get("L.AdAudit.Offline.Cleared");
    }

    /// <summary>
    /// 导出离线审计结论为 CSV。
    ///
    /// 导出内容只含强度特征与哈希前缀，不含明文与完整哈希。
    /// 用带 BOM 的 UTF-8，否则 Excel 打开中文会乱码。
    /// </summary>
    private void ExportOfflineAudit()
    {
        if (_offlineEntries.Count == 0)
        {
            OfflineStatus = Core.LocalizationService.Get("L.AdAudit.Offline.NothingToExport");
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.AdAudit.Offline.ExportTitle"),
            Filter = Core.LocalizationService.Get("L.AdAudit.Offline.ExportFilter"),
            FileName = Core.LocalizationService.Format("L.AdAudit.Offline.ExportFileName",
                DateTime.Now.ToString("yyyyMMdd_HHmmss"))
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            System.Text.StringBuilder builder = new();
            builder.AppendLine(Core.LocalizationService.Get("L.AdAudit.Offline.CsvHeader"));
            foreach (OfflineAuditEntry entry in _offlineEntries)
            {
                builder.AppendLine(string.Join(",",
                    Escape(entry.Account),
                    Escape(entry.HashPrefix),
                    entry.IsCracked
                        ? Core.LocalizationService.Get("L.AdAudit.Offline.Yes")
                        : Core.LocalizationService.Get("L.AdAudit.Offline.No"),
                    entry.PasswordLength.ToString(CultureInfo.InvariantCulture),
                    Escape(entry.SeverityText),
                    Escape(entry.Pattern)));
            }

            System.IO.File.WriteAllText(
                dialog.FileName, builder.ToString(), new System.Text.UTF8Encoding(true));
            OfflineStatus = Core.LocalizationService.Format("L.AdAudit.Offline.Exported", _offlineEntries.Count, dialog.FileName);
        }
        catch (Exception exception) when (exception is System.IO.IOException or UnauthorizedAccessException)
        {
            OfflineStatus = Core.LocalizationService.Format("L.AdAudit.Offline.ExportFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.AdAudit.Offline.ExportFailedTitle"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static string Escape(string value) =>
        $"\"{(value ?? string.Empty).Replace("\"", "\"\"")}\"";
}
