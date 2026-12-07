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
    private string _policySummary = "尚未读取域密码策略";
    private string _policyNote = string.Empty;
    private string _accountStatus = "点击「开始审计」后会自动读取策略与账号。";
    private int _maxAccounts = 300;

    // 基线差距
    private readonly ObservableCollection<PolicyGapResult> _policyGaps = new();
    private string _policyGapStatus = "完成一次审计后会自动对照基线。";
    private string _policyGapSummary = string.Empty;

    // 离线审计结果
    private readonly ObservableCollection<OfflineAuditEntry> _offlineEntries = new();
    private string _offlineStatus = "尚未导入离线审计结果。";
    private string _offlineSummary = string.Empty;

    // 许可式验证
    private string _verifyAccount = string.Empty;
    private string _verifyPassword = string.Empty;
    private string _verifyStatus = "填写账号与候选口令后执行验证。";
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
            PolicyGapStatus = "还没有可用的体检结果，请先执行一次只读体检。";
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
        PolicyGapSummary = $"共 {results.Count} 条基线：符合 {passed} 条，不符合 {failed} 条"
            + (unknown > 0 ? $"，无法判定 {unknown} 条（相关属性未读取到）" : string.Empty)
            + $"。（数据来自 {ReportDataStore.LastAdAuditAt:yyyy-MM-dd HH:mm} 的体检结果）";
        PolicyGapStatus = "基线对照已更新。";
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
            VerifyStatus = "请填写要验证的账号。";
            return;
        }

        if (string.IsNullOrEmpty(VerifyPassword))
        {
            VerifyStatus = "请填写候选口令。";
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
        VerifyStatus = "正在执行许可式验证（单次，不重试）...";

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
                    ? $"（验证前失败计数 {result.BadPasswordBefore}，锁定阈值 "
                      + (result.LockoutThreshold <= 0
                          ? "未启用"
                          : result.LockoutThreshold.ToString(CultureInfo.InvariantCulture))
                      + "）"
                    : string.Empty);
        }
        catch (OperationCanceledException)
        {
            VerifyStatus = "验证已取消。";
        }
        catch (Exception exception)
        {
            VerifyStatus = "验证失败：" + exception.Message;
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
        VerifyStatus = "已清除。";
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
                ? "文件中没有可识别的记录（支持常见破解工具的输出与「账号,哈希[,明文]」CSV）。"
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
        int isNotCracked = _offlineEntries.Count(item => !item.IsCracked);

        OfflineSummary = $"共 {total} 条：极弱 {critical}、弱 {weak}、中 {medium}、强 {strong}、未破解 {isNotCracked}";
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
    /// 导出离线审计结论为 CSV。
    ///
    /// 导出内容只含强度特征与哈希前缀，不含明文与完整哈希。
    /// 用带 BOM 的 UTF-8，否则 Excel 打开中文会乱码。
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
}