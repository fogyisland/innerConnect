using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;

namespace InnerConnect.ViewModels;

/// <summary>
/// AD 安全体检页：只读检测域密码策略与账号风险，不做任何密码猜测。
/// </summary>
public sealed class AdAuditViewModel : ObservableObject
{
    private readonly List<AdFinding> _allFindings = new();

    /// <summary>请求视图清空密码框。仅改属性清不掉 PasswordBox 里的内容。</summary>
    public event Action? PasswordCleared;

    private string _server = string.Empty;
    private string _portText = "389";
    private bool _useCurrentAccount = true;
    private bool _useSsl;
    private string _userName = string.Empty;
    private string _password = string.Empty;
    private string _domain = string.Empty;
    private bool _isRunning;
    private string _statusMessage = "填写域控地址后开始体检。";
    private string _summaryText = "尚未体检";
    private string _severityFilter = "全部";
    private IReadOnlyList<AdFinding> _findings = Array.Empty<AdFinding>();

    public AdAuditViewModel()
    {
        RunCommand = new RelayCommand(_ => _ = RunAsync(), _ => !IsRunning);
        CancelCommand = new RelayCommand(_ => _cancellation?.Cancel(), _ => IsRunning);
        ClearPasswordCommand = new RelayCommand(_ => ClearPassword());
        SeverityFilters = new[] { "全部", "严重", "高", "中", "低", "提示" };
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

    public ICommand ClearPasswordCommand { get; }

    private void ClearPassword()
    {
        Password = string.Empty;
        PasswordCleared?.Invoke();
    }

    private CancellationTokenSource? _cancellation;

    private async Task RunAsync()
    {
        if (!int.TryParse(PortText, NumberStyles.None, CultureInfo.InvariantCulture, out int port)
            || port is < 1 or > 65535)
        {
            StatusMessage = "端口必须是 1~65535 的整数。";
            return;
        }

        if (string.IsNullOrWhiteSpace(Server))
        {
            StatusMessage = "请填写域控地址。";
            return;
        }

        if (!UseCurrentAccount && string.IsNullOrWhiteSpace(UserName))
        {
            StatusMessage = "请填写只读查询账号，或勾选“使用当前 Windows 账号”。";
            return;
        }

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        IsRunning = true;
        Findings = Array.Empty<AdFinding>();

        // Basic 绑定在明文 LDAP 上会暴露凭据。不阻断，但必须让用户看见风险。
        bool plaintextCredentials = !UseCurrentAccount && !UseSsl;
        StatusMessage = plaintextCredentials
            ? "警告：显式账号 + 非 LDAPS，凭据以明文传输。建议勾选 LDAPS；正在以只读方式查询..."
            : "正在以只读方式查询域信息...";

        AuditLoginOptions options = new()
        {
            Server = Server.Trim(),
            Port = port,
            UseCurrentWindowsAccount = UseCurrentAccount,
            UserName = UserName.Trim(),
            Password = Password,
            Domain = Domain.Trim(),
            UseSsl = UseSsl
        };

        try
        {
            AdAuditService service = new(options);
            AdAuditResult result = await Task.Run(() => service.Run(_cancellation.Token), _cancellation.Token);

            _allFindings.Clear();
            _allFindings.AddRange(result.Findings);
            ApplyFilter();

            SummaryText = $"域：{result.DomainName}    域控：{result.DomainController}\n"
                + $"用户 {result.UserCount} · 组 {result.GroupCount} · 计算机 {result.ComputerCount}\n"
                + $"发现 {result.Findings.Count} 项（严重 {Count(result, FindingSeverity.Critical)}、"
                + $"高 {Count(result, FindingSeverity.High)}、中 {Count(result, FindingSeverity.Medium)}、"
                + $"低 {Count(result, FindingSeverity.Low)}）";

            StatusMessage = _allFindings.Count == 0
                ? "体检完成，未发现明显风险项。"
                : $"体检完成，共 {_allFindings.Count} 项发现。";

            AppEvents.RaiseAdAuditCompleted(result);
            ReportDataStore.LastAdAudit = result;
            ReportDataStore.LastAdAuditAt = DateTime.Now;
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "体检已取消。";
        }
        catch (Exception exception)
        {
            StatusMessage = "体检失败：" + exception.Message;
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

    private static int Count(AdAuditResult result, FindingSeverity severity) =>
        result.Findings.Count(item => item.Severity == severity);

    private void ApplyFilter()
    {
        if (SeverityFilter == "全部")
        {
            Findings = _allFindings.ToList();
            return;
        }

        Findings = _allFindings.Where(item => item.SeverityText == SeverityFilter).ToList();
    }
}