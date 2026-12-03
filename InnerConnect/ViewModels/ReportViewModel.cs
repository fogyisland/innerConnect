using System;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;

namespace InnerConnect.ViewModels;

/// <summary>
/// 报告页：汇总 AD 体检、账号合规与安全检测结果，生成 PDF。
/// </summary>
public sealed class ReportViewModel : ObservableObject
{
    private bool _includeAdAudit = true;
    private bool _includeAccounts = true;
    private bool _includeSecurity = true;
    private string _statusMessage = "选择要包含的模块后生成报告。";
    private string _lastReportPath = string.Empty;

    public ReportViewModel()
    {
        GenerateCommand = new RelayCommand(_ => Generate());
        RefreshSummaryCommand = new RelayCommand(_ => RefreshSummary());
        OpenLastReportCommand = new RelayCommand(_ => OpenLastReport(), _ => _lastReportPath.Length > 0);
        RefreshSummary();
    }

    public bool IncludeAdAudit
    {
        get => _includeAdAudit;
        set => Set(ref _includeAdAudit, value);
    }

    public bool IncludeAccounts
    {
        get => _includeAccounts;
        set => Set(ref _includeAccounts, value);
    }

    public bool IncludeSecurity
    {
        get => _includeSecurity;
        set => Set(ref _includeSecurity, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => Set(ref _statusMessage, value);
    }

    public string SummaryText { get; private set; } = string.Empty;

    public RelayCommand GenerateCommand { get; }

    public ICommand RefreshSummaryCommand { get; }

    public RelayCommand OpenLastReportCommand { get; }

    public void RefreshSummary()
    {
        AdAuditResult? audit = ReportDataStore.LastAdAudit;
        int accountCount = ReportDataStore.LastAccounts.Count;
        int risky = 0;
        foreach (AdAccountCompliance account in ReportDataStore.LastAccounts)
        {
            if (account.Enabled && account.Risks.Count > 0)
            {
                risky++;
            }
        }

        int security = ReportDataStore.LastSecurityFindings.Count;

        List<string> parts = new();
        parts.Add(audit is null
            ? "AD 体检：未执行"
            : $"AD 体检：{audit.Findings.Count} 项发现（{ReportDataStore.LastAdAuditAt:MM-dd HH:mm}）");
        parts.Add(accountCount == 0
            ? "账号合规：未读取"
            : $"账号合规：{accountCount} 个账号，{risky} 个有风险");
        parts.Add(security == 0
            ? "安全检测：未执行"
            : $"安全检测：{security} 项发现（{ReportDataStore.LastSecurityTargetCount} 个目标）");

        SummaryText = string.Join("    |    ", parts);
        OnPropertyChanged(nameof(SummaryText));

        IncludeAdAudit = audit is not null;
        IncludeAccounts = accountCount > 0;
        IncludeSecurity = security > 0;
    }

    private void Generate()
    {
        if (!IncludeAdAudit && !IncludeAccounts && !IncludeSecurity)
        {
            StatusMessage = "请至少选择一个要包含的模块。";
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = "保存安全评估报告",
            Filter = "PDF 文件 (*.pdf)|*.pdf",
            FileName = $"安全评估报告_{DateTime.Now:yyyyMMdd_HHmmss}.pdf"
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            StatusMessage = "正在生成 PDF...";
            PdfReportService service = new();
            ReportSummary summary = service.Build(dialog.FileName, new ReportOptions
            {
                IncludeAdAudit = IncludeAdAudit,
                IncludeAccountCompliance = IncludeAccounts,
                IncludeSecurity = IncludeSecurity
            });

            _lastReportPath = dialog.FileName;
            OpenLastReportCommand.RaiseCanExecuteChanged();
            StatusMessage = $"报告已生成：{dialog.FileName}（涵盖 {summary.ModuleCount} 个模块）";
        }
        catch (Exception exception)
        {
            StatusMessage = "生成失败：" + exception.Message;
        }
    }

    private void OpenLastReport()
    {
        if (_lastReportPath.Length == 0)
        {
            return;
        }

        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = _lastReportPath,
                UseShellExecute = true
            });
        }
        catch (Exception exception)
        {
            StatusMessage = "无法打开报告：" + exception.Message;
        }
    }
}