using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using InnerConnect.Core;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 扫描结果的自动归档：扫描完成后生成 PDF 并写入历史记录。
///
/// ## 为什么扫描完就归档
///
/// 报告数据原本全在 <see cref="ReportDataStore"/>（内存）里，
/// 关掉程序就没了。用户扫完发现问题、第二天想看却找不到——
/// 这等于白扫。归档把「这一次扫描的结论」固化成文件 + 一条记录。
///
/// ## 归档什么、不归档什么
///
/// 存：PDF 文件 + 摘要（时间、类型、目标数、各级别计数、库版本）。
/// 不存：发现明细（体积大、会过期）、任何凭据。
///
/// ## 失败不能影响扫描本身
///
/// 生成 PDF 可能因磁盘满、目录只读、字体缺失失败。
/// 这些都是**次要故障**——扫描结果已经在界面上给用户看过了，
/// 不能因为存不了报告就让用户以为扫描失败。
/// </summary>
public sealed class ScanHistoryService
{
    /// <summary>扫描类型常量，与界面筛选下拉框保持一致。</summary>
    public const string TypeSecurityScan = "安全检测";
    public const string TypeVulnScan = "漏洞扫描";
    public const string TypeAdAudit = "AD 体检";

    /// <summary>手动在「安全报告」页生成的报告。</summary>
    public const string TypeManualReport = "安全评估报告";

    /// <summary>报告默认目录：程序目录下的 reports。</summary>
    public static string DefaultReportFolder =>
        Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "reports");

    /// <summary>
    /// 归档一次安全检测：仅基于当次检测结果生成专项 PDF（不混入其他模块旧数据），并持久化快照供综合汇编。
    /// </summary>
    public ScanArchiveResult ArchiveSecurityScan(
        IReadOnlyList<SecurityFinding> findings,
        IReadOnlyList<string> targets,
        string vulnDatabaseInfo,
        IReadOnlyList<string>? enabledModules = null)
    {
        IReadOnlyList<string> modules = enabledModules is { Count: > 0 }
            ? enabledModules
            : findings.Select(f => f.Module).Where(m => !string.IsNullOrWhiteSpace(m)).Distinct().ToList();

        new ReportSnapshotStore().SaveSecurityScan(findings, targets, modules);

        ScanHistoryEntry entry = new()
        {
            ScannedAt = DateTime.Now,
            ScanType = TypeSecurityScan,
            TargetSummary = SummarizeTargets(targets),
            TargetCount = targets.Count,
            VulnDatabaseInfo = vulnDatabaseInfo ?? string.Empty
        };

        foreach (SecurityFinding finding in findings)
        {
            switch (finding.Severity)
            {
                case SecuritySeverity.Critical:
                    entry.CriticalCount++;
                    break;
                case SecuritySeverity.High:
                    entry.HighCount++;
                    break;
                case SecuritySeverity.Medium:
                    entry.MediumCount++;
                    break;
                case SecuritySeverity.Low:
                    entry.LowCount++;
                    break;
                default:
                    entry.InfoCount++;
                    break;
            }
        }

        ReportInputData input = new()
        {
            SecurityFindings = findings,
            SecurityAt = entry.ScannedAt,
            SecurityTargetCount = targets.Count,
            SecurityTargets = targets,
            SecurityModules = modules
        };
        ReportOptions options = new()
        {
            IncludeAdAudit = false,
            IncludePolicyGap = false,
            IncludeAccountCompliance = false,
            IncludePasswordAudit = false,
            IncludeSecurity = true,
            ScopeDescription = Core.LocalizationService.Format(
                "L.Pdf.Scope.SecurityScanOnly", entry.TargetSummary)
        };

        return Save(entry, input, options);
    }

    /// <summary>
    /// 归档一次漏洞扫描：将 VulnMatch 转为标准发现项生成专项 PDF，并持久化快照供综合汇编。
    /// </summary>
    public ScanArchiveResult ArchiveVulnScan(
        IReadOnlyList<VulnMatch> matches,
        IReadOnlyList<HostInfo> targets)
    {
        SavedReportSnapshot saved = new ReportSnapshotStore().SaveVulnScan(matches, targets);

        ScanHistoryEntry entry = new()
        {
            ScannedAt = DateTime.Now,
            ScanType = TypeVulnScan,
            TargetSummary = SummarizeHosts(targets),
            TargetCount = targets.Count,
            VulnDatabaseInfo = DescribeVulnDatabase()
        };

        foreach (VulnMatch match in matches)
        {
            switch (match.Severity)
            {
                case VulnSeverity.Critical:
                    entry.CriticalCount++;
                    break;
                case VulnSeverity.High:
                    entry.HighCount++;
                    break;
                case VulnSeverity.Medium:
                    entry.MediumCount++;
                    break;
                case VulnSeverity.Low:
                    entry.LowCount++;
                    break;
                default:
                    entry.InfoCount++;
                    break;
            }

            if (!match.IsReliable)
            {
                entry.UncertainCount++;
            }
        }

        ReportInputData input = new()
        {
            SecurityFindings = saved.SecurityFindings,
            SecurityAt = entry.ScannedAt,
            SecurityTargetCount = targets.Count,
            SecurityTargets = saved.SecurityTargets,
            SecurityModules = saved.SecurityModules
        };
        ReportOptions options = new()
        {
            IncludeAdAudit = false,
            IncludePolicyGap = false,
            IncludeAccountCompliance = false,
            IncludePasswordAudit = false,
            IncludeSecurity = true,
            ScopeDescription = Core.LocalizationService.Format(
                "L.Pdf.Scope.VulnScanOnly", entry.TargetSummary)
        };

        return Save(entry, input, options);
    }

    /// <summary>
    /// 归档一次 AD 活动目录问题审计：落盘持久化快照并生成专项 AD 审计 PDF。
    /// </summary>
    public ScanArchiveResult ArchiveAdAudit(
        AdAuditResult audit,
        AdPolicyReadResult? policyRead,
        IReadOnlyList<AdAccountCompliance>? accounts,
        bool accountsTruncated)
    {
        new ReportSnapshotStore().SaveAdAudit(audit, policyRead, accounts, accountsTruncated);

        ScanHistoryEntry entry = new()
        {
            ScannedAt = DateTime.Now,
            ScanType = TypeAdAudit,
            TargetSummary = Core.LocalizationService.Format(
                "L.History.AdTarget", audit.DomainName, audit.DomainController),
            TargetCount = audit.UserCount,
            VulnDatabaseInfo = string.Empty
        };

        foreach (AdFinding finding in audit.Findings)
        {
            if (finding.IsUnknown)
            {
                entry.UncertainCount++;
                continue;
            }

            switch (finding.Severity)
            {
                case FindingSeverity.Critical:
                    entry.CriticalCount++;
                    break;
                case FindingSeverity.High:
                    entry.HighCount++;
                    break;
                case FindingSeverity.Medium:
                    entry.MediumCount++;
                    break;
                case FindingSeverity.Low:
                    entry.LowCount++;
                    break;
                default:
                    entry.InfoCount++;
                    break;
            }
        }

        ReportInputData input = new()
        {
            AdAudit = audit,
            AdAuditAt = entry.ScannedAt,
            PolicyRead = policyRead,
            Accounts = accounts ?? Array.Empty<AdAccountCompliance>(),
            AccountsAt = entry.ScannedAt,
            AccountsTruncated = accountsTruncated
        };
        ReportOptions options = new()
        {
            IncludeAdAudit = true,
            IncludePolicyGap = true,
            IncludeAccountCompliance = accounts is { Count: > 0 },
            IncludePasswordAudit = false,
            IncludeSecurity = false,
            OrganizationName = Core.LocalizationService.Format("L.Pdf.OrgDomain", audit.DomainName),
            ScopeDescription = Core.LocalizationService.Format(
                "L.Pdf.Scope.AdAuditOnly", audit.DomainName, audit.DomainController)
        };

        return Save(entry, input, options);
    }

    /// <summary>
    /// 生成 PDF 并写入历史。
    ///
    /// 保存失败时仍然入库（ReportPath 留空），这样用户至少能看到
    /// 「那天扫过什么、有几个高危」，不会因为存不了文件而丢整条记录。
    /// </summary>
    private static ScanArchiveResult Save(
        ScanHistoryEntry entry, ReportInputData input, ReportOptions options)
    {
        string reportPath = string.Empty;
        string error = string.Empty;

        try
        {
            reportPath = GenerateReport(entry, input, options);
            entry.ReportPath = reportPath;
        }
        catch (Exception exception)
        {
            // 次要故障：扫描结果已在界面上呈现，存不了报告不该阻断流程。
            error = exception.Message;
        }

        try
        {
            entry.Id = AppServices.Database.InsertScanHistory(entry);
        }
        catch (Exception exception)
        {
            return new ScanArchiveResult
            {
                Entry = entry,
                ReportPath = reportPath,
                Succeeded = false,
                Message = Core.LocalizationService.Format("L.History.WriteFailed", exception.Message)
            };
        }

        return new ScanArchiveResult
        {
            Entry = entry,
            ReportPath = reportPath,
            Succeeded = error.Length == 0,
            Message = error.Length == 0
                ? Core.LocalizationService.Format(
                    "L.History.ArchivedWithReport", Path.GetFileName(reportPath))
                : Core.LocalizationService.Format("L.History.ArchivedReportFailed", error)
        };
    }

    /// <summary>
    /// 按历史记录生成专项 PDF。返回文件路径。
    /// </summary>
    private static string GenerateReport(
        ScanHistoryEntry entry, ReportInputData input, ReportOptions options)
    {
        Directory.CreateDirectory(DefaultReportFolder);

        // 文件名带时间戳，避免多次扫描互相覆盖。
        string fileName = $"{entry.ScanType}_{entry.ScannedAt:yyyyMMdd_HHmmss}.pdf";
        string path = Path.Combine(DefaultReportFolder, fileName);

        PdfReportService service = new();
        service.BuildFromData(path, options, input);

        return path;
    }

    /// <summary>
    /// 归档一次手动生成的报告。
    ///
    /// ## 为什么手动生成也要归档
    ///
    /// 原先只有「扫描完成」会自动归档，而「安全报告」页手动生成的 PDF
    /// 既不进历史记录、也不在「打开上次报告」之外留痕——程序一关就找不到了。
    /// 两条路径生成的是同一份报告，只有一条被归档，用户会遇到
    /// 「我明明生成过，历史里怎么没有」。
    ///
    /// ## 报告路径由调用方给
    ///
    /// 手动生成允许用户自选保存位置，所以不能像自动归档那样拼默认目录。
    /// </summary>
    public ScanArchiveResult ArchiveManualReport(
        string reportPath, ReportSummary? explicitSummary = null, string? scopeSummary = null)
    {
        ReportSummary summary = explicitSummary ?? ReadCurrentSummary();
        IReadOnlyList<SecurityFinding> findings = ReportDataStore.LastSecurityFindings;

        ScanHistoryEntry entry = explicitSummary is not null
            ? new ScanHistoryEntry
            {
                ScannedAt = DateTime.Now,
                ScanType = TypeManualReport,
                TargetSummary = string.IsNullOrWhiteSpace(scopeSummary)
                    ? Core.LocalizationService.Get("L.History.CompiledReport")
                    : scopeSummary,
                TargetCount = explicitSummary.ModuleCount,
                CriticalCount = explicitSummary.CriticalCount,
                HighCount = explicitSummary.HighCount,
                MediumCount = explicitSummary.MediumCount,
                LowCount = explicitSummary.LowCount,
                UncertainCount = explicitSummary.UnknownCount,
                VulnDatabaseInfo = DescribeVulnDatabase(),
                ReportPath = reportPath ?? string.Empty
            }
            : new ScanHistoryEntry
            {
                ScannedAt = DateTime.Now,
                ScanType = TypeManualReport,
                TargetSummary = DescribeManualScope(findings.Count),
                TargetCount = ReportDataStore.LastSecurityTargetCount,
                CriticalCount = findings.Count(item => item.Severity == SecuritySeverity.Critical),
                HighCount = findings.Count(item => item.Severity == SecuritySeverity.High),
                MediumCount = findings.Count(item => item.Severity == SecuritySeverity.Medium),
                LowCount = findings.Count(item => item.Severity == SecuritySeverity.Low),
                InfoCount = findings.Count(item => item.Severity == SecuritySeverity.Info),
                VulnDatabaseInfo = DescribeVulnDatabase(),
                ReportPath = reportPath ?? string.Empty
            };

        // 报告已经由调用方生成好了，这里只负责写记录。
        // 记录里也要带上 AD 侧的发现数，否则历史列表会显示「无发现」。
        if (explicitSummary is null && summary.AdFindingCount > 0 && entry.CriticalCount + entry.HighCount
            + entry.MediumCount + entry.LowCount + entry.InfoCount == 0)
        {
            entry.InfoCount = summary.AdFindingCount;
        }

        try
        {
            entry.Id = AppServices.Database.InsertScanHistory(entry);
        }
        catch (Exception exception)
        {
            return new ScanArchiveResult
            {
                Entry = entry,
                ReportPath = reportPath ?? string.Empty,
                Succeeded = false,
                Message = Core.LocalizationService.Format("L.History.WriteFailed", exception.Message)
            };
        }

        return new ScanArchiveResult
        {
            Entry = entry,
            ReportPath = reportPath ?? string.Empty,
            Succeeded = true,
            Message = Core.LocalizationService.Get("L.History.ReportArchived")
        };
    }

    /// <summary>
    /// 读取当前报告数据源的规模摘要，用于手动归档时填写计数。
    ///
    /// 这一步只为「历史列表里的数字说得通」，读失败时返回空摘要，
    /// 不能因为汇总失败让报告本身白生成。
    /// </summary>
    private static ReportSummary ReadCurrentSummary()
    {
        try
        {
            return new ReportSummary
            {
                AdFindingCount = ReportDataStore.LastAdAudit?.Findings.Count ?? 0,
                AccountCount = ReportDataStore.LastAccounts.Count,
                SecurityFindingCount = ReportDataStore.LastSecurityFindings.Count
            };
        }
        catch (Exception)
        {
            return new ReportSummary();
        }
    }

    private static string DescribeManualScope(int securityFindingCount)
    {
        List<string> parts = new();

        AdAuditResult? audit = ReportDataStore.LastAdAudit;
        if (audit is not null)
        {
            parts.Add(Core.LocalizationService.Format("L.History.ManualDomain", audit.DomainName));
        }

        if (ReportDataStore.LastAccounts.Count > 0)
        {
            parts.Add(Core.LocalizationService.Format(
                "L.History.ManualAccounts", ReportDataStore.LastAccounts.Count));
        }

        if (securityFindingCount > 0)
        {
            parts.Add(Core.LocalizationService.Format(
                "L.History.ManualTargets", ReportDataStore.LastSecurityTargetCount));
        }

        return parts.Count == 0
            ? Core.LocalizationService.Get("L.History.Manual")
            : Core.LocalizationService.Format("L.History.ManualWith", string.Join(" · ", parts));
    }

    private static string SummarizeTargets(IReadOnlyList<string> targets)
    {
        if (targets.Count == 0)
        {
            return Core.LocalizationService.Get("L.History.NoTargets");
        }

        if (targets.Count == 1)
        {
            return targets[0];
        }

        return Core.LocalizationService.Format(
            "L.History.TargetsAndMore", targets[0], targets.Count);
    }

    private static string SummarizeHosts(IReadOnlyList<HostInfo> hosts)
    {
        if (hosts.Count == 0)
        {
            return Core.LocalizationService.Get("L.History.NoTargets");
        }

        if (hosts.Count == 1)
        {
            return Core.LocalizationService.Format(
                "L.History.HostWithIp", hosts[0].DisplayName, hosts[0].IpAddress);
        }

        return Core.LocalizationService.Format(
            "L.History.HostsAndMore", hosts[0].DisplayName, hosts.Count);
    }

    /// <summary>
    /// 描述漏洞库规模。
    ///
    /// 这个信息必须随报告一起存：库越旧、条目越少，
    /// 「没命中」就越不能说明「没漏洞」。
    /// </summary>
    private static string DescribeVulnDatabase()
    {
        try
        {
            int count = AppServices.Database.GetVulnEntryCount();
            if (count == 0)
            {
                // 写稳定哨兵值而不是当前语言的文案：这个值会落库，
                // 而 IsVulnDatabaseEmpty 要靠它判断——写语言相关文案的话，
                // 英文界面下新写的行会被判成「库不为空」，警示色消失。
                return Models.ScanHistoryEntry.VulnDatabaseEmptySentinel;
            }

            VulnUpdatePolicy policy = AppServices.Database.GetVulnPolicy();
            return Core.LocalizationService.Format(
                "L.History.VulnDbInfo", count, policy.LastUpdateText);
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }
}

/// <summary>归档结果。</summary>
public sealed class ScanArchiveResult
{
    public ScanHistoryEntry Entry { get; init; } = new();

    public string ReportPath { get; init; } = string.Empty;

    public bool Succeeded { get; init; }

    public string Message { get; init; } = string.Empty;
}