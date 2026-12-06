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

    /// <summary>报告默认目录：程序目录下的 reports。</summary>
    public static string DefaultReportFolder =>
        Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "reports");

    /// <summary>
    /// 归档一次安全检测。
    /// </summary>
    /// <param name="findings">本次检测的全部发现。</param>
    /// <param name="targets">目标列表（用于生成摘要文案）。</param>
    /// <param name="vulnDatabaseInfo">漏洞库规模信息，可为空。</param>
    public ScanArchiveResult ArchiveSecurityScan(
        IReadOnlyList<SecurityFinding> findings,
        IReadOnlyList<string> targets,
        string vulnDatabaseInfo)
    {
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

        return Save(entry);
    }

    /// <summary>
    /// 归档一次漏洞扫描。
    ///
    /// 这里的计数口径与安全检测不同：漏洞按 CVSS 分级，
    /// 「需人工确认」的命中单独统计——它们不是「确认存在」，
    /// 混进高危数会夸大风险。
    /// </summary>
    public ScanArchiveResult ArchiveVulnScan(
        IReadOnlyList<VulnMatch> matches,
        IReadOnlyList<HostInfo> targets)
    {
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

        return Save(entry);
    }

    /// <summary>
    /// 生成 PDF 并写入历史。
    ///
    /// 保存失败时仍然入库（ReportPath 留空），这样用户至少能看到
    /// 「那天扫过什么、有几个高危」，不会因为存不了文件而丢整条记录。
    /// </summary>
    private static ScanArchiveResult Save(ScanHistoryEntry entry)
    {
        string reportPath = string.Empty;
        string error = string.Empty;

        try
        {
            reportPath = GenerateReport(entry);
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
                Message = "历史记录写入失败：" + exception.Message
            };
        }

        return new ScanArchiveResult
        {
            Entry = entry,
            ReportPath = reportPath,
            Succeeded = error.Length == 0,
            Message = error.Length == 0
                ? $"已归档并生成报告：{Path.GetFileName(reportPath)}"
                : $"已归档，但报告生成失败：{error}"
        };
    }

    /// <summary>
    /// 按历史记录生成 PDF。返回文件路径。
    /// </summary>
    private static string GenerateReport(ScanHistoryEntry entry)
    {
        Directory.CreateDirectory(DefaultReportFolder);

        // 文件名带时间戳，避免多次扫描互相覆盖。
        string fileName = $"{entry.ScanType}_{entry.ScannedAt:yyyyMMdd_HHmmss}.pdf";
        string path = Path.Combine(DefaultReportFolder, fileName);

        PdfReportService service = new();
        service.Build(path, new ReportOptions
        {
            IncludeAdAudit = true,
            IncludeAccountCompliance = true,
            IncludeSecurity = true
        });

        return path;
    }

    private static string SummarizeTargets(IReadOnlyList<string> targets)
    {
        if (targets.Count == 0)
        {
            return "无目标";
        }

        if (targets.Count == 1)
        {
            return targets[0];
        }

        return $"{targets[0]} 等 {targets.Count} 个目标";
    }

    private static string SummarizeHosts(IReadOnlyList<HostInfo> hosts)
    {
        if (hosts.Count == 0)
        {
            return "无目标";
        }

        if (hosts.Count == 1)
        {
            return $"{hosts[0].DisplayName}（{hosts[0].IpAddress}）";
        }

        return $"{hosts[0].DisplayName} 等 {hosts.Count} 台主机";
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
}

/// <summary>归档结果。</summary>
public sealed class ScanArchiveResult
{
    public ScanHistoryEntry Entry { get; init; } = new();

    public string ReportPath { get; init; } = string.Empty;

    public bool Succeeded { get; init; }

    public string Message { get; init; } = string.Empty;
}