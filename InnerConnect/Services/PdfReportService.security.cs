using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using InnerConnect.Models;
using QuestPDF.Fluent;
using QuestPDF.Infrastructure;

namespace InnerConnect.Services;

/// <summary>
/// PdfReportService 分片 —— 主机与网络资产安全检测明细、动态整改计划与复核签字章节。
/// </summary>
public sealed partial class PdfReportService
{
    // ---------- 六、主机与网络资产安全检测明细 ----------

    private static void ComposeSecuritySection(IContainer container, ReportSnapshot snapshot, int sectionNo)
    {
        container.Column(column =>
        {
            column.Spacing(8);
            SectionTitle(column, Core.LocalizationService.Format(
                "L.Pdf.SectionTitleFormat",
                ChineseNumber(sectionNo),
                Core.LocalizationService.Get("L.Pdf.Section.Security")));

            column.Item().Text(
                    Core.LocalizationService.Format(
                        "L.Pdf.Security.Summary",
                        snapshot.SecurityTargetCount,
                        snapshot.SecurityFindings.Count,
                        snapshot.SecurityModules.Count > 0
                            ? Core.LocalizationService.Format(
                                "L.Pdf.Security.Modules",
                                string.Join(
                                    Core.LocalizationService.Get("L.Common.ListSeparator"),
                                    snapshot.SecurityModules.Select(LocalizationModules.DisplayText)))
                            : Core.LocalizationService.Get("L.Pdf.Security.NoModules")))
                .FontSize(8.5f).FontColor("#475569");

            // 按检测模块分布概览表
            var moduleStats = snapshot.SecurityFindings
                .GroupBy(f => f.Module)
                .Select(g => new
                {
                    Module = g.Key,
                    Critical = g.Count(x => x.Severity == SecuritySeverity.Critical),
                    High = g.Count(x => x.Severity == SecuritySeverity.High),
                    Medium = g.Count(x => x.Severity == SecuritySeverity.Medium),
                    Low = g.Count(x => x.Severity == SecuritySeverity.Low),
                    Info = g.Count(x => x.Severity == SecuritySeverity.Info),
                    Total = g.Count()
                })
                .OrderByDescending(x => x.Critical)
                .ThenByDescending(x => x.High)
                .ThenByDescending(x => x.Total)
                .ToList();

            if (moduleStats.Count > 0)
            {
                column.Item().Table(table =>
                {
                    table.ColumnsDefinition(columns =>
                    {
                        columns.RelativeColumn(2.4f);
                        columns.ConstantColumn(44);
                        columns.ConstantColumn(44);
                        columns.ConstantColumn(44);
                        columns.ConstantColumn(44);
                        columns.ConstantColumn(44);
                        columns.ConstantColumn(52);
                    });

                    table.Header(header =>
                    {
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Security.TableModule"));
                        header.Cell().Element(TableHeaderCell).AlignCenter()
                            .Text(Core.LocalizationService.Get("L.Pdf.Card.Critical"));
                        header.Cell().Element(TableHeaderCell).AlignCenter()
                            .Text(Core.LocalizationService.Get("L.Common.Severity.High"));
                        header.Cell().Element(TableHeaderCell).AlignCenter()
                            .Text(Core.LocalizationService.Get("L.Common.Severity.Medium"));
                        header.Cell().Element(TableHeaderCell).AlignCenter()
                            .Text(Core.LocalizationService.Get("L.Common.Severity.Low"));
                        header.Cell().Element(TableHeaderCell).AlignCenter()
                            .Text(Core.LocalizationService.Get("L.Common.Severity.Info"));
                        header.Cell().Element(TableHeaderCell).AlignCenter()
                            .Text(Core.LocalizationService.Get("L.Pdf.Security.TableTotal"));
                    });

                    foreach (var stat in moduleStats)
                    {
                        table.Cell().Element(TableCell)
                            .Text(LocalizationModules.DisplayText(stat.Module)).SemiBold();
                        table.Cell().Element(TableCell).AlignCenter().Text(stat.Critical.ToString(CultureInfo.InvariantCulture))
                            .FontColor(stat.Critical > 0 ? "#DC2626" : "#94A3B8");
                        table.Cell().Element(TableCell).AlignCenter().Text(stat.High.ToString(CultureInfo.InvariantCulture))
                            .FontColor(stat.High > 0 ? "#EA580C" : "#94A3B8");
                        table.Cell().Element(TableCell).AlignCenter().Text(stat.Medium.ToString(CultureInfo.InvariantCulture))
                            .FontColor(stat.Medium > 0 ? "#D97706" : "#94A3B8");
                        table.Cell().Element(TableCell).AlignCenter().Text(stat.Low.ToString(CultureInfo.InvariantCulture))
                            .FontColor(stat.Low > 0 ? "#2563EB" : "#94A3B8");
                        table.Cell().Element(TableCell).AlignCenter().Text(stat.Info.ToString(CultureInfo.InvariantCulture))
                            .FontColor("#64748B");
                        table.Cell().Element(TableCell).AlignCenter().Text(stat.Total.ToString(CultureInfo.InvariantCulture)).SemiBold();
                    }
                });
            }

            // 漏洞比对准确性声明
            List<SecurityFinding> vulnFindings = snapshot.SecurityFindings
                .Where(item => item.Module == VulnScanScanner.ModuleName)
                .ToList();
            if (vulnFindings.Count > 0)
            {
                // 统计走 IsUncertain 这个机器可读标记，不看 Item 文本——
                // Item 是随语言变化的显示文案，拿它统计会在英文报告里静默变成 0。
                // 旧快照没有这个字段（null），才退回按文本判断。
                int uncertain = vulnFindings.Count(item =>
                    item.IsUncertain ?? item.Item.Contains("需人工确认", StringComparison.Ordinal));

                column.Item().Background("#FFFBEB").Border(1).BorderColor("#FDE68A")
                    .BorderLeft(3).BorderColor("#A8712A").Padding(7)
                    .Text(Core.LocalizationService.Format(
                        "L.Pdf.Security.VulnNote", vulnFindings.Count, uncertain))
                    .FontSize(8).FontColor("#78350F");
            }

            // 按严重级别展开完整明细（保留目标、模块、检测项、检测证据 Evidence、整改建议 Recommendation）
            foreach (SecuritySeverity severity in SeverityOrder)
            {
                List<SecurityFinding> items = snapshot.SecurityFindings
                    .Where(item => item.Severity == severity)
                    .ToList();
                if (items.Count == 0)
                {
                    continue;
                }

                // 标题用显示文本（随语言变化），分组用枚举（稳定）。
                string severityLabel = Core.LocalizationService.Get(SeverityResourceKey(severity));

                column.Item().PaddingTop(6).Text(
                        Core.LocalizationService.Format(
                            "L.Pdf.Security.LevelHeading", severityLabel, items.Count))
                    .FontSize(9.8f).SemiBold().FontColor(SeverityColor(severity));

                // 严重/高/中级使用含完整证据与整改建议的 5 列表格；低/提示使用紧凑 4 列表格保留证据
                column.Item().Table(table =>
                {
                    table.ColumnsDefinition(columns =>
                    {
                        columns.RelativeColumn(1.4f);
                        columns.RelativeColumn(1.3f);
                        columns.RelativeColumn(2.1f);
                        columns.RelativeColumn(2.3f);
                        columns.RelativeColumn(2.3f);
                    });

                    table.Header(header =>
                    {
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Security.TableTarget"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Table.Module"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Security.TableIssue"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Security.TableEvidence"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Security.TableAction"));
                    });

                    int limit = severity is SecuritySeverity.Critical or SecuritySeverity.High
                        ? 200
                        : 120;
                    foreach (SecurityFinding finding in items.Take(limit))
                    {
                        table.Cell().Element(TableCell).Text(finding.Target).SemiBold().FontSize(7.8f);

                        // 模块名是业务数据（原值用于分组与匹配），这里显示本地化文本。
                        table.Cell().Element(TableCell)
                            .Text(Core.LocalizationService.GetModuleDisplayText(finding.Module))
                            .FontSize(7.8f);

                        table.Cell().Element(TableCell).Text(finding.Item).FontSize(7.8f);
                        table.Cell().Element(TableCell).Text(string.IsNullOrWhiteSpace(finding.Evidence) ? "-" : finding.Evidence)
                            .FontSize(7.6f).FontColor("#334155");
                        table.Cell().Element(TableCell).Text(string.IsNullOrWhiteSpace(finding.Recommendation) ? "-" : finding.Recommendation)
                            .FontSize(7.6f).FontColor("#0F294A");
                    }
                });

                int cap = severity is SecuritySeverity.Critical or SecuritySeverity.High
                    ? 200
                    : 120;
                if (items.Count > cap)
                {
                    column.Item().Text(Core.LocalizationService.Format(
                            "L.Pdf.Security.Truncated", items.Count, cap))
                        .FontSize(7.6f).FontColor("#64748B");
                }
            }
        });
    }

    // ---------- 七、动态整改计划与复测跟踪表 ----------

    private static void ComposeRemediationSection(IContainer container, ReportSnapshot snapshot, int sectionNo)
    {
        container.Column(column =>
        {
            column.Spacing(8);
            SectionTitle(column, Core.LocalizationService.Format(
                "L.Pdf.SectionTitleFormat",
                ChineseNumber(sectionNo),
                Core.LocalizationService.Get("L.Pdf.Remediation.Title")));

            if (snapshot.Remediations.Count == 0)
            {
                column.Item().Text(Core.LocalizationService.Get("L.Pdf.Remediation.None"))
                    .FontSize(9).FontColor("#15803D");
            }
            else
            {
                int p0 = snapshot.Remediations.Count(r => r.Priority == "P0");
                int p1 = snapshot.Remediations.Count(r => r.Priority == "P1");
                int p2 = snapshot.Remediations.Count(r => r.Priority == "P2");

                column.Item().Text(
                        Core.LocalizationService.Format(
                            "L.Pdf.Remediation.Summary",
                            snapshot.Remediations.Count, p0, p1, p2))
                    .FontSize(8.5f).FontColor("#475569");

                column.Item().Table(table =>
                {
                    table.ColumnsDefinition(columns =>
                    {
                        columns.ConstantColumn(44);
                        columns.ConstantColumn(32);
                        columns.RelativeColumn(2.1f);
                        columns.RelativeColumn(1.6f);
                        columns.RelativeColumn(2.6f);
                        columns.ConstantColumn(54);
                        columns.ConstantColumn(48);
                    });

                    table.Header(header =>
                    {
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Remediation.TableId"));
                        header.Cell().Element(TableHeaderCell).AlignCenter()
                            .Text(Core.LocalizationService.Get("L.Pdf.Remediation.TableLevel"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Remediation.TableItem"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Remediation.TableScope"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Remediation.TableAction"));
                        header.Cell().Element(TableHeaderCell).AlignCenter()
                            .Text(Core.LocalizationService.Get("L.Pdf.Remediation.TableDeadline"));
                        header.Cell().Element(TableHeaderCell).AlignCenter()
                            .Text(Core.LocalizationService.Get("L.Pdf.Remediation.TableRetest"));
                    });

                    foreach (RemediationItem item in snapshot.Remediations.Take(100))
                    {
                        // 优先级是数据（P0/P1/P2），配色按它判断，不看显示文本。
                        string priorityColor = item.Priority == "P0" ? "#DC2626"
                            : item.Priority == "P1" ? "#EA580C"
                            : "#2563EB";

                        table.Cell().Element(TableCell).Text(item.Id).FontSize(7.6f).SemiBold();
                        table.Cell().Element(TableCell).AlignCenter().Text(item.Priority).FontSize(8).Bold().FontColor(priorityColor);
                        table.Cell().Element(TableCell).Column(c =>
                        {
                            c.Item().Text(item.Title).FontSize(7.8f).SemiBold();
                            c.Item().Text($"{item.Source} · {item.SeverityText}").FontSize(7.1f).FontColor("#64748B");
                        });
                        table.Cell().Element(TableCell).Text(item.AffectedSummary).FontSize(7.6f).FontColor("#334155");
                        table.Cell().Element(TableCell).Text(item.Action).FontSize(7.6f).FontColor("#0F294A");
                        table.Cell().Element(TableCell).AlignCenter().Text(item.SlaText).FontSize(7.5f);
                        table.Cell().Element(TableCell).AlignCenter()
                            .Text(Core.LocalizationService.Get("L.Pdf.Remediation.Closed"))
                            .FontSize(7.5f).FontColor("#64748B");
                    }
                });
            }

            // 正式审批与复核签字区
            column.Item().PaddingTop(14)
                .Text(Core.LocalizationService.Get("L.Pdf.Signoff.Title"))
                .FontSize(9.5f).SemiBold().FontColor("#1E3A5F");
            column.Item().Table(table =>
            {
                table.ColumnsDefinition(columns =>
                {
                    columns.RelativeColumn();
                    columns.RelativeColumn();
                    columns.RelativeColumn();
                });

                table.Header(header =>
                {
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Signoff.Assessor"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Signoff.Ops"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Signoff.Security"));
                });

                string signature = Core.LocalizationService.Get("L.Pdf.Signoff.Signature");
                table.Cell().Border(0.5f).BorderColor("#CBD5E1").Height(48).Padding(6)
                    .AlignBottom()
                    .Text(Core.LocalizationService.Format(
                        "L.Pdf.Signoff.Executor", snapshot.AssessorName))
                    .FontSize(7.5f).FontColor("#64748B");
                table.Cell().Border(0.5f).BorderColor("#CBD5E1").Height(48).Padding(6)
                    .AlignBottom().Text(signature).FontSize(7.5f).FontColor("#64748B");
                table.Cell().Border(0.5f).BorderColor("#CBD5E1").Height(48).Padding(6)
                    .AlignBottom().Text(signature).FontSize(7.5f).FontColor("#64748B");
            });

            column.Item().PaddingTop(6)
                .Text(Core.LocalizationService.Get("L.Pdf.Signoff.Note"))
                .FontSize(7.5f).FontColor("#64748B");
        });
    }

    // ---------- 动态整改计划聚合（纯函数，PDF 与 CSV 共用同一套逻辑） ----------

    internal static List<RemediationItem> BuildRemediationPlan(
        AdAuditResult? adAudit,
        IReadOnlyList<SecurityFinding> securityFindings,
        IReadOnlyList<OfflineAuditEntry> offlineEntries,
        IReadOnlyList<PolicyGapResult> policyGaps)
    {
        List<(int SortRank, RemediationItem Item)> raw = new();

        // 1. AD 审计发现（排除 Info 与 Unknown）
        if (adAudit is not null)
        {
            foreach (AdFinding finding in adAudit.Findings)
            {
                if (finding.IsUnknown || finding.Severity == FindingSeverity.Info)
                {
                    continue;
                }

                (string priority, string sla, int rank) = MapAdPriority(finding.Severity);
                string affected = finding.AffectedItems.Count > 0
                    ? FormatAffectedPreview(finding.AffectedItems)
                    : Core.LocalizationService.Format(
                        "L.Pdf.Rem.SourceAdDomain", adAudit.DomainName);

                raw.Add((rank, new RemediationItem
                {
                    Priority = priority,
                    SlaText = sla,
                    // Category 是分组键（原值不翻译），显示走映射。
                    Source = Core.LocalizationService.Format(
                        "L.Pdf.Remediation.SourceAd",
                        LocalizationAdCategories.DisplayText(finding.Category)),
                    SeverityText = finding.SeverityText,
                    Title = finding.Title,
                    AffectedCount = Math.Max(1, finding.AffectedItems.Count),
                    AffectedSummary = affected,
                    Evidence = finding.Detail,
                    Action = string.IsNullOrWhiteSpace(finding.Recommendation)
                        ? Core.LocalizationService.Get("L.Pdf.Remediation.AdFallback")
                        : finding.Recommendation
                }));
            }
        }

        // 2. 主机安全检测：按 (模块, 级别, 问题标题) 去重聚合，避免 50 台主机刷出 50 条重复建议
        var groupedSecurity = securityFindings
            .Where(f => f.Severity != SecuritySeverity.Info)
            .GroupBy(f => (f.Module, f.Severity, f.Item));

        foreach (var group in groupedSecurity)
        {
            (string priority, string sla, int rank) = MapSecurityPriority(group.Key.Severity);
            List<string> targets = group.Select(x => x.Target)
                .Where(t => !string.IsNullOrWhiteSpace(t))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            SecurityFinding first = group.First();

            raw.Add((rank, new RemediationItem
            {
                Priority = priority,
                SlaText = sla,
                // Module 是去重分组键（原值不翻译），显示走映射。
                Source = Core.LocalizationService.Format(
                    "L.Pdf.Remediation.SourceSecurity",
                    Core.LocalizationService.GetModuleDisplayText(group.Key.Module)),
                SeverityText = first.SeverityText,
                Title = group.Key.Item,
                AffectedCount = Math.Max(1, targets.Count),
                AffectedSummary = targets.Count == 0 ? "-" : FormatAffectedPreview(targets),
                Evidence = first.Evidence,
                Action = string.IsNullOrWhiteSpace(first.Recommendation)
                    ? Core.LocalizationService.Get("L.Pdf.Remediation.SecurityFallback")
                    : first.Recommendation
            }));
        }

        // 3. 离线/口令强度审计：聚合极弱/弱口令为整改项
        List<OfflineAuditEntry> criticalPwd = offlineEntries
            .Where(e => e.IsCracked && e.Strength == PasswordStrength.Critical)
            .ToList();
        if (criticalPwd.Count > 0)
        {
            raw.Add((1, new RemediationItem
            {
                Priority = "P0",
                SlaText = Core.LocalizationService.Get("L.Pdf.Remediation.SlaImmediate"),
                Source = Core.LocalizationService.Get("L.Pdf.Remediation.SourcePassword"),
                SeverityText = Core.LocalizationService.Get("L.Common.Severity.Critical"),
                Title = Core.LocalizationService.Format(
                    "L.Pdf.Rem.CriticalPasswordTitle", criticalPwd.Count),
                AffectedCount = criticalPwd.Count,
                AffectedSummary = FormatAffectedPreview(criticalPwd.Select(x => x.Account).ToList()),
                Evidence = Core.LocalizationService.Get("L.Pdf.Rem.CriticalPasswordEvidence"),
                Action = Core.LocalizationService.Get("L.Pdf.Rem.CriticalPasswordAction")
            }));
        }

        List<OfflineAuditEntry> weakPwd = offlineEntries
            .Where(e => e.IsCracked && e.Strength == PasswordStrength.Weak)
            .ToList();
        if (weakPwd.Count > 0)
        {
            raw.Add((2, new RemediationItem
            {
                Priority = "P1",
                SlaText = Core.LocalizationService.Get("L.Pdf.Rem.Sla7Days"),
                Source = Core.LocalizationService.Get("L.Pdf.Remediation.SourcePassword"),
                SeverityText = Core.LocalizationService.Get("L.Common.Severity.High"),
                Title = Core.LocalizationService.Format(
                    "L.Pdf.Rem.WeakPasswordTitle", weakPwd.Count),
                AffectedCount = weakPwd.Count,
                AffectedSummary = FormatAffectedPreview(weakPwd.Select(x => x.Account).ToList()),
                Evidence = Core.LocalizationService.Get("L.Pdf.Rem.WeakPasswordEvidence"),
                Action = Core.LocalizationService.Get("L.Pdf.Rem.WeakPasswordAction")
            }));
        }

        // 4. 无法判定的高优先级盲区（如策略读不到/用户无法枚举）：补一条核查动作，防止遗忘
        int unknownCount = (adAudit?.Findings.Count(f => f.IsUnknown) ?? 0)
            + policyGaps.Count(g => g.IsUnknown);
        if (unknownCount > 0)
        {
            raw.Add((4, new RemediationItem
            {
                Priority = "P2",
                SlaText = Core.LocalizationService.Get("L.Pdf.Rem.SlaReview"),
                Source = Core.LocalizationService.Get("L.Pdf.Rem.SourceCoverage"),
                SeverityText = Core.LocalizationService.Get("L.Common.Severity.Unknown"),
                Title = Core.LocalizationService.Format("L.Pdf.Rem.UnknownTitle", unknownCount),
                AffectedCount = unknownCount,
                AffectedSummary = Core.LocalizationService.Get("L.Pdf.Rem.UnknownScope"),
                Evidence = Core.LocalizationService.Get("L.Pdf.Rem.UnknownEvidence"),
                Action = Core.LocalizationService.Get("L.Pdf.Rem.UnknownAction")
            }));
        }

        List<RemediationItem> ordered = raw
            .OrderBy(x => x.SortRank)
            .ThenByDescending(x => x.Item.AffectedCount)
            .ThenBy(x => x.Item.Source, StringComparer.Ordinal)
            .Select((x, index) =>
            {
                x.Item.Id = $"REM-{index + 1:D3}";
                return x.Item;
            })
            .ToList();

        return ordered;
    }

    private static (string Priority, string Sla, int Rank) MapAdPriority(FindingSeverity severity) => severity switch
    {
        FindingSeverity.Critical => ("P0", Core.LocalizationService.Get("L.Pdf.Remediation.SlaImmediate"), 0),
        FindingSeverity.High => ("P1", Core.LocalizationService.Get("L.Pdf.Rem.Sla7Days"), 1),
        FindingSeverity.Medium => ("P2", Core.LocalizationService.Get("L.Pdf.Rem.Sla30Days"), 2),
        _ => ("P2", Core.LocalizationService.Get("L.Pdf.Rem.SlaPlan"), 3)
    };

    private static (string Priority, string Sla, int Rank) MapSecurityPriority(SecuritySeverity severity) => severity switch
    {
        SecuritySeverity.Critical => ("P0", Core.LocalizationService.Get("L.Pdf.Remediation.SlaImmediate"), 0),
        SecuritySeverity.High => ("P1", Core.LocalizationService.Get("L.Pdf.Rem.Sla7Days"), 1),
        SecuritySeverity.Medium => ("P2", Core.LocalizationService.Get("L.Pdf.Rem.Sla30Days"), 2),
        _ => ("P2", Core.LocalizationService.Get("L.Pdf.Rem.SlaPlan"), 3)
    };

    private static string FormatAffectedPreview(IReadOnlyList<string> items)
    {
        List<string> head = items.Where(x => !string.IsNullOrWhiteSpace(x)).Take(5).ToList();
        if (head.Count == 0)
        {
            return "-";
        }

        int extra = items.Count - head.Count;
        string joined = string.Join(
            Core.LocalizationService.Get("L.Common.ListSeparator"), head);
        return extra > 0
            ? Core.LocalizationService.Format("L.Pdf.Rem.MoreItems", joined, items.Count)
            : joined;
    }
}
