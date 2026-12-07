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
            SectionTitle(column, $"{ChineseNumber(sectionNo)}、主机与网络资产安全检测明细");

            column.Item().Text(
                    $"共扫描目标 {snapshot.SecurityTargetCount} 个，检出 {snapshot.SecurityFindings.Count} 项发现"
                    + (snapshot.SecurityModules.Count > 0 ? $"（模块：{string.Join("、", snapshot.SecurityModules)}）。" : "。"))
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
                        header.Cell().Element(TableHeaderCell).Text("检测模块");
                        header.Cell().Element(TableHeaderCell).AlignCenter().Text("严重");
                        header.Cell().Element(TableHeaderCell).AlignCenter().Text("高");
                        header.Cell().Element(TableHeaderCell).AlignCenter().Text("中");
                        header.Cell().Element(TableHeaderCell).AlignCenter().Text("低");
                        header.Cell().Element(TableHeaderCell).AlignCenter().Text("提示");
                        header.Cell().Element(TableHeaderCell).AlignCenter().Text("合计");
                    });

                    foreach (var stat in moduleStats)
                    {
                        table.Cell().Element(TableCell).Text(stat.Module).SemiBold();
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
                int uncertain = vulnFindings.Count(item => item.Item.Contains("需人工确认", StringComparison.Ordinal));
                column.Item().Background("#FFFBEB").Border(1).BorderColor("#FDE68A")
                    .BorderLeft(3).BorderColor("#A8712A").Padding(7)
                    .Text($"已知漏洞比对说明：共 {vulnFindings.Count} 项，其中 {uncertain} 项标注「需人工确认」。"
                        + "版本号命中不等于漏洞确认存在（发行版可能已 backport 修复，且网络探测无法获取 Windows KB 修订号），处置前请在目标主机核实实际补丁状态。")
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
                        $"▶ {severityLabel}{Core.LocalizationService.Get("L.Report.LevelSuffix")}（{items.Count}）")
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
                        header.Cell().Element(TableHeaderCell).Text("目标");
                        header.Cell().Element(TableHeaderCell).Text("模块");
                        header.Cell().Element(TableHeaderCell).Text("发现问题");
                        header.Cell().Element(TableHeaderCell).Text("检测证据");
                        header.Cell().Element(TableHeaderCell).Text("整改建议");
                    });

                    int limit = severity is SecuritySeverity.Critical or SecuritySeverity.High
                        ? 200
                        : 120;
                    foreach (SecurityFinding finding in items.Take(limit))
                    {
                        table.Cell().Element(TableCell).Text(finding.Target).SemiBold().FontSize(7.8f);
                        table.Cell().Element(TableCell).Text(finding.Module).FontSize(7.8f);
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
                    column.Item().Text($"该级别共 {items.Count} 项，为控制篇幅仅展示前 {cap} 项；完整明细请在「安全检测」页或整改台账 CSV 中查看。")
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
            SectionTitle(column, $"{ChineseNumber(sectionNo)}、整改计划与复测跟踪表");

            if (snapshot.Remediations.Count == 0)
            {
                column.Item().Text("本次检查未检出需要立项整改的中高危风险项。建议按季度执行周期性复查与补丁核验。")
                    .FontSize(9).FontColor("#15803D");
            }
            else
            {
                int p0 = snapshot.Remediations.Count(r => r.Priority == "P0");
                int p1 = snapshot.Remediations.Count(r => r.Priority == "P1");
                int p2 = snapshot.Remediations.Count(r => r.Priority == "P2");

                column.Item().Text(
                        $"以下整改清单由本次真实检出项自动去重聚合生成（共 {snapshot.Remediations.Count} 项：P0 立即处置 {p0} 项、P1 7日内完成 {p1} 项、P2 30日内完成 {p2} 项）。")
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
                        header.Cell().Element(TableHeaderCell).Text("编号");
                        header.Cell().Element(TableHeaderCell).AlignCenter().Text("级别");
                        header.Cell().Element(TableHeaderCell).Text("风险事项");
                        header.Cell().Element(TableHeaderCell).Text("影响范围");
                        header.Cell().Element(TableHeaderCell).Text("整改措施");
                        header.Cell().Element(TableHeaderCell).AlignCenter().Text("建议时限");
                        header.Cell().Element(TableHeaderCell).AlignCenter().Text("复测状态");
                    });

                    foreach (RemediationItem item in snapshot.Remediations.Take(100))
                    {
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
                        table.Cell().Element(TableCell).AlignCenter().Text("☐ 已闭环").FontSize(7.5f).FontColor("#64748B");
                    }
                });
            }

            // 正式审批与复核签字区
            column.Item().PaddingTop(14).Text("报告确认与整改复核签字").FontSize(9.5f).SemiBold().FontColor("#1E3A5F");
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
                    header.Cell().Element(TableHeaderCell).Text("检查执行人签字 / 日期");
                    header.Cell().Element(TableHeaderCell).Text("系统运维负责人确认 / 日期");
                    header.Cell().Element(TableHeaderCell).Text("安全管理审核 / 日期");
                });

                table.Cell().Border(0.5f).BorderColor("#CBD5E1").Height(48).Padding(6)
                    .AlignBottom().Text($"执行人：{snapshot.AssessorName}").FontSize(7.5f).FontColor("#64748B");
                table.Cell().Border(0.5f).BorderColor("#CBD5E1").Height(48).Padding(6)
                    .AlignBottom().Text("签字：").FontSize(7.5f).FontColor("#64748B");
                table.Cell().Border(0.5f).BorderColor("#CBD5E1").Height(48).Padding(6)
                    .AlignBottom().Text("签字：").FontSize(7.5f).FontColor("#64748B");
            });

            column.Item().PaddingTop(6).Text(
                    "附注：本报告基于只读采集结果自动生成，未对目标系统做任何修改，不包含任何账号密码明文或完整哈希值。")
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
                    : $"域 {adAudit.DomainName}";

                raw.Add((rank, new RemediationItem
                {
                    Priority = priority,
                    SlaText = sla,
                    Source = $"AD 审计 / {finding.Category}",
                    SeverityText = finding.SeverityText,
                    Title = finding.Title,
                    AffectedCount = Math.Max(1, finding.AffectedItems.Count),
                    AffectedSummary = affected,
                    Evidence = finding.Detail,
                    Action = string.IsNullOrWhiteSpace(finding.Recommendation) ? "对照 AD 安全基线修复" : finding.Recommendation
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
                Source = $"安全检测 / {group.Key.Module}",
                SeverityText = first.SeverityText,
                Title = group.Key.Item,
                AffectedCount = Math.Max(1, targets.Count),
                AffectedSummary = targets.Count == 0 ? "-" : FormatAffectedPreview(targets),
                Evidence = first.Evidence,
                Action = string.IsNullOrWhiteSpace(first.Recommendation) ? "核查受影响资产配置并加固" : first.Recommendation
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
                SlaText = "立即处置",
                Source = "口令强度审计",
                SeverityText = "严重",
                Title = $"发现 {criticalPwd.Count} 个极弱口令账号",
                AffectedCount = criticalPwd.Count,
                AffectedSummary = FormatAffectedPreview(criticalPwd.Select(x => x.Account).ToList()),
                Evidence = "离线审计命中极弱口令（如过短、纯数字、含账号名或常见弱模式），报告已脱敏隐藏原文。",
                Action = "立即通知受影响账号强制重置为 14 位以上高强度口令，并在改密环节启用弱口令拦截。"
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
                SlaText = "7 日内",
                Source = "口令强度审计",
                SeverityText = "高",
                Title = $"发现 {weakPwd.Count} 个弱口令账号",
                AffectedCount = weakPwd.Count,
                AffectedSummary = FormatAffectedPreview(weakPwd.Select(x => x.Account).ToList()),
                Evidence = "离线审计命中弱口令（字符集单一或易被字典猜解），报告已脱敏隐藏原文。",
                Action = "在 7 个工作日内分批安排改密，并结合域密码策略提升最小长度要求。"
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
                SlaText = "复核补查",
                Source = "检查覆盖度",
                SeverityText = "未知",
                Title = $"存在 {unknownCount} 项因权限或探针受限未能判定的检查项",
                AffectedCount = unknownCount,
                AffectedSummary = "见正文「未知」标示项",
                Evidence = "权限不足或超时导致的未知项不能等同于合规。",
                Action = "使用具备只读审计权限的账号重新采集，或按正文清单人工核查确认。"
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
        FindingSeverity.Critical => ("P0", "立即处置", 0),
        FindingSeverity.High => ("P1", "7 日内", 1),
        FindingSeverity.Medium => ("P2", "30 日内", 2),
        _ => ("P2", "计划优化", 3)
    };

    private static (string Priority, string Sla, int Rank) MapSecurityPriority(SecuritySeverity severity) => severity switch
    {
        SecuritySeverity.Critical => ("P0", "立即处置", 0),
        SecuritySeverity.High => ("P1", "7 日内", 1),
        SecuritySeverity.Medium => ("P2", "30 日内", 2),
        _ => ("P2", "计划优化", 3)
    };

    private static string FormatAffectedPreview(IReadOnlyList<string> items)
    {
        List<string> head = items.Where(x => !string.IsNullOrWhiteSpace(x)).Take(5).ToList();
        if (head.Count == 0)
        {
            return "-";
        }

        int extra = items.Count - head.Count;
        return extra > 0
            ? $"{string.Join("、", head)} 等 {items.Count} 个"
            : string.Join("、", head);
    }
}
