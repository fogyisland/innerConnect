using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using InnerConnect.Core;
using InnerConnect.Models;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;

namespace InnerConnect.Services;

/// <summary>
/// 正式版《内网安全检查评估报告》PDF 生成器与整改台账导出器。
///
/// 章节结构：
/// - 封面页：报告元信息、受检对象、综合风险评级、保密声明
/// - 一、执行摘要与风险概览：综合结论、各级别分布、高危资产排行
/// - 二、检查范围、方法与局限性声明：目标/模块/漏洞库新鲜度/权限不足与截断说明
/// - 三、AD 活动目录安全审计：域基础设施、域控清单、域信任、密码策略(含 PSO)、风险明细
/// - 四、CIS / 等保 2.0 基线差距对照：逐条符合/不符合/无法判定及依据
/// - 五、域账号合规与口令强度评估：风险账号清单 + 离线/口令审计强度分布
/// - 六、主机与网络资产安全检测明细：完整保留目标、问题、检测证据(Evidence)、整改建议(Recommendation)
/// - 七、动态整改计划与复测跟踪表：基于真实检出结果自动聚合的 P0/P1/P2 整改清单与审批签字栏
///
/// 安全边界：报告与导出台账绝不包含任何口令明文或完整哈希值。
/// </summary>
public sealed partial class PdfReportService
{
    /// <summary>
    /// 报告里发现项的分组顺序（按严重程度从高到低）。
    ///
    /// 用枚举而不是显示文本：显示文本随语言变化，
    /// 拿它做分组依据的话，切到英文后所有发现都会从报告里消失，
    /// 而且不报错——只表现为「报告是空的」。
    /// </summary>
    private static readonly SecuritySeverity[] SeverityOrder =
    {
        SecuritySeverity.Critical,
        SecuritySeverity.High,
        SecuritySeverity.Medium,
        SecuritySeverity.Low,
        SecuritySeverity.Info
    };

    static PdfReportService()
    {
        // QuestPDF 社区版授权：适用于年收入低于阈值的内部工具场景。
        QuestPDF.Settings.License = LicenseType.Community;
    }

    public ReportSummary Build(string filePath, ReportOptions options) =>
        BuildFromData(filePath, options, ReportInputData.FromMemoryStore());

    /// <summary>
    /// 基于显式输入数据包生成正式 PDF 报告（支持单次专项报告与多份历史快照合并汇编）。
    /// </summary>
    public ReportSummary BuildFromData(string filePath, ReportOptions options, ReportInputData input)
    {
        options ??= new ReportOptions();
        input ??= new ReportInputData();
        ReportSnapshot snapshot = CollectSnapshot(options, input);

        Document.Create(document =>
        {
            // 封面页独立排版，不显示正文页眉页脚。
            document.Page(page =>
            {
                page.Size(PageSizes.A4);
                page.Margin(36);
                page.DefaultTextStyle(style => style.FontFamily("Microsoft YaHei").FontSize(9.5f).FontColor("#1F2937"));
                page.Content().Element(content => ComposeCover(content, snapshot));
            });

            // 正文页：统一正式页眉与页码。
            document.Page(page =>
            {
                page.Size(PageSizes.A4);
                page.Margin(28);
                page.DefaultTextStyle(style => style.FontFamily("Microsoft YaHei").FontSize(8.8f).FontColor("#1F2937"));

                page.Header().Element(header => ComposeHeader(header, snapshot));
                page.Content().Element(content => ComposeBody(content, snapshot));
                page.Footer().Element(footer => ComposeFooter(footer, snapshot));
            });
        }).GeneratePdf(filePath);

        return snapshot.Summary;
    }

    /// <summary>
    /// 导出动态整改台账 CSV（带 UTF-8 BOM，Excel 打开不乱码），
    /// 便于直接分发给运维/系统责任人跟踪闭环。
    /// </summary>
    public int ExportRemediationCsv(string filePath, ReportOptions options) =>
        ExportRemediationCsvFromData(filePath, options, ReportInputData.FromMemoryStore());

    public int ExportRemediationCsvFromData(string filePath, ReportOptions options, ReportInputData input)
    {
        options ??= new ReportOptions();
        input ??= new ReportInputData();
        ReportSnapshot snapshot = CollectSnapshot(options, input);

        StringBuilder builder = new();
        builder.AppendLine("编号,优先级,来源模块,风险级别,问题描述,受影响对象数,受影响对象示例,检测依据/说明,整改措施,建议时限,责任人,复测状态");
        foreach (RemediationItem item in snapshot.Remediations)
        {
            builder.AppendLine(string.Join(",",
                CsvEscape(item.Id),
                CsvEscape(item.Priority),
                CsvEscape(item.Source),
                CsvEscape(item.SeverityText),
                CsvEscape(item.Title),
                item.AffectedCount.ToString(CultureInfo.InvariantCulture),
                CsvEscape(item.AffectedSummary),
                CsvEscape(item.Evidence),
                CsvEscape(item.Action),
                CsvEscape(item.SlaText),
                CsvEscape(string.Empty),
                CsvEscape("待整改")));
        }

        File.WriteAllText(filePath, builder.ToString(), new UTF8Encoding(true));
        return snapshot.Remediations.Count;
    }

    private static ReportSnapshot CollectSnapshot(ReportOptions options, ReportInputData input)
    {
        DateTime now = DateTime.Now;
        AdAuditResult? adAudit = options.IncludeAdAudit ? input.AdAudit : null;
        AdPolicyReadResult? policyRead = options.IncludeAdAudit || options.IncludeAccountCompliance
            ? input.PolicyRead
            : null;
        IReadOnlyList<AdAccountCompliance> accounts = options.IncludeAccountCompliance
            ? input.Accounts
            : Array.Empty<AdAccountCompliance>();
        IReadOnlyList<OfflineAuditEntry> offlineEntries = options.IncludePasswordAudit
            ? input.OfflineEntries
            : Array.Empty<OfflineAuditEntry>();
        IReadOnlyList<SecurityFinding> securityFindings = options.IncludeSecurity
            ? input.SecurityFindings
            : Array.Empty<SecurityFinding>();

        List<PolicyGapResult> policyGaps = options.IncludePolicyGap && adAudit is not null
            ? new PolicyGapService().Evaluate(adAudit)
            : new List<PolicyGapResult>();

        int critical = (adAudit?.Findings.Count(item => !item.IsUnknown && item.Severity == FindingSeverity.Critical) ?? 0)
            + securityFindings.Count(item => item.Severity == SecuritySeverity.Critical);
        int high = (adAudit?.Findings.Count(item => !item.IsUnknown && item.Severity == FindingSeverity.High) ?? 0)
            + securityFindings.Count(item => item.Severity == SecuritySeverity.High);
        int medium = (adAudit?.Findings.Count(item => !item.IsUnknown && item.Severity == FindingSeverity.Medium) ?? 0)
            + securityFindings.Count(item => item.Severity == SecuritySeverity.Medium);
        int low = (adAudit?.Findings.Count(item => !item.IsUnknown && item.Severity == FindingSeverity.Low) ?? 0)
            + securityFindings.Count(item => item.Severity == SecuritySeverity.Low);
        int info = (adAudit?.Findings.Count(item => !item.IsUnknown && item.Severity == FindingSeverity.Info) ?? 0)
            + securityFindings.Count(item => item.Severity == SecuritySeverity.Info);
        int unknown = (adAudit?.Findings.Count(item => item.IsUnknown) ?? 0)
            + policyGaps.Count(item => item.IsUnknown);

        int riskyAccounts = accounts.Count(item => item.Risks.Count > 0 && item.Enabled);
        int weakPasswords = offlineEntries.Count(item =>
            item.IsCracked && item.Strength is PasswordStrength.Critical or PasswordStrength.Weak);

        int modules = 0;
        if (adAudit is not null) modules++;
        if (policyGaps.Count > 0) modules++;
        if (accounts.Count > 0) modules++;
        if (offlineEntries.Count > 0) modules++;
        if (securityFindings.Count > 0) modules++;

        string reportId = string.IsNullOrWhiteSpace(options.ReportId)
            ? $"SEC-{now:yyyyMMdd-HHmmss}"
            : options.ReportId.Trim();
        string organization = string.IsNullOrWhiteSpace(options.OrganizationName)
            ? (!string.IsNullOrWhiteSpace(adAudit?.DomainName) ? $"域 {adAudit.DomainName}" : "内部网络环境")
            : options.OrganizationName.Trim();
        string assessor = string.IsNullOrWhiteSpace(options.AssessorName)
            ? Environment.UserName
            : options.AssessorName.Trim();
        string classification = string.IsNullOrWhiteSpace(options.Classification)
            ? "内部秘密 · 仅限授权人员查阅"
            : options.Classification.Trim();
        string scopeNote = string.IsNullOrWhiteSpace(options.ScopeDescription)
            ? BuildDefaultScopeDescription(adAudit, input.SecurityTargetCount, accounts.Count)
            : options.ScopeDescription.Trim();

        (string riskLevel, string riskColor, string riskSummary) = EvaluateOverallRisk(
            critical, high, medium, low, unknown, weakPasswords);

        List<RemediationItem> remediations = BuildRemediationPlan(
            adAudit, securityFindings, offlineEntries, policyGaps);

        ReportSnapshot snapshot = new()
        {
            GeneratedAt = now,
            Options = options,
            ReportId = reportId,
            OrganizationName = organization,
            AssessorName = assessor,
            Classification = classification,
            ScopeDescription = scopeNote,
            OverallRiskLevel = riskLevel,
            OverallRiskColor = riskColor,
            OverallRiskSummary = riskSummary,
            AdAudit = adAudit,
            AdAuditAt = input.AdAuditAt,
            PolicyRead = policyRead,
            PolicyGaps = policyGaps,
            Accounts = accounts,
            AccountsAt = input.AccountsAt,
            AccountsTruncated = input.AccountsTruncated,
            OfflineEntries = offlineEntries,
            OfflineAuditAt = input.OfflineAuditAt,
            SecurityFindings = securityFindings,
            SecurityAt = input.SecurityAt,
            SecurityTargetCount = input.SecurityTargetCount,
            SecurityTargets = input.SecurityTargets,
            SecurityModules = input.SecurityModules,
            Remediations = remediations,
            CriticalCount = critical,
            HighCount = high,
            MediumCount = medium,
            LowCount = low,
            InfoCount = info,
            UnknownCount = unknown,
            WeakPasswordCount = weakPasswords,
            Summary = new ReportSummary
            {
                GeneratedAt = now,
                ReportId = reportId,
                OverallRiskLevel = riskLevel,
                AdFindingCount = adAudit?.Findings.Count ?? 0,
                AccountCount = accounts.Count,
                RiskyAccountCount = riskyAccounts,
                SecurityFindingCount = securityFindings.Count,
                CriticalCount = critical,
                HighCount = high,
                MediumCount = medium,
                LowCount = low,
                UnknownCount = unknown,
                RemediationCount = remediations.Count,
                ModuleCount = modules
            }
        };

        return snapshot;
    }

    private static string BuildDefaultScopeDescription(
        AdAuditResult? adAudit, int securityTargets, int accounts)
    {
        List<string> parts = new();
        if (adAudit is not null)
        {
            parts.Add($"活动目录域 {adAudit.DomainName}（域控 {adAudit.DomainController}）");
        }

        if (accounts > 0)
        {
            parts.Add($"{accounts} 个域账号口令策略与状态");
        }

        if (securityTargets > 0)
        {
            parts.Add($"{securityTargets} 个内网主机/网络资产");
        }

        return parts.Count == 0 ? "未采集检测数据" : string.Join("；", parts);
    }

    internal static (string Level, string Color, string Summary) EvaluateOverallRisk(
        int critical, int high, int medium, int low, int unknown, int weakPasswords)
    {
        if (critical > 0)
        {
            return (
                "极高风险（需立即处置）",
                "#DC2626",
                $"本次检查共检出 {critical} 项严重级风险、{high} 项高风险，存在可被直接利用导致权限沦陷或横向扩散的隐患，建议立即按 P0 整改清单组织应急处置。");
        }

        if (high > 0 || weakPasswords > 0)
        {
            return (
                "高风险（需限期整改）",
                "#EA580C",
                $"本次检查检出 {high} 项高风险发现"
                + (weakPasswords > 0 ? $"及 {weakPasswords} 条极弱/弱口令记录" : string.Empty)
                + "，建议在 7 个工作日内完成优先整改并复测。");
        }

        if (medium > 0)
        {
            return (
                "中风险（建议计划优化）",
                "#D97706",
                $"本次检查未发现严重/高危项，共检出 {medium} 项中风险项，建议纳入近 30 天安全加固计划。");
        }

        if (unknown > 0)
        {
            return (
                "存在未完成项（需补充核查）",
                "#A8712A",
                $"已读取范围内未检出中高危项，但有 {unknown} 项因权限不足或探针未完成无法判定，请勿直接视为全部合规，建议补齐权限后复核。");
        }

        if (low > 0)
        {
            return (
                "低风险（整体可控）",
                "#2563EB",
                $"本次检查仅检出 {low} 项低风险优化建议，整体安全基线基本可控。");
        }

        return (
            "风险较低（未检出明显高危项）",
            "#16A34A",
            "在本次只读检查覆盖的范围内未检出明显风险项；仍建议结合离线口令审计与定期补丁巡检持续验证。");
    }

    // ---------- 封面 ----------

    private static void ComposeCover(IContainer container, ReportSnapshot snapshot)
    {
        container.Column(column =>
        {
            // 顶部保密级别与编号条
            column.Item().Row(row =>
            {
                row.RelativeItem().Text(snapshot.Classification).FontSize(8.5f).SemiBold().FontColor("#B45309");
                row.ConstantItem(200).AlignRight().Text($"报告编号：{snapshot.ReportId}").FontSize(8.5f).FontColor("#64748B");
            });

            column.Item().PaddingTop(8).LineHorizontal(2).LineColor("#1E3A5F");

            // 主标题区
            column.Item().PaddingTop(72).Column(title =>
            {
                title.Item().Text("INTERNAL NETWORK SECURITY ASSESSMENT REPORT")
                    .FontSize(9).LetterSpacing(0.08f).FontColor("#64748B");
                title.Item().PaddingTop(8).Text("内网安全检查与评估报告")
                    .FontSize(26).Bold().FontColor("#0F294A");
                title.Item().PaddingTop(8).Text("涵盖活动目录安全审计、基线合规差距、账号口令状态与主机资产安全检测")
                    .FontSize(10.5f).FontColor("#475569");
            });

            // 综合风险评级徽章卡片
            column.Item().PaddingTop(36).Background("#F8FAFC").Border(1).BorderColor("#CBD5E1")
                .BorderLeft(5).BorderColor(snapshot.OverallRiskColor).Padding(16).Column(box =>
                {
                    box.Item().Text("综合风险评级").FontSize(9).FontColor("#64748B");
                    box.Item().PaddingTop(4).Text(snapshot.OverallRiskLevel)
                        .FontSize(18).Bold().FontColor(snapshot.OverallRiskColor);
                    box.Item().PaddingTop(6).Text(snapshot.OverallRiskSummary)
                        .FontSize(9).LineHeight(1.45f).FontColor("#334155");
                });

            // 报告元信息表
            column.Item().PaddingTop(34).Table(table =>
            {
                table.ColumnsDefinition(columns =>
                {
                    columns.ConstantColumn(110);
                    columns.RelativeColumn();
                });

                AddCoverMetaRow(table, "受检单位 / 项目", snapshot.OrganizationName);
                AddCoverMetaRow(table, "报告编号", snapshot.ReportId);
                AddCoverMetaRow(table, "检查范围", snapshot.ScopeDescription);
                AddCoverMetaRow(table, "检查执行人", snapshot.AssessorName);
                AddCoverMetaRow(table, "报告生成时间", snapshot.GeneratedAt.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
                AddCoverMetaRow(table, "检测工具版本", ProductInfo.DisplayName);
                AddCoverMetaRow(table, "检测方式", "非侵入式只读检测（无在线暴力破解、无目标写操作）");
            });

            // 底部声明
            column.Item().ExtendVertical().AlignBottom().Column(bottom =>
            {
                bottom.Item().LineHorizontal(1).LineColor("#E2E8F0");
                bottom.Item().PaddingTop(8).Text(
                        "保密与边界声明：本报告仅反映采集时刻目标系统的只读配置与暴露状态，不包含任何账号密码明文或完整口令哈希。"
                        + "报告内容仅供受检单位内部安全运维与合规整改使用，未经授权请勿外传。")
                    .FontSize(8).LineHeight(1.4f).FontColor("#64748B");
            });
        });
    }

    private static void AddCoverMetaRow(TableDescriptor table, string key, string value)
    {
        table.Cell().BorderBottom(1).BorderColor("#E2E8F0").PaddingVertical(7).PaddingRight(8)
            .Text(key).FontSize(9).SemiBold().FontColor("#475569");
        table.Cell().BorderBottom(1).BorderColor("#E2E8F0").PaddingVertical(7)
            .Text(value).FontSize(9).FontColor("#0F172A");
    }

    // ---------- 正文页眉页脚 ----------

    private static void ComposeHeader(IContainer container, ReportSnapshot snapshot)
    {
        container.PaddingBottom(6).BorderBottom(1).BorderColor("#CBD5E1").Row(row =>
        {
            row.RelativeItem().Text($"内网安全检查与评估报告 · {snapshot.OrganizationName}")
                .FontSize(8).SemiBold().FontColor("#1E3A5F");
            row.ConstantItem(170).AlignRight().Text($"编号：{snapshot.ReportId}")
                .FontSize(7.5f).FontColor("#64748B");
        });
    }

    private static void ComposeFooter(IContainer container, ReportSnapshot snapshot)
    {
        container.PaddingTop(6).BorderTop(1).BorderColor("#E2E8F0").Row(row =>
        {
            row.RelativeItem().Text($"{snapshot.Classification}  |  {ProductInfo.DisplayName}")
                .FontSize(7).FontColor("#94A3B8");
            row.ConstantItem(100).AlignRight().Text(text =>
            {
                text.DefaultTextStyle(style => style.FontSize(7).FontColor("#94A3B8"));
                text.Span("第 ");
                text.CurrentPageNumber();
                text.Span(" / ");
                text.TotalPages();
                text.Span(" 页");
            });
        });
    }

    // ---------- 正文编排 ----------

    private static void ComposeBody(IContainer container, ReportSnapshot snapshot)
    {
        container.PaddingTop(10).Column(column =>
        {
            column.Spacing(10);

            if (snapshot.Summary.ModuleCount == 0)
            {
                column.Item().Background("#FFF7E6").Border(1).BorderColor("#F0C36D").Padding(14)
                    .Text("当前没有可汇总的检测结果。请先执行「AD 活动目录问题审计」、「口令审计」或「安全检测」，再重新生成正式报告。")
                    .FontColor("#7A4E00");
                return;
            }

            int sectionNo = 1;

            column.Item().Element(e => ComposeExecutiveSummary(e, snapshot, sectionNo++));
            column.Item().Element(e => ComposeScopeAndLimitations(e, snapshot, sectionNo++));

            if (snapshot.AdAudit is not null)
            {
                column.Item().PageBreak();
                int no = sectionNo++;
                column.Item().Element(e => ComposeAdAuditSection(e, snapshot, no));
            }

            if (snapshot.PolicyGaps.Count > 0)
            {
                column.Item().PageBreak();
                int no = sectionNo++;
                column.Item().Element(e => ComposePolicyGapSection(e, snapshot, no));
            }

            if (snapshot.Accounts.Count > 0 || snapshot.OfflineEntries.Count > 0)
            {
                column.Item().PageBreak();
                int no = sectionNo++;
                column.Item().Element(e => ComposeAccountsAndPasswordSection(e, snapshot, no));
            }

            if (snapshot.SecurityFindings.Count > 0)
            {
                column.Item().PageBreak();
                int no = sectionNo++;
                column.Item().Element(e => ComposeSecuritySection(e, snapshot, no));
            }

            column.Item().PageBreak();
            int finalNo = sectionNo;
            column.Item().Element(e => ComposeRemediationSection(e, snapshot, finalNo));
        });
    }

    // ---------- 一、执行摘要与风险概览 ----------

    private static void ComposeExecutiveSummary(IContainer container, ReportSnapshot snapshot, int sectionNo)
    {
        container.Column(column =>
        {
            column.Spacing(8);
            SectionTitle(column, $"{ChineseNumber(sectionNo)}、执行摘要与风险概览");

            // 结论提示框
            column.Item().Background("#F8FAFC").Border(1).BorderColor("#E2E8F0")
                .BorderLeft(4).BorderColor(snapshot.OverallRiskColor).Padding(10).Column(box =>
                {
                    box.Item().Text($"综合评级：{snapshot.OverallRiskLevel}")
                        .FontSize(10).Bold().FontColor(snapshot.OverallRiskColor);
                    box.Item().PaddingTop(3).Text(snapshot.OverallRiskSummary)
                        .FontSize(8.5f).LineHeight(1.4f).FontColor("#334155");
                });

            // 6 张分级别统计卡片
            column.Item().Row(row =>
            {
                SummaryCard(row, "严重", snapshot.CriticalCount, "#DC2626");
                SummaryCard(row, "高危", snapshot.HighCount, "#EA580C");
                SummaryCard(row, "中危", snapshot.MediumCount, "#D97706");
                SummaryCard(row, "低危", snapshot.LowCount, "#2563EB");
                SummaryCard(row, "提示", snapshot.InfoCount, "#64748B");
                SummaryCard(row, "未知/受限", snapshot.UnknownCount, "#A8712A");
            });

            // 高危目标资产汇总表（若有主机安全检测数据）
            if (snapshot.SecurityFindings.Count > 0)
            {
                var topHosts = snapshot.SecurityFindings
                    .Where(f => !string.IsNullOrWhiteSpace(f.Target))
                    .GroupBy(f => f.Target, StringComparer.OrdinalIgnoreCase)
                    .Select(g => new
                    {
                        Target = g.Key,
                        Critical = g.Count(x => x.Severity == SecuritySeverity.Critical),
                        High = g.Count(x => x.Severity == SecuritySeverity.High),
                        Medium = g.Count(x => x.Severity == SecuritySeverity.Medium),
                        Low = g.Count(x => x.Severity == SecuritySeverity.Low),
                        Total = g.Count(),
                        Modules = string.Join("、", g.Select(x => x.Module).Distinct())
                    })
                    .OrderByDescending(x => x.Critical)
                    .ThenByDescending(x => x.High)
                    .ThenByDescending(x => x.Medium)
                    .ThenByDescending(x => x.Total)
                    .Take(15)
                    .ToList();

                if (topHosts.Count > 0)
                {
                    column.Item().PaddingTop(4).Text("重点高风险目标资产分布（Top 15）")
                        .FontSize(9.5f).SemiBold().FontColor("#1E3A5F");

                    column.Item().Table(table =>
                    {
                        table.ColumnsDefinition(columns =>
                        {
                            columns.RelativeColumn(2.4f);
                            columns.ConstantColumn(38);
                            columns.ConstantColumn(38);
                            columns.ConstantColumn(38);
                            columns.ConstantColumn(38);
                            columns.RelativeColumn(3.2f);
                        });

                        table.Header(header =>
                        {
                            header.Cell().Element(TableHeaderCell).Text("目标资产");
                            header.Cell().Element(TableHeaderCell).AlignCenter().Text("严重");
                            header.Cell().Element(TableHeaderCell).AlignCenter().Text("高");
                            header.Cell().Element(TableHeaderCell).AlignCenter().Text("中");
                            header.Cell().Element(TableHeaderCell).AlignCenter().Text("低");
                            header.Cell().Element(TableHeaderCell).Text("涉及检测模块");
                        });

                        foreach (var host in topHosts)
                        {
                            table.Cell().Element(TableCell).Text(host.Target).SemiBold();
                            table.Cell().Element(TableCell).AlignCenter().Text(host.Critical.ToString(CultureInfo.InvariantCulture))
                                .FontColor(host.Critical > 0 ? "#DC2626" : "#94A3B8");
                            table.Cell().Element(TableCell).AlignCenter().Text(host.High.ToString(CultureInfo.InvariantCulture))
                                .FontColor(host.High > 0 ? "#EA580C" : "#94A3B8");
                            table.Cell().Element(TableCell).AlignCenter().Text(host.Medium.ToString(CultureInfo.InvariantCulture))
                                .FontColor(host.Medium > 0 ? "#D97706" : "#94A3B8");
                            table.Cell().Element(TableCell).AlignCenter().Text(host.Low.ToString(CultureInfo.InvariantCulture))
                                .FontColor(host.Low > 0 ? "#2563EB" : "#94A3B8");
                            table.Cell().Element(TableCell).Text(host.Modules).FontSize(8).FontColor("#475569");
                        }
                    });
                }
            }
        });
    }

    // ---------- 二、检查范围与局限性声明 ----------

    private static void ComposeScopeAndLimitations(IContainer container, ReportSnapshot snapshot, int sectionNo)
    {
        container.Column(column =>
        {
            column.Spacing(6);
            SectionTitle(column, $"{ChineseNumber(sectionNo)}、检查范围、数据来源与局限性声明");

            column.Item().Table(table =>
            {
                table.ColumnsDefinition(columns =>
                {
                    columns.RelativeColumn(1.8f);
                    columns.ConstantColumn(70);
                    columns.RelativeColumn(4.2f);
                });

                table.Header(header =>
                {
                    header.Cell().Element(TableHeaderCell).Text("检查模块");
                    header.Cell().Element(TableHeaderCell).Text("执行状态");
                    header.Cell().Element(TableHeaderCell).Text("采集时间与覆盖范围");
                });

                AddScopeRow(table, "AD 活动目录体检",
                    snapshot.AdAudit is not null ? "已执行" : "未执行",
                    snapshot.AdAudit is not null
                        ? $"{snapshot.AdAuditAt:yyyy-MM-dd HH:mm} | 域 {snapshot.AdAudit.DomainName}（DC: {snapshot.AdAudit.DomainController}）| 用户 {snapshot.AdAudit.UserCount}、组 {snapshot.AdAudit.GroupCount}、计算机 {snapshot.AdAudit.ComputerCount}"
                            + (snapshot.AdAudit.SkippedScopes.Count > 0
                                ? $" | 未勾选跳过：{string.Join("、", snapshot.AdAudit.SkippedScopes)}"
                                : $" | 判定阈值：闲置 {snapshot.AdAudit.StaleDaysThreshold} 天 / krbtgt {snapshot.AdAudit.KrbtgtRotationDaysThreshold} 天")
                        : "本次报告未包含或尚未执行");

                AddScopeRow(table, "CIS / 等保基线差距",
                    snapshot.PolicyGaps.Count > 0 ? "已对照" : "未执行",
                    snapshot.PolicyGaps.Count > 0
                        ? $"对照 {snapshot.PolicyGaps.Count} 条基线：符合 {snapshot.PolicyGaps.Count(g => g.Status == PolicyGapStatus.Passed)}、不符合 {snapshot.PolicyGaps.Count(g => g.Status == PolicyGapStatus.Failed)}、无法判定 {snapshot.PolicyGaps.Count(g => g.IsUnknown)}"
                        : "需先完成 AD 活动目录体检");

                AddScopeRow(table, "AD 账号口令合规",
                    snapshot.Accounts.Count > 0 ? "已执行" : "未执行",
                    snapshot.Accounts.Count > 0
                        ? $"{snapshot.AccountsAt:yyyy-MM-dd HH:mm} | 读取 {snapshot.Accounts.Count} 个账号，{snapshot.Summary.RiskyAccountCount} 个存在风险项"
                            + (snapshot.AccountsTruncated ? "（注意：已达上限截断，未覆盖全量域账号）" : string.Empty)
                        : "本次报告未包含或尚未读取");

                AddScopeRow(table, "口令强度离线审计",
                    snapshot.OfflineEntries.Count > 0 ? "已导入/完成" : "未执行",
                    snapshot.OfflineEntries.Count > 0
                        ? $"{snapshot.OfflineAuditAt:yyyy-MM-dd HH:mm} | 共 {snapshot.OfflineEntries.Count} 条，极弱/弱口令 {snapshot.WeakPasswordCount} 条（不含明文与完整哈希）"
                        : "未导入离线审计或本机 hashcat 结果");

                AddScopeRow(table, "主机与网络安全检测",
                    snapshot.SecurityFindings.Count > 0 ? "已执行" : "未执行",
                    snapshot.SecurityFindings.Count > 0
                        ? $"{snapshot.SecurityAt:yyyy-MM-dd HH:mm} | 目标 {snapshot.SecurityTargetCount} 个，发现 {snapshot.SecurityFindings.Count} 项"
                            + (snapshot.SecurityModules.Count > 0 ? $" | 启用模块：{string.Join("、", snapshot.SecurityModules)}" : string.Empty)
                        : "本次报告未包含或尚未执行");

                VulnUpdatePolicy vulnPolicy = AppServices.Database.GetVulnPolicy();
                int vulnCount = AppServices.Database.GetVulnEntryCount();
                AddScopeRow(table, "本地漏洞知识库",
                    vulnCount > 0 ? "已同步" : "未同步",
                    vulnCount == 0
                        ? "漏洞库为空（版本比对未执行，请勿将“无漏洞命中”解读为无漏洞）"
                        : $"收录 {vulnCount} 条规则，最后同步 {vulnPolicy.LastUpdateText}（自动更新：{(vulnPolicy.AutoUpdateEnabled ? "开" : "关")}）");
            });

            // 局限性边界提醒（仅在存在真实盲区时高亮，同时保留通用边界说明）
            List<string> limitations = new();
            if (snapshot.UnknownCount > 0)
            {
                limitations.Add($"存在 {snapshot.UnknownCount} 项「未知/无法判定」结果（多为查询账号权限不足或探测超时），这些项不能视为合规，需提权或手工复核。");
            }

            if (snapshot.AccountsTruncated)
            {
                limitations.Add($"账号合规列表在 {snapshot.Accounts.Count} 个处触发了上限截断，未覆盖域内其余账号。");
            }

            if (snapshot.PolicyRead?.FineGrainedAccessDenied == true)
            {
                limitations.Add("细粒度密码策略（PSO）读取受限，不能断言域内不存在 PSO 或特权账号受默认策略约束。");
            }

            limitations.Add("本工具全部自动检测均为非侵入式只读方式，不执行在线口令爆破或漏洞利用验证；版本号比对命中的漏洞需结合操作系统补丁与发行版 backport 人工确认。");

            column.Item().Background("#FFFBEB").Border(1).BorderColor("#FDE68A").Padding(8).Column(note =>
            {
                note.Item().Text("检查边界与局限性说明").FontSize(8.5f).SemiBold().FontColor("#92400E");
                foreach (string line in limitations)
                {
                    note.Item().PaddingTop(2).Text("• " + line).FontSize(8).FontColor("#78350F");
                }
            });
        });
    }

    // ---------- 公共排版辅助 ----------

    private static void SectionTitle(ColumnDescriptor column, string text)
    {
        column.Item().PaddingBottom(4).BorderBottom(1.5f).BorderColor("#1E3A5F")
            .PaddingBottom(3).Text(text).FontSize(12).Bold().FontColor("#1E3A5F");
    }

    private static void SummaryCard(RowDescriptor row, string label, int value, string color)
    {
        row.RelativeItem().Padding(3).Background("#F8FAFC").Border(1).BorderColor("#E2E8F0")
            .PaddingVertical(8).PaddingHorizontal(6).Column(column =>
            {
                column.Item().AlignCenter().Text(value.ToString(CultureInfo.InvariantCulture))
                    .FontSize(16).Bold().FontColor(value > 0 ? color : "#94A3B8");
                column.Item().AlignCenter().Text(label).FontSize(7.5f).FontColor("#64748B");
            });
    }

    private static void AddScopeRow(TableDescriptor table, string module, string status, string detail)
    {
        bool active = status is "已执行" or "已对照" or "已导入/完成" or "已同步";
        table.Cell().Element(TableCell).Text(module).SemiBold();
        table.Cell().Element(TableCell).Text(status).FontColor(active ? "#15803D" : "#94A3B8").SemiBold();
        table.Cell().Element(TableCell).Text(detail).FontSize(8).FontColor("#334155");
    }

    private static IContainer TableHeaderCell(IContainer container) =>
        container.Background("#F1F5F9").BorderBottom(1).BorderColor("#CBD5E1").PaddingVertical(5).PaddingHorizontal(6);

    private static IContainer TableCell(IContainer container) =>
        container.BorderBottom(1).BorderColor("#E2E8F0").PaddingVertical(4.5f).PaddingHorizontal(6);

    /// <summary>
    /// AD 发现项的级别配色。
    ///
    /// 与 <see cref="SeverityColor(SecuritySeverity)"/> 分开：
    /// 两者是不同模型的级别（<c>AdFinding.Severity</c> 与
    /// <c>SecurityFinding.Severity</c>），取值范围不同，不能共用一个函数。
    /// </summary>
    private static string AdSeverityColor(Models.AdFinding finding) => finding.Severity switch
    {
        Models.FindingSeverity.Critical => "#DC2626",
        Models.FindingSeverity.High => "#EA580C",
        Models.FindingSeverity.Medium => "#D97706",
        Models.FindingSeverity.Low => "#2563EB",
        _ => "#64748B"
    };

    /// <summary>级别对应的配色。按枚举取，不按显示文本——
    /// 显示文本随语言变化，用它匹配会让英文报告整份失去配色。
    /// </summary>
    private static string SeverityColor(SecuritySeverity severity) => severity switch
    {
        SecuritySeverity.Critical => "#DC2626",
        SecuritySeverity.High => "#EA580C",
        SecuritySeverity.Medium => "#D97706",
        SecuritySeverity.Low => "#2563EB",
        _ => "#64748B"
    };

    /// <summary>级别对应的资源键。</summary>
    private static string SeverityResourceKey(SecuritySeverity severity) => severity switch
    {
        SecuritySeverity.Critical => "L.Common.Severity.Critical",
        SecuritySeverity.High => "L.Common.Severity.High",
        SecuritySeverity.Medium => "L.Common.Severity.Medium",
        SecuritySeverity.Low => "L.Common.Severity.Low",
        _ => "L.Common.Severity.Info"
    };

    private static string ChineseNumber(int number) => number switch
    {
        1 => "一",
        2 => "二",
        3 => "三",
        4 => "四",
        5 => "五",
        6 => "六",
        7 => "七",
        8 => "八",
        9 => "九",
        _ => number.ToString(CultureInfo.InvariantCulture)
    };

    private static string CsvEscape(string? value) =>
        $"\"{(value ?? string.Empty).Replace("\"", "\"\"").Replace("\r\n", " ").Replace("\n", " ")}\"";

    private sealed class ReportSnapshot
    {
        public DateTime GeneratedAt { get; set; }
        public ReportOptions Options { get; set; } = new();
        public string ReportId { get; set; } = string.Empty;
        public string OrganizationName { get; set; } = string.Empty;
        public string AssessorName { get; set; } = string.Empty;
        public string Classification { get; set; } = string.Empty;
        public string ScopeDescription { get; set; } = string.Empty;
        public string OverallRiskLevel { get; set; } = string.Empty;
        public string OverallRiskColor { get; set; } = "#64748B";
        public string OverallRiskSummary { get; set; } = string.Empty;

        public AdAuditResult? AdAudit { get; set; }
        public DateTime? AdAuditAt { get; set; }
        public AdPolicyReadResult? PolicyRead { get; set; }
        public List<PolicyGapResult> PolicyGaps { get; set; } = new();
        public IReadOnlyList<AdAccountCompliance> Accounts { get; set; } = Array.Empty<AdAccountCompliance>();
        public DateTime? AccountsAt { get; set; }
        public bool AccountsTruncated { get; set; }
        public IReadOnlyList<OfflineAuditEntry> OfflineEntries { get; set; } = Array.Empty<OfflineAuditEntry>();
        public DateTime? OfflineAuditAt { get; set; }
        public IReadOnlyList<SecurityFinding> SecurityFindings { get; set; } = Array.Empty<SecurityFinding>();
        public DateTime? SecurityAt { get; set; }
        public int SecurityTargetCount { get; set; }
        public IReadOnlyList<string> SecurityTargets { get; set; } = Array.Empty<string>();
        public IReadOnlyList<string> SecurityModules { get; set; } = Array.Empty<string>();
        public List<RemediationItem> Remediations { get; set; } = new();

        public int CriticalCount { get; set; }
        public int HighCount { get; set; }
        public int MediumCount { get; set; }
        public int LowCount { get; set; }
        public int InfoCount { get; set; }
        public int UnknownCount { get; set; }
        public int WeakPasswordCount { get; set; }
        public ReportSummary Summary { get; set; } = new();
    }
}

/// <summary>报告生成选项与封面元数据。</summary>
public sealed class ReportOptions
{
    public bool IncludeAdAudit { get; set; } = true;

    public bool IncludePolicyGap { get; set; } = true;

    public bool IncludeAccountCompliance { get; set; } = true;

    public bool IncludePasswordAudit { get; set; } = true;

    public bool IncludeSecurity { get; set; } = true;

    /// <summary>受检单位或项目名称（留空时自动回落为域名或默认值）。</summary>
    public string OrganizationName { get; set; } = string.Empty;

    /// <summary>报告编号（留空时按时间戳自动生成）。</summary>
    public string ReportId { get; set; } = string.Empty;

    /// <summary>检查人员姓名（留空时使用当前登录用户名）。</summary>
    public string AssessorName { get; set; } = string.Empty;

    /// <summary>检查范围补充说明（留空时自动汇总采集范围）。</summary>
    public string ScopeDescription { get; set; } = string.Empty;

    /// <summary>保密级别声明。</summary>
    public string Classification { get; set; } = "内部秘密 · 仅限授权人员查阅";
}

/// <summary>动态聚合生成的单条整改事项。</summary>
public sealed class RemediationItem
{
    public string Id { get; set; } = string.Empty;
    public string Priority { get; set; } = "P2";
    public string SlaText { get; set; } = "30 日内";
    public string Source { get; set; } = string.Empty;
    public string SeverityText { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public int AffectedCount { get; set; }
    public string AffectedSummary { get; set; } = string.Empty;
    public string Evidence { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
}

/// <summary>报告摘要，用于生成后回显。</summary>
public sealed class ReportSummary
{
    public DateTime GeneratedAt { get; set; }
    public string ReportId { get; set; } = string.Empty;
    public string OverallRiskLevel { get; set; } = string.Empty;
    public int AdFindingCount { get; set; }
    public int AccountCount { get; set; }
    public int RiskyAccountCount { get; set; }
    public int SecurityFindingCount { get; set; }
    public int CriticalCount { get; set; }
    public int HighCount { get; set; }
    public int MediumCount { get; set; }
    public int LowCount { get; set; }
    public int UnknownCount { get; set; }
    public int RemediationCount { get; set; }
    public int ModuleCount { get; set; }
}
