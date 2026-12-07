using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using InnerConnect.Models;
using QuestPDF.Fluent;
using QuestPDF.Infrastructure;

namespace InnerConnect.Services;

/// <summary>
/// PdfReportService 分片 —— AD 活动目录安全审计、CIS/等保基线差距、账号合规与口令强度章节。
/// </summary>
public sealed partial class PdfReportService
{
    // ---------- 三、AD 活动目录安全审计 ----------

    private static void ComposeAdAuditSection(IContainer container, ReportSnapshot snapshot, int sectionNo)
    {
        AdAuditResult audit = snapshot.AdAudit!;
        container.Column(column =>
        {
            column.Spacing(8);
            SectionTitle(column, Core.LocalizationService.Format(
                "L.Pdf.SectionTitleFormat",
                ChineseNumber(sectionNo),
                Core.LocalizationService.Get("L.Pdf.Section.AdAudit")));

            string unknown = Core.LocalizationService.Get("L.Common.Severity.Unknown");

            // 域基础设施概览表
            column.Item().Table(table =>
            {
                table.ColumnsDefinition(columns =>
                {
                    columns.RelativeColumn(1.4f);
                    columns.RelativeColumn(2.6f);
                    columns.RelativeColumn(1.4f);
                    columns.RelativeColumn(2.6f);
                });

                AddKvPair(table,
                    Core.LocalizationService.Get("L.Pdf.Ad.DomainBaseDn"),
                    Core.LocalizationService.Format(
                        "L.Pdf.Ad.DomainValue", audit.DomainName, audit.BaseDn),
                    Core.LocalizationService.Get("L.Pdf.Ad.DomainController"),
                    audit.DomainController);
                AddKvPair(table,
                    Core.LocalizationService.Get("L.Pdf.Ad.DomainLevel"),
                    string.IsNullOrWhiteSpace(audit.DomainFunctionalLevel) ? unknown : audit.DomainFunctionalLevel,
                    Core.LocalizationService.Get("L.Pdf.Ad.ForestLevel"),
                    string.IsNullOrWhiteSpace(audit.ForestFunctionalLevel) ? unknown : audit.ForestFunctionalLevel);
                AddKvPair(table,
                    Core.LocalizationService.Get("L.Pdf.Ad.ObjectScale"),
                    Core.LocalizationService.Format(
                        "L.Pdf.Ad.ObjectScaleValue",
                        audit.UserCount, audit.GroupCount, audit.ComputerCount),
                    Core.LocalizationService.Get("L.Pdf.Ad.MaqRecycleBin"),
                    Core.LocalizationService.Format(
                        "L.Pdf.Ad.MaqValue",
                        audit.MachineAccountQuota.HasValue
                            ? audit.MachineAccountQuota.Value.ToString(CultureInfo.InvariantCulture)
                            : unknown)
                    + " / "
                    + Core.LocalizationService.Format(
                        "L.Pdf.Ad.RecycleBinValue",
                        audit.RecycleBinEnabled.HasValue
                            ? Core.LocalizationService.Get(audit.RecycleBinEnabled.Value
                                ? "L.Common.Enabled"
                                : "L.Common.Disabled")
                            : unknown));
            });

            // 域控制器清单
            if (audit.DomainControllers.Count > 0)
            {
                column.Item().PaddingTop(4)
                    .Text(Core.LocalizationService.Format(
                        "L.Pdf.Ad.DcList", audit.DomainControllers.Count))
                    .FontSize(9.5f).SemiBold().FontColor("#1E3A5F");

                column.Item().Table(table =>
                {
                    table.ColumnsDefinition(columns =>
                    {
                        columns.RelativeColumn(2.4f);
                        columns.RelativeColumn(1.5f);
                        columns.RelativeColumn(2.8f);
                        columns.RelativeColumn(1.3f);
                    });

                    table.Header(header =>
                    {
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableHost"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableRole"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableOs"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableVersion"));
                    });

                    foreach (AdDomainControllerInfo dc in audit.DomainControllers.Take(30))
                    {
                        bool unsupported = AdAuditService.IsUnsupportedServerOs(dc.OperatingSystem);
                        table.Cell().Element(TableCell).Text(string.IsNullOrWhiteSpace(dc.DnsHostName) ? dc.Name : dc.DnsHostName);
                        table.Cell().Element(TableCell).Text(dc.RoleText);
                        table.Cell().Element(TableCell).Text(string.IsNullOrWhiteSpace(dc.OperatingSystem) ? unknown : dc.OperatingSystem)
                            .FontColor(unsupported ? "#DC2626" : "#1F2937");
                        table.Cell().Element(TableCell).Text(dc.OperatingSystemVersion);
                    }
                });
            }

            // 域信任关系清单
            if (audit.Trusts.Count > 0)
            {
                column.Item().PaddingTop(4)
                    .Text(Core.LocalizationService.Format("L.Pdf.Ad.TrustList", audit.Trusts.Count))
                    .FontSize(9.5f).SemiBold().FontColor("#1E3A5F");

                column.Item().Table(table =>
                {
                    table.ColumnsDefinition(columns =>
                    {
                        columns.RelativeColumn(2.8f);
                        columns.RelativeColumn(1.6f);
                        columns.RelativeColumn(1.2f);
                        columns.RelativeColumn(1.4f);
                    });

                    table.Header(header =>
                    {
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Ad.TablePartner"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableType"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableDirection"));
                        header.Cell().Element(TableHeaderCell)
                            .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableSidFilter"));
                    });

                    string enabled = Core.LocalizationService.Get("L.Common.Enabled");
                    string disabled = Core.LocalizationService.Get("L.Common.Disabled");

                    foreach (AdTrustInfo trust in audit.Trusts.Take(30))
                    {
                        table.Cell().Element(TableCell).Text(trust.Partner);
                        table.Cell().Element(TableCell).Text(trust.TypeText);
                        table.Cell().Element(TableCell).Text(trust.DirectionText);
                        table.Cell().Element(TableCell)
                            .Text(trust.IsWithinForest
                                ? Core.LocalizationService.Get("L.Pdf.Ad.SidFilterForestDefault")
                                : (trust.SidFilteringEnabled ? enabled : disabled))
                            .FontColor(!trust.IsWithinForest && !trust.SidFilteringEnabled ? "#DC2626" : "#1F2937");
                    }
                });
            }

            // 生效密码策略对照表（默认策略 + 细粒度 PSO）
            if (snapshot.PolicyRead is not null)
            {
                column.Item().PaddingTop(4).Element(e => ComposePasswordPoliciesTable(e, snapshot.PolicyRead));
            }

            // 分类风险发现明细
            column.Item().PaddingTop(6)
                .Text(Core.LocalizationService.Format("L.Pdf.Ad.FindingList", audit.Findings.Count))
                .FontSize(9.5f).SemiBold().FontColor("#1E3A5F");

            if (audit.Findings.Count == 0)
            {
                column.Item().Text(Core.LocalizationService.Get("L.Pdf.Ad.NoFindings"))
                    .FontColor("#15803D");
                return;
            }

            foreach (IGrouping<string, AdFinding> group in audit.Findings
                         .OrderByDescending(item => item.Severity)
                         .ThenBy(item => item.IsUnknown ? 1 : 0)
                         .GroupBy(item => item.Category))
            {
                // 分组键是 Category 原值（不能翻译），标题显示走映射。
                column.Item().PaddingTop(4)
                    .Text(Core.LocalizationService.Format(
                        "L.Pdf.Ad.CategoryHeading",
                        LocalizationAdCategories.DisplayText(group.Key),
                        group.Count()))
                    .FontSize(9.5f).SemiBold().FontColor("#0F294A");

                foreach (AdFinding finding in group)
                {
                    column.Item().PaddingBottom(4).Background("#FAFAFA")
                        .Border(0.5f).BorderColor("#E2E8F0")
                        .BorderLeft(3).BorderColor(AdSeverityColor(finding))
                        .Padding(7).Column(item =>
                        {
                            item.Item().Text($"[{finding.SeverityText}] {finding.Title}")
                                .FontSize(9).SemiBold().FontColor(AdSeverityColor(finding));

                            if (!string.IsNullOrWhiteSpace(finding.Detail))
                            {
                                item.Item().PaddingTop(2)
                                    .Text(Core.LocalizationService.Get("L.Pdf.Ad.EvidenceLabel") + finding.Detail)
                                    .FontSize(8).LineHeight(1.35f).FontColor("#334155");
                            }

                            if (finding.AffectedItems.Count > 8)
                            {
                                string listText = string.Join(
                                        Core.LocalizationService.Get("L.Common.ListSeparator"),
                                        finding.AffectedItems.Take(30))
                                    + (finding.AffectedItems.Count > 30
                                        ? Core.LocalizationService.Format(
                                            "L.Pdf.Ad.MoreObjects", finding.AffectedItems.Count)
                                        : string.Empty);
                                item.Item().PaddingTop(2)
                                    .Text(Core.LocalizationService.Get("L.Pdf.Ad.AffectedLabel") + listText)
                                    .FontSize(7.8f).FontColor("#475569");
                            }

                            if (!string.IsNullOrWhiteSpace(finding.Recommendation))
                            {
                                item.Item().PaddingTop(2)
                                    .Text(Core.LocalizationService.Get("L.Pdf.Ad.RecommendationLabel") + finding.Recommendation)
                                    .FontSize(8).LineHeight(1.35f).FontColor("#0F294A");
                            }
                        });
                }
            }
        });
    }

    private static void ComposePasswordPoliciesTable(IContainer container, AdPolicyReadResult policyRead)
    {
        List<AdPasswordPolicy> all = new() { policyRead.Default };
        all.AddRange(policyRead.FineGrained);

        container.Column(column =>
        {
            column.Spacing(4);
            column.Item()
                .Text(Core.LocalizationService.Format("L.Pdf.Ad.PolicyList", all.Count))
                .FontSize(9.5f).SemiBold().FontColor("#1E3A5F");

            if (policyRead.FineGrainedAccessDenied)
            {
                column.Item().Text("⚠ " + policyRead.FineGrainedNote).FontSize(8).FontColor("#DC2626");
            }

            column.Item().Table(table =>
            {
                table.ColumnsDefinition(columns =>
                {
                    columns.RelativeColumn(2.2f);
                    columns.RelativeColumn(1.4f);
                    columns.RelativeColumn(0.9f);
                    columns.RelativeColumn(1.0f);
                    columns.RelativeColumn(1.0f);
                    columns.RelativeColumn(1.2f);
                    columns.RelativeColumn(1.1f);
                    columns.RelativeColumn(1.6f);
                });

                table.Header(header =>
                {
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Ad.TablePolicyName"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Ad.TablePolicyType"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableComplexity"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableMinLength"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableHistory"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableMaxAge"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableLockThreshold"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Ad.TableLockDuration"));
                });

                foreach (AdPasswordPolicy p in all)
                {
                    table.Cell().Element(TableCell).Text(p.Name).SemiBold();
                    table.Cell().Element(TableCell).Text(p.TypeText);
                    table.Cell().Element(TableCell).Text(p.ComplexityText);
                    table.Cell().Element(TableCell).Text(p.MinLengthText);
                    table.Cell().Element(TableCell).Text(p.HistoryLengthText);
                    table.Cell().Element(TableCell).Text(p.MaxAgeText);
                    table.Cell().Element(TableCell).Text(p.LockoutThresholdText);
                    table.Cell().Element(TableCell).Text(p.LockoutDurationText);
                }
            });
        });
    }

    // ---------- 四、CIS / 等保 2.0 基线差距对照 ----------

    private static void ComposePolicyGapSection(IContainer container, ReportSnapshot snapshot, int sectionNo)
    {
        int passed = snapshot.PolicyGaps.Count(g => g.Status == PolicyGapStatus.Passed);
        int failed = snapshot.PolicyGaps.Count(g => g.Status == PolicyGapStatus.Failed);
        int unknown = snapshot.PolicyGaps.Count(g => g.IsUnknown);

        container.Column(column =>
        {
            column.Spacing(8);
            SectionTitle(column, Core.LocalizationService.Format(
                "L.Pdf.SectionTitleFormat",
                ChineseNumber(sectionNo),
                Core.LocalizationService.Get("L.Pdf.Section.PolicyGap")));

            column.Item()
                .Text(Core.LocalizationService.Format(
                    "L.Pdf.Gap.Summary",
                    snapshot.PolicyGaps.Count, passed, failed, unknown))
                .FontSize(8.5f).FontColor("#475569");

            column.Item().Table(table =>
            {
                table.ColumnsDefinition(columns =>
                {
                    columns.ConstantColumn(52);
                    columns.RelativeColumn(2.4f);
                    columns.ConstantColumn(56);
                    columns.RelativeColumn(2.6f);
                    columns.RelativeColumn(2.4f);
                });

                table.Header(header =>
                {
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Gap.TableId"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Gap.TableRequirement"));
                    header.Cell().Element(TableHeaderCell).AlignCenter()
                        .Text(Core.LocalizationService.Get("L.Pdf.Gap.TableVerdict"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Gap.TableEvidence"));
                    header.Cell().Element(TableHeaderCell)
                        .Text(Core.LocalizationService.Get("L.Pdf.Gap.TableAction"));
                });

                foreach (PolicyGapResult gap in snapshot.PolicyGaps)
                {
                    string statusColor = gap.IsFailed ? "#DC2626" : gap.IsUnknown ? "#A8712A" : "#15803D";
                    table.Cell().Element(TableCell).Text(gap.Id).SemiBold();
                    table.Cell().Element(TableCell).Column(c =>
                    {
                        c.Item().Text(gap.Requirement).FontSize(8.3f);
                        c.Item().Text(gap.Rule.Reference).FontSize(7.2f).FontColor("#64748B");
                    });
                    table.Cell().Element(TableCell).AlignCenter().Text(gap.StatusText).SemiBold().FontColor(statusColor);
                    table.Cell().Element(TableCell).Text(gap.Evidence).FontSize(8).FontColor("#334155");
                    table.Cell().Element(TableCell)
                        .Text(gap.IsFailed
                            ? gap.Rule.Recommendation
                            : (gap.IsUnknown
                                ? Core.LocalizationService.Get("L.Pdf.Gap.Retest")
                                : Core.LocalizationService.Get("L.Pdf.Gap.Keep")))
                        .FontSize(8).FontColor("#475569");
                }
            });
        });
    }

    // ---------- 五、域账号合规与口令强度评估 ----------

    private static void ComposeAccountsAndPasswordSection(IContainer container, ReportSnapshot snapshot, int sectionNo)
    {
        container.Column(column =>
        {
            column.Spacing(8);
            SectionTitle(column, Core.LocalizationService.Format(
                "L.Pdf.SectionTitleFormat",
                ChineseNumber(sectionNo),
                Core.LocalizationService.Get("L.Pdf.Section.AccountsAndPassword")));

            if (snapshot.Accounts.Count > 0)
            {
                List<AdAccountCompliance> risky = snapshot.Accounts
                    .Where(item => item.Risks.Count > 0 && item.Enabled)
                    .OrderByDescending(item => item.Risks.Count)
                    .ThenBy(item => item.Account, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                int locked = snapshot.Accounts.Count(item => item.LockedOut);
                column.Item().Text(
                        Core.LocalizationService.Format(
                            "L.Pdf.Accounts.Summary",
                            snapshot.Accounts.Count, risky.Count, locked)
                        + (snapshot.AccountsTruncated
                            ? Core.LocalizationService.Get("L.Pdf.Accounts.Truncated")
                            : string.Empty))
                    .FontSize(8.5f).FontColor("#475569");

                if (risky.Count == 0)
                {
                    column.Item().Text(Core.LocalizationService.Get("L.Pdf.Accounts.NoRisky"))
                        .FontColor("#15803D");
                }
                else
                {
                    column.Item().Table(table =>
                    {
                        table.ColumnsDefinition(columns =>
                        {
                            columns.RelativeColumn(1.8f);
                            columns.RelativeColumn(1.4f);
                            columns.RelativeColumn(1.3f);
                            columns.ConstantColumn(48);
                            columns.RelativeColumn(3.2f);
                        });

                        table.Header(header =>
                        {
                            header.Cell().Element(TableHeaderCell)
                                .Text(Core.LocalizationService.Get("L.Pdf.Accounts.TableAccount"));
                            header.Cell().Element(TableHeaderCell)
                                .Text(Core.LocalizationService.Get("L.Pdf.Accounts.TablePolicy"));
                            header.Cell().Element(TableHeaderCell)
                                .Text(Core.LocalizationService.Get("L.Pdf.Accounts.TablePasswordState"));
                            header.Cell().Element(TableHeaderCell).AlignCenter()
                                .Text(Core.LocalizationService.Get("L.Pdf.Accounts.TableBadCount"));
                            header.Cell().Element(TableHeaderCell)
                                .Text(Core.LocalizationService.Get("L.Pdf.Accounts.TableRisks"));
                        });

                        foreach (AdAccountCompliance account in risky.Take(200))
                        {
                            table.Cell().Element(TableCell).Text(account.Account).SemiBold();
                            table.Cell().Element(TableCell).Text(account.EffectivePolicy);
                            table.Cell().Element(TableCell).Text(account.PasswordExpiryText);
                            table.Cell().Element(TableCell).AlignCenter().Text(account.BadPasswordCount.ToString(CultureInfo.InvariantCulture));
                            table.Cell().Element(TableCell).Text(account.RiskText).FontColor("#B45309");
                        }
                    });

                    if (risky.Count > 200)
                    {
                        column.Item()
                            .Text(Core.LocalizationService.Format(
                                "L.Pdf.Accounts.TopOnly", risky.Count - 200))
                            .FontSize(7.8f).FontColor("#64748B");
                    }
                }
            }

            // 离线/口令强度审计分布（严格不含明文与完整哈希）
            if (snapshot.OfflineEntries.Count > 0)
            {
                int total = snapshot.OfflineEntries.Count;
                int critical = snapshot.OfflineEntries.Count(e => e.IsCracked && e.Strength == PasswordStrength.Critical);
                int weak = snapshot.OfflineEntries.Count(e => e.IsCracked && e.Strength == PasswordStrength.Weak);
                int medium = snapshot.OfflineEntries.Count(e => e.IsCracked && e.Strength == PasswordStrength.Medium);
                int strong = snapshot.OfflineEntries.Count(e => e.IsCracked && e.Strength == PasswordStrength.Strong);
                int uncracked = snapshot.OfflineEntries.Count(e => !e.IsCracked);

                column.Item().PaddingTop(6)
                    .Text(Core.LocalizationService.Format("L.Pdf.Offline.Distribution", total))
                    .FontSize(9.5f).SemiBold().FontColor("#1E3A5F");

                column.Item().Row(row =>
                {
                    SummaryCard(row, Core.LocalizationService.Get("L.Pdf.Offline.CardCritical"), critical, "#DC2626");
                    SummaryCard(row, Core.LocalizationService.Get("L.Pdf.Offline.CardWeak"), weak, "#EA580C");
                    SummaryCard(row, Core.LocalizationService.Get("L.Pdf.Offline.CardMedium"), medium, "#D97706");
                    SummaryCard(row, Core.LocalizationService.Get("L.Pdf.Offline.CardStrong"), strong, "#15803D");
                    SummaryCard(row, Core.LocalizationService.Get("L.Pdf.Offline.CardUncracked"), uncracked, "#64748B");
                });

                List<OfflineAuditEntry> weakList = snapshot.OfflineEntries
                    .Where(e => e.IsCracked && e.Strength is PasswordStrength.Critical or PasswordStrength.Weak)
                    .OrderBy(e => e.Strength)
                    .Take(100)
                    .ToList();

                if (weakList.Count > 0)
                {
                    column.Item().Table(table =>
                    {
                        table.ColumnsDefinition(columns =>
                        {
                            columns.RelativeColumn(2.2f);
                            columns.RelativeColumn(1.4f);
                            columns.ConstantColumn(52);
                            columns.ConstantColumn(56);
                            columns.RelativeColumn(3.2f);
                        });

                        table.Header(header =>
                        {
                            header.Cell().Element(TableHeaderCell)
                                .Text(Core.LocalizationService.Get("L.Pdf.Accounts.TableAccount"));
                            header.Cell().Element(TableHeaderCell)
                                .Text(Core.LocalizationService.Get("L.Pdf.Offline.TableHashPrefix"));
                            header.Cell().Element(TableHeaderCell).AlignCenter()
                                .Text(Core.LocalizationService.Get("L.Pdf.Offline.TableLength"));
                            header.Cell().Element(TableHeaderCell).AlignCenter()
                                .Text(Core.LocalizationService.Get("L.Pdf.Offline.TableStrength"));
                            header.Cell().Element(TableHeaderCell)
                                .Text(Core.LocalizationService.Get("L.Pdf.Offline.TablePattern"));
                        });

                        foreach (OfflineAuditEntry entry in weakList)
                        {
                            table.Cell().Element(TableCell).Text(entry.Account).SemiBold();
                            table.Cell().Element(TableCell).Text(entry.HashPrefix).FontColor("#64748B");
                            table.Cell().Element(TableCell).AlignCenter().Text(entry.PasswordLength.ToString(CultureInfo.InvariantCulture));
                            table.Cell().Element(TableCell).AlignCenter().Text(entry.SeverityText)
                                .SemiBold().FontColor(entry.Strength == PasswordStrength.Critical ? "#DC2626" : "#EA580C");
                            table.Cell().Element(TableCell).Text(entry.Pattern).FontSize(8).FontColor("#334155");
                        }
                    });
                }
            }
        });
    }

    private static void AddKvPair(TableDescriptor table, string k1, string v1, string k2, string v2)
    {
        table.Cell().Element(TableHeaderCell).Text(k1).FontSize(8).SemiBold();
        table.Cell().Element(TableCell).Text(v1).FontSize(8);
        table.Cell().Element(TableHeaderCell).Text(k2).FontSize(8).SemiBold();
        table.Cell().Element(TableCell).Text(v2).FontSize(8);
    }
}
