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
            SectionTitle(column, $"{ChineseNumber(sectionNo)}、AD 活动目录安全审计");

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

                AddKvPair(table, "域名 / Base DN", $"{audit.DomainName}（{audit.BaseDn}）",
                    "接入域控", audit.DomainController);
                AddKvPair(table, "域功能级别",
                    string.IsNullOrWhiteSpace(audit.DomainFunctionalLevel) ? "未知" : audit.DomainFunctionalLevel,
                    "林功能级别",
                    string.IsNullOrWhiteSpace(audit.ForestFunctionalLevel) ? "未知" : audit.ForestFunctionalLevel);
                AddKvPair(table, "对象规模",
                    $"用户 {audit.UserCount} · 组 {audit.GroupCount} · 计算机 {audit.ComputerCount}",
                    "机器账号配额 / 回收站",
                    $"MAQ={(audit.MachineAccountQuota.HasValue ? audit.MachineAccountQuota.Value.ToString(CultureInfo.InvariantCulture) : "未知")} / "
                    + $"回收站 {(audit.RecycleBinEnabled.HasValue ? (audit.RecycleBinEnabled.Value ? "已启用" : "未启用") : "未知")}");
            });

            // 域控制器清单
            if (audit.DomainControllers.Count > 0)
            {
                column.Item().PaddingTop(4).Text($"域控制器清单（共 {audit.DomainControllers.Count} 台）")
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
                        header.Cell().Element(TableHeaderCell).Text("主机名 / FQDN");
                        header.Cell().Element(TableHeaderCell).Text("角色");
                        header.Cell().Element(TableHeaderCell).Text("操作系统");
                        header.Cell().Element(TableHeaderCell).Text("版本号");
                    });

                    foreach (AdDomainControllerInfo dc in audit.DomainControllers.Take(30))
                    {
                        bool unsupported = AdAuditService.IsUnsupportedServerOs(dc.OperatingSystem);
                        table.Cell().Element(TableCell).Text(string.IsNullOrWhiteSpace(dc.DnsHostName) ? dc.Name : dc.DnsHostName);
                        table.Cell().Element(TableCell).Text(dc.RoleText);
                        table.Cell().Element(TableCell).Text(string.IsNullOrWhiteSpace(dc.OperatingSystem) ? "未知" : dc.OperatingSystem)
                            .FontColor(unsupported ? "#DC2626" : "#1F2937");
                        table.Cell().Element(TableCell).Text(dc.OperatingSystemVersion);
                    }
                });
            }

            // 域信任关系清单
            if (audit.Trusts.Count > 0)
            {
                column.Item().PaddingTop(4).Text($"域信任关系清单（共 {audit.Trusts.Count} 条）")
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
                        header.Cell().Element(TableHeaderCell).Text("信任伙伴域");
                        header.Cell().Element(TableHeaderCell).Text("类型");
                        header.Cell().Element(TableHeaderCell).Text("方向");
                        header.Cell().Element(TableHeaderCell).Text("SID 过滤");
                    });

                    foreach (AdTrustInfo trust in audit.Trusts.Take(30))
                    {
                        table.Cell().Element(TableCell).Text(trust.Partner);
                        table.Cell().Element(TableCell).Text(trust.TypeText);
                        table.Cell().Element(TableCell).Text(trust.DirectionText);
                        table.Cell().Element(TableCell).Text(trust.IsWithinForest ? "林内默认" : (trust.SidFilteringEnabled ? "已启用" : "未启用"))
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
            column.Item().PaddingTop(6).Text($"风险与审计发现明细（共 {audit.Findings.Count} 项）")
                .FontSize(9.5f).SemiBold().FontColor("#1E3A5F");

            if (audit.Findings.Count == 0)
            {
                column.Item().Text("未检出明显 AD 配置或账号风险。").FontColor("#15803D");
                return;
            }

            foreach (IGrouping<string, AdFinding> group in audit.Findings
                         .OrderByDescending(item => item.Severity)
                         .ThenBy(item => item.IsUnknown ? 1 : 0)
                         .GroupBy(item => item.Category))
            {
                column.Item().PaddingTop(4).Text($"▶ {group.Key}（{group.Count()} 项）")
                    .FontSize(9.5f).SemiBold().FontColor("#0F294A");

                foreach (AdFinding finding in group)
                {
                    column.Item().PaddingBottom(4).Background("#FAFAFA")
                        .Border(0.5f).BorderColor("#E2E8F0")
                        .BorderLeft(3).BorderColor(SeverityColor(finding.SeverityText))
                        .Padding(7).Column(item =>
                        {
                            item.Item().Text($"[{finding.SeverityText}] {finding.Title}")
                                .FontSize(9).SemiBold().FontColor(SeverityColor(finding.SeverityText));

                            if (!string.IsNullOrWhiteSpace(finding.Detail))
                            {
                                item.Item().PaddingTop(2).Text("事实依据：" + finding.Detail)
                                    .FontSize(8).LineHeight(1.35f).FontColor("#334155");
                            }

                            if (finding.AffectedItems.Count > 8)
                            {
                                string listText = string.Join("、", finding.AffectedItems.Take(30))
                                    + (finding.AffectedItems.Count > 30
                                        ? $" 等共 {finding.AffectedItems.Count} 个对象（完整名单请导出整改 CSV）"
                                        : string.Empty);
                                item.Item().PaddingTop(2).Text("受影响对象：" + listText)
                                    .FontSize(7.8f).FontColor("#475569");
                            }

                            if (!string.IsNullOrWhiteSpace(finding.Recommendation))
                            {
                                item.Item().PaddingTop(2).Text("整改建议：" + finding.Recommendation)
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
            column.Item().Text($"域密码策略与细粒度策略（PSO）明细（共 {all.Count} 条）")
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
                    header.Cell().Element(TableHeaderCell).Text("策略名称");
                    header.Cell().Element(TableHeaderCell).Text("类型");
                    header.Cell().Element(TableHeaderCell).Text("复杂性");
                    header.Cell().Element(TableHeaderCell).Text("最小长度");
                    header.Cell().Element(TableHeaderCell).Text("历史次数");
                    header.Cell().Element(TableHeaderCell).Text("最长使用期");
                    header.Cell().Element(TableHeaderCell).Text("锁定阈值");
                    header.Cell().Element(TableHeaderCell).Text("锁定时长");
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
            SectionTitle(column, $"{ChineseNumber(sectionNo)}、CIS / 等保 2.0 基线差距对照");

            column.Item().Text($"共对照 {snapshot.PolicyGaps.Count} 条核心域安全基线：符合 {passed} 条、不符合 {failed} 条、无法判定 {unknown} 条。")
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
                    header.Cell().Element(TableHeaderCell).Text("编号");
                    header.Cell().Element(TableHeaderCell).Text("基线要求与参考标准");
                    header.Cell().Element(TableHeaderCell).AlignCenter().Text("判定");
                    header.Cell().Element(TableHeaderCell).Text("检查依据");
                    header.Cell().Element(TableHeaderCell).Text("整改要求");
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
                    table.Cell().Element(TableCell).Text(gap.IsFailed ? gap.Rule.Recommendation : (gap.IsUnknown ? "补齐查询权限后复测" : "保持现状"))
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
            SectionTitle(column, $"{ChineseNumber(sectionNo)}、域账号合规与口令强度评估");

            if (snapshot.Accounts.Count > 0)
            {
                List<AdAccountCompliance> risky = snapshot.Accounts
                    .Where(item => item.Risks.Count > 0 && item.Enabled)
                    .OrderByDescending(item => item.Risks.Count)
                    .ThenBy(item => item.Account, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                int locked = snapshot.Accounts.Count(item => item.LockedOut);
                column.Item().Text(
                        $"域账号状态评估：共检查 {snapshot.Accounts.Count} 个账号，{risky.Count} 个启用账号存在风险项，{locked} 个处于锁定状态。"
                        + (snapshot.AccountsTruncated ? "（注意：已触发读取上限截断，仅反映已加载样本）" : string.Empty))
                    .FontSize(8.5f).FontColor("#475569");

                if (risky.Count == 0)
                {
                    column.Item().Text("已读取的启用账号均未检出高风险状态项。").FontColor("#15803D");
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
                            header.Cell().Element(TableHeaderCell).Text("账号");
                            header.Cell().Element(TableHeaderCell).Text("生效策略");
                            header.Cell().Element(TableHeaderCell).Text("密码状态");
                            header.Cell().Element(TableHeaderCell).AlignCenter().Text("失败次");
                            header.Cell().Element(TableHeaderCell).Text("风险项明细");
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
                        column.Item().Text($"仅列出风险最高的 200 个账号，其余 {risky.Count - 200} 个请在程序界面查看。")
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

                column.Item().PaddingTop(6).Text($"口令强度审计分布（共 {total} 条，严格不含明文与完整哈希）")
                    .FontSize(9.5f).SemiBold().FontColor("#1E3A5F");

                column.Item().Row(row =>
                {
                    SummaryCard(row, "极弱口令", critical, "#DC2626");
                    SummaryCard(row, "弱口令", weak, "#EA580C");
                    SummaryCard(row, "中等强度", medium, "#D97706");
                    SummaryCard(row, "强口令", strong, "#15803D");
                    SummaryCard(row, "未破解", uncracked, "#64748B");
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
                            header.Cell().Element(TableHeaderCell).Text("账号");
                            header.Cell().Element(TableHeaderCell).Text("哈希前缀");
                            header.Cell().Element(TableHeaderCell).AlignCenter().Text("长度");
                            header.Cell().Element(TableHeaderCell).AlignCenter().Text("强度");
                            header.Cell().Element(TableHeaderCell).Text("口令特征模式");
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
