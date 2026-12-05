using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using InnerConnect.Core;
using InnerConnect.Models;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;

namespace InnerConnect.Services;

/// <summary>
/// 安全评估 PDF 报告生成器。汇总 AD 体检、AD 口令合规、安全检测与命令审计结论。
/// 报告中不出现任何口令明文或哈希值。
/// </summary>
public sealed class PdfReportService
{
    private static readonly string[] SeverityOrder = { "严重", "高", "中", "低", "提示" };

    static PdfReportService()
    {
        // QuestPDF 社区版授权：适用于年收入低于阈值的内部工具场景。
        QuestPDF.Settings.License = LicenseType.Community;
    }

    public ReportSummary Build(string filePath, ReportOptions options)
    {
        ReportSnapshot snapshot = CollectSnapshot();

        Document.Create(document =>
        {
            document.Page(page =>
            {
                page.Size(PageSizes.A4);
                page.Margin(28);
                page.DefaultTextStyle(style => style.FontFamily("Microsoft YaHei").FontSize(9).FontColor("#1F2937"));

                page.Header().Element(header => ComposeHeader(header, snapshot));
                page.Content().Element(content => ComposeContent(content, snapshot, options));
                page.Footer().Element(footer => ComposeFooter(footer));
            });
        }).GeneratePdf(filePath);

        return snapshot.Summary;
    }

    private static ReportSnapshot CollectSnapshot()
    {
        ReportSnapshot snapshot = new()
        {
            GeneratedAt = DateTime.Now,
            AdAudit = ReportDataStore.LastAdAudit,
            AdAuditAt = ReportDataStore.LastAdAuditAt,
            PolicyRead = ReportDataStore.LastPolicyRead,
            Accounts = ReportDataStore.LastAccounts,
            AccountsAt = ReportDataStore.LastAccountReadAt,
            SecurityFindings = ReportDataStore.LastSecurityFindings,
            SecurityAt = ReportDataStore.LastSecurityAt,
            SecurityTargetCount = ReportDataStore.LastSecurityTargetCount
        };

        int adFindings = snapshot.AdAudit?.Findings.Count ?? 0;
        int risky = snapshot.Accounts.Count(item => item.Risks.Count > 0 && item.Enabled);
        int security = snapshot.SecurityFindings.Count;
        int critical = (snapshot.AdAudit?.Findings.Count(item => item.Severity == FindingSeverity.Critical) ?? 0)
            + snapshot.SecurityFindings.Count(item => item.Severity == SecuritySeverity.Critical);

        int modules = 0;
        if (snapshot.AdAudit is not null)
        {
            modules++;
        }

        if (snapshot.Accounts.Count > 0)
        {
            modules++;
        }

        if (security > 0)
        {
            modules++;
        }

        snapshot.Summary = new ReportSummary
        {
            GeneratedAt = snapshot.GeneratedAt,
            AdFindingCount = adFindings,
            AccountCount = snapshot.Accounts.Count,
            RiskyAccountCount = risky,
            SecurityFindingCount = security,
            CriticalCount = critical,
            ModuleCount = modules
        };

        return snapshot;
    }

    private static void ComposeHeader(IContainer container, ReportSnapshot snapshot)
    {
        container.PaddingBottom(8).BorderBottom(1).BorderColor("#E2E8F0").Row(row =>
        {
            row.RelativeItem().Column(column =>
            {
                column.Item().Text("内网安全评估报告").FontSize(18).SemiBold().FontColor("#1E3A5F");
                column.Item().Text(Core.ProductInfo.DisplayName).FontSize(9).FontColor("#64748B");
            });

            row.ConstantItem(180).AlignRight().Column(column =>
            {
                column.Item().AlignRight().Text($"生成时间：{snapshot.GeneratedAt:yyyy-MM-dd HH:mm}")
                    .FontSize(8).FontColor("#64748B");
                column.Item().AlignRight().Text($"涵盖模块：{snapshot.Summary.ModuleCount} 个")
                    .FontSize(8).FontColor("#64748B");
            });
        });
    }

    private static void ComposeContent(IContainer container, ReportSnapshot snapshot, ReportOptions options)
    {
        container.PaddingTop(10).Column(column =>
        {
            column.Spacing(10);

            if (snapshot.Summary.ModuleCount == 0)
            {
                column.Item().Background("#FFF7E6").Border(1).BorderColor("#F0C36D").Padding(12)
                    .Text("当前没有可汇总的检测结果。请先执行 AD 体检、账号合规读取或安全检测，再生成报告。")
                    .FontColor("#7A4E00");
                return;
            }

            column.Item().Element(element => ComposeSummary(element, snapshot));
            column.Item().Element(element => ComposeDataSources(element, snapshot));

            if (options.IncludeAdAudit && snapshot.AdAudit is not null)
            {
                column.Item().PageBreak();
                column.Item().Element(element => ComposeAdAudit(element, snapshot.AdAudit));
            }

            if (options.IncludeAccountCompliance && snapshot.Accounts.Count > 0)
            {
                column.Item().PageBreak();
                column.Item().Element(element => ComposeAccounts(element, snapshot));
            }

            if (options.IncludeSecurity && snapshot.SecurityFindings.Count > 0)
            {
                column.Item().PageBreak();
                column.Item().Element(element => ComposeSecurity(element, snapshot));
            }

            column.Item().PageBreak();
            column.Item().Element(ComposeRecommendations);
        });
    }

    private static void ComposeSummary(IContainer container, ReportSnapshot snapshot)
    {
        container.Column(column =>
        {
            column.Item().PaddingBottom(6).Text("一、总体摘要").FontSize(12).SemiBold().FontColor("#1E3A5F");

            column.Item().Row(row =>
            {
                SummaryCard(row, "AD 体检发现", snapshot.Summary.AdFindingCount, "#2563EB");
                SummaryCard(row, "账号风险数", snapshot.Summary.RiskyAccountCount, "#D97706");
                SummaryCard(row, "安全检测发现", snapshot.Summary.SecurityFindingCount, "#16A34A");
                SummaryCard(row, "严重项合计", snapshot.Summary.CriticalCount, "#DC2626");
            });
        });
    }

    private static void SummaryCard(RowDescriptor row, string label, int value, string color)
    {
        row.RelativeItem().Padding(4).Background("#F8FAFD").Border(1).BorderColor("#E2E8F0")
            .Padding(10).Column(column =>
            {
                column.Item().Text(value.ToString(CultureInfo.InvariantCulture)).FontSize(18).Bold().FontColor(color);
                column.Item().Text(label).FontSize(8).FontColor("#64748B");
            });
    }

    private static void ComposeDataSources(IContainer container, ReportSnapshot snapshot)
    {
        container.Column(column =>
        {
            column.Item().PaddingBottom(6).Text("二、数据来源").FontSize(12).SemiBold().FontColor("#1E3A5F");

            column.Item().Table(table =>
            {
                table.ColumnsDefinition(columns =>
                {
                    columns.RelativeColumn(2);
                    columns.RelativeColumn(3);
                });

                table.Header(header =>
                {
                    header.Cell().Element(TableHeaderCell).Text("模块");
                    header.Cell().Element(TableHeaderCell).Text("采集时间与范围");
                });

                AddSourceRow(table, "AD 安全体检",
                    snapshot.AdAudit is not null
                        ? $"{snapshot.AdAuditAt:yyyy-MM-dd HH:mm}，域 {snapshot.AdAudit.DomainName}，账号 {snapshot.AdAudit.UserCount}"
                        : "未执行");

                AddSourceRow(table, "AD 口令合规",
                    snapshot.Accounts.Count > 0
                        ? $"{snapshot.AccountsAt:yyyy-MM-dd HH:mm}，账号 {snapshot.Accounts.Count} 个"
                        : "未执行");

                AddSourceRow(table, "安全检测",
                    snapshot.SecurityFindings.Count > 0
                        ? $"{snapshot.SecurityAt:yyyy-MM-dd HH:mm}，目标 {snapshot.SecurityTargetCount} 个"
                        : "未执行");

                // 漏洞库的规模与新鲜度直接决定比对结论的覆盖范围：
                // 库越旧、条目越少，"没命中"就越不能说明"没漏洞"。
                VulnUpdatePolicy vulnPolicy = Core.AppServices.Database.GetVulnPolicy();
                int vulnCount = Core.AppServices.Database.GetVulnEntryCount();
                AddSourceRow(table, "漏洞库",
                    vulnCount == 0
                        ? "未同步（比对未执行）"
                        : $"{vulnCount} 条，最后同步 {vulnPolicy.LastUpdateText}"
                            + (vulnPolicy.AutoUpdateEnabled ? "，自动更新已启用" : "，自动更新已关闭"));
            });
        });
    }

    private static void AddSourceRow(TableDescriptor table, string module, string detail)
    {
        table.Cell().Element(TableCell).Text(module);
        table.Cell().Element(TableCell).Text(detail);
    }

    private static void ComposeAdAudit(IContainer container, AdAuditResult audit)
    {
        container.Column(column =>
        {
            column.Item().PaddingBottom(4).Text("三、AD 安全体检结论").FontSize(12).SemiBold().FontColor("#1E3A5F");
            column.Item().PaddingBottom(8).Text(
                    $"域：{audit.DomainName}    域控：{audit.DomainController}    "
                    + $"用户 {audit.UserCount} · 组 {audit.GroupCount} · 计算机 {audit.ComputerCount}")
                .FontSize(8).FontColor("#64748B");

            foreach (IGrouping<string, AdFinding> group in audit.Findings
                         .OrderByDescending(item => item.Severity)
                         .GroupBy(item => item.Category))
            {
                column.Item().PaddingTop(8).PaddingBottom(4)
                    .Text(group.Key).FontSize(10).SemiBold();

                foreach (AdFinding finding in group)
                {
                    column.Item().PaddingBottom(5).BorderLeft(3)
                        .BorderColor(SeverityColor(finding.SeverityText))
                        .PaddingLeft(8).Column(item =>
                        {
                            item.Item().Text($"[{finding.SeverityText}] {finding.Title}").FontSize(9).SemiBold();

                            if (!string.IsNullOrWhiteSpace(finding.Detail))
                            {
                                item.Item().Text(finding.Detail).FontSize(8).FontColor("#475569");
                            }

                            if (!string.IsNullOrWhiteSpace(finding.Recommendation))
                            {
                                item.Item().Text("建议：" + finding.Recommendation).FontSize(8).FontColor("#64748B");
                            }
                        });
                }
            }
        });
    }

    private static void ComposeAccounts(IContainer container, ReportSnapshot snapshot)
    {
        List<AdAccountCompliance> risky = snapshot.Accounts
            .Where(item => item.Risks.Count > 0 && item.Enabled)
            .OrderByDescending(item => item.Risks.Count)
            .ToList();

        container.Column(column =>
        {
            column.Item().PaddingBottom(4).Text("四、AD 账号口令合规").FontSize(12).SemiBold().FontColor("#1E3A5F");
            column.Item().PaddingBottom(8).Text($"共评估 {snapshot.Accounts.Count} 个账号，{risky.Count} 个存在风险项。")
                .FontSize(8).FontColor("#64748B");

            if (snapshot.PolicyRead is not null)
            {
                column.Item().PaddingBottom(3).Text("生效密码策略").FontSize(10).SemiBold();
                column.Item().PaddingBottom(2).Text(snapshot.PolicyRead.Default.Summary)
                    .FontSize(8).FontColor("#475569");

                if (snapshot.PolicyRead.FineGrainedAccessDenied)
                {
                    column.Item().PaddingBottom(6)
                        .Text("注意：细粒度密码策略（PSO）读取受限，结论可能不完整。")
                        .FontSize(8).FontColor("#DC2626");
                }
                else
                {
                    column.Item().PaddingBottom(6);
                }
            }

            if (risky.Count == 0)
            {
                column.Item().Text("未发现需要关注的账号。").FontSize(9).FontColor("#16A34A");
                return;
            }

            column.Item().Table(table =>
            {
                table.ColumnsDefinition(columns =>
                {
                    columns.RelativeColumn(2);
                    columns.RelativeColumn(2);
                    columns.RelativeColumn(4);
                });

                table.Header(header =>
                {
                    header.Cell().Element(TableHeaderCell).Text("账号");
                    header.Cell().Element(TableHeaderCell).Text("生效策略");
                    header.Cell().Element(TableHeaderCell).Text("风险项");
                });

                foreach (AdAccountCompliance account in risky.Take(200))
                {
                    table.Cell().Element(TableCell).Text(account.Account);
                    table.Cell().Element(TableCell).Text(account.EffectivePolicy);
                    table.Cell().Element(TableCell).Text(account.RiskText);
                }
            });

            if (risky.Count > 200)
            {
                column.Item().PaddingTop(4)
                    .Text($"仅列出风险最高的 200 个账号，其余 {risky.Count - 200} 个请查看程序界面。")
                    .FontSize(8).FontColor("#64748B");
            }
        });
    }

    private static void ComposeSecurity(IContainer container, ReportSnapshot snapshot)
    {
        container.Column(column =>
        {
            column.Item().PaddingBottom(4).Text("五、安全检测发现").FontSize(12).SemiBold().FontColor("#1E3A5F");
            column.Item().PaddingBottom(8)
                .Text($"检测目标 {snapshot.SecurityTargetCount} 个，共 {snapshot.SecurityFindings.Count} 项发现。")
                .FontSize(8).FontColor("#64748B");

            // 漏洞比对的结论有已知的准确性边界，报告必须写明，
            // 否则读者会把「版本号命中」当成「漏洞确认存在」。
            List<SecurityFinding> vulnFindings = snapshot.SecurityFindings
                .Where(item => item.Module == VulnScanScanner.ModuleName)
                .ToList();

            if (vulnFindings.Count > 0)
            {
                int uncertain = vulnFindings.Count(item => item.Item.Contains("需人工确认", StringComparison.Ordinal));

                column.Item().PaddingBottom(8).BorderLeft(3).BorderColor("#A8712A")
                    .PaddingLeft(8)
                    .Text($"已知漏洞比对共 {vulnFindings.Count} 项，其中 {uncertain} 项标注「需人工确认」。"
                        + "版本号命中不等于漏洞存在：发行版可能已 backport 修复，"
                        + "且扫描拿不到 Windows 的补丁修订号。"
                        + "标注项的级别已相应下调，处置前请在主机上核实实际版本与补丁状态。")
                    .FontSize(8).FontColor("#7A4E00");
            }

            foreach (string severity in SeverityOrder)
            {
                List<SecurityFinding> items = snapshot.SecurityFindings
                    .Where(item => item.SeverityText == severity)
                    .ToList();
                if (items.Count == 0)
                {
                    continue;
                }

                column.Item().PaddingTop(8).PaddingBottom(4)
                    .Text($"{severity}（{items.Count}）").FontSize(10).SemiBold().FontColor(SeverityColor(severity));

                column.Item().Table(table =>
                {
                    table.ColumnsDefinition(columns =>
                    {
                        columns.RelativeColumn(2);
                        columns.RelativeColumn(3);
                        columns.RelativeColumn(4);
                    });

                    table.Header(header =>
                    {
                        header.Cell().Element(TableHeaderCell).Text("模块");
                        header.Cell().Element(TableHeaderCell).Text("目标");
                        header.Cell().Element(TableHeaderCell).Text("问题");
                    });

                    foreach (SecurityFinding finding in items.Take(100))
                    {
                        table.Cell().Element(TableCell).Text(finding.Module);
                        table.Cell().Element(TableCell).Text(finding.Target);
                        table.Cell().Element(TableCell).Text(finding.Item);
                    }
                });

                if (items.Count > 100)
                {
                    column.Item().PaddingTop(2)
                        .Text($"该级别仅列出前 100 项，共 {items.Count} 项。")
                        .FontSize(8).FontColor("#64748B");
                }
            }
        });
    }

    private static void ComposeRecommendations(IContainer container)
    {
        container.Column(column =>
        {
            column.Item().PaddingBottom(6).Text("六、整改建议清单").FontSize(12).SemiBold().FontColor("#1E3A5F");

            (string Priority, string Action)[] items =
            {
                ("P0", "修复所有“严重”级发现：未要求 Kerberos 预认证、SMB1 可用、中间件未授权访问。"),
                ("P0", "为特权账号启用最小密码长度 14 位以上，并移除密码永不过期。"),
                ("P1", "清理长期未登录账号与 adminCount 标记残留，建立定期账号回收流程。"),
                ("P1", "为 SPN 服务账号改用 gMSA 或 25 位以上随机口令。"),
                ("P1", "禁用 TLS 1.0/1.1，替换 SHA-1 签名与不足 2048 位的证书。"),
                ("P2", "限制 WinRM 5985、Redis、MongoDB、Elasticsearch 的访问来源。"),
                ("P2", "更换 SNMP 默认社团字，或迁移到 SNMPv3。"),
                ("P2", "对弱口令集中的账号安排改密，并在改密环节启用强度校验拦截。")
            };

            column.Item().Table(table =>
            {
                table.ColumnsDefinition(columns =>
                {
                    columns.ConstantColumn(46);
                    columns.RelativeColumn();
                });

                table.Header(header =>
                {
                    header.Cell().Element(TableHeaderCell).Text("优先级");
                    header.Cell().Element(TableHeaderCell).Text("建议动作");
                });

                foreach ((string priority, string action) in items)
                {
                    table.Cell().Element(TableCell).Text(priority).SemiBold()
                        .FontColor(priority == "P0" ? "#DC2626" : priority == "P1" ? "#D97706" : "#2563EB");
                    table.Cell().Element(TableCell).Text(action);
                }
            });

            column.Item().PaddingTop(12).Text(
                    "说明：本报告基于程序的只读检测结果生成，未执行任何口令猜测或写操作。"
                    + "弱口令结论需通过授权的离线审计流程获得，本报告不包含口令明文与哈希值。")
                .FontSize(8).FontColor("#64748B");
        });
    }

    private static void ComposeFooter(IContainer container)
    {
        container.PaddingTop(6).BorderTop(1).BorderColor("#E2E8F0").Row(row =>
        {
            row.RelativeItem().Text(Core.ProductInfo.DisplayName).FontSize(7).FontColor("#94A3B8");
            row.ConstantItem(100).AlignRight().Text(text =>
            {
                text.DefaultTextStyle(style => style.FontSize(7).FontColor("#94A3B8"));
                text.CurrentPageNumber();
                text.Span(" / ");
                text.TotalPages();
            });
        });
    }

    private static IContainer TableHeaderCell(IContainer container) =>
        container.Background("#F1F5F9").BorderBottom(1).BorderColor("#E2E8F0").Padding(6);

    private static IContainer TableCell(IContainer container) =>
        container.BorderBottom(1).BorderColor("#F1F5F9").Padding(6);

    private static string SeverityColor(string severity) => severity switch
    {
        "严重" => "#DC2626",
        "高" => "#EA580C",
        "中" => "#D97706",
        "低" => "#2563EB",
        _ => "#64748B"
    };

    private sealed class ReportSnapshot
    {
        public DateTime GeneratedAt { get; set; }
        public AdAuditResult? AdAudit { get; set; }
        public DateTime? AdAuditAt { get; set; }
        public AdPolicyReadResult? PolicyRead { get; set; }
        public IReadOnlyList<AdAccountCompliance> Accounts { get; set; } = Array.Empty<AdAccountCompliance>();
        public DateTime? AccountsAt { get; set; }
        public IReadOnlyList<SecurityFinding> SecurityFindings { get; set; } = Array.Empty<SecurityFinding>();
        public DateTime? SecurityAt { get; set; }
        public int SecurityTargetCount { get; set; }
        public ReportSummary Summary { get; set; } = new();
    }
}

/// <summary>报告生成选项。</summary>
public sealed class ReportOptions
{
    public bool IncludeAdAudit { get; set; } = true;

    public bool IncludeAccountCompliance { get; set; } = true;

    public bool IncludeSecurity { get; set; } = true;
}

/// <summary>报告摘要，用于生成后回显。</summary>
public sealed class ReportSummary
{
    public DateTime GeneratedAt { get; set; }
    public int AdFindingCount { get; set; }
    public int AccountCount { get; set; }
    public int RiskyAccountCount { get; set; }
    public int SecurityFindingCount { get; set; }
    public int CriticalCount { get; set; }
    public int ModuleCount { get; set; }
}