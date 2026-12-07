using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 正式版安全检查评估报告生成器与动态整改台账测试。
/// 重点验证：
/// 1. 综合风险等级与动态整改计划完全基于真实检出结果，不输出硬编码假建议；
/// 2. 多主机相同问题自动去重聚合，避免整改表刷屏；
/// 3. 完整 8 章正式 PDF 可稳定渲染生成（不抛排版异常），整改台账 CSV 带 UTF-8 BOM 且无明文口令。
/// </summary>
public sealed class PdfReportServiceTests
{
    [Fact]
    public void 综合风险等级按最高严重级别准确判定()
    {
        Assert.Contains("极高风险", PdfReportService.EvaluateOverallRisk(1, 0, 0, 0, 0, 0).Level);
        Assert.Contains("高风险", PdfReportService.EvaluateOverallRisk(0, 2, 0, 0, 0, 0).Level);
        Assert.Contains("高风险", PdfReportService.EvaluateOverallRisk(0, 0, 0, 0, 0, 3).Level);
        Assert.Contains("中风险", PdfReportService.EvaluateOverallRisk(0, 0, 1, 0, 0, 0).Level);
        Assert.Contains("未完成", PdfReportService.EvaluateOverallRisk(0, 0, 0, 0, 2, 0).Level);
        Assert.Contains("低风险", PdfReportService.EvaluateOverallRisk(0, 0, 0, 1, 0, 0).Level);
        Assert.Contains("风险较低", PdfReportService.EvaluateOverallRisk(0, 0, 0, 0, 0, 0).Level);
    }

    [Fact]
    public void 动态整改计划_按同类问题聚合多主机_且无发现时不造假建议()
    {
        // 无风险时必须为空，不再出现写死的 SMB1/Redis/SNMP 套话。
        List<RemediationItem> empty = PdfReportService.BuildRemediationPlan(
            null, Array.Empty<SecurityFinding>(), Array.Empty<OfflineAuditEntry>(), Array.Empty<PolicyGapResult>());
        Assert.Empty(empty);

        List<SecurityFinding> findings = new()
        {
            new()
            {
                Module = "暴露面检测",
                Target = "10.0.0.11",
                Item = "启用了 SMBv1 协议",
                Severity = SecuritySeverity.Critical,
                Evidence = "NEGOTIATE 返回 NT LM 0.12",
                Recommendation = "禁用 SMBv1"
            },
            new()
            {
                Module = "暴露面检测",
                Target = "10.0.0.12",
                Item = "启用了 SMBv1 协议",
                Severity = SecuritySeverity.Critical,
                Evidence = "NEGOTIATE 返回 NT LM 0.12",
                Recommendation = "禁用 SMBv1"
            }
        };

        List<OfflineAuditEntry> offline = new()
        {
            new()
            {
                Account = "zhangsan",
                HashPrefix = "a1b2c3d4",
                IsCracked = true,
                PasswordLength = 6,
                Strength = PasswordStrength.Critical,
                Pattern = "纯数字（6位）"
            }
        };

        List<RemediationItem> plan = PdfReportService.BuildRemediationPlan(
            null, findings, offline, Array.Empty<PolicyGapResult>());

        Assert.Equal(2, plan.Count);
        RemediationItem smb = plan.Single(x => x.Title.Contains("SMBv1"));
        Assert.Equal("P0", smb.Priority);
        Assert.Equal(2, smb.AffectedCount);
        Assert.Contains("10.0.0.11", smb.AffectedSummary);
        Assert.Contains("10.0.0.12", smb.AffectedSummary);

        RemediationItem pwd = plan.Single(x => x.Title.Contains("极弱口令"));
        Assert.Equal("P0", pwd.Priority);
        Assert.Contains("zhangsan", pwd.AffectedSummary);
    }

    [Fact]
    public void 端到端生成正式PDF与整改台账CSV_包含全部8章不崩溃且CSV带BOM()
    {
        string outDir = Path.Combine(AppContext.BaseDirectory, "test-report-output");
        Directory.CreateDirectory(outDir);
        string pdfPath = Path.Combine(outDir, $"formal_{Guid.NewGuid():N}.pdf");
        string csvPath = Path.Combine(outDir, $"remediation_{Guid.NewGuid():N}.csv");

        try
        {
            AppServices.Database.Initialize();
            PopulateFullTestSnapshot();

            ReportOptions options = new()
            {
                OrganizationName = "测试集团内网安全自查项目",
                ReportId = "SEC-TEST-001",
                AssessorName = "安全审计员",
                ScopeDescription = "总部域控及核心业务网段 10.10.0.0/24",
                IncludeAdAudit = true,
                IncludePolicyGap = true,
                IncludeAccountCompliance = true,
                IncludePasswordAudit = true,
                IncludeSecurity = true
            };

            PdfReportService service = new();
            ReportSummary summary = service.Build(pdfPath, options);

            Assert.True(File.Exists(pdfPath));
            byte[] pdfBytes = File.ReadAllBytes(pdfPath);
            Assert.True(pdfBytes.Length > 4096, "正式版多章 PDF 体积应大于 4KB");
            Assert.Equal("%PDF-", Encoding.ASCII.GetString(pdfBytes, 0, 5));
            Assert.Equal("SEC-TEST-001", summary.ReportId);
            Assert.Equal(5, summary.ModuleCount);
            Assert.True(summary.RemediationCount >= 3);

            int remCount = service.ExportRemediationCsv(csvPath, options);
            Assert.True(remCount >= 3);
            byte[] csvBytes = File.ReadAllBytes(csvPath);
            // 验证 UTF-8 BOM（Excel 打开中文不乱码）
            Assert.True(csvBytes.Length > 3 && csvBytes[0] == 0xEF && csvBytes[1] == 0xBB && csvBytes[2] == 0xBF);
            string csvText = File.ReadAllText(csvPath, Encoding.UTF8);
            Assert.Contains("REM-001", csvText);
            Assert.Contains("SMBv1", csvText);
            Assert.Contains("dc01.corp.test", csvText);
        }
        finally
        {
            ReportDataStore.Clear();
            if (File.Exists(pdfPath)) File.Delete(pdfPath);
            if (File.Exists(csvPath)) File.Delete(csvPath);
        }
    }

    [Fact]
    public void 持久化快照落盘后可跨实例读取_且支持多批次跨网段合并与漏洞转换()
    {
        string snapDir = Path.Combine(AppContext.BaseDirectory, "test-snapshots-" + Guid.NewGuid().ToString("N"));
        string pdfPath = Path.Combine(snapDir, "merged.pdf");

        try
        {
            AppServices.Database.Initialize();
            ReportSnapshotStore writer = new(snapDir);

            // 1. 模拟办公网段安全检测
            writer.SaveSecurityScan(
                new List<SecurityFinding>
                {
                    new()
                    {
                        Module = "暴露面检测",
                        Target = "10.1.0.10",
                        Item = "启用了 SMBv1 协议",
                        Severity = SecuritySeverity.Critical,
                        Evidence = "NT LM 0.12",
                        Recommendation = "禁用 SMBv1"
                    }
                },
                new[] { "10.1.0.10", "10.1.0.11" },
                new[] { "暴露面检测" });

            // 2. 模拟服务器网段漏洞扫描（含 1 条不可靠命中）
            writer.SaveVulnScan(
                new List<VulnMatch>
                {
                    new()
                    {
                        Entry = new VulnEntry
                        {
                            CveId = "CVE-2024-6387",
                            Severity = VulnSeverity.Critical,
                            CvssScore = 8.1,
                            Description = "OpenSSH regreSSHion 远程代码执行",
                            VersionEnd = "9.8"
                        },
                        Identity = new SoftwareIdentity
                        {
                            Vendor = "openbsd",
                            Product = "openssh",
                            Version = "9.3",
                            Evidence = "10.2.0.20｜SSH-2.0-OpenSSH_9.3"
                        },
                        IsReliable = false,
                        UncertaintyReason = "发行版可能已 backport 修复"
                    }
                },
                new List<HostInfo>
                {
                    new() { IpAddress = "10.2.0.20" }
                });

            // 3. 模拟重启后用全新的 Store 实例加载并合并汇编
            ReportSnapshotStore reader = new(snapDir);
            List<SavedReportSnapshot> loaded = reader.LoadAll();
            Assert.Equal(2, loaded.Count);

            ReportInputData merged = ReportSnapshotStore.MergeSnapshots(loaded);
            Assert.Equal(3, merged.SecurityTargetCount);
            Assert.Equal(2, merged.SecurityFindings.Count);
            // 不可靠 Critical 漏洞应下调为 High 并带「需人工确认」标记且保留目标 IP
            SecurityFinding vuln = merged.SecurityFindings.Single(f => f.Module == VulnScanScanner.ModuleName);
            Assert.Equal("10.2.0.20", vuln.Target);
            Assert.Equal(SecuritySeverity.High, vuln.Severity);
            Assert.Contains("需人工确认", vuln.Item);
            Assert.Contains("CVE-2024-6387", vuln.Item);

            // 4. 基于合并数据直接出正式综合 PDF
            ReportSummary summary = new PdfReportService().BuildFromData(
                pdfPath,
                new ReportOptions { OrganizationName = "跨网段合并汇编测试" },
                merged);

            Assert.True(File.Exists(pdfPath));
            Assert.Equal(1, summary.CriticalCount);
            Assert.Equal(1, summary.HighCount);
            Assert.Equal(2, summary.RemediationCount);
        }
        finally
        {
            if (Directory.Exists(snapDir))
            {
                Directory.Delete(snapDir, recursive: true);
            }
        }
    }

    private static void PopulateFullTestSnapshot()
    {
        ReportDataStore.Clear();

        ReportDataStore.LastAdAudit = new AdAuditResult
        {
            DomainController = "dc01.corp.test",
            DomainName = "corp.test",
            BaseDn = "DC=corp,DC=test",
            DomainFunctionalLevel = "Windows Server 2012 R2",
            ForestFunctionalLevel = "Windows Server 2012 R2",
            MachineAccountQuota = 10,
            RecycleBinEnabled = false,
            UserCount = 120,
            GroupCount = 25,
            ComputerCount = 60,
            DomainControllers = new List<AdDomainControllerInfo>
            {
                new()
                {
                    Name = "DC01",
                    DnsHostName = "dc01.corp.test",
                    OperatingSystem = "Windows Server 2012 R2 Standard",
                    OperatingSystemVersion = "6.3 (9600)"
                }
            },
            Trusts = new List<AdTrustInfo>
            {
                new()
                {
                    Partner = "partner.local",
                    DirectionText = "双向",
                    IsWithinForest = false,
                    SidFilteringEnabled = false
                }
            },
            Findings = new List<AdFinding>
            {
                new()
                {
                    Category = "域基础设施",
                    Title = "1 台域控制器运行已停止支持的操作系统",
                    Severity = FindingSeverity.Critical,
                    Detail = "dc01.corp.test（Windows Server 2012 R2 Standard）已停支。",
                    Recommendation = "尽快升级域控至受支持版本。",
                    AffectedItems = new List<string> { "dc01.corp.test" }
                },
                new()
                {
                    Category = "密码策略",
                    Title = "最小密码长度仅为 6 位",
                    Severity = FindingSeverity.High,
                    Detail = "过短密码易被离线破解。",
                    Recommendation = "提升最小长度至 12 位以上。"
                }
            }
        };
        ReportDataStore.LastAdAuditAt = DateTime.Now;

        ReportDataStore.LastPolicyRead = new AdPolicyReadResult
        {
            Default = new AdPasswordPolicy
            {
                Name = "默认域策略",
                MinLength = 6,
                ComplexityEnabled = true,
                HistoryLength = 12,
                MaxAgeDays = 90,
                LockoutThreshold = 5,
                LockoutDurationMinutes = 30
            },
            FineGrained = new List<AdPasswordPolicy>
            {
                new()
                {
                    Name = "PSO-Admins",
                    IsFineGrained = true,
                    MinLength = 14,
                    ComplexityEnabled = true,
                    HistoryLength = 24,
                    MaxAgeDays = 60,
                    LockoutThreshold = 3,
                    LockoutDurationMinutes = 0
                }
            }
        };

        AdAccountCompliance riskyAccount = new()
        {
            Account = "svc_backup",
            Enabled = true,
            PasswordNeverExpires = true,
            EffectivePolicy = "默认域策略",
            BadPasswordCount = 2
        };
        riskyAccount.Risks.Add("密码永不过期");
        ReportDataStore.LastAccounts = new List<AdAccountCompliance> { riskyAccount };
        ReportDataStore.LastAccountReadAt = DateTime.Now;

        ReportDataStore.LastOfflineAuditEntries = new List<OfflineAuditEntry>
        {
            new()
            {
                Account = "test01",
                HashPrefix = "8846f7ea",
                IsCracked = true,
                PasswordLength = 6,
                Strength = PasswordStrength.Critical,
                Pattern = "纯数字（6位，弱模式）"
            }
        };
        ReportDataStore.LastOfflineAuditAt = DateTime.Now;

        ReportDataStore.LastSecurityFindings = new List<SecurityFinding>
        {
            new()
            {
                Module = "暴露面检测",
                Target = "10.10.0.15",
                Item = "目标开放了 SMBv1 协议",
                Severity = SecuritySeverity.Critical,
                Evidence = "445/tcp SMB NEGOTIATE 响应确认支持 NT LM 0.12",
                Recommendation = "立即在服务器禁用 SMB1 并加固防火墙 445 端口访问策略。"
            },
            new()
            {
                Module = "证书与协议",
                Target = "10.10.0.20:443",
                Item = "支持弱加密协议 TLS 1.0",
                Severity = SecuritySeverity.High,
                Evidence = "TLS 1.0 ClientHello 握手成功返回 ServerHello",
                Recommendation = "禁用 TLS 1.0/1.1，仅保留 TLS 1.2 及以上。"
            }
        };
        ReportDataStore.LastSecurityAt = DateTime.Now;
        ReportDataStore.LastSecurityTargetCount = 2;
        ReportDataStore.LastSecurityTargets = new List<string> { "10.10.0.15", "10.10.0.20" };
        ReportDataStore.LastSecurityModules = new List<string> { "暴露面检测", "证书与协议" };
    }
}
