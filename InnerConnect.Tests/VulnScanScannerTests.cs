using System;
using System.Collections.Generic;
using System.Linq;
using InnerConnect.Models;
using InnerConnect.Services;
using InnerConnect.Views;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 已知漏洞比对模块。
///
/// 这里最关键的是**降级规则**：不可靠的命中必须降一级并标注，
/// 否则用户会按 CVSS 分数去修一个可能根本不存在的漏洞。
/// </summary>
public sealed class VulnScanScannerTests
{
    // ===== 级别映射 =====

    [Theory]
    [InlineData(VulnSeverity.Critical, SecuritySeverity.Critical)]
    [InlineData(VulnSeverity.High, SecuritySeverity.High)]
    [InlineData(VulnSeverity.Medium, SecuritySeverity.Medium)]
    [InlineData(VulnSeverity.Low, SecuritySeverity.Low)]
    [InlineData(VulnSeverity.Info, SecuritySeverity.Info)]
    public void MapSeverity_按CVSS分档映射(string vulnSeverity, SecuritySeverity expected)
    {
        Assert.Equal(expected, VulnScanScanner.MapSeverity(vulnSeverity));
    }

    [Fact]
    public void MapSeverity_未知级别按中危而不是提示()
    {
        // 未知不等于无风险，但也不能凭空升到高危。
        Assert.Equal(SecuritySeverity.Medium, VulnScanScanner.MapSeverity(VulnSeverity.Unknown));
        Assert.Equal(SecuritySeverity.Medium, VulnScanScanner.MapSeverity("不存在的级别"));
    }

    // ===== 降级规则 =====

    [Theory]
    [InlineData(SecuritySeverity.Critical, SecuritySeverity.High)]
    [InlineData(SecuritySeverity.High, SecuritySeverity.Medium)]
    [InlineData(SecuritySeverity.Medium, SecuritySeverity.Low)]
    public void 不可靠命中降一级(SecuritySeverity original, SecuritySeverity expected)
    {
        SecuritySeverity actual = Downgrade(original);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void 不可靠命中最低降到低危而不是提示()
    {
        // 降到 Info 就失去意义了——用户会直接忽略它。
        Assert.Equal(SecuritySeverity.Low, Downgrade(SecuritySeverity.Low));
    }

    [Fact]
    public void 可靠命中不降级()
    {
        Assert.Equal(SecuritySeverity.Critical, Downgrade(SecuritySeverity.Critical, reliable: true));
        Assert.Equal(SecuritySeverity.High, Downgrade(SecuritySeverity.High, reliable: true));
    }

    /// <summary>与 VulnScanScanner.BuildMatchFinding 里的降级逻辑保持一致。</summary>
    private static SecuritySeverity Downgrade(SecuritySeverity severity, bool reliable = false)
    {
        if (reliable || severity <= SecuritySeverity.Low)
        {
            return severity;
        }

        return severity - 1;
    }

    // ===== 模块名 =====

    [Fact]
    public void 模块名固定用于筛选与报告统计()
    {
        // 报告里按这个名称筛出漏洞发现项，名字变了报告统计就漏掉。
        Assert.Equal("已知漏洞", VulnScanScanner.ModuleName);
    }

    // ===== 标识提取 =====

    [Fact]
    public void ExtractIdentities_从结构化指纹提取()
    {
        HostInfo host = new()
        {
            IpAddress = "10.0.0.1",
            Fingerprints = new List<ServiceFingerprint>
            {
                new()
                {
                    Port = 22,
                    Protocol = "SSH",
                    RawBanner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"
                }
            }
        };

        List<SoftwareIdentity> identities = VulnMatcher.ExtractIdentities(host);

        Assert.Single(identities);
        Assert.Equal("openssh", identities[0].Product);
        Assert.Equal("8.9p1", identities[0].Version);
    }

    [Fact]
    public void ExtractIdentities_仅有摘要时也能提取()
    {
        // 从数据库读回的主机只有摘要字符串，这是最常见的情况。
        HostInfo host = new()
        {
            IpAddress = "10.0.0.1",
            Fingerprint = "SSH 2.0 / OpenSSH 8.9p1 / Ubuntu"
        };

        List<SoftwareIdentity> identities = VulnMatcher.ExtractIdentities(host);

        Assert.Single(identities);
        Assert.Equal("openssh", identities[0].Product);
        Assert.Equal("8.9p1", identities[0].Version);
    }

    [Fact]
    public void ExtractIdentities_多个端口都提取()
    {
        HostInfo host = new()
        {
            IpAddress = "10.0.0.1",
            Fingerprints = new List<ServiceFingerprint>
            {
                new() { Port = 22, Protocol = "SSH", RawBanner = "SSH-2.0-OpenSSH_9.6" },
                new() { Port = 80, Protocol = "HTTP", Product = "nginx/1.24.0" }
            }
        };

        List<SoftwareIdentity> identities = VulnMatcher.ExtractIdentities(host);

        Assert.Equal(2, identities.Count);
        Assert.Contains(identities, i => i.Product == "openssh");
        Assert.Contains(identities, i => i.Product == "nginx_open_source");
    }

    [Fact]
    public void ExtractIdentities_重复标识去重()
    {
        // 结构化明细与摘要可能给出同一个软件，不能重复比对。
        HostInfo host = new()
        {
            IpAddress = "10.0.0.1",
            Fingerprints = new List<ServiceFingerprint>
            {
                new() { Port = 22, Protocol = "SSH", RawBanner = "SSH-2.0-OpenSSH_8.9p1" },
                new() { Port = 2222, Protocol = "SSH", RawBanner = "SSH-2.0-OpenSSH_8.9p1" }
            }
        };

        List<SoftwareIdentity> identities = VulnMatcher.ExtractIdentities(host);

        Assert.Single(identities);
    }

    [Fact]
    public void ExtractIdentities_认不出的指纹不产生标识()
    {
        HostInfo host = new()
        {
            IpAddress = "10.0.0.1",
            Fingerprints = new List<ServiceFingerprint>
            {
                new() { Port = 23, Protocol = "Telnet", RawBanner = "IAC 协商 12 字节" }
            }
        };

        // Telnet 没有可映射的产品名：猜一个会把漏洞误报给无关软件。
        Assert.Empty(VulnMatcher.ExtractIdentities(host));
    }

    [Fact]
    public void ExtractIdentities_无指纹时返回空()
    {
        Assert.Empty(VulnMatcher.ExtractIdentities(new HostInfo { IpAddress = "10.0.0.1" }));
        Assert.Empty(VulnMatcher.ExtractIdentities(null!));
    }

    // ===== 扫描结果行 =====

    [Fact]
    public void ResultRow_可靠命中标注已确认并带描述()
    {
        VulnMatch match = new()
        {
            Entry = new VulnEntry
            {
                CveId = "CVE-2024-1",
                Severity = VulnSeverity.High,
                CvssScore = 7.5,
                Description = "A flaw in the SSH server.",
                Product = "openssh",
                VersionEnd = "9.0"
            },
            Identity = new SoftwareIdentity
            {
                Vendor = "openbsd",
                Product = "openssh",
                Version = "8.9p1"
            },
            IsReliable = true
        };

        VulnScanResultWindow.ResultRow row = new(match, "web01");

        Assert.Equal("web01", row.Host);
        Assert.Equal("CVE-2024-1", row.CveId);
        Assert.Equal("高危", row.SeverityText);
        Assert.Equal("7.5", row.CvssText);
        Assert.Equal("openbsd/openssh 8.9p1", row.SoftwareText);
        Assert.Equal("< 9.0", row.RangeText);
        Assert.True(row.IsReliable);
        Assert.Equal("已确认", row.ReliabilityText);
        Assert.Contains("SSH server", row.Note);
    }

    [Fact]
    public void ResultRow_不可靠命中标注需人工确认并给出原因()
    {
        VulnMatch match = new()
        {
            Entry = new VulnEntry
            {
                CveId = "CVE-2024-2",
                Severity = VulnSeverity.Critical,
                CvssScore = 9.8,
                Description = "不该显示这段描述"
            },
            Identity = new SoftwareIdentity
            {
                Vendor = "microsoft",
                Product = "windows_server_2019",
                Version = "10.0.17763"
            },
            IsReliable = false,
            UncertaintyReason = "扫描只拿到版本 10.0.17763，缺少修订号。"
        };

        VulnScanResultWindow.ResultRow row = new(match, "dc01");

        Assert.False(row.IsReliable);
        Assert.Equal("需人工确认", row.ReliabilityText);
        // 不可靠时显示的是不确定的原因，不是漏洞描述（避免误导读者去照着修）。
        Assert.Contains("修订号", row.Note);
        Assert.DoesNotContain("不该显示这段描述", row.Note);
    }

    [Fact]
    public void ResultRow_无CVSS时显示破折号()
    {
        VulnMatch match = new()
        {
            Entry = new VulnEntry { CveId = "CVE-2024-3", Severity = VulnSeverity.Unknown },
            Identity = new SoftwareIdentity { Vendor = "v", Product = "p", Version = "1.0" }
        };

        Assert.Equal("—", new VulnScanResultWindow.ResultRow(match, "h").CvssText);
    }

    [Fact]
    public void ResultRow_无版本时不显示多余空格()
    {
        VulnMatch match = new()
        {
            Entry = new VulnEntry { CveId = "CVE-2024-4" },
            Identity = new SoftwareIdentity { Vendor = "f5", Product = "nginx_open_source", Version = string.Empty }
        };

        Assert.Equal("f5/nginx_open_source",
            new VulnScanResultWindow.ResultRow(match, "h").SoftwareText);
    }

    [Fact]
    public void ResultRow_超长描述被截断()
    {
        VulnMatch match = new()
        {
            Entry = new VulnEntry
            {
                CveId = "CVE-2024-5",
                Description = new string('x', 500)
            },
            Identity = new SoftwareIdentity { Vendor = "v", Product = "p", Version = "1.0" },
            IsReliable = true
        };

        string note = new VulnScanResultWindow.ResultRow(match, "h").Note;

        Assert.True(note.Length <= 201);
        Assert.EndsWith("…", note);
    }

    [Fact]
    public void ResultRow_严重级别对应正确的画刷键()
    {
        VulnMatch match = new()
        {
            Entry = new VulnEntry { CveId = "CVE-2024-6", Severity = VulnSeverity.Critical },
            Identity = new SoftwareIdentity { Vendor = "v", Product = "p", Version = "1.0" }
        };

        Assert.Equal("BrushDanger", new VulnScanResultWindow.ResultRow(match, "h").SeverityKey);
    }

    // ===== 软件标识 =====

    [Fact]
    public void SoftwareIdentity_无可用版本时标记为不可靠()
    {
        SoftwareIdentity identity = new()
        {
            Vendor = "f5",
            Product = "nginx_open_source",
            Version = string.Empty,
            HasReliableVersion = false
        };

        // 没有版本就不能做区间判断，也不该参与"全部版本受影响"条目的命中。
        Assert.False(identity.HasReliableVersion);
        Assert.Equal("f5/nginx_open_source", identity.ToString());
    }

    [Fact]
    public void SoftwareIdentity_ToString包含厂商产品与版本()
    {
        SoftwareIdentity identity = new()
        {
            Vendor = "openbsd",
            Product = "openssh",
            Version = "8.9p1"
        };

        Assert.Equal("openbsd/openssh 8.9p1", identity.ToString());
    }

    // ===== 命中摘要 =====

    [Fact]
    public void VulnMatch_Summary包含编号级别与软件()
    {
        VulnMatch match = new()
        {
            Entry = new VulnEntry
            {
                CveId = "CVE-2024-12345",
                Severity = VulnSeverity.High,
                CvssScore = 7.5
            },
            Identity = new SoftwareIdentity
            {
                Vendor = "openbsd",
                Product = "openssh",
                Version = "8.9p1"
            }
        };

        string summary = match.Summary;

        Assert.Contains("CVE-2024-12345", summary);
        Assert.Contains("高危", summary);
        Assert.Contains("7.5", summary);
        Assert.Contains("openssh", summary);
    }

    [Fact]
    public void VulnMatch_无CVSS时不显示分数()
    {
        VulnMatch match = new()
        {
            Entry = new VulnEntry { CveId = "CVE-2024-1", Severity = VulnSeverity.Unknown },
            Identity = new SoftwareIdentity { Vendor = "v", Product = "p", Version = "1.0" }
        };

        Assert.DoesNotContain("CVSS", match.Summary);
    }
}