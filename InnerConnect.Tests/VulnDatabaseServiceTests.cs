using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 漏洞库同步的解析规则与安全边界。
///
/// 解析逻辑写错不会抛异常——表现是「同步成功但库里没有可用条目」，
/// 或者「产品名提取错了，比对永远命中不了」。因此逐条钉住。
/// </summary>
public sealed class VulnDatabaseServiceTests
{
    // ===== 地址白名单：防止配置被改成任意主机 =====

    [Theory]
    [InlineData("https://nvd.nist.gov/feeds/json/cve/2.0/", true)]
    [InlineData("https://NVD.NIST.GOV/feeds/json/cve/2.0/", true)]
    [InlineData("http://nvd.nist.gov/feeds/json/cve/2.0/", false)]      // 非 https
    [InlineData("https://evil.example.com/feeds/", false)]               // 其它主机
    [InlineData("https://nvd.nist.gov.evil.com/", false)]                // 后缀伪装
    [InlineData("ftp://nvd.nist.gov/", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    [InlineData("not a url", false)]
    public void IsAllowedFeedUrl_只允许NVD官方https地址(string? url, bool expected)
    {
        Assert.Equal(expected, VulnDatabaseService.IsAllowedFeedUrl(url));
    }

    [Fact]
    public void IsAllowedFeedUrl_拒绝内网地址()
    {
        // 万一配置被改成内网地址，程序不该去请求它。
        Assert.False(VulnDatabaseService.IsAllowedFeedUrl("https://192.168.31.1/feeds/"));
        Assert.False(VulnDatabaseService.IsAllowedFeedUrl("https://localhost/feeds/"));
    }

    [Fact]
    public void BuildFeedUrl_拼接年份与文件名()
    {
        Assert.Equal(
            "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2024.json.gz",
            VulnDatabaseService.BuildFeedUrl("https://nvd.nist.gov/feeds/json/cve/2.0/", 2024));

        // 末尾缺斜杠也能正确拼接。
        Assert.Equal(
            "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2024.json.gz",
            VulnDatabaseService.BuildFeedUrl("https://nvd.nist.gov/feeds/json/cve/2.0", 2024));
    }

    // ===== CPE 解析 =====

    [Theory]
    [InlineData("cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*", "openbsd", "openssh")]
    [InlineData("cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*", "nginx", "nginx")]
    [InlineData("cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:*:*", "microsoft", "windows_server_2019")]
    [InlineData("cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*", "vendor", "product")]
    public void ParseCpe_取厂商与产品(string cpe, string expectedVendor, string expectedProduct)
    {
        (string vendor, string product) = VulnDatabaseService.ParseCpe(cpe);

        Assert.Equal(expectedVendor, vendor);
        Assert.Equal(expectedProduct, product);
    }

    [Fact]
    public void ParseCpe_通配符与不适用统一成空串()
    {
        (string vendor, string product) = VulnDatabaseService.ParseCpe("cpe:2.3:a:*:*:*:*:*:*:*:*:*");

        Assert.Equal(string.Empty, vendor);
        Assert.Equal(string.Empty, product);
    }

    [Fact]
    public void ParseCpe_去掉转义符()
    {
        // CPE 里的 \ 是转义符，不属于名称本身。
        (string vendor, string product) = VulnDatabaseService.ParseCpe(@"cpe:2.3:a:foo\:bar:baz\:qux:1.0:*:*:*:*:*:*:*");

        Assert.Equal("foo:bar", vendor);
        Assert.Equal("baz:qux", product);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("cpe:2.3:a")]
    [InlineData("not-a-cpe")]
    public void ParseCpe_格式不对返回空(string cpe)
    {
        (string vendor, string product) = VulnDatabaseService.ParseCpe(cpe);

        Assert.Equal(string.Empty, vendor);
        Assert.Equal(string.Empty, product);
    }

    // ===== feed 解析 =====

    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement;

    [Fact]
    public void ParseFeed_提取CVSS与描述()
    {
        const string Json = """
        {
          "vulnerabilities": [
            {
              "cve": {
                "id": "CVE-2024-12345",
                "published": "2024-03-01T10:00:00.000",
                "descriptions": [
                  { "lang": "es", "value": "descripción" },
                  { "lang": "en", "value": "A flaw in the SSH server." }
                ],
                "metrics": {
                  "cvssMetricV31": [
                    { "cvssData": { "baseScore": 9.8, "baseSeverity": "CRITICAL" } }
                  ]
                },
                "configurations": [
                  {
                    "nodes": [
                      {
                        "cpeMatch": [
                          {
                            "vulnerable": true,
                            "criteria": "cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*",
                            "versionEndExcluding": "9.0"
                          }
                        ]
                      }
                    ]
                  }
                ]
              }
            }
          ]
        }
        """;

        List<VulnEntry> entries = VulnDatabaseService.ParseFeed(Parse(Json), 2024);

        Assert.Single(entries);
        VulnEntry entry = entries[0];
        Assert.Equal("CVE-2024-12345", entry.CveId);
        Assert.Equal(9.8, entry.CvssScore);
        Assert.Equal(VulnSeverity.Critical, entry.Severity);
        Assert.Equal("A flaw in the SSH server.", entry.Description);
        Assert.Equal("openbsd", entry.Vendor);
        Assert.Equal("openssh", entry.Product);
        Assert.Equal(string.Empty, entry.VersionStart);
        Assert.Equal("9.0", entry.VersionEnd);
        Assert.False(entry.EndInclusive);
        Assert.Equal("NVD", entry.Source);
    }

    [Fact]
    public void ParseFeed_优先用V31评分()
    {
        // v2 评分通常偏高；同时存在时必须取 v3.1。
        const string Json = """
        {
          "vulnerabilities": [
            {
              "cve": {
                "id": "CVE-2024-1",
                "descriptions": [],
                "metrics": {
                  "cvssMetricV2": [ { "cvssData": { "baseScore": 10.0, "baseSeverity": "HIGH" } } ],
                  "cvssMetricV31": [ { "cvssData": { "baseScore": 5.3, "baseSeverity": "MEDIUM" } } ]
                },
                "configurations": []
              }
            }
          ]
        }
        """;

        List<VulnEntry> entries = VulnDatabaseService.ParseFeed(Parse(Json), 2024);

        Assert.Single(entries);
        Assert.Equal(5.3, entries[0].CvssScore);
        Assert.Equal(VulnSeverity.Medium, entries[0].Severity);
    }

    [Fact]
    public void ParseFeed_无评分时不得当成零分无风险()
    {
        // 「没有评分」与「评分为 0」是两回事；后者会被显示成"无风险"。
        const string Json = """
        {
          "vulnerabilities": [
            { "cve": { "id": "CVE-2024-2", "descriptions": [], "configurations": [] } }
          ]
        }
        """;

        List<VulnEntry> entries = VulnDatabaseService.ParseFeed(Parse(Json), 2024);

        Assert.Single(entries);
        Assert.Equal(0, entries[0].CvssScore);
        Assert.Equal(VulnSeverity.Unknown, entries[0].Severity);
    }

    [Fact]
    public void ParseFeed_跳过非受影响CPE()
    {
        // NVD 会把「存在但不受影响」的 CPE 也列出来，命中会产生误报。
        const string Json = """
        {
          "vulnerabilities": [
            {
              "cve": {
                "id": "CVE-2024-3",
                "descriptions": [],
                "configurations": [
                  {
                    "nodes": [
                      {
                        "cpeMatch": [
                          { "vulnerable": false, "criteria": "cpe:2.3:a:vendor:unaffected:1.0:*:*:*:*:*:*:*" },
                          { "vulnerable": true, "criteria": "cpe:2.3:a:vendor:affected:1.0:*:*:*:*:*:*:*" }
                        ]
                      }
                    ]
                  }
                ]
              }
            }
          ]
        }
        """;

        List<VulnEntry> entries = VulnDatabaseService.ParseFeed(Parse(Json), 2024);

        Assert.Single(entries);
        Assert.Equal("affected", entries[0].Product);
    }

    [Fact]
    public void ParseFeed_同一CVE多个版本区间拆成多行()
    {
        const string Json = """
        {
          "vulnerabilities": [
            {
              "cve": {
                "id": "CVE-2024-4",
                "descriptions": [],
                "configurations": [
                  {
                    "nodes": [
                      {
                        "cpeMatch": [
                          {
                            "vulnerable": true,
                            "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "1.0",
                            "versionEndExcluding": "2.0"
                          },
                          {
                            "vulnerable": true,
                            "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "3.0",
                            "versionEndExcluding": "4.0"
                          }
                        ]
                      }
                    ]
                  }
                ]
              }
            }
          ]
        }
        """;

        List<VulnEntry> entries = VulnDatabaseService.ParseFeed(Parse(Json), 2024);

        Assert.Equal(2, entries.Count);
        Assert.All(entries, e => Assert.Equal("CVE-2024-4", e.CveId));
        Assert.Contains(entries, e => e.VersionStart == "1.0" && e.VersionEnd == "2.0");
        Assert.Contains(entries, e => e.VersionStart == "3.0" && e.VersionEnd == "4.0");
    }

    [Fact]
    public void ParseFeed_无CPE的条目仍入库便于人工检索()
    {
        const string Json = """
        {
          "vulnerabilities": [
            {
              "cve": {
                "id": "CVE-2024-5",
                "descriptions": [ { "lang": "en", "value": "Awaiting analysis." } ],
                "configurations": []
              }
            }
          ]
        }
        """;

        List<VulnEntry> entries = VulnDatabaseService.ParseFeed(Parse(Json), 2024);

        Assert.Single(entries);
        Assert.Equal("CVE-2024-5", entries[0].CveId);
        Assert.Equal(string.Empty, entries[0].Product);
    }

    [Fact]
    public void ParseFeed_重复CPE去重()
    {
        const string Json = """
        {
          "vulnerabilities": [
            {
              "cve": {
                "id": "CVE-2024-6",
                "descriptions": [],
                "configurations": [
                  {
                    "nodes": [
                      {
                        "cpeMatch": [
                          { "vulnerable": true, "criteria": "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*" },
                          { "vulnerable": true, "criteria": "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*" }
                        ]
                      }
                    ]
                  }
                ]
              }
            }
          ]
        }
        """;

        List<VulnEntry> entries = VulnDatabaseService.ParseFeed(Parse(Json), 2024);

        Assert.Single(entries);
    }

    [Theory]
    [InlineData("""{"vulnerabilities": []}""")]
    [InlineData("""{}""")]
    [InlineData("""[]""")]
    [InlineData("""{"vulnerabilities": "not-an-array"}""")]
    public void ParseFeed_结构异常返回空列表而不抛(string json)
    {
        // 上游格式变化不该让整轮同步崩溃。
        Assert.Empty(VulnDatabaseService.ParseFeed(Parse(json), 2024));
    }

    [Fact]
    public void ParseFeed_缺少CVE编号的条目被跳过()
    {
        const string Json = """
        {
          "vulnerabilities": [
            { "cve": { "descriptions": [], "configurations": [] } },
            { "notCve": {} },
            { "cve": { "id": "CVE-2024-7", "descriptions": [], "configurations": [] } }
          ]
        }
        """;

        List<VulnEntry> entries = VulnDatabaseService.ParseFeed(Parse(Json), 2024);

        Assert.Single(entries);
        Assert.Equal("CVE-2024-7", entries[0].CveId);
    }

    [Fact]
    public void ParseFeed_超长描述被截断()
    {
        string longText = new('x', 3000);
        string json = $$"""
        {
          "vulnerabilities": [
            {
              "cve": {
                "id": "CVE-2024-8",
                "descriptions": [ { "lang": "en", "value": "{{longText}}" } ],
                "configurations": []
              }
            }
          ]
        }
        """;

        List<VulnEntry> entries = VulnDatabaseService.ParseFeed(Parse(json), 2024);

        Assert.Single(entries);
        Assert.Equal(1000, entries[0].Description.Length);
    }

    // ===== 级别换算 =====

    [Theory]
    [InlineData(9.8, VulnSeverity.Critical)]
    [InlineData(9.0, VulnSeverity.Critical)]
    [InlineData(8.9, VulnSeverity.High)]
    [InlineData(7.0, VulnSeverity.High)]
    [InlineData(6.9, VulnSeverity.Medium)]
    [InlineData(4.0, VulnSeverity.Medium)]
    [InlineData(3.9, VulnSeverity.Low)]
    [InlineData(0.1, VulnSeverity.Low)]
    [InlineData(0.0, VulnSeverity.Unknown)]
    public void FromCvss_按官方分档换算(double score, string expected)
    {
        Assert.Equal(expected, VulnSeverity.FromCvss(score));
    }

    [Fact]
    public void Rank_严重级别排在前面()
    {
        // 排序权重写反会让低危漏洞排在最前面，用户第一眼看到的是最不需要处理的。
        Assert.True(VulnSeverity.Rank(VulnSeverity.Critical) < VulnSeverity.Rank(VulnSeverity.High));
        Assert.True(VulnSeverity.Rank(VulnSeverity.High) < VulnSeverity.Rank(VulnSeverity.Medium));
        Assert.True(VulnSeverity.Rank(VulnSeverity.Medium) < VulnSeverity.Rank(VulnSeverity.Low));
        Assert.True(VulnSeverity.Rank(VulnSeverity.Low) < VulnSeverity.Rank(VulnSeverity.Unknown));
    }

    // ===== 厂商/产品筛选 =====

    [Theory]
    [InlineData("", new string[0])]
    [InlineData("   ", new string[0])]
    [InlineData(null, new string[0])]
    [InlineData("microsoft", new[] { "microsoft" })]
    [InlineData("microsoft, openssh", new[] { "microsoft", "openssh" })]
    [InlineData("microsoft,openssh,nginx", new[] { "microsoft", "openssh", "nginx" })]
    // 中文逗号/分号也要能分开：用户输入法可能是中文。
    [InlineData("microsoft，openssh", new[] { "microsoft", "openssh" })]
    [InlineData("microsoft;openssh", new[] { "microsoft", "openssh" })]
    [InlineData("microsoft；openssh", new[] { "microsoft", "openssh" })]
    // 空白与重复项
    [InlineData("  microsoft , openssh , microsoft ", new[] { "microsoft", "openssh" })]
    [InlineData("microsoft,,openssh", new[] { "microsoft", "openssh" })]
    public void ParseVendorFilter_解析逗号分隔的关键字(string? raw, string[] expected)
    {
        IReadOnlyList<string> result = VulnDatabaseService.ParseVendorFilter(raw);

        Assert.Equal(expected.Length, result.Count);
        foreach (string item in expected)
        {
            Assert.Contains(item, result);
        }
    }

    [Fact]
    public void ShouldKeep_未启用筛选时全部保留()
    {
        IReadOnlyList<string> empty = Array.Empty<string>();

        Assert.True(VulnDatabaseService.ShouldKeep(
            new VulnEntry { Vendor = "microsoft", Product = "windows_10" }, empty));

        // 无产品名的条目在不过滤时也保留（便于人工检索）。
        Assert.True(VulnDatabaseService.ShouldKeep(new VulnEntry { CveId = "CVE-2024-1" }, empty));
    }

    [Fact]
    public void ShouldKeep_匹配厂商或产品即保留()
    {
        IReadOnlyList<string> filters = new[] { "microsoft" };

        Assert.True(VulnDatabaseService.ShouldKeep(
            new VulnEntry { Vendor = "microsoft", Product = "windows_10" }, filters));

        Assert.False(VulnDatabaseService.ShouldKeep(
            new VulnEntry { Vendor = "openbsd", Product = "openssh" }, filters));
    }

    [Fact]
    public void ShouldKeep_关键字按包含匹配不区分大小写()
    {
        IReadOnlyList<string> filters = new[] { "Windows" };

        Assert.True(VulnDatabaseService.ShouldKeep(
            new VulnEntry { Vendor = "microsoft", Product = "windows_server_2019" }, filters));

        Assert.True(VulnDatabaseService.ShouldKeep(
            new VulnEntry { Vendor = "microsoft", Product = "WINDOWS_10" }, filters));
    }

    [Fact]
    public void ShouldKeep_多个关键字任一命中即保留()
    {
        IReadOnlyList<string> filters = new[] { "microsoft", "openssh" };

        Assert.True(VulnDatabaseService.ShouldKeep(
            new VulnEntry { Vendor = "openbsd", Product = "openssh" }, filters));

        Assert.True(VulnDatabaseService.ShouldKeep(
            new VulnEntry { Vendor = "microsoft", Product = "exchange_server" }, filters));

        Assert.False(VulnDatabaseService.ShouldKeep(
            new VulnEntry { Vendor = "f5", Product = "nginx_open_source" }, filters));
    }

    [Fact]
    public void ShouldKeep_启用筛选时丢弃无产品名的条目()
    {
        // NVD 富化积压导致约三成条目没有 CPE，这些永远无法与主机匹配。
        // 启用筛选时用户已明确"只要特定厂商"，留着只是占空间。
        IReadOnlyList<string> filters = new[] { "microsoft" };

        Assert.False(VulnDatabaseService.ShouldKeep(new VulnEntry { CveId = "CVE-2024-1" }, filters));
    }

    [Fact]
    public void ShouldKeep_按厂商筛选时同名产品不误收()
    {
        // `http_server` 有 oracle / apache / ibm 三个厂商；
        // 按 "apache" 筛选时只应保留 vendor=apache 的那些。
        IReadOnlyList<string> filters = new[] { "apache" };

        Assert.True(VulnDatabaseService.ShouldKeep(
            new VulnEntry { Vendor = "apache", Product = "http_server" }, filters));

        Assert.False(VulnDatabaseService.ShouldKeep(
            new VulnEntry { Vendor = "oracle", Product = "http_server" }, filters));
    }

    [Fact]
    public void VulnUpdatePolicy_筛选提示说明丢弃无产品名条目()
    {
        VulnUpdatePolicy policy = new();

        Assert.False(policy.HasVendorFilter);
        Assert.Contains("全量", policy.VendorFilterHint);

        policy.VendorFilter = "microsoft";

        Assert.True(policy.HasVendorFilter);
        Assert.Contains("microsoft", policy.VendorFilterHint);
        Assert.Contains("重新同步", policy.VendorFilterHint);
    }

    // ===== 模型 =====

    [Theory]
    [InlineData("", "", "全部版本")]
    [InlineData("8.0", "", "≥ 8.0")]
    [InlineData("", "9.0", "< 9.0")]
    [InlineData("8.0", "9.0", "≥ 8.0 且 < 9.0")]
    public void VersionRangeText_描述版本区间(string start, string end, string expected)
    {
        VulnEntry entry = new() { VersionStart = start, VersionEnd = end };

        Assert.Equal(expected, entry.VersionRangeText);
    }

    [Fact]
    public void VersionRangeText_开闭区间符号正确()
    {
        VulnEntry entry = new()
        {
            VersionStart = "1.0",
            StartInclusive = false,
            VersionEnd = "2.0",
            EndInclusive = true
        };

        Assert.Equal("> 1.0 且 ≤ 2.0", entry.VersionRangeText);
    }

    [Fact]
    public void VulnUpdatePolicy_从未同步算到期()
    {
        // 启用自动更新后应该立刻拉一次，而不是等到下一个周期才发现库是空的。
        VulnUpdatePolicy policy = new() { AutoUpdateEnabled = true, LastUpdateAt = null };

        Assert.True(policy.IsDue);
    }

    [Fact]
    public void VulnUpdatePolicy_关闭自动更新时永不到期()
    {
        VulnUpdatePolicy policy = new() { AutoUpdateEnabled = false, LastUpdateAt = null };

        Assert.False(policy.IsDue);
    }

    [Fact]
    public void VulnUpdatePolicy_间隔内不到期()
    {
        VulnUpdatePolicy policy = new()
        {
            AutoUpdateEnabled = true,
            IntervalDays = 7,
            LastUpdateAt = DateTime.Now.AddDays(-1)
        };

        Assert.False(policy.IsDue);
    }

    [Fact]
    public void VulnUpdatePolicy_超过间隔即到期()
    {
        VulnUpdatePolicy policy = new()
        {
            AutoUpdateEnabled = true,
            IntervalDays = 7,
            LastUpdateAt = DateTime.Now.AddDays(-8)
        };

        Assert.True(policy.IsDue);
    }

    [Fact]
    public void VulnUpdatePolicy_间隔为0时按1天算()
    {
        // 配置被写成 0 不该导致「立刻到期」的死循环同步。
        VulnUpdatePolicy policy = new()
        {
            AutoUpdateEnabled = true,
            IntervalDays = 0,
            LastUpdateAt = DateTime.Now.AddHours(-1)
        };

        Assert.False(policy.IsDue);
    }
}