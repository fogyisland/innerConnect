using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using InnerConnect.Data;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 漏洞库在 40 万条量级下的取数与命中。
///
/// ## 背景
///
/// 实测一份 41.9 万条、251 MB 的库：
/// - 概览统计（GROUP BY Severity）53 ms、列表 0 ms、搜索 18 ms —— **SQLite 本身没问题**；
/// - 但比对路径 `SELECT * ... WHERE Product = ?`（linux_kernel 4 万条）
///   要**分配 79 MB**、耗时 433 ms，而这是**每台主机每个产品一次**。
///
/// 根因是候选条目把描述文字（几百字一条）一起拉进了内存，而比对根本不用描述。
///
/// 另有一处浪费：NVD feed 里「已撤回（Rejected）」的 CVE 有 9.1 万条，
/// 它们不是漏洞、比对永远命中不了，却占着两成条目与相应体积。
/// </summary>
public sealed class VulnMatchVolumeTests
{
    /// <summary>
    /// 比对取候选时**不取描述**：候选只用于版本区间判断。
    /// </summary>
    [Fact]
    public void 比对取候选时不带描述()
    {
        using TempWorkspace workspace = new();

        string databasePath = Path.Combine(workspace.Root, "innerconnect.db");
        CreateEntries(databasePath);

        DatabaseService database = new(databasePath);
        List<Models.VulnEntry> candidates = database.GetVulnEntriesByProduct("linux_kernel");

        Assert.NotEmpty(candidates);
        Assert.All(candidates, entry => Assert.True(
            string.IsNullOrEmpty(entry.Description),
            "比对候选不应带描述，否则一次查询要分配几十 MB"));
    }

    /// <summary>
    /// 命中之后按 CVE 号取描述——条数很少，取起来不费力。
    /// </summary>
    [Fact]
    public void 命中后能单独取到描述()
    {
        using TempWorkspace workspace = new();

        string databasePath = Path.Combine(workspace.Root, "innerconnect.db");
        CreateEntries(databasePath);

        DatabaseService database = new(databasePath);
        Dictionary<string, string> descriptions = database.GetVulnDescriptions(
            new[] { "CVE-2026-0001", "CVE-2026-0002" });

        Assert.Equal(2, descriptions.Count);
        Assert.Contains("linux_kernel 内核缺陷", descriptions["CVE-2026-0001"]);
    }

    /// <summary>
    /// 描述回填：命中的条目必须有描述，否则报告里会缺「问题描述」这一段。
    /// </summary>
    [Fact]
    public void 命中的条目会被补上描述()
    {
        Models.VulnEntry entry = new()
        {
            CveId = "CVE-2026-0001",
            Product = "linux_kernel",
            Vendor = "linux",
            Description = string.Empty
        };

        Services.VulnMatch match = new()
        {
            Entry = entry,
            Identity = new SoftwareIdentity
            {
                Vendor = "linux",
                Product = "linux_kernel",
                Version = "5.10.0"
            },
            IsReliable = true
        };

        VulnMatcher.ApplyDescriptions(
            new[] { match },
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["CVE-2026-0001"] = "linux_kernel 内核缺陷"
            });

        Assert.Equal("linux_kernel 内核缺陷", match.Entry.Description);
    }

    /// <summary>
    /// 已撤回（Rejected）的 CVE 必须被识别出来并跳过。
    ///
    /// 它们不是漏洞：描述是「Rejected reason: ...」，永远不会被比对命中，
    /// 却占着两成条目与相应体积，还可能被人搜到后误以为是漏洞。
    /// </summary>
    [Fact]
    public void 已撤回的CVE能被识别()
    {
        using JsonDocument rejected = JsonDocument.Parse("""
            {"id":"CVE-2026-0009","vulnStatus":"Rejected","descriptions":[{"lang":"en","value":"Rejected reason: unused."}]}
            """);

        using JsonDocument analyzing = JsonDocument.Parse("""
            {"id":"CVE-2026-0010","vulnStatus":"Awaiting Analysis","descriptions":[{"lang":"en","value":"pending"}]}
            """);

        using JsonDocument noStatus = JsonDocument.Parse("""
            {"id":"CVE-2026-0011","descriptions":[{"lang":"en","value":"no status field"}]}
            """);

        Assert.True(VulnDatabaseService.IsRejected(rejected.RootElement));
        Assert.False(VulnDatabaseService.IsRejected(analyzing.RootElement));
        Assert.False(VulnDatabaseService.IsRejected(noStatus.RootElement));
    }

    private static void CreateEntries(string databasePath)
    {
        using Microsoft.Data.Sqlite.SqliteConnection connection =
            new($"Data Source={databasePath}");
        connection.Open();

        using Microsoft.Data.Sqlite.SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS VulnEntries (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                CveId TEXT NOT NULL,
                Severity TEXT NOT NULL DEFAULT '',
                CvssScore REAL NOT NULL DEFAULT 0,
                Description TEXT NOT NULL DEFAULT '',
                Vendor TEXT NOT NULL DEFAULT '',
                Product TEXT NOT NULL DEFAULT '',
                VersionStart TEXT NOT NULL DEFAULT '',
                VersionEnd TEXT NOT NULL DEFAULT '',
                StartInclusive INTEGER NOT NULL DEFAULT 1,
                EndInclusive INTEGER NOT NULL DEFAULT 1,
                PublishedAt TEXT NULL,
                Source TEXT NOT NULL DEFAULT '',
                CreatedAt TEXT NOT NULL DEFAULT ''
            );

            INSERT INTO VulnEntries (CveId, Severity, CvssScore, Description, Vendor, Product,
                                     VersionStart, VersionEnd, StartInclusive, EndInclusive,
                                     PublishedAt, Source, CreatedAt)
            VALUES ('CVE-2026-0001', 'HIGH', 7.5, 'linux_kernel 内核缺陷', 'linux', 'linux_kernel',
                    '5.0', '5.99', 1, 0, '2026-01-01', 'NVD', '2026-01-01');

            INSERT INTO VulnEntries (CveId, Severity, CvssScore, Description, Vendor, Product,
                                     VersionStart, VersionEnd, StartInclusive, EndInclusive,
                                     PublishedAt, Source, CreatedAt)
            VALUES ('CVE-2026-0002', 'MEDIUM', 5.0, 'linux_kernel 另一处缺陷', 'linux', 'linux_kernel',
                    '6.0', '6.99', 1, 0, '2026-02-01', 'NVD', '2026-02-01');
            """;
        command.ExecuteNonQuery();
    }

    private sealed class TempWorkspace : IDisposable
    {
        public TempWorkspace()
        {
            Root = Path.Combine(
                AppContext.BaseDirectory,
                "tmp-vulnmatch-" + Guid.NewGuid().ToString("N").Substring(0, 8));

            Directory.CreateDirectory(Root);
        }

        public string Root { get; }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Root))
                {
                    Directory.Delete(Root, recursive: true);
                }
            }
            catch (IOException)
            {
                // 清理失败不影响结论。
            }
        }
    }
}
