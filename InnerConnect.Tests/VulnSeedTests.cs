using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using InnerConnect.Data;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 漏洞库种子（seeds）。
///
/// ## 这个种子是什么
///
/// **就是漏洞库那个 SQLite 库**，里面只留漏洞表：
/// 资产库、设置、凭据、审计日志、报告——那些是**运行数据**，
/// 属于使用者自己的东西，绝不能跟程序一起发出去。
///
/// ## 关键约定
///
/// - 种子与同步写进同一张表，复合唯一键保证不重复；
/// - 导出只留**能参与比对**的条目（厂商或产品非空）：
///   被 NVD 撤回的 CVE 永远匹配不上任何主机，留着只占地方；
/// - 导出/导入都要**关掉连接池**：Microsoft.Data.Sqlite 默认 pooling，
///   连接 Dispose 之后文件句柄还留在池里，后面压缩/删除这个文件就会报「被占用」。
/// </summary>
public sealed class VulnSeedTests
{
    private static VulnEntry MakeEntry(string cveId, string vendor, string product) => new()
    {
        CveId = cveId,
        Severity = VulnSeverity.High,
        CvssScore = 7.5,
        Description = "描述里有逗号, 还有\"引号\"和换行\n第二行",
        Vendor = vendor,
        Product = product,
        VersionStart = "1.0",
        VersionEnd = "2.0",
        StartInclusive = true,
        EndInclusive = false,
        PublishedAt = new DateTime(2024, 5, 6, 7, 8, 9, DateTimeKind.Utc),
        Source = VulnEntry.SourceNvd
    };

    [Fact]
    public void 导出再导入后数据不变()
    {
        using TempWorkspace workspace = new();

        // 源库：几条漏洞 + 一条「被撤回」的（没有厂商与产品，不该进种子）
        DatabaseService source = new(Path.Combine(workspace.Root, "source.db"));
        source.Initialize();
        source.SaveVulnEntries(new[]
        {
            MakeEntry("CVE-2024-0001", "apache", "http_server"),
            MakeEntry("CVE-2024-0002", "f5", "nginx_open_source"),
            new VulnEntry { CveId = "CVE-2024-0003", Description = "Rejected reason: ..." }
        });

        string seedPath = Path.Combine(workspace.Root, "seed.sqlite.gz");
        int exported = VulnSeedService.Export(source, seedPath);

        // 被撤回的那条没有厂商与产品，不导出
        Assert.Equal(2, exported);
        Assert.True(File.Exists(seedPath));

        // 目标库：空库，导入种子
        DatabaseService target = new(Path.Combine(workspace.Root, "target.db"));
        target.Initialize();
        Assert.Equal(0, target.GetVulnEntryCount());

        int imported = VulnSeedService.Import(target, seedPath);

        Assert.Equal(2, imported);
        Assert.Equal(2, target.GetVulnEntryCount());

        List<VulnEntry> entries = target.GetVulnEntries("CVE-2024-0001");
        Assert.Single(entries);
        Assert.Equal("apache", entries[0].Vendor);
        Assert.Equal("http_server", entries[0].Product);
        Assert.Equal("1.0", entries[0].VersionStart);
        Assert.Equal(VulnSeverity.High, entries[0].Severity);
        Assert.Equal(7.5, entries[0].CvssScore);

        // 描述里的逗号、引号、换行必须原样回来
        Assert.Contains("逗号", entries[0].Description, StringComparison.Ordinal);
        Assert.Contains("换行", entries[0].Description, StringComparison.Ordinal);
        Assert.NotNull(entries[0].PublishedAt);
    }

    /// <summary>重复导入同一种子不能翻倍——复合唯一键要兜住。</summary>
    [Fact]
    public void 重复导入不会翻倍()
    {
        using TempWorkspace workspace = new();

        DatabaseService source = new(Path.Combine(workspace.Root, "source.db"));
        source.Initialize();
        source.SaveVulnEntries(new[] { MakeEntry("CVE-2024-0010", "apache", "http_server") });

        string seedPath = Path.Combine(workspace.Root, "seed.sqlite.gz");
        VulnSeedService.Export(source, seedPath);

        DatabaseService target = new(Path.Combine(workspace.Root, "target.db"));
        target.Initialize();

        VulnSeedService.Import(target, seedPath);
        VulnSeedService.Import(target, seedPath);

        Assert.Equal(1, target.GetVulnEntryCount());
    }

    /// <summary>
    /// 种子文件在不在，程序都要能正常启动——没有种子就当没有种子。
    /// </summary>
    [Fact]
    public void 种子不存在时不算出错()
    {
        Assert.False(VulnSeedService.SeedExists(Path.Combine(Path.GetTempPath(), "没有这个种子文件.gz")));
    }

    private sealed class TempWorkspace : IDisposable
    {
        public TempWorkspace()
        {
            Root = Path.Combine(
                AppContext.BaseDirectory,
                "tmp-vulnseed-" + Guid.NewGuid().ToString("N").Substring(0, 8));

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
                // 清理失败不影响测试结论。
            }
        }
    }
}
