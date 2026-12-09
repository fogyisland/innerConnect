using System;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using InnerConnect.Data;
using InnerConnect.Models;
using Microsoft.Data.Sqlite;

namespace InnerConnect.Services;

/// <summary>
/// 漏洞库种子数据（seeds）。
///
/// ## 这个种子是什么
///
/// **就是漏洞库那个 SQLite 库**，但里面只留漏洞表，其它数据一概不带：
/// 资产库、设置、凭据、审计日志、报告、扫描历史——那些都是**运行数据**，
/// 属于使用者自己的东西，绝不能跟程序一起发出去。
///
/// ## 为什么压缩
///
/// 只留漏洞表也有 160 MB（三十多万条 CVE，每条都带描述）。
/// gzip 之后是 18 MB，发布包的体积差别很大。
/// 程序第一次用的时候解压到临时目录再导入，用完删掉。
///
/// ## 种子与同步的关系
///
/// 种子是**基线**，同步是**更新**：两者都往同一张表里写，
/// 复合唯一键（CveId + 厂商 + 产品 + 版本区间）保证不会重复。
/// </summary>
public static class VulnSeedService
{
    /// <summary>种子文件放在程序目录下的这个位置。</summary>
    public const string SeedFolderName = "seeds";

    /// <summary>种子文件名。</summary>
    public const string SeedFileName = "vuln-seed.sqlite.gz";

    /// <summary>种子文件的默认位置（程序目录）。</summary>
    public static string DefaultSeedPath => Path.Combine(
        AppDomain.CurrentDomain.BaseDirectory,
        "Assets",
        SeedFolderName,
        SeedFileName);

    /// <summary>种子文件在不在。</summary>
    public static bool SeedExists(string? path = null) => File.Exists(path ?? DefaultSeedPath);

    /// <summary>
    /// 把当前漏洞库导出成种子文件。返回导出的条数。
    ///
    /// 只导出**能参与比对**的条目（厂商或产品非空）：
    /// 被 NVD 撤回（Rejected）的 CVE 没有厂商与产品，永远匹配不上任何主机，
    /// 留着只是占地方。
    /// </summary>
    public static int Export(DatabaseService database, string outputPath)
    {
        string? directory = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        // 先写未压缩的临时库，再压缩：SQLite 自己不会压缩，
        // 直接往 .gz 里写是不行的。
        // 临时名带 GUID：上次失败留下的残file不会把这次导出堵住。
        string temporary = outputPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            int count = WriteSeedDatabase(database, temporary);

            if (File.Exists(outputPath))
            {
                File.Delete(outputPath);
            }

            using (FileStream source = File.OpenRead(temporary))
            using (FileStream target = File.Create(outputPath))
            using (GZipStream gzip = new(target, CompressionLevel.Optimal))
            {
                source.CopyTo(gzip);
            }

            return count;
        }
        finally
        {
            TryDelete(temporary);
        }
    }

    /// <summary>
    /// 从种子文件导入漏洞库。返回导入的条数。
    ///
    /// 做法是解压后 ATTACH 种子库再整表拷贝：比一行行读、一行行插快一个数量级。
    /// </summary>
    public static int Import(DatabaseService database, string seedPath)
    {
        string temporary = Path.Combine(
            Path.GetTempPath(),
            $"innerconnect-vuln-seed-{Guid.NewGuid():N}.sqlite");

        try
        {
            Decompress(seedPath, temporary);
            return database.ImportVulnSeed(temporary);
        }
        finally
        {
            TryDelete(temporary);
        }
    }

    /// <summary>
    /// 写一个只含漏洞表的 SQLite 库。
    ///
    /// 表结构与程序里的一模一样（含复合唯一索引），
    /// 这样导入时整表拷贝不会因为约束不一致而失败。
    /// </summary>
    private static int WriteSeedDatabase(DatabaseService database, string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }

        int count = 0;

        using SqliteConnection destination = new(new SqliteConnectionStringBuilder
        {
            DataSource = path,

            // **必须关掉连接池**：Microsoft.Data.Sqlite 默认 pooling，
            // 连接 Dispose 之后文件句柄还留在池里，
            // 后面压缩/删除这个文件就会报「被另一个进程占用」。
            Pooling = false
        }.ToString());
        destination.Open();

        Execute(destination, "PRAGMA journal_mode=OFF;");
        Execute(destination, "PRAGMA synchronous=OFF;");
        Execute(destination, """
            CREATE TABLE IF NOT EXISTS VulnEntries (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                CveId TEXT NOT NULL,
                Severity TEXT NOT NULL DEFAULT 'Unknown',
                CvssScore REAL NOT NULL DEFAULT 0,
                Description TEXT NOT NULL DEFAULT '',
                Vendor TEXT NOT NULL DEFAULT '',
                Product TEXT NOT NULL DEFAULT '',
                VersionStart TEXT NOT NULL DEFAULT '',
                VersionEnd TEXT NOT NULL DEFAULT '',
                StartInclusive INTEGER NOT NULL DEFAULT 1,
                EndInclusive INTEGER NOT NULL DEFAULT 0,
                PublishedAt TEXT NULL,
                Source TEXT NOT NULL DEFAULT '手动',
                CreatedAt TEXT NOT NULL DEFAULT ''
            );
            """);

        using SqliteCommand insert = destination.CreateCommand();
        insert.CommandText = """
            INSERT INTO VulnEntries (CveId, Severity, CvssScore, Description, Vendor, Product,
                                    VersionStart, VersionEnd, StartInclusive, EndInclusive,
                                    PublishedAt, Source, CreatedAt)
            VALUES (@cve, @sev, @score, @desc, @vendor, @product,
                    @vstart, @vend, @sinc, @einc, @pub, @source, @created);
            """;

        using SqliteTransaction transaction = destination.BeginTransaction();
        insert.Transaction = transaction;

        foreach (VulnEntry entry in database.StreamVulnEntries())
        {
            if (string.IsNullOrWhiteSpace(entry.CveId))
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(entry.Vendor) && string.IsNullOrWhiteSpace(entry.Product))
            {
                continue;
            }

            insert.Parameters.Clear();
            insert.Parameters.AddWithValue("@cve", entry.CveId);
            insert.Parameters.AddWithValue("@sev", entry.Severity);
            insert.Parameters.AddWithValue("@score", entry.CvssScore);
            insert.Parameters.AddWithValue("@desc", entry.Description);
            insert.Parameters.AddWithValue("@vendor", entry.Vendor);
            insert.Parameters.AddWithValue("@product", entry.Product);
            insert.Parameters.AddWithValue("@vstart", entry.VersionStart);
            insert.Parameters.AddWithValue("@vend", entry.VersionEnd);
            insert.Parameters.AddWithValue("@sinc", entry.StartInclusive ? 1 : 0);
            insert.Parameters.AddWithValue("@einc", entry.EndInclusive ? 1 : 0);
            insert.Parameters.AddWithValue("@pub", entry.PublishedAt?.ToString("O", CultureInfo.InvariantCulture) ?? (object)DBNull.Value);
            insert.Parameters.AddWithValue("@source", entry.Source);
            insert.Parameters.AddWithValue("@created", entry.CreatedAt.ToString("O", CultureInfo.InvariantCulture));

            insert.ExecuteNonQuery();
            count++;
        }

        transaction.Commit();

        // 回收空间：刚插完的库文件里全是碎片。
        Execute(destination, "VACUUM;");

        return count;
    }

    private static void Decompress(string sourcePath, string targetPath)
    {
        using FileStream source = File.OpenRead(sourcePath);
        using FileStream target = File.Create(targetPath);
        using GZipStream gzip = new(source, CompressionMode.Decompress);
        gzip.CopyTo(target);
    }

    private static void Execute(SqliteConnection connection, string sql)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // 临时文件删不掉不影响结果。
        }
        catch (UnauthorizedAccessException)
        {
            // 同上。
        }
    }
}
