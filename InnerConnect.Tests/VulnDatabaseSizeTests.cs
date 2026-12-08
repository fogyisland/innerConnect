using System;
using System.IO;
using System.Linq;
using InnerConnect.Data;
using Microsoft.Data.Sqlite;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 漏洞库清空后必须真的把磁盘空间还回来。
///
/// ## 为什么
///
/// SQLite 删掉行之后，只把那些页标记为空闲，**文件大小一点不变**。
/// 实测一份 251 MB 的库（41.9 万条漏洞条目）清空后仍然占着 251 MB——
/// 用户点了「清空全部」，磁盘却没腾出来，看起来像是清空失败。
///
/// 所以清空动作里必须带 VACUUM：它重写整个库，把空闲页还给文件系统。
/// </summary>
public sealed class VulnDatabaseSizeTests
{
    [Fact]
    public void 清空漏洞库后文件体积显著缩小()
    {
        string root = Path.Combine(
            AppContext.BaseDirectory,
            "tmp-vulnsize-" + Guid.NewGuid().ToString("N").Substring(0, 8));

        Directory.CreateDirectory(root);

        try
        {
            string databasePath = Path.Combine(root, "innerconnect.db");

            // 造一批有体积的条目（描述文字是体积的大头，实测约占三分之二）。
            using (SqliteConnection connection = new($"Data Source={databasePath}"))
            {
                connection.Open();

                Execute(connection, """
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
                    """);

                // 单事务批量插入：逐条提交在磁盘上太慢（每条都要落盘）。
                using (SqliteTransaction transaction = connection.BeginTransaction())
                {
                    using SqliteCommand command = connection.CreateCommand();
                    command.Transaction = transaction;
                    command.CommandText = """
                        INSERT INTO VulnEntries (CveId, Severity, CvssScore, Description, Vendor, Product,
                                                 VersionStart, VersionEnd, StartInclusive, EndInclusive,
                                                 PublishedAt, Source, CreatedAt)
                        VALUES (@cve, 'HIGH', 7.5, @desc, 'vendor', @product, '1.0', '1.1', 1, 0,
                                '2026-01-01', 'NVD', '2026-01-01');
                        """;

                    for (int i = 0; i < 800; i++)
                    {
                        command.Parameters.Clear();
                        command.Parameters.AddWithValue("@cve", $"CVE-2026-{i:D6}");
                        command.Parameters.AddWithValue("@desc", new string('x', 4000));
                        command.Parameters.AddWithValue("@product", $"product-{i % 50}");
                        command.ExecuteNonQuery();
                    }

                    transaction.Commit();
                }
            }

            long before = new FileInfo(databasePath).Length;

            DatabaseService database = new(databasePath);
            database.ClearVulnEntries();

            long after = new FileInfo(databasePath).Length;

            Assert.True(after < before / 2, $"清空后体积应显著下降：{before} → {after}");
            Assert.Equal(0, database.GetVulnEntryCount());
        }
        finally
        {
            try
            {
                Directory.Delete(root, recursive: true);
            }
            catch (IOException)
            {
                // 清理失败不影响结论。
            }
        }
    }

    /// <summary>
    /// 体积查询要能给出真实文件大小（界面据此告诉用户占了多少磁盘）。
    /// </summary>
    [Fact]
    public void 能报告数据库占用体积()
    {
        string root = Path.Combine(
            AppContext.BaseDirectory,
            "tmp-vulnsize-" + Guid.NewGuid().ToString("N").Substring(0, 8));

        Directory.CreateDirectory(root);

        try
        {
            string databasePath = Path.Combine(root, "innerconnect.db");
            DatabaseService database = new(databasePath);

            long size = database.GetDatabaseSizeBytes();

            Assert.True(size > 0, "新建的库应当有体积");
            Assert.Equal(new FileInfo(databasePath).Length, size);
        }
        finally
        {
            try
            {
                Directory.Delete(root, recursive: true);
            }
            catch (IOException)
            {
                // 清理失败不影响结论。
            }
        }
    }

    private static void Execute(SqliteConnection connection, string sql, params (string Name, object Value)[] parameters)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;

        foreach ((string name, object value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        command.ExecuteNonQuery();
    }
}
