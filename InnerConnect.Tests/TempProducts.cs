using System;
using System.IO;
using System.Linq;
using Microsoft.Data.Sqlite;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>临时诊断：列出漏洞库里的产品名分布。</summary>
public sealed class TempProducts
{
    [Fact]
    public void List()
    {
        string outPath = Path.Combine(AppContext.BaseDirectory, "products.txt");
        string source = Environment.GetEnvironmentVariable("INNERCONNECT_AUDIT_DB") ?? string.Empty;

        using StreamWriter writer = new(outPath, false);

        if (source.Length == 0 || !File.Exists(source))
        {
            writer.WriteLine("没有指定库");
            writer.Flush();
            return;
        }

        string work = Path.Combine(
            AppContext.BaseDirectory,
            "tmp-products-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(work);
        string copy = Path.Combine(work, "copy.db");
        File.Copy(source, copy, overwrite: true);

        try
        {
            using SqliteConnection connection = new($"Data Source={copy}");
            connection.Open();

            writer.WriteLine("=== 所有含 windows 的产品名（按条数）===");
            Query(connection, writer, """
                SELECT Product, COUNT(*) c FROM VulnEntries
                WHERE Product LIKE '%windows%' GROUP BY Product ORDER BY c DESC;
                """);

            writer.WriteLine("=== 所有含 server 的产品名 ===");
            Query(connection, writer, """
                SELECT Product, COUNT(*) c FROM VulnEntries
                WHERE Product LIKE '%server%' GROUP BY Product ORDER BY c DESC;
                """);

            writer.WriteLine("=== windows_server_* 按年份统计 ===");
            Query(connection, writer, """
                SELECT Product, COUNT(*) c FROM VulnEntries
                WHERE Product LIKE 'windows_server%' GROUP BY Product ORDER BY Product;
                """);

            writer.WriteLine("=== 厂商维度（windows 相关）===");
            Query(connection, writer, """
                SELECT Vendor, COUNT(*) c FROM VulnEntries
                WHERE Vendor LIKE '%microsoft%' GROUP BY Vendor ORDER BY c DESC LIMIT 10;
                """);

            writer.WriteLine("=== 总体 ===");
            Query(connection, writer, """
                SELECT CASE WHEN Product = '' THEN '(无产品名)' ELSE Product END p, COUNT(*) c
                FROM VulnEntries GROUP BY Product ORDER BY c DESC LIMIT 15;
                """);
        }
        finally
        {
            try
            {
                Directory.Delete(work, recursive: true);
            }
            catch (IOException)
            {
                // 清理失败不影响结论。
            }
        }

        writer.Flush();
    }

    private static void Query(SqliteConnection connection, StreamWriter writer, string sql)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;

        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            writer.WriteLine($"  {reader.GetString(0),-40} {reader.GetInt64(1),8:N0}");
        }

        writer.WriteLine();
    }
}
