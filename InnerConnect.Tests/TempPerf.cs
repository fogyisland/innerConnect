using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using Microsoft.Data.Sqlite;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>临时诊断：实测漏洞库各条查询路径的耗时（只在副本上跑）。</summary>
public sealed class TempPerf
{
    [Fact]
    public void Measure()
    {
        string outPath = Path.Combine(AppContext.BaseDirectory, "perf.txt");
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
            "tmp-perf-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(work);
        string copy = Path.Combine(work, "copy.db");
        File.Copy(source, copy, overwrite: true);

        try
        {
            using SqliteConnection connection = new($"Data Source={copy}");
            connection.Open();

            writer.WriteLine($"库大小：{new FileInfo(copy).Length / 1024.0 / 1024.0:F1} MB");
            writer.WriteLine();

            // 1. 概览：按级别统计（漏洞库页每次刷新都会跑）
            Time(connection, writer, "概览：GROUP BY Severity（41.9 万行全表统计）",
                "SELECT Severity, COUNT(*) FROM VulnEntries GROUP BY Severity");

            // 2. 列表：不限关键词，取前 500
            Time(connection, writer, "列表：LIMIT 500（无关键词）",
                "SELECT * FROM VulnEntries LIMIT 500");

            // 3. 搜索：带关键词（前导通配符 → 用不上索引）
            Time(connection, writer, "搜索：LIKE '%linux%' LIMIT 500",
                "SELECT * FROM VulnEntries WHERE CveId LIKE @p OR Product LIKE @p OR Description LIKE @p LIMIT 500",
                ("@p", "%linux%"));

            // 4. 比对：按产品取（走 IX_VulnEntries_Product 索引）
            Time(connection, writer, "比对：WHERE Product = 'linux_kernel'",
                "SELECT * FROM VulnEntries WHERE Product = @p",
                ("@p", "linux_kernel"));

            // 5. 分布：产品数量与单个产品的最大条目数
            writer.WriteLine();
            writer.WriteLine("--- 分布 ---");
            using (SqliteCommand command = connection.CreateCommand())
            {
                command.CommandText = "SELECT COUNT(DISTINCT Product), COUNT(DISTINCT Vendor) FROM VulnEntries;";
                using SqliteDataReader reader = command.ExecuteReader();
                if (reader.Read())
                {
                    writer.WriteLine($"  不同产品数 {reader.GetInt64(0):N0}，不同厂商数 {reader.GetInt64(1):N0}");
                }
            }

            using (SqliteCommand command = connection.CreateCommand())
            {
                command.CommandText = "SELECT Product, COUNT(*) c FROM VulnEntries GROUP BY Product ORDER BY c DESC LIMIT 8;";
                using SqliteDataReader reader = command.ExecuteReader();
                writer.WriteLine("  条目最多的产品：");
                while (reader.Read())
                {
                    writer.WriteLine($"    {reader.GetString(0),-28} {reader.GetInt64(1),8:N0} 条");
                }
            }

            // 6. 单个产品要拉多少行（比对时一次要全取出来）
            using (SqliteCommand command = connection.CreateCommand())
            {
                command.CommandText = "SELECT COUNT(*) FROM VulnEntries WHERE Product = 'linux_kernel';";
                writer.WriteLine($"  比对一次要拉的行数（linux_kernel）：{Convert.ToInt64(command.ExecuteScalar()):N0}");
            }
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

    private static void Time(
        SqliteConnection connection,
        StreamWriter writer,
        string label,
        string sql,
        params (string Name, object Value)[] parameters)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;

        foreach ((string name, object value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        // 先跑一次把页读进缓存，测的是「有缓存」与「首次」两个数
        Stopwatch cold = Stopwatch.StartNew();
        int rows = 0;
        using (SqliteDataReader reader = command.ExecuteReader())
        {
            while (reader.Read())
            {
                rows++;
            }
        }

        cold.Stop();

        Stopwatch warm = Stopwatch.StartNew();
        using (SqliteCommand again = connection.CreateCommand())
        {
            again.CommandText = sql;
            foreach ((string name, object value) in parameters)
            {
                again.Parameters.AddWithValue(name, value);
            }

            using SqliteDataReader reader = again.ExecuteReader();
            while (reader.Read())
            {
            }
        }

        warm.Stop();

        writer.WriteLine($"  {label}");
        writer.WriteLine($"    返回 {rows:N0} 行，首次 {cold.ElapsedMilliseconds} ms，再跑 {warm.ElapsedMilliseconds} ms");
    }
}
