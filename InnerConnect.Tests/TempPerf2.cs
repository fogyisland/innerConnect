using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using Microsoft.Data.Sqlite;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>临时诊断：比对路径上「取全部列」与「只取比对需要列」的差别。</summary>
public sealed class TempPerf2
{
    [Fact]
    public void Measure()
    {
        string outPath = Path.Combine(AppContext.BaseDirectory, "perf2.txt");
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
            "tmp-perf2-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(work);
        string copy = Path.Combine(work, "copy.db");
        File.Copy(source, copy, overwrite: true);

        try
        {
            using SqliteConnection connection = new($"Data Source={copy}");
            connection.Open();

            writer.WriteLine("linux_kernel 的 4 万行，两种取法的耗时与内存：");
            writer.WriteLine();

            // A. 现状：SELECT * （含长描述）
            TimeQuery(connection, writer, "A. SELECT * （现状，含描述）",
                "SELECT * FROM VulnEntries WHERE Product = @p", ("@p", "linux_kernel"));

            // B. 建议：只取比对需要的列，不含描述
            TimeQuery(connection, writer, "B. 只取比对列（不含描述）",
                """
                SELECT CveId, Severity, CvssScore, Vendor, Product, VersionStart, VersionEnd,
                       StartInclusive, EndInclusive, PublishedAt, Source
                FROM VulnEntries WHERE Product = @p
                """, ("@p", "linux_kernel"));

            // C. 命中之后按 CVE 号取描述（只取命中的少数几条）
            TimeQuery(connection, writer, "C. 只取 10 条命中的描述",
                "SELECT Description FROM VulnEntries WHERE Product = @p LIMIT 10", ("@p", "linux_kernel"));

            writer.WriteLine();
            writer.WriteLine("--- 顺便看看无产品名的条目是什么 ---");
            using (SqliteCommand command = connection.CreateCommand())
            {
                command.CommandText = """
                    SELECT CveId, Severity, substr(Description, 1, 60), Vendor, Product
                    FROM VulnEntries WHERE Product = '' LIMIT 5;
                    """;
                using SqliteDataReader reader = command.ExecuteReader();
                while (reader.Read())
                {
                    writer.WriteLine($"  {reader.GetString(0),-16} {reader.GetString(1),-8} 描述「{reader.GetString(2)}」 厂商「{reader.GetString(3)}」");
                }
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

    private static void TimeQuery(
        SqliteConnection connection,
        StreamWriter writer,
        string label,
        string sql,
        params (string Name, object Value)[] parameters)
    {
        long before = GC.GetTotalAllocatedBytes(precise: false);
        Stopwatch watch = Stopwatch.StartNew();

        int rows = 0;
        long textBytes = 0;

        using (SqliteCommand command = connection.CreateCommand())
        {
            command.CommandText = sql;

            foreach ((string name, object value) in parameters)
            {
                command.Parameters.AddWithValue(name, value);
            }

            using SqliteDataReader reader = command.ExecuteReader();
            while (reader.Read())
            {
                rows++;

                for (int i = 0; i < reader.FieldCount; i++)
                {
                    if (reader.IsDBNull(i))
                    {
                        continue;
                    }

                    textBytes += System.Text.Encoding.UTF8.GetByteCount(reader.GetString(i));
                }
            }
        }

        watch.Stop();
        long allocated = GC.GetTotalAllocatedBytes(precise: false) - before;

        writer.WriteLine($"  {label}");
        writer.WriteLine($"    {rows:N0} 行，耗时 {watch.ElapsedMilliseconds} ms，分配 {allocated / 1024.0 / 1024.0:F1} MB，文本 {textBytes / 1024.0 / 1024.0:F1} MB");
    }
}
