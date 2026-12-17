using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using InnerConnect.Models;
using Microsoft.Data.Sqlite;

namespace InnerConnect.Data;

/// <summary>
/// DatabaseService 分片 —— 漏洞库（条目 CRUD、统计、更新策略）。
///
/// 设计要点：
/// - 漏洞库是**纯本地数据**，下载与比对都在本机完成，全程不上传任何内网信息。
/// - 版本匹配用「产品 + 版本范围」存储，不存 CPE 原文：比对时只需要这两样。
/// - 写入全部走 <see cref="OpenWriteConnection"/>，与其它表共用同一把写锁。
/// </summary>
public sealed partial class DatabaseService
{
    private const string VulnPolicyKeyPrefix = "VulnPolicy.";

    /// <summary>
    /// 严重级别排序的 SQL 片段。
    ///
    /// 不能直接 <c>ORDER BY Severity</c>：字母序会把 High 排在 Low 前面，
    /// 与"严重优先"的预期完全相反。用 CASE 显式给权重。
    /// </summary>
    private const string VulnSeverityOrderSql = """
        CASE Severity
            WHEN 'Critical' THEN 0
            WHEN 'High' THEN 1
            WHEN 'Medium' THEN 2
            WHEN 'Low' THEN 3
            WHEN 'Info' THEN 4
            ELSE 5
        END, CvssScore DESC, CveId
        """;

    /// <summary>分页查询漏洞条目。keyword 匹配 CVE 编号 / 产品 / 厂商 / 描述。</summary>
    public List<VulnEntry> GetVulnEntries(string? keyword, int limit = 500)
    {
        List<VulnEntry> entries = new();
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();

        string trimmed = keyword?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
        {
            command.CommandText = $"""
                SELECT * FROM VulnEntries
                ORDER BY {VulnSeverityOrderSql}
                LIMIT @limit;
                """;
        }
        else
        {
            command.CommandText = $"""
                SELECT * FROM VulnEntries
                WHERE CveId LIKE @kw OR Product LIKE @kw OR Vendor LIKE @kw OR Description LIKE @kw
                ORDER BY {VulnSeverityOrderSql}
                LIMIT @limit;
                """;
            command.Parameters.AddWithValue("@kw", $"%{trimmed}%");
        }

        command.Parameters.AddWithValue("@limit", Math.Max(1, limit));

        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            entries.Add(ReadVulnEntry(reader));
        }

        return entries;
    }

    /// <summary>按产品名查询（比对时用），只返回可能命中的条目。</summary>
    ///
    /// **不取 Description。**
    ///
    /// 比对只需要 CVE 号、严重级别、厂商、产品与版本区间；
    /// 描述动辄几百字，而单个产品可能有几万条（实测 linux_kernel 4 万条）。
    /// 连描述一起取，一次查询就要分配近 80 MB、耗时 400 ms 出头，
    /// 而扫描里这是**每台主机每个产品一次**。
    ///
    /// 描述在命中之后按 CVE 号单独取（见 <see cref="GetVulnDescriptions"/>），
    /// 命中的通常只有几条。
    /// </summary>
    public List<VulnEntry> GetVulnEntriesByProduct(string product)
    {
        List<VulnEntry> entries = new();
        if (string.IsNullOrWhiteSpace(product))
        {
            return entries;
        }

        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = $"""
            SELECT Id, CveId, Severity, CvssScore, Vendor, Product,
                   VersionStart, VersionEnd, StartInclusive, EndInclusive,
                   PublishedAt, Source, CreatedAt
            FROM VulnEntries
            WHERE Product = @product
            ORDER BY {VulnSeverityOrderSql};
            """;
        command.Parameters.AddWithValue("@product", product.Trim().ToLowerInvariant());

        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            entries.Add(ReadVulnEntryLite(reader));
        }

        return entries;
    }

    /// <summary>
    /// 按 CVE 号取描述文字（命中之后才用，条数很少）。
    /// </summary>
    public Dictionary<string, string> GetVulnDescriptions(IReadOnlyCollection<string> cveIds)
    {
        Dictionary<string, string> descriptions = new(StringComparer.OrdinalIgnoreCase);

        List<string> ids = cveIds
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (ids.Count == 0)
        {
            return descriptions;
        }

        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();

        // IN 的参数数量有上限，分批查。
        const int BatchSize = 400;

        for (int offset = 0; offset < ids.Count; offset += BatchSize)
        {
            List<string> batch = ids.Skip(offset).Take(BatchSize).ToList();
            List<string> names = batch.Select((_, index) => "@p" + index).ToList();

            command.CommandText =
                $"SELECT CveId, Description FROM VulnEntries WHERE CveId IN ({string.Join(",", names)});";

            command.Parameters.Clear();
            for (int index = 0; index < batch.Count; index++)
            {
                command.Parameters.AddWithValue(names[index], batch[index]);
            }

            using SqliteDataReader reader = command.ExecuteReader();
            while (reader.Read())
            {
                descriptions[reader.GetString(0)] = reader.GetString(1);
            }
        }

        return descriptions;
    }

    /// <summary>
    /// 批量写入漏洞条目。
    ///
    /// 冲突目标是**复合键**（CVE + 厂商 + 产品 + 版本区间），不是 CVE 编号：
    /// 一条 CVE 常对应多个受影响区间，必须能并存。
    /// 早期版本用 <c>ON CONFLICT(CveId)</c>，导致后写入的区间覆盖前面的，
    /// 实测 20 万条解析结果只剩一半。
    ///
    /// 用单事务：一次同步可能导入二十万条，逐条提交会让写锁被长时间占用且极慢。
    /// </summary>
    public int SaveVulnEntries(IEnumerable<VulnEntry> entries)
    {
        int count = 0;
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        // 复用同一个命令：一次同步可能写入几十万条，
        // 每条都 new SqliteCommand 会让解析后的入库耗时高出一个数量级。
        using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO VulnEntries (CveId, Severity, CvssScore, Description, Vendor, Product,
                                    VersionStart, VersionEnd, StartInclusive, EndInclusive,
                                    PublishedAt, Source, CreatedAt)
            VALUES (@cve, @sev, @score, @desc, @vendor, @product,
                    @vstart, @vend, @sinc, @einc, @pub, @source, @created)
            ON CONFLICT(CveId, Vendor, Product, VersionStart, VersionEnd) DO UPDATE SET
                Severity = excluded.Severity,
                CvssScore = excluded.CvssScore,
                Description = excluded.Description,
                StartInclusive = excluded.StartInclusive,
                EndInclusive = excluded.EndInclusive,
                PublishedAt = excluded.PublishedAt,
                Source = excluded.Source;
            """;

        foreach (VulnEntry entry in entries)
        {
            if (string.IsNullOrWhiteSpace(entry.CveId))
            {
                continue;
            }

            command.Parameters.Clear();
            AddVulnParameters(command, entry);
            command.ExecuteNonQuery();
            count++;
        }

        transaction.Commit();
        return count;
    }

    /// <summary>
    /// 新增单条（手动录入）。返回是否真的插入了新记录。
    ///
    /// 冲突目标同样是复合键：手动补一条"某 CVE 的某个特定区间"时，
    /// 不应被库里已有的同编号其它区间挡住。
    /// </summary>
    public bool InsertVulnEntry(VulnEntry entry)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO VulnEntries (CveId, Severity, CvssScore, Description, Vendor, Product,
                                    VersionStart, VersionEnd, StartInclusive, EndInclusive,
                                    PublishedAt, Source, CreatedAt)
            VALUES (@cve, @sev, @score, @desc, @vendor, @product,
                    @vstart, @vend, @sinc, @einc, @pub, @source, @created)
            ON CONFLICT(CveId, Vendor, Product, VersionStart, VersionEnd) DO NOTHING;
            """;
        AddVulnParameters(command, entry);
        return command.ExecuteNonQuery() > 0;
    }

    public void DeleteVulnEntry(int id)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM VulnEntries WHERE Id = @id";
        command.Parameters.AddWithValue("@id", id);
        command.ExecuteNonQuery();
    }

    /// <summary>
    /// 清空漏洞库，并**把磁盘空间还回去**。
    ///
    /// 只 DELETE 是不够的：SQLite 会把删掉的页留在文件里当空闲页，
    /// 文件大小一点不变。实测一份 251 MB 的库清空后仍是 251 MB——
    /// 用户点了「清空全部」，磁盘却没腾出来。
    /// VACUUM 会重写整个库、把空闲页还给文件系统。
    ///
    /// 必须在写锁内执行：VACUUM 要重写整个数据库文件，
    /// 期间不能让别的写入插进来。
    /// </summary>
    public void ClearVulnEntries()
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;

        using (SqliteCommand command = connection.CreateCommand())
        {
            command.CommandText = "DELETE FROM VulnEntries";
            command.ExecuteNonQuery();
        }

        using (SqliteCommand vacuum = connection.CreateCommand())
        {
            vacuum.CommandText = "VACUUM";
            vacuum.ExecuteNonQuery();
        }
    }

    /// <summary>
    /// 把种子库里的漏洞表整表并进本地库。返回导入的条数。
    ///
    /// 做法是 ATTACH 种子库再整表拷贝：比一行行读、一行行插快一个数量级
    /// （三十多万条差得很明显）。
    ///
    /// 必须走写锁：整个拷贝是一个大事务，中途让别人插进来会撞上
    /// 「database is locked」。
    /// </summary>
    public int ImportVulnSeed(string seedDatabasePath)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;

        Execute(connection, $"ATTACH DATABASE '{EscapeSqlLiteral(seedDatabasePath)}' AS seed;");

        try
        {
            Execute(connection, """
                INSERT INTO main.VulnEntries (CveId, Severity, CvssScore, Description, Vendor, Product,
                                              VersionStart, VersionEnd, StartInclusive, EndInclusive,
                                              PublishedAt, Source, CreatedAt)
                SELECT CveId, Severity, CvssScore, Description, Vendor, Product,
                       VersionStart, VersionEnd, StartInclusive, EndInclusive,
                       PublishedAt, Source, CreatedAt
                FROM seed.VulnEntries
                WHERE Vendor <> '' OR Product <> ''
                ON CONFLICT(CveId, Vendor, Product, VersionStart, VersionEnd) DO UPDATE SET
                    Severity = excluded.Severity,
                    CvssScore = excluded.CvssScore,
                    Description = excluded.Description,
                    StartInclusive = excluded.StartInclusive,
                    EndInclusive = excluded.EndInclusive,
                    PublishedAt = excluded.PublishedAt,
                    Source = excluded.Source;
                """);

            using SqliteCommand count = connection.CreateCommand();
            count.CommandText = "SELECT changes();";
            return Convert.ToInt32(count.ExecuteScalar(), CultureInfo.InvariantCulture);
        }
        finally
        {
            Execute(connection, "DETACH DATABASE seed;");
        }
    }

    private static void Execute(SqliteConnection connection, string sql)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    /// <summary>路径里的单引号要转义，否则 ATTACH 的 SQL 会断。</summary>
    private static string EscapeSqlLiteral(string value) => value.Replace("'", "''");

    /// <summary>
    /// 流式读出全部漏洞库条目（导出种子数据用）。
    ///
    /// **不能一次读进内存**：四十多万条、每条还带描述，全读进来内存直接爆。
    /// 这里用迭代器逐条吐，调用方写文件时内存占用与库的大小无关。
    /// </summary>
    public IEnumerable<VulnEntry> StreamVulnEntries()
    {
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT Id, CveId, Severity, CvssScore, Description, Vendor, Product,
                   VersionStart, VersionEnd, StartInclusive, EndInclusive,
                   PublishedAt, Source, CreatedAt
            FROM VulnEntries;
            """;

        using SqliteDataReader reader = command.ExecuteReader();

        while (reader.Read())
        {
            yield return ReadVulnEntry(reader);
        }
    }

    /// <summary>
    /// 批量导入漏洞库条目（种子数据用）。
    ///
    /// 与 <see cref="SaveVulnEntries"/> 的区别：**复用同一个命令**。
    /// 逐条 new 一个 SqliteCommand，在几十万行上慢到不可接受
    /// （实测差一个数量级）。
    /// </summary>
    public int ImportVulnEntries(IEnumerable<VulnEntry> entries)
    {
        int count = 0;

        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO VulnEntries (CveId, Severity, CvssScore, Description, Vendor, Product,
                                    VersionStart, VersionEnd, StartInclusive, EndInclusive,
                                    PublishedAt, Source, CreatedAt)
            VALUES (@cve, @sev, @score, @desc, @vendor, @product,
                    @vstart, @vend, @sinc, @einc, @pub, @source, @created)
            ON CONFLICT(CveId, Vendor, Product, VersionStart, VersionEnd) DO UPDATE SET
                Severity = excluded.Severity,
                CvssScore = excluded.CvssScore,
                Description = excluded.Description,
                StartInclusive = excluded.StartInclusive,
                EndInclusive = excluded.EndInclusive,
                PublishedAt = excluded.PublishedAt,
                Source = excluded.Source;
            """;

        foreach (VulnEntry entry in entries)
        {
            if (string.IsNullOrWhiteSpace(entry.CveId))
            {
                continue;
            }

            command.Parameters.Clear();
            AddVulnParameters(command, entry);
            command.ExecuteNonQuery();
            count++;
        }

        transaction.Commit();
        return count;
    }

    /// <summary>
    /// 数据库文件当前占用的字节数（供界面显示「数据占多大」）。
    /// </summary>
    public long GetDatabaseSizeBytes()
    {
        try
        {
            FileInfo info = new(_databasePath);
            return info.Exists ? info.Length : 0;
        }
        catch (IOException)
        {
            return 0;
        }
    }

    public int GetVulnEntryCount()
    {
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM VulnEntries";
        return Convert.ToInt32(command.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    /// <summary>按严重级别统计，用于概览。</summary>
    public Dictionary<string, int> GetVulnSeverityCounts()
    {
        Dictionary<string, int> counts = new();
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT Severity, COUNT(*) FROM VulnEntries GROUP BY Severity";

        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            counts[reader.GetString(0)] = reader.GetInt32(1);
        }

        return counts;
    }

    /// <summary>库里已有的产品名（去重），用于比对前的覆盖度检查。</summary>
    public List<string> GetVulnProducts()
    {
        List<string> products = new();
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT DISTINCT Product FROM VulnEntries WHERE Product <> '' ORDER BY Product";

        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            products.Add(reader.GetString(0));
        }

        return products;
    }

    // ===== 更新策略 =====

    private static void AddVulnParameters(SqliteCommand command, VulnEntry entry)
    {
        command.Parameters.AddWithValue("@cve", entry.CveId.Trim());
        command.Parameters.AddWithValue("@sev",
            string.IsNullOrWhiteSpace(entry.Severity) ? VulnSeverity.Unknown : entry.Severity);
        command.Parameters.AddWithValue("@score", entry.CvssScore);
        command.Parameters.AddWithValue("@desc", entry.Description ?? string.Empty);
        command.Parameters.AddWithValue("@vendor", (entry.Vendor ?? string.Empty).ToLowerInvariant());
        command.Parameters.AddWithValue("@product", (entry.Product ?? string.Empty).ToLowerInvariant());
        command.Parameters.AddWithValue("@vstart", entry.VersionStart ?? string.Empty);
        command.Parameters.AddWithValue("@vend", entry.VersionEnd ?? string.Empty);
        command.Parameters.AddWithValue("@sinc", entry.StartInclusive ? 1 : 0);
        command.Parameters.AddWithValue("@einc", entry.EndInclusive ? 1 : 0);
        command.Parameters.AddWithValue("@pub", entry.PublishedAt.HasValue
            ? entry.PublishedAt.Value.ToString("o", CultureInfo.InvariantCulture)
            : DBNull.Value);
        command.Parameters.AddWithValue("@source", entry.Source ?? Models.VulnEntry.SourceManual);
        command.Parameters.AddWithValue("@created", entry.CreatedAt.ToString("o", CultureInfo.InvariantCulture));
    }

    private static VulnEntry ReadVulnEntry(SqliteDataReader reader)
    {
        return new VulnEntry
        {
            Id = reader.GetInt32(reader.GetOrdinal("Id")),
            CveId = GetString(reader, "CveId"),
            Severity = GetString(reader, "Severity"),
            CvssScore = GetDouble(reader, "CvssScore"),
            Description = GetString(reader, "Description"),
            Vendor = GetString(reader, "Vendor"),
            Product = GetString(reader, "Product"),
            VersionStart = GetString(reader, "VersionStart"),
            VersionEnd = GetString(reader, "VersionEnd"),
            StartInclusive = GetInt(reader, "StartInclusive") == 1,
            EndInclusive = GetInt(reader, "EndInclusive") == 1,
            PublishedAt = ReadDate(reader, "PublishedAt"),
            Source = GetString(reader, "Source"),
            CreatedAt = ReadDate(reader, "CreatedAt") ?? DateTime.Now
        };
    }

    /// <summary>
    /// 读取**不含描述**的条目（比对候选用）。
    ///
    /// 描述动辄几百字，单个产品可能有几万条（实测 linux_kernel 4 万条），
    /// 连描述一起取，一次查询要分配近 80 MB、耗时 400 ms 出头，
    /// 而这是每台主机每个产品一次。命中之后再单独取描述。
    /// </summary>
    private static VulnEntry ReadVulnEntryLite(SqliteDataReader reader)
    {
        return new VulnEntry
        {
            Id = reader.GetInt32(reader.GetOrdinal("Id")),
            CveId = GetString(reader, "CveId"),
            Severity = GetString(reader, "Severity"),
            CvssScore = GetDouble(reader, "CvssScore"),
            Description = string.Empty,
            Vendor = GetString(reader, "Vendor"),
            Product = GetString(reader, "Product"),
            VersionStart = GetString(reader, "VersionStart"),
            VersionEnd = GetString(reader, "VersionEnd"),
            StartInclusive = GetInt(reader, "StartInclusive") == 1,
            EndInclusive = GetInt(reader, "EndInclusive") == 1,
            PublishedAt = ReadDate(reader, "PublishedAt"),
            Source = GetString(reader, "Source"),
            CreatedAt = ReadDate(reader, "CreatedAt") ?? DateTime.Now
        };
    }

    /// <summary>
    /// 读取实数列，列缺失或为 NULL 时返回 0。
    /// 与 <see cref="GetInt"/> 同样对旧库缺列做容错。
    /// </summary>
    private static double GetDouble(SqliteDataReader reader, string column)
    {
        int index;
        try
        {
            index = reader.GetOrdinal(column);
        }
        catch (IndexOutOfRangeException)
        {
            return 0;
        }

        return reader.IsDBNull(index) ? 0 : reader.GetDouble(index);
    }

    /// <summary>按前缀批量读设置键，避免为每个键单独开一次查询。</summary>
    /// <summary>按前缀取设置项（配置迁移用）。</summary>
    public Dictionary<string, string> GetSettingsByPrefix(string prefix)
    {
        Dictionary<string, string> values = new(StringComparer.Ordinal);

        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT Key, Value FROM AppSettings WHERE Key LIKE @prefix";
        command.Parameters.AddWithValue("@prefix", prefix + "%");

        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            string key = reader.GetString(0);
            // 去掉前缀，调用方只关心后缀。
            values[key.Length > prefix.Length ? key[prefix.Length..] : key] =
                reader.IsDBNull(1) ? string.Empty : reader.GetString(1);
        }

        return values;
    }

    private static bool ReadBool(Dictionary<string, string> values, string key)
    {
        if (!values.TryGetValue(key, out string? raw))
        {
            return false;
        }

        return raw == "1" || (bool.TryParse(raw, out bool parsed) && parsed);
    }

    private static int ReadInt(Dictionary<string, string> values, string key, int fallback) =>
        values.TryGetValue(key, out string? raw)
            && int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
                ? parsed
                : fallback;

    private static DateTime? ReadDate(Dictionary<string, string> values, string key) =>
        values.TryGetValue(key, out string? raw)
            && DateTime.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTime parsed)
                ? parsed
                : null;
}
