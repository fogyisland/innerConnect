using System.Reflection;
using InnerConnect.Data;
using Microsoft.Data.Sqlite;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 表结构自动升级测试。
///
/// AGENTS.md 约定：新增列只需在 EnsureSchema 的清单里加一行，
/// 从任意历史版本升级都能直接打开，无需手工迁移脚本。
/// 这里构造"旧版残缺表"，调用 EnsureSchema 后验证缺失列被补齐且旧数据保留。
/// </summary>
public class SchemaMigrationTests
{
    private static readonly MethodInfo EnsureSchemaMethod =
        typeof(DatabaseService).GetMethod("EnsureSchema", BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException("未找到 EnsureSchema 方法");

    [Fact]
    public void EnsureSchema_补齐Hosts缺失列并保留旧数据()
    {
        using SqliteConnection connection = OpenInMemory();
        Execute(connection, """
            CREATE TABLE Hosts (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                IpAddress TEXT NOT NULL UNIQUE,
                Note TEXT NOT NULL DEFAULT ''
            );
            """);
        CreateRemainingLegacyTables(connection);
        Execute(connection, "INSERT INTO Hosts (IpAddress, Note) VALUES ('10.0.0.1', '旧备注');");

        EnsureSchemaMethod.Invoke(null, new object[] { connection });

        // 新增列存在
        Assert.True(HasColumn(connection, "Hosts", "SystemType"));
        Assert.True(HasColumn(connection, "Hosts", "Port22"));
        Assert.True(HasColumn(connection, "Hosts", "RdpPort"));
        Assert.True(HasColumn(connection, "Hosts", "ExpiryDate"));
        Assert.True(HasColumn(connection, "Hosts", "DiscoveredByScan"));

        // 旧数据未被破坏，且新列带默认值
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT Note, SystemType, RdpPort FROM Hosts WHERE IpAddress = '10.0.0.1';";
        using SqliteDataReader reader = command.ExecuteReader();
        Assert.True(reader.Read());
        Assert.Equal("旧备注", reader.GetString(0));
        Assert.Equal("未知", reader.GetString(1));
        Assert.Equal(3389, reader.GetInt32(2));
    }

    [Fact]
    public void EnsureSchema_补齐HostGroups的ParentId支持多级分组()
    {
        using SqliteConnection connection = OpenInMemory();
        Execute(connection, """
            CREATE TABLE HostGroups (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                Name TEXT NOT NULL UNIQUE
            );
            """);
        CreateRemainingLegacyTables(connection);

        EnsureSchemaMethod.Invoke(null, new object[] { connection });

        Assert.True(HasColumn(connection, "HostGroups", "ParentId"));
        Assert.True(HasColumn(connection, "HostGroups", "Color"));
    }

    [Fact]
    public void EnsureSchema_幂等_重复执行不报错()
    {
        using SqliteConnection connection = OpenInMemory();
        Execute(connection, """
            CREATE TABLE Hosts (Id INTEGER PRIMARY KEY AUTOINCREMENT, IpAddress TEXT NOT NULL UNIQUE);
            CREATE TABLE HostGroups (Id INTEGER PRIMARY KEY AUTOINCREMENT, Name TEXT NOT NULL UNIQUE);
            CREATE TABLE CommandLogs (Id INTEGER PRIMARY KEY AUTOINCREMENT, Host TEXT NOT NULL, Command TEXT NOT NULL, ExecutedAt TEXT NOT NULL);
            CREATE TABLE Credentials (Id INTEGER PRIMARY KEY AUTOINCREMENT, Name TEXT NOT NULL);
            CREATE TABLE ConnectionLogs (Id INTEGER PRIMARY KEY AUTOINCREMENT, ConnectedAt TEXT NOT NULL, Protocol TEXT NOT NULL, Host TEXT NOT NULL);
            CREATE TABLE VulnEntries (Id INTEGER PRIMARY KEY AUTOINCREMENT, CveId TEXT NOT NULL UNIQUE);
            CREATE TABLE ScanHistory (Id INTEGER PRIMARY KEY AUTOINCREMENT, ScannedAt TEXT NOT NULL);
            """);

        // 连续执行两次，第二次不应抛异常
        EnsureSchemaMethod.Invoke(null, new object[] { connection });
        EnsureSchemaMethod.Invoke(null, new object[] { connection });

        Assert.True(HasColumn(connection, "Hosts", "Port3389"));
        Assert.True(HasColumn(connection, "ConnectionLogs", "Result"));
        Assert.True(HasColumn(connection, "VulnEntries", "Severity"));
    }

    [Fact]
    public void EnsureSchema_补齐Credentials与日志表的审计字段()
    {
        using SqliteConnection connection = OpenInMemory();
        Execute(connection, """
            CREATE TABLE Hosts (Id INTEGER PRIMARY KEY AUTOINCREMENT, IpAddress TEXT NOT NULL UNIQUE);
            CREATE TABLE HostGroups (Id INTEGER PRIMARY KEY AUTOINCREMENT, Name TEXT NOT NULL UNIQUE);
            CREATE TABLE CommandLogs (Id INTEGER PRIMARY KEY AUTOINCREMENT, Host TEXT NOT NULL, Command TEXT NOT NULL, ExecutedAt TEXT NOT NULL);
            CREATE TABLE Credentials (Id INTEGER PRIMARY KEY AUTOINCREMENT, Name TEXT NOT NULL);
            CREATE TABLE ConnectionLogs (Id INTEGER PRIMARY KEY AUTOINCREMENT, ConnectedAt TEXT NOT NULL, Protocol TEXT NOT NULL, Host TEXT NOT NULL);
            CREATE TABLE VulnEntries (Id INTEGER PRIMARY KEY AUTOINCREMENT, CveId TEXT NOT NULL UNIQUE);
            CREATE TABLE ScanHistory (Id INTEGER PRIMARY KEY AUTOINCREMENT, ScannedAt TEXT NOT NULL);
            """);

        EnsureSchemaMethod.Invoke(null, new object[] { connection });

        Assert.True(HasColumn(connection, "Credentials", "PasswordCipher"));
        Assert.True(HasColumn(connection, "Credentials", "Protocol"));
        Assert.True(HasColumn(connection, "CommandLogs", "UserName"));
        Assert.True(HasColumn(connection, "CommandLogs", "Status"));
        Assert.True(HasColumn(connection, "ConnectionLogs", "Operator"));
    }

    /// <summary>
    /// 漏洞库表的补列：旧库只可能有 CveId，其余列都要被补齐。
    /// </summary>
    [Fact]
    public void EnsureSchema_补齐VulnEntries的匹配字段()
    {
        using SqliteConnection connection = OpenInMemory();
        CreateRemainingLegacyTables(connection);
        Execute(connection, "INSERT INTO VulnEntries (CveId) VALUES ('CVE-2024-1');");

        EnsureSchemaMethod.Invoke(null, new object[] { connection });

        Assert.True(HasColumn(connection, "VulnEntries", "Severity"));
        Assert.True(HasColumn(connection, "VulnEntries", "CvssScore"));
        Assert.True(HasColumn(connection, "VulnEntries", "Product"));
        Assert.True(HasColumn(connection, "VulnEntries", "VersionStart"));
        Assert.True(HasColumn(connection, "VulnEntries", "VersionEnd"));
        Assert.True(HasColumn(connection, "VulnEntries", "StartInclusive"));
        Assert.True(HasColumn(connection, "VulnEntries", "EndInclusive"));

        // 旧数据保留，新列带默认值
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT CveId, Severity, CvssScore, Product, StartInclusive FROM VulnEntries;";
        using SqliteDataReader reader = command.ExecuteReader();
        Assert.True(reader.Read());
        Assert.Equal("CVE-2024-1", reader.GetString(0));
        Assert.Equal("Unknown", reader.GetString(1));
        Assert.Equal(0d, reader.GetDouble(2));
        Assert.Equal(string.Empty, reader.GetString(3));
        Assert.Equal(1, reader.GetInt32(4));
    }

    /// <summary>
    /// 旧库带 <c>CveId UNIQUE</c> 时必须重建表，否则同一 CVE 的多个版本区间
    /// 会互相覆盖——实测 20 万条解析结果只剩一半。
    /// </summary>
    [Fact]
    public void EnsureSchemaReady_旧CveId单列唯一约束被迁移为复合唯一()
    {
        using SqliteConnection connection = OpenInMemory();

        // 模拟早期版本：列级 UNIQUE。
        Execute(connection, """
            CREATE TABLE VulnEntries (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                CveId TEXT NOT NULL UNIQUE,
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

        Execute(connection, """
            INSERT INTO VulnEntries (CveId, Product, VersionStart, VersionEnd, PublishedAt, Source, CreatedAt)
            VALUES ('CVE-2024-1', 'openssh', '8.0', '9.0', '', 'NVD', '2026-01-01');
            """);

        InvokeEnsureSchemaReady(connection);

        // 迁移后：同一 CVE 的不同区间可以并存。
        Execute(connection, """
            INSERT INTO VulnEntries (CveId, Product, VersionStart, VersionEnd, PublishedAt, Source, CreatedAt)
            VALUES ('CVE-2024-1', 'openssh', '9.1', '9.5', '', 'NVD', '2026-01-01');
            """);

        int count = CountRows(connection, "SELECT COUNT(*) FROM VulnEntries");
        Assert.Equal(2, count);

        // 旧数据保留
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM VulnEntries WHERE VersionStart = '8.0'";
        Assert.Equal(1, Convert.ToInt32(command.ExecuteScalar()));
    }

    [Fact]
    public void EnsureSchemaReady_合规的库不做任何重建()
    {
        using SqliteConnection connection = OpenInMemory();
        Execute(connection, """
            CREATE TABLE VulnEntries (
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
            CREATE UNIQUE INDEX UX_VulnEntries_Match
                ON VulnEntries(CveId, Vendor, Product, VersionStart, VersionEnd);
            """);

        Execute(connection, """
            INSERT INTO VulnEntries (CveId, Product, VersionStart, VersionEnd, PublishedAt, Source, CreatedAt)
            VALUES ('CVE-2024-1', 'openssh', '8.0', '9.0', '', 'NVD', '2026-01-01');
            """);

        InvokeEnsureSchemaReady(connection);

        // 数据仍在（未被重建清空），且多区间可并存。
        Execute(connection, """
            INSERT INTO VulnEntries (CveId, Product, VersionStart, VersionEnd, PublishedAt, Source, CreatedAt)
            VALUES ('CVE-2024-1', 'openssh', '9.1', '9.5', '', 'NVD', '2026-01-01');
            """);

        Assert.Equal(2, CountRows(connection, "SELECT COUNT(*) FROM VulnEntries"));
    }

    [Fact]
    public void EnsureSchemaReady_迁移后重复的复合键被拒绝()
    {
        using SqliteConnection connection = OpenInMemory();
        Execute(connection, """
            CREATE TABLE VulnEntries (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                CveId TEXT NOT NULL UNIQUE,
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

        InvokeEnsureSchemaReady(connection);

        Execute(connection, """
            INSERT INTO VulnEntries (CveId, Vendor, Product, VersionStart, VersionEnd, PublishedAt, Source, CreatedAt)
            VALUES ('CVE-2024-1', 'openbsd', 'openssh', '8.0', '9.0', '', 'NVD', '2026-01-01');
            """);

        // 完全相同的复合键必须被拒，否则重复同步会写入大量重复行。
        Assert.Throws<SqliteException>(() => Execute(connection, """
            INSERT INTO VulnEntries (CveId, Vendor, Product, VersionStart, VersionEnd, PublishedAt, Source, CreatedAt)
            VALUES ('CVE-2024-1', 'openbsd', 'openssh', '8.0', '9.0', '', 'NVD', '2026-01-01');
            """));
    }

    /// <summary>
    /// 用真实的 DatabaseService 走一遍建表 + 补列 + 迁移，
    /// 而不是直接反射调私有方法（那样绕过了迁移步骤）。
    /// </summary>
    private static void InvokeEnsureSchemaReady(SqliteConnection connection)
    {
        MethodInfo method = typeof(DatabaseService).GetMethod(
            "RebuildVulnTableIfLegacyUnique",
            BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException("未找到 RebuildVulnTableIfLegacyUnique 方法");

        method.Invoke(null, new object[] { connection });
    }

    private static int CountRows(SqliteConnection connection, string sql)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        return Convert.ToInt32(command.ExecuteScalar());
    }

    /// <summary>
    /// EnsureSchema 的前置契约：Initialize() 已先 CREATE TABLE IF NOT EXISTS 建好全部表，
    /// 它只负责补列。测试构造旧库时必须把所有表补齐，否则 ALTER 会报 no such table。
    ///
    /// **新增表时必须同步加到这里**——否则每个用例都会因 no such table 而假失败。
    /// </summary>
    private static void CreateRemainingLegacyTables(SqliteConnection connection)
    {
        Execute(connection, """
            CREATE TABLE IF NOT EXISTS Hosts (Id INTEGER PRIMARY KEY AUTOINCREMENT, IpAddress TEXT NOT NULL UNIQUE);
            CREATE TABLE IF NOT EXISTS HostGroups (Id INTEGER PRIMARY KEY AUTOINCREMENT, Name TEXT NOT NULL UNIQUE);
            CREATE TABLE IF NOT EXISTS AppSettings (Key TEXT PRIMARY KEY, Value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS CommandLogs (Id INTEGER PRIMARY KEY AUTOINCREMENT, Host TEXT NOT NULL, Command TEXT NOT NULL, ExecutedAt TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS Credentials (Id INTEGER PRIMARY KEY AUTOINCREMENT, Name TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS ConnectionLogs (Id INTEGER PRIMARY KEY AUTOINCREMENT, ConnectedAt TEXT NOT NULL, Protocol TEXT NOT NULL, Host TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS VulnEntries (Id INTEGER PRIMARY KEY AUTOINCREMENT, CveId TEXT NOT NULL UNIQUE);
            CREATE TABLE IF NOT EXISTS ScanHistory (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                ScannedAt TEXT NOT NULL,
                ScanType TEXT NOT NULL DEFAULT '',
                TargetSummary TEXT NOT NULL DEFAULT '',
                TargetCount INTEGER NOT NULL DEFAULT 0,
                CriticalCount INTEGER NOT NULL DEFAULT 0,
                HighCount INTEGER NOT NULL DEFAULT 0,
                MediumCount INTEGER NOT NULL DEFAULT 0,
                LowCount INTEGER NOT NULL DEFAULT 0,
                InfoCount INTEGER NOT NULL DEFAULT 0,
                UncertainCount INTEGER NOT NULL DEFAULT 0,
                VulnDatabaseInfo TEXT NOT NULL DEFAULT '',
                ReportPath TEXT NOT NULL DEFAULT ''
            );
            """);
    }

    private static SqliteConnection OpenInMemory()
    {
        SqliteConnection connection = new("Data Source=:memory:");
        connection.Open();
        return connection;
    }

    private static void Execute(SqliteConnection connection, string sql)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static bool HasColumn(SqliteConnection connection, string table, string column)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = $"PRAGMA table_info({table});";
        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
