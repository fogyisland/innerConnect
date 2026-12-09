using System;
using System.Collections.Generic;
using System.Globalization;
using InnerConnect.Models;
using Microsoft.Data.Sqlite;

namespace InnerConnect.Data;

/// <summary>
/// SQLite 持久化层：主机、分组、凭据、连接/命令审计、设置键值。
///
/// 数据库文件位于**程序目录下的 data\innerconnect.db**，便于随程序整体拷贝与备份。
/// 有就用、没有就建——程序不在用户的个人目录里创建任何文件。
///
/// 所有写方法必须走 <see cref="OpenWriteConnection"/>：SQLite 同一时刻只允许一个写事务，
/// WAL 下的写写冲突不会被 busy_timeout 可靠排队，只能靠进程内读写锁串行化。

/// </summary>
/// <summary>
/// DatabaseService 分片 —— 建表、WAL 启用、历史版本补列与索引。
/// </summary>
public sealed partial class DatabaseService
{
    public void Initialize()
    {
        EnsureSchemaReady();

        using SqliteConnection connection = OpenConnection();

        // WAL 让扫描写入与界面读取可以并行，显著减少 "database is locked"。
        // 但网络盘 / 只读目录上设置 WAL 会失败，因此这里必须容错：
        // 拿不到 WAL 只是性能差一点，不应该让程序无法启动。
        TryEnableWal(connection);
    }

    /// <summary>
    /// 确保表结构可用：建表 + 补齐历史版本缺失的列。
    ///
    /// 构造 DatabaseService 时就会调用，因此任何使用方（主程序、测试、
    /// 未来的迁移工具）拿到的都是一个结构完整的库，不必记得先调 Initialize()。
    /// 以前补列只挂在 Initialize() 里，一旦有路径绕过它，旧库就会因缺列而报错
    /// （实测报 "no such column: g.ParentId"）。
    /// </summary>
    private void EnsureSchemaReady()
    {
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS Hosts (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                IpAddress TEXT NOT NULL UNIQUE,
                Hostname TEXT NOT NULL DEFAULT '',
                Alias TEXT NOT NULL DEFAULT '',
                SystemType TEXT NOT NULL DEFAULT '未知',
                GroupName TEXT NOT NULL DEFAULT '',
                Note TEXT NOT NULL DEFAULT '',
                IsAlive INTEGER NOT NULL DEFAULT 0,
                Port22 INTEGER NOT NULL DEFAULT 0,
                Port3389 INTEGER NOT NULL DEFAULT 0,
                Port23 INTEGER NOT NULL DEFAULT 0,
                DiscoveredByScan INTEGER NOT NULL DEFAULT 0,
                RdpPort INTEGER NOT NULL DEFAULT 3389,
                SshPort INTEGER NOT NULL DEFAULT 22,
                ExpiryDate TEXT NULL,
                LastSeen TEXT NULL,
                MacAddress TEXT NOT NULL DEFAULT '',
                MacVendor TEXT NOT NULL DEFAULT '',
                Fingerprint TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS HostGroups (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                Name TEXT NOT NULL UNIQUE,
                Color TEXT NOT NULL DEFAULT '#4F8EF7',
                Note TEXT NOT NULL DEFAULT '',
                ParentId INTEGER NULL
            );
            -- RDP 网关库。网关是共享资源：同一个网关后面可能挂着几十台机器，
            -- 做成可复用的命名条目，连接时按需选一个。
            CREATE TABLE IF NOT EXISTS RdpGateways (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                Name TEXT NOT NULL UNIQUE,
                Mode TEXT NOT NULL DEFAULT 'Always',
                Hostname TEXT NOT NULL DEFAULT '',
                UseSameCredential INTEGER NOT NULL DEFAULT 1,
                UserName TEXT NOT NULL DEFAULT '',
                Domain TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS AppSettings (
                Key TEXT PRIMARY KEY,
                Value TEXT NOT NULL
            );
            -- 详细资产：登录目标机器扫出来的硬件 / 系统 / 软件。
            -- 一台主机一份，扫描一次覆盖上一次；三段分别存 JSON。
            CREATE TABLE IF NOT EXISTS HostAssets (
                HostId INTEGER PRIMARY KEY,
                ScannedAt TEXT NOT NULL DEFAULT '',
                Scanner TEXT NOT NULL DEFAULT '',
                Hardware TEXT NOT NULL DEFAULT '[]',
                SystemInfo TEXT NOT NULL DEFAULT '[]',
                Software TEXT NOT NULL DEFAULT '[]',
                Warnings TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS CommandLogs (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                Host TEXT NOT NULL,
                UserName TEXT NOT NULL DEFAULT '',
                Command TEXT NOT NULL,
                ExecutedAt TEXT NOT NULL,
                Status TEXT NOT NULL DEFAULT '已执行'
            );
            CREATE TABLE IF NOT EXISTS Credentials (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                Name TEXT NOT NULL,
                UserName TEXT NOT NULL DEFAULT '',
                Domain TEXT NOT NULL DEFAULT '',
                PasswordCipher TEXT NOT NULL DEFAULT '',
                Protocol TEXT NOT NULL DEFAULT 'RDP',
                Note TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS ConnectionLogs (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                ConnectedAt TEXT NOT NULL,
                Protocol TEXT NOT NULL,
                Host TEXT NOT NULL,
                Port INTEGER NOT NULL DEFAULT 0,
                UserName TEXT NOT NULL DEFAULT '',
                Operator TEXT NOT NULL DEFAULT '',
                Mode TEXT NOT NULL DEFAULT '',
                Result TEXT NOT NULL DEFAULT '已发起',
                Note TEXT NOT NULL DEFAULT ''
            );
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
                CreatedAt TEXT NOT NULL
            );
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
            """;
        command.ExecuteNonQuery();

        // 兼容旧库：早期版本缺少部分列，直接读取会因 GetOrdinal 抛异常而崩溃。
        // 这里按表逐列补齐，保证从任意历史版本升级都能正常打开。
        EnsureSchema(connection);

        using SqliteCommand indexCommand = connection.CreateCommand();
        indexCommand.CommandText = """
            CREATE INDEX IF NOT EXISTS IX_Hosts_GroupName ON Hosts(GroupName);
            CREATE INDEX IF NOT EXISTS IX_CommandLogs_ExecutedAt ON CommandLogs(ExecutedAt DESC);
            CREATE INDEX IF NOT EXISTS IX_ConnectionLogs_ConnectedAt ON ConnectionLogs(ConnectedAt DESC);
            CREATE INDEX IF NOT EXISTS IX_VulnEntries_Product ON VulnEntries(Product);
            CREATE INDEX IF NOT EXISTS IX_VulnEntries_Severity ON VulnEntries(Severity);
            CREATE UNIQUE INDEX IF NOT EXISTS UX_VulnEntries_Match ON VulnEntries(CveId, Vendor, Product, VersionStart, VersionEnd);
            CREATE INDEX IF NOT EXISTS IX_ScanHistory_ScannedAt ON ScanHistory(ScannedAt DESC);
            CREATE INDEX IF NOT EXISTS IX_ScanHistory_ScanType ON ScanHistory(ScanType);
            """;
        indexCommand.ExecuteNonQuery();

        // 复合唯一索引是漏洞表的核心约束（同一 CVE 的不同版本区间要并存），
        // 旧库若用的是 CveId 单列 UNIQUE，必须重建表，否则多区间会被互相覆盖。
        RebuildVulnTableIfLegacyUnique(connection);
    }

    /// <summary>
    /// 迁移：把带 <c>CveId UNIQUE</c> 的旧漏洞表重建为复合唯一约束。
    ///
    /// 一条 CVE 常常对应多个产品/版本区间，存成多行才能正确比对。
    /// 旧结构用单列 UNIQUE，会让后写入的区间覆盖前面的——
    /// 实测 20 万条解析结果只剩 10 万条，且随机丢掉一半区间。
    ///
    /// SQLite 不能 ALTER 去掉列级 UNIQUE，只能重建表。
    /// 这里先判断再动手：已经合规的库不做任何事。
    /// </summary>
    private static void RebuildVulnTableIfLegacyUnique(SqliteConnection connection)
    {
        if (!HasLegacyVulnUniqueIndex(connection))
        {
            return;
        }

        using SqliteCommand rebuild = connection.CreateCommand();
        rebuild.CommandText = """
            BEGIN;
            DROP TABLE IF EXISTS VulnEntries_New;
            CREATE TABLE VulnEntries_New (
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
                CreatedAt TEXT NOT NULL
            );
            INSERT INTO VulnEntries_New (CveId, Severity, CvssScore, Description, Vendor, Product,
                                          VersionStart, VersionEnd, StartInclusive, EndInclusive,
                                          PublishedAt, Source, CreatedAt)
            SELECT CveId, Severity, CvssScore, Description, Vendor, Product,
                   VersionStart, VersionEnd, StartInclusive, EndInclusive,
                   PublishedAt, Source, CreatedAt
            FROM VulnEntries;
            DROP TABLE VulnEntries;
            ALTER TABLE VulnEntries_New RENAME TO VulnEntries;
            CREATE INDEX IF NOT EXISTS IX_VulnEntries_Product ON VulnEntries(Product);
            CREATE INDEX IF NOT EXISTS IX_VulnEntries_Severity ON VulnEntries(Severity);
            CREATE UNIQUE INDEX IF NOT EXISTS UX_VulnEntries_Match
                ON VulnEntries(CveId, Vendor, Product, VersionStart, VersionEnd);
            COMMIT;
            """;
        rebuild.ExecuteNonQuery();
    }

    /// <summary>
    /// 判断漏洞表是否仍带着「只含 CveId 的唯一索引」。
    ///
    /// 列级 UNIQUE 会产生一个 <c>sqlite_autoindex_*</c>；
    /// 我们自己建的复合索引名字固定，不会误判。
    /// </summary>
    private static bool HasLegacyVulnUniqueIndex(SqliteConnection connection)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "PRAGMA index_list('VulnEntries');";

        List<string> indexNames = new();
        using (SqliteDataReader reader = command.ExecuteReader())
        {
            while (reader.Read())
            {
                // 列顺序：seq / name / unique / origin / partial
                string name = reader.GetString(1);
                bool isUnique = reader.GetInt32(2) == 1;
                if (isUnique)
                {
                    indexNames.Add(name);
                }
            }
        }

        foreach (string name in indexNames)
        {
            // 自己建的复合索引：合规，跳过继续看其它索引。
            // **不能直接 return false**：表上可能同时存在旧单列 UNIQUE 与新复合索引，
            // 必须把所有唯一索引都看完。
            if (name.StartsWith("UX_VulnEntries", StringComparison.Ordinal))
            {
                continue;
            }

            // 列级 UNIQUE 产生的自动索引：只覆盖 CveId 一列。
            if (!name.StartsWith("sqlite_autoindex", StringComparison.Ordinal))
            {
                continue;
            }

            List<string> columns = ReadIndexColumns(connection, name);
            if (columns.Count == 1 && columns[0].Equals("CveId", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static List<string> ReadIndexColumns(SqliteConnection connection, string indexName)
    {
        List<string> columns = new();

        using SqliteCommand info = connection.CreateCommand();
        info.CommandText = $"PRAGMA index_info('{indexName}');";
        using SqliteDataReader reader = info.ExecuteReader();

        while (reader.Read())
        {
            columns.Add(reader.GetString(2));
        }

        return columns;
    }

    private static void TryEnableWal(SqliteConnection connection)
    {
        try
        {
            using SqliteCommand pragma = connection.CreateCommand();
            pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;";
            pragma.ExecuteNonQuery();
        }
        catch (SqliteException exception)
        {
            System.Diagnostics.Debug.WriteLine(
                "启用 WAL 失败，将以默认日志模式运行：" + exception.Message);
        }
    }

    /// <summary>补齐历史版本缺失的列。新增列一律带默认值，保证旧数据可读。</summary>
    private static void EnsureSchema(SqliteConnection connection)
    {
        (string Table, string Column, string Definition)[] columns =
        {
            ("Hosts", "Hostname", "TEXT NOT NULL DEFAULT ''"),
            ("Hosts", "Alias", "TEXT NOT NULL DEFAULT ''"),
            ("Hosts", "SystemType", "TEXT NOT NULL DEFAULT '未知'"),
            ("Hosts", "GroupName", "TEXT NOT NULL DEFAULT ''"),
            ("Hosts", "Note", "TEXT NOT NULL DEFAULT ''"),
            ("Hosts", "IsAlive", "INTEGER NOT NULL DEFAULT 0"),
            ("Hosts", "Port22", "INTEGER NOT NULL DEFAULT 0"),
            ("Hosts", "Port3389", "INTEGER NOT NULL DEFAULT 0"),
            ("Hosts", "Port23", "INTEGER NOT NULL DEFAULT 0"),
            ("Hosts", "DiscoveredByScan", "INTEGER NOT NULL DEFAULT 0"),
            ("Hosts", "RdpPort", "INTEGER NOT NULL DEFAULT 3389"),
            ("Hosts", "SshPort", "INTEGER NOT NULL DEFAULT 22"),
            ("Hosts", "ExpiryDate", "TEXT NULL"),
            ("Hosts", "LastSeen", "TEXT NULL"),
            ("Hosts", "MacAddress", "TEXT NOT NULL DEFAULT ''"),
            ("Hosts", "MacVendor", "TEXT NOT NULL DEFAULT ''"),
            ("Hosts", "Fingerprint", "TEXT NOT NULL DEFAULT ''"),
            ("HostGroups", "Color", "TEXT NOT NULL DEFAULT '#4F8EF7'"),
            ("HostGroups", "Note", "TEXT NOT NULL DEFAULT ''"),
            ("HostGroups", "ParentId", "INTEGER NULL"),
            ("CommandLogs", "UserName", "TEXT NOT NULL DEFAULT ''"),
            ("CommandLogs", "Status", "TEXT NOT NULL DEFAULT '已执行'"),
            ("Credentials", "UserName", "TEXT NOT NULL DEFAULT ''"),
            ("Credentials", "Domain", "TEXT NOT NULL DEFAULT ''"),
            ("Credentials", "PasswordCipher", "TEXT NOT NULL DEFAULT ''"),
            ("Credentials", "Protocol", "TEXT NOT NULL DEFAULT 'RDP'"),
            ("Credentials", "Note", "TEXT NOT NULL DEFAULT ''"),
            ("ConnectionLogs", "Port", "INTEGER NOT NULL DEFAULT 0"),
            ("ConnectionLogs", "UserName", "TEXT NOT NULL DEFAULT ''"),
            ("ConnectionLogs", "Operator", "TEXT NOT NULL DEFAULT ''"),
            ("ConnectionLogs", "Mode", "TEXT NOT NULL DEFAULT ''"),
            ("ConnectionLogs", "Result", "TEXT NOT NULL DEFAULT '已发起'"),
            ("ConnectionLogs", "Note", "TEXT NOT NULL DEFAULT ''"),
            ("VulnEntries", "Severity", "TEXT NOT NULL DEFAULT 'Unknown'"),
            ("VulnEntries", "CvssScore", "REAL NOT NULL DEFAULT 0"),
            ("VulnEntries", "Description", "TEXT NOT NULL DEFAULT ''"),
            ("VulnEntries", "Vendor", "TEXT NOT NULL DEFAULT ''"),
            ("VulnEntries", "Product", "TEXT NOT NULL DEFAULT ''"),
            ("VulnEntries", "VersionStart", "TEXT NOT NULL DEFAULT ''"),
            ("VulnEntries", "VersionEnd", "TEXT NOT NULL DEFAULT ''"),
            ("VulnEntries", "StartInclusive", "INTEGER NOT NULL DEFAULT 1"),
            ("VulnEntries", "EndInclusive", "INTEGER NOT NULL DEFAULT 0"),
            ("VulnEntries", "PublishedAt", "TEXT NULL"),
            ("VulnEntries", "Source", "TEXT NOT NULL DEFAULT '手动'"),
            ("VulnEntries", "CreatedAt", "TEXT NOT NULL DEFAULT ''"),
            ("ScanHistory", "ScanType", "TEXT NOT NULL DEFAULT ''"),
            ("ScanHistory", "TargetSummary", "TEXT NOT NULL DEFAULT ''"),
            ("ScanHistory", "TargetCount", "INTEGER NOT NULL DEFAULT 0"),
            ("ScanHistory", "CriticalCount", "INTEGER NOT NULL DEFAULT 0"),
            ("ScanHistory", "HighCount", "INTEGER NOT NULL DEFAULT 0"),
            ("ScanHistory", "MediumCount", "INTEGER NOT NULL DEFAULT 0"),
            ("ScanHistory", "LowCount", "INTEGER NOT NULL DEFAULT 0"),
            ("ScanHistory", "InfoCount", "INTEGER NOT NULL DEFAULT 0"),
            ("ScanHistory", "UncertainCount", "INTEGER NOT NULL DEFAULT 0"),
            ("ScanHistory", "VulnDatabaseInfo", "TEXT NOT NULL DEFAULT ''"),
            ("ScanHistory", "ReportPath", "TEXT NOT NULL DEFAULT ''")
        };

        foreach ((string table, string column, string definition) in columns)
        {
            EnsureColumn(connection, table, column, definition);
        }
    }

    private static void EnsureColumn(
        SqliteConnection connection, string table, string column, string definition)
    {
        using SqliteCommand check = connection.CreateCommand();
        check.CommandText = $"PRAGMA table_info({table});";
        using SqliteDataReader reader = check.ExecuteReader();
        while (reader.Read())
        {
            if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        reader.Close();
        using SqliteCommand alter = connection.CreateCommand();
        alter.CommandText = $"ALTER TABLE {table} ADD COLUMN {column} {definition};";
        alter.ExecuteNonQuery();
    }

}
