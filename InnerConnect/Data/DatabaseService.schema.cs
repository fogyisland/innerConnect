using System;
using System.Collections.Generic;
using System.Globalization;
using InnerConnect.Models;
using Microsoft.Data.Sqlite;

namespace InnerConnect.Data;

/// <summary>
/// SQLite 持久化层：主机、分组、凭据、连接/命令审计、设置键值。
///
/// 数据库文件位于程序目录下的 data\innerconnect.db，便于随程序整体拷贝与备份；
/// 旧版本曾放在 %LocalAppData%\InnerConnect，首次启动会自动迁移（见 TryMigrateFromLegacyLocation）。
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
                LastSeen TEXT NULL
            );
            CREATE TABLE IF NOT EXISTS HostGroups (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                Name TEXT NOT NULL UNIQUE,
                Color TEXT NOT NULL DEFAULT '#4F8EF7',
                Note TEXT NOT NULL DEFAULT '',
                ParentId INTEGER NULL
            );
            CREATE TABLE IF NOT EXISTS AppSettings (
                Key TEXT PRIMARY KEY,
                Value TEXT NOT NULL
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
            """;
        indexCommand.ExecuteNonQuery();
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
            ("ConnectionLogs", "Note", "TEXT NOT NULL DEFAULT ''")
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
