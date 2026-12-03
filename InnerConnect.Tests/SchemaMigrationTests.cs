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
            """);

        // 连续执行两次，第二次不应抛异常
        EnsureSchemaMethod.Invoke(null, new object[] { connection });
        EnsureSchemaMethod.Invoke(null, new object[] { connection });

        Assert.True(HasColumn(connection, "Hosts", "Port3389"));
        Assert.True(HasColumn(connection, "ConnectionLogs", "Result"));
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
            """);

        EnsureSchemaMethod.Invoke(null, new object[] { connection });

        Assert.True(HasColumn(connection, "Credentials", "PasswordCipher"));
        Assert.True(HasColumn(connection, "Credentials", "Protocol"));
        Assert.True(HasColumn(connection, "CommandLogs", "UserName"));
        Assert.True(HasColumn(connection, "CommandLogs", "Status"));
        Assert.True(HasColumn(connection, "ConnectionLogs", "Operator"));
    }

    /// <summary>
    /// EnsureSchema 的前置契约：Initialize() 已先 CREATE TABLE IF NOT EXISTS 建好全部表，
    /// 它只负责补列。测试构造旧库时必须把所有表补齐，否则 ALTER 会报 no such table。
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
