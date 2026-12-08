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
/// DatabaseService 分片 —— 连接审计与命令审计的写入、查询、清理。
/// </summary>
public sealed partial class DatabaseService
{
    public void LogConnection(
        DateTime connectedAt,
        string protocol,
        string host,
        int port,
        string userName,
        string operatorName,
        string mode,
        string result = Services.LocalizationConnectionAudit.ResultStarted,
        string note = "")
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO ConnectionLogs
                (ConnectedAt, Protocol, Host, Port, UserName, Operator, Mode, Result, Note)
            VALUES
                (@time, @protocol, @host, @port, @user, @operator, @mode, @result, @note);
            """;
        command.Parameters.AddWithValue("@time", connectedAt.ToString("o", CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("@protocol", protocol ?? string.Empty);
        command.Parameters.AddWithValue("@host", host ?? string.Empty);
        command.Parameters.AddWithValue("@port", port);
        command.Parameters.AddWithValue("@user", userName ?? string.Empty);
        command.Parameters.AddWithValue("@operator", operatorName ?? string.Empty);
        command.Parameters.AddWithValue("@mode", mode ?? string.Empty);
        command.Parameters.AddWithValue(
            "@result", result ?? Services.LocalizationConnectionAudit.ResultStarted);
        command.Parameters.AddWithValue("@note", note ?? string.Empty);
        command.ExecuteNonQuery();
    }

    public List<ConnectionLog> GetConnectionLogs(string keyword, DateTime? from, DateTime? to, int limit = 2000)
    {
        List<ConnectionLog> logs = new();
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT Id, ConnectedAt, Protocol, Host, Port, UserName, Operator, Mode, Result, Note
            FROM ConnectionLogs
            WHERE (@keyword = '' OR Host LIKE @pattern OR Protocol LIKE @pattern
                   OR UserName LIKE @pattern OR Operator LIKE @pattern OR Note LIKE @pattern)
              AND (@from IS NULL OR ConnectedAt >= @from)
              AND (@to IS NULL OR ConnectedAt <= @to)
            ORDER BY Id DESC
            LIMIT @limit;
            """;
        command.Parameters.AddWithValue("@keyword", keyword ?? string.Empty);
        command.Parameters.AddWithValue("@pattern", $"%{keyword ?? string.Empty}%");
        command.Parameters.AddWithValue("@from", from.HasValue ? (object)from.Value.ToString("o", CultureInfo.InvariantCulture) : DBNull.Value);
        command.Parameters.AddWithValue("@to", to.HasValue ? (object)to.Value.ToString("o", CultureInfo.InvariantCulture) : DBNull.Value);
        command.Parameters.AddWithValue("@limit", limit);
        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            logs.Add(new ConnectionLog
            {
                Id = reader.GetInt32(reader.GetOrdinal("Id")),
                ConnectedAt = ReadDate(reader, "ConnectedAt") ?? DateTime.MinValue,
                Protocol = GetString(reader, "Protocol"),
                Host = GetString(reader, "Host"),
                Port = reader.GetInt32(reader.GetOrdinal("Port")),
                UserName = GetString(reader, "UserName"),
                Operator = GetString(reader, "Operator"),
                Mode = GetString(reader, "Mode"),
                Result = GetString(reader, "Result"),
                Note = GetString(reader, "Note")
            });
        }

        return logs;
    }

    public int DeleteConnectionLogsBefore(DateTime cutoff)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM ConnectionLogs WHERE ConnectedAt < @cutoff";
        command.Parameters.AddWithValue("@cutoff", cutoff.ToString("o", CultureInfo.InvariantCulture));
        return command.ExecuteNonQuery();
    }

    public void LogCommand(string host, string userName, string command, string status = "已执行")
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return;
        }

        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand commandObject = connection.CreateCommand();
        commandObject.CommandText = """
            INSERT INTO CommandLogs (Host, UserName, Command, ExecutedAt, Status)
            VALUES (@host, @user, @cmd, @time, @status);
            """;
        commandObject.Parameters.AddWithValue("@host", host);
        commandObject.Parameters.AddWithValue("@user", userName);
        commandObject.Parameters.AddWithValue("@cmd", command);
        commandObject.Parameters.AddWithValue("@time", DateTime.Now.ToString("o", CultureInfo.InvariantCulture));
        commandObject.Parameters.AddWithValue("@status", status);
        commandObject.ExecuteNonQuery();
    }

    public List<CommandLog> GetCommandLogs(string keyword, DateTime? from, DateTime? to, int limit = 2000)
    {
        List<CommandLog> logs = new();
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT Id, Host, UserName, Command, ExecutedAt, Status
            FROM CommandLogs
            WHERE (@keyword = '' OR Host LIKE @pattern OR UserName LIKE @pattern OR Command LIKE @pattern)
              AND (@from IS NULL OR ExecutedAt >= @from)
              AND (@to IS NULL OR ExecutedAt <= @to)
            ORDER BY Id DESC
            LIMIT @limit;
            """;
        command.Parameters.AddWithValue("@keyword", keyword ?? string.Empty);
        command.Parameters.AddWithValue("@pattern", $"%{keyword ?? string.Empty}%");
        command.Parameters.AddWithValue("@from", from.HasValue ? (object)from.Value.ToString("o", CultureInfo.InvariantCulture) : DBNull.Value);
        command.Parameters.AddWithValue("@to", to.HasValue ? (object)to.Value.ToString("o", CultureInfo.InvariantCulture) : DBNull.Value);
        command.Parameters.AddWithValue("@limit", limit);
        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            logs.Add(new CommandLog
            {
                Id = reader.GetInt32(reader.GetOrdinal("Id")),
                Host = GetString(reader, "Host"),
                UserName = GetString(reader, "UserName"),
                Command = GetString(reader, "Command"),
                ExecutedAt = ReadDate(reader, "ExecutedAt") ?? DateTime.MinValue,
                Status = GetString(reader, "Status")
            });
        }

        return logs;
    }

    public int DeleteCommandLogsBefore(DateTime cutoff)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM CommandLogs WHERE ExecutedAt < @cutoff";
        command.Parameters.AddWithValue("@cutoff", cutoff.ToString("o", CultureInfo.InvariantCulture));
        return command.ExecuteNonQuery();
    }

}
