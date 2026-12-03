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
/// DatabaseService 分片 —— 应用设置的键值读写。
/// </summary>
public sealed partial class DatabaseService
{
    public string? GetSetting(string key)
    {
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT Value FROM AppSettings WHERE Key = @key";
        command.Parameters.AddWithValue("@key", key);
        return command.ExecuteScalar() as string;
    }

    public void SetSetting(string key, string value)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO AppSettings (Key, Value) VALUES (@key, @value)
            ON CONFLICT(Key) DO UPDATE SET Value = excluded.Value;
            """;
        command.Parameters.AddWithValue("@key", key);
        command.Parameters.AddWithValue("@value", value);
        command.ExecuteNonQuery();
    }

}
