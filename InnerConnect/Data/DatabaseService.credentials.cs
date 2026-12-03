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
/// DatabaseService 分片 —— 凭据密文的存取（加密逻辑在 CredentialService）。
/// </summary>
public sealed partial class DatabaseService
{
    public List<(int Id, string Name, string UserName, string Domain, string PasswordCipher, string Protocol, string Note)>
        GetCredentials()
    {
        List<(int, string, string, string, string, string, string)> list = new();
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT Id, Name, UserName, Domain, PasswordCipher, Protocol, Note
            FROM Credentials ORDER BY Id;
            """;
        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            list.Add((
                reader.GetInt32(reader.GetOrdinal("Id")),
                GetString(reader, "Name"),
                GetString(reader, "UserName"),
                GetString(reader, "Domain"),
                GetString(reader, "PasswordCipher"),
                GetString(reader, "Protocol"),
                GetString(reader, "Note")));
        }

        return list;
    }

    /// <summary>
    /// 读取单条凭据的密码密文。用于按需解密：列表场景不预解密，选中某条时再取。
    /// 凭据不存在时返回 null。
    /// </summary>
    public string? GetCredentialCipher(int id)
    {
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT PasswordCipher FROM Credentials WHERE Id = @id;";
        command.Parameters.AddWithValue("@id", id);
        object? value = command.ExecuteScalar();
        return value is null or DBNull ? null : Convert.ToString(value, CultureInfo.InvariantCulture);
    }

    public int InsertCredential(
        string name, string userName, string domain, string passwordCipher, string protocol, string note)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Credentials (Name, UserName, Domain, PasswordCipher, Protocol, Note)
            VALUES (@name, @user, @domain, @cipher, @protocol, @note);
            SELECT last_insert_rowid();
            """;
        command.Parameters.AddWithValue("@name", name);
        command.Parameters.AddWithValue("@user", userName);
        command.Parameters.AddWithValue("@domain", domain);
        command.Parameters.AddWithValue("@cipher", passwordCipher);
        command.Parameters.AddWithValue("@protocol", protocol);
        command.Parameters.AddWithValue("@note", note);
        return (int)(long)(command.ExecuteScalar() ?? 0L);
    }

    public void UpdateCredential(
        int id, string name, string userName, string domain, string passwordCipher, string protocol, string note)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            UPDATE Credentials SET
                Name = @name, UserName = @user, Domain = @domain,
                PasswordCipher = @cipher, Protocol = @protocol, Note = @note
            WHERE Id = @id;
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@name", name);
        command.Parameters.AddWithValue("@user", userName);
        command.Parameters.AddWithValue("@domain", domain);
        command.Parameters.AddWithValue("@cipher", passwordCipher);
        command.Parameters.AddWithValue("@protocol", protocol);
        command.Parameters.AddWithValue("@note", note);
        command.ExecuteNonQuery();
    }

    public void DeleteCredential(int id)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM Credentials WHERE Id = @id";
        command.Parameters.AddWithValue("@id", id);
        command.ExecuteNonQuery();
    }

}
