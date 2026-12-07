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
/// DatabaseService 分片 —— 分组树的增删改查。
/// </summary>
public sealed partial class DatabaseService
{
    public List<HostGroup> GetAllGroups()
    {
        List<HostGroup> groups = new();
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT g.Id, g.Name, g.Color, g.Note, g.ParentId,
                   (SELECT COUNT(*) FROM Hosts h WHERE h.GroupName = g.Name) AS HostCount
            FROM HostGroups g ORDER BY g.Id
            """;
        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            groups.Add(new HostGroup
            {
                Id = reader.GetInt32(reader.GetOrdinal("Id")),
                Name = reader.GetString(reader.GetOrdinal("Name")),
                Color = GetString(reader, "Color"),
                Note = GetString(reader, "Note"),
                ParentId = ReadNullableInt(reader, "ParentId"),
                HostCount = reader.GetInt32(reader.GetOrdinal("HostCount"))
            });
        }

        return groups;
    }

    public void AddGroup(HostGroup group)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText =
            "INSERT INTO HostGroups (Name, Color, Note, ParentId) VALUES (@name, @color, @note, @parent)";
        command.Parameters.AddWithValue("@name", group.Name);
        command.Parameters.AddWithValue("@color", group.Color);
        command.Parameters.AddWithValue("@note", group.Note);
        command.Parameters.AddWithValue(
            "@parent", group.ParentId.HasValue ? (object)group.ParentId.Value : DBNull.Value);
        command.ExecuteNonQuery();
    }

    public void RenameGroup(int groupId, string newName)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        string? oldName;
        using (SqliteCommand select = connection.CreateCommand())
        {
            select.Transaction = transaction;
            select.CommandText = "SELECT Name FROM HostGroups WHERE Id = @id";
            select.Parameters.AddWithValue("@id", groupId);
            oldName = select.ExecuteScalar() as string;
        }

        if (oldName is null)
        {
            transaction.Rollback();
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.Groups.Err.NotFound"));
        }

        using (SqliteCommand updateGroup = connection.CreateCommand())
        {
            updateGroup.Transaction = transaction;
            updateGroup.CommandText = "UPDATE HostGroups SET Name = @name WHERE Id = @id";
            updateGroup.Parameters.AddWithValue("@name", newName);
            updateGroup.Parameters.AddWithValue("@id", groupId);
            updateGroup.ExecuteNonQuery();
        }

        using (SqliteCommand updateHosts = connection.CreateCommand())
        {
            updateHosts.Transaction = transaction;
            updateHosts.CommandText = "UPDATE Hosts SET GroupName = @name WHERE GroupName = @old";
            updateHosts.Parameters.AddWithValue("@name", newName);
            updateHosts.Parameters.AddWithValue("@old", oldName);
            updateHosts.ExecuteNonQuery();
        }

        transaction.Commit();
    }

    /// <summary>
    /// 删除分组，并级联删除所有子孙分组。
    /// 被删分组（含子孙）下的主机清除分组归属，主机本身保留。
    /// </summary>
    public void DeleteGroup(int groupId)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        // 收集自身 + 所有子孙分组 Id。
        List<int> toDelete = new();
        Queue<int> pending = new();
        pending.Enqueue(groupId);

        while (pending.Count > 0)
        {
            int current = pending.Dequeue();
            if (toDelete.Contains(current))
            {
                continue;
            }

            toDelete.Add(current);

            using SqliteCommand children = connection.CreateCommand();
            children.Transaction = transaction;
            children.CommandText = "SELECT Id FROM HostGroups WHERE ParentId = @id";
            children.Parameters.AddWithValue("@id", current);
            using SqliteDataReader reader = children.ExecuteReader();
            while (reader.Read())
            {
                pending.Enqueue(reader.GetInt32(0));
            }
        }

        // 先清空这些分组下主机的组名，避免留下悬空引用。
        foreach (int id in toDelete)
        {
            string? name;
            using (SqliteCommand select = connection.CreateCommand())
            {
                select.Transaction = transaction;
                select.CommandText = "SELECT Name FROM HostGroups WHERE Id = @id";
                select.Parameters.AddWithValue("@id", id);
                name = select.ExecuteScalar() as string;
            }

            if (string.IsNullOrEmpty(name))
            {
                continue;
            }

            using SqliteCommand clear = connection.CreateCommand();
            clear.Transaction = transaction;
            clear.CommandText = "UPDATE Hosts SET GroupName = '' WHERE GroupName = @name";
            clear.Parameters.AddWithValue("@name", name);
            clear.ExecuteNonQuery();
        }

        using (SqliteCommand delete = connection.CreateCommand())
        {
            delete.Transaction = transaction;
            // 逐个删除（数量很少，且需要精确控制顺序）。
            delete.CommandText = "DELETE FROM HostGroups WHERE Id = @id";
            SqliteParameter idParam = delete.Parameters.Add("@id", SqliteType.Integer);

            foreach (int id in toDelete)
            {
                idParam.Value = id;
                delete.ExecuteNonQuery();
            }
        }

        transaction.Commit();
    }

}
