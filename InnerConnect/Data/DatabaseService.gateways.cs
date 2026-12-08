using System;
using System.Collections.Generic;
using System.Globalization;
using InnerConnect.Models;
using Microsoft.Data.Sqlite;

namespace InnerConnect.Data;

/// <summary>
/// DatabaseService 分片 —— RDP 网关库。
///
/// 网关是**共享资源**：同一个网关后面可能挂着几十台机器。
/// 所以做成可复用的命名条目，连接时按需选一个；主机本身不绑定网关。
/// </summary>
public sealed partial class DatabaseService
{
    /// <summary>读取全部网关，按名称排序。</summary>
    public List<RdpGatewayProfile> GetRdpGateways()
    {
        List<RdpGatewayProfile> gateways = new();

        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT Id, Name, Mode, Hostname, UseSameCredential, UserName, Domain FROM RdpGateways ORDER BY Name COLLATE NOCASE;";

        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            gateways.Add(ReadGateway(reader));
        }

        return gateways;
    }

    /// <summary>按 Id 取一个网关。</summary>
    public RdpGatewayProfile? GetRdpGateway(int id)
    {
        if (id <= 0)
        {
            return null;
        }

        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT Id, Name, Mode, Hostname, UseSameCredential, UserName, Domain FROM RdpGateways WHERE Id = @id;";
        command.Parameters.AddWithValue("@id", id);

        using SqliteDataReader reader = command.ExecuteReader();
        return reader.Read() ? ReadGateway(reader) : null;
    }

    /// <summary>新增一个网关，返回新 Id。</summary>
    public int InsertGateway(RdpGatewayProfile gateway)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO RdpGateways (Name, Mode, Hostname, UseSameCredential, UserName, Domain)
            VALUES (@name, @mode, @host, @same, @user, @domain);
            SELECT last_insert_rowid();
            """;

        AddGatewayParameters(command, gateway);
        return (int)(long)(command.ExecuteScalar() ?? 0L);
    }

    /// <summary>更新一个网关。</summary>
    public void UpdateGateway(RdpGatewayProfile gateway)
    {
        if (gateway.Id <= 0)
        {
            return;
        }

        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            UPDATE RdpGateways SET
                Name = @name,
                Mode = @mode,
                Hostname = @host,
                UseSameCredential = @same,
                UserName = @user,
                Domain = @domain
            WHERE Id = @id;
            """;

        AddGatewayParameters(command, gateway);
        command.Parameters.AddWithValue("@id", gateway.Id);
        command.ExecuteNonQuery();
    }

    /// <summary>删除一个网关。</summary>
    public void DeleteGateway(int id)
    {
        if (id <= 0)
        {
            return;
        }

        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM RdpGateways WHERE Id = @id";
        command.Parameters.AddWithValue("@id", id);
        command.ExecuteNonQuery();
    }

    private static void AddGatewayParameters(SqliteCommand command, RdpGatewayProfile gateway)
    {
        command.Parameters.AddWithValue("@name", gateway.Name ?? string.Empty);

        // 网关库里的条目一定是要用的，没有「不使用网关」这个状态。
        // 写进去 None 会让使用方式变成空值，下次读出来只能靠默认值兜底。
        RdpGatewayMode mode = gateway.Mode == RdpGatewayMode.None
            ? RdpGatewayMode.Always
            : gateway.Mode;
        command.Parameters.AddWithValue("@mode", RdpGatewayModeText.ToStorageText(mode));

        command.Parameters.AddWithValue("@host", gateway.Hostname ?? string.Empty);
        command.Parameters.AddWithValue("@same", gateway.UseSameCredential ? 1 : 0);
        command.Parameters.AddWithValue("@user", gateway.UserName ?? string.Empty);
        command.Parameters.AddWithValue("@domain", gateway.Domain ?? string.Empty);
    }

    private static RdpGatewayProfile ReadGateway(SqliteDataReader reader)
    {
        // 列顺序与 SELECT 一致：Id, Name, Mode, Hostname, UseSameCredential, UserName, Domain。
        return new RdpGatewayProfile
        {
            Id = reader.GetInt32(0),
            Name = reader.GetString(1),
            Mode = RdpGatewayModeText.Parse(reader.GetString(2)),
            Hostname = reader.GetString(3),
            UseSameCredential = reader.GetInt32(4) == 1,
            UserName = reader.GetString(5),
            Domain = reader.GetString(6)
        };
    }
}
