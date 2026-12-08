using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using InnerConnect.Models;
using Microsoft.Data.Sqlite;

namespace InnerConnect.Data;

/// <summary>
/// DatabaseService 分片 —— 主机自己的 RDP 网关配置。
///
/// ## 为什么单独一张表
///
/// 网关是**可选**数据：绝大多数主机不需要网关。放进 Hosts 主表会让每台主机
/// 都多出 5 个空列；单独一张表则是「没配过就没有行」。
///
/// 全局网关（设置页里的那个）继续存在，角色变成**默认网关**：
/// 没有单独配过的主机用它。
/// </summary>
public sealed partial class DatabaseService
{
    /// <summary>读取某台主机的网关配置。没配过返回 null。</summary>
    public HostGatewayProfile? GetHostGateway(int hostId)
    {
        if (hostId <= 0)
        {
            return null;
        }

        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT Mode, Hostname, UseSameCredential, UserName, Domain
            FROM HostGateways WHERE HostId = @id;
            """;
        command.Parameters.AddWithValue("@id", hostId);

        using SqliteDataReader reader = command.ExecuteReader();
        return reader.Read() ? ReadHostGateway(reader) : null;
    }

    /// <summary>
    /// 批量读取网关配置，按主机 Id 归并到主机列表。
    ///
    /// 一次查完再合并：逐台查会在几百台主机时变成几百次查询。
    /// </summary>
    public void AttachHostGateways(IReadOnlyList<HostInfo> hosts)
    {
        if (hosts.Count == 0)
        {
            return;
        }

        Dictionary<int, HostGatewayProfile> profiles = new();

        using (SqliteConnection connection = OpenConnection())
        using (SqliteCommand command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT HostId, Mode, Hostname, UseSameCredential, UserName, Domain
                FROM HostGateways;
                """;

            using SqliteDataReader reader = command.ExecuteReader();
            while (reader.Read())
            {
                HostGatewayProfile profile = new()
                {
                    Mode = RdpGatewayModeText.Parse(reader.GetString(1)),
                    Hostname = reader.GetString(2),
                    UseSameCredential = reader.GetInt32(3) == 1,
                    UserName = reader.GetString(4),
                    Domain = reader.GetString(5)
                };

                profiles[reader.GetInt32(0)] = profile;
            }
        }

        foreach (HostInfo host in hosts)
        {
            if (profiles.TryGetValue(host.Id, out HostGatewayProfile? profile))
            {
                host.Gateway = profile;
            }
        }
    }

    /// <summary>保存某台主机的网关配置。没配（Mode 为不使用）时删掉那一行。</summary>
    public void SaveHostGateway(int hostId, HostGatewayProfile? profile)
    {
        if (hostId <= 0)
        {
            return;
        }

        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;

        if (profile is null || profile.Mode == RdpGatewayMode.None)
        {
            using SqliteCommand command = connection.CreateCommand();
            command.CommandText = "DELETE FROM HostGateways WHERE HostId = @id";
            command.Parameters.AddWithValue("@id", hostId);
            command.ExecuteNonQuery();
            return;
        }

        using SqliteCommand upsert = connection.CreateCommand();
        upsert.CommandText = """
            INSERT INTO HostGateways (HostId, Mode, Hostname, UseSameCredential, UserName, Domain)
            VALUES (@id, @mode, @host, @same, @user, @domain)
            ON CONFLICT(HostId) DO UPDATE SET
                Mode = excluded.Mode,
                Hostname = excluded.Hostname,
                UseSameCredential = excluded.UseSameCredential,
                UserName = excluded.UserName,
                Domain = excluded.Domain;
            """;
        upsert.Parameters.AddWithValue("@id", hostId);
        upsert.Parameters.AddWithValue("@mode", RdpGatewayModeText.ToStorageText(profile.Mode));
        upsert.Parameters.AddWithValue("@host", profile.Hostname ?? string.Empty);
        upsert.Parameters.AddWithValue("@same", profile.UseSameCredential ? 1 : 0);
        upsert.Parameters.AddWithValue("@user", profile.UserName ?? string.Empty);
        upsert.Parameters.AddWithValue("@domain", profile.Domain ?? string.Empty);
        upsert.ExecuteNonQuery();
    }

    private static HostGatewayProfile ReadHostGateway(SqliteDataReader reader)
    {
        return new HostGatewayProfile
        {
            Mode = RdpGatewayModeText.Parse(reader.GetString(0)),
            Hostname = reader.GetString(1),
            UseSameCredential = reader.GetInt32(2) == 1,
            UserName = reader.GetString(3),
            Domain = reader.GetString(4)
        };
    }
}
