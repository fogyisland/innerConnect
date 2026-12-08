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
/// DatabaseService 分片 —— 主机记录的增删改查、扫描结果落库、端口状态更新。
/// </summary>
public sealed partial class DatabaseService
{
    public List<HostInfo> GetAllHosts()
    {
        List<HostInfo> hosts = new();
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT * FROM Hosts ORDER BY Id DESC";
        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            hosts.Add(ReadHost(reader));
        }

        // 主机自己的网关一并读出来：连接时要按主机选网关。
        AttachHostGateways(hosts);

        return hosts;
    }

    /// <summary>
    /// 写入扫描结果：已存在主机只更新扫描派生字段，不覆盖人工编辑的别名/分组/过期日期/备注。
    /// </summary>
    public int SaveScanResults(IEnumerable<HostInfo> hosts)
    {
        int count = 0;
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);
        foreach (HostInfo host in hosts)
        {
            using SqliteCommand command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO Hosts (IpAddress, Hostname, Alias, SystemType, GroupName, Note,
                                   IsAlive, Port22, Port3389, Port23, DiscoveredByScan,
                                   RdpPort, SshPort, ExpiryDate, LastSeen, MacAddress, MacVendor, Fingerprint)
                VALUES (@ip, @host, '', CASE WHEN @sys = '' THEN '未知' ELSE @sys END, '', '',
                        @alive, @p22, @p3389, @p23, @scanned, @rdp, @ssh, NULL, @seen, @mac, @vendor, @fingerprint)
                ON CONFLICT(IpAddress) DO UPDATE SET
                    Hostname = CASE WHEN excluded.Hostname <> '' THEN excluded.Hostname ELSE Hosts.Hostname END,
                    IsAlive = excluded.IsAlive,
                    Port22 = excluded.Port22,
                    Port3389 = excluded.Port3389,
                    Port23 = excluded.Port23,
                    DiscoveredByScan = 1,
                    LastSeen = excluded.LastSeen,
                    MacAddress = CASE WHEN excluded.MacAddress <> '' THEN excluded.MacAddress ELSE Hosts.MacAddress END,
                    MacVendor = CASE WHEN excluded.MacVendor <> '' THEN excluded.MacVendor ELSE Hosts.MacVendor END,
                    Fingerprint = CASE WHEN excluded.Fingerprint <> '' THEN excluded.Fingerprint ELSE Hosts.Fingerprint END,
                    SystemType = CASE WHEN Hosts.SystemType IN ('', '未知') AND excluded.SystemType <> '未知'
                                      THEN excluded.SystemType ELSE Hosts.SystemType END;
                """;
            AddHostParameters(command, host);
            command.ExecuteNonQuery();
            count++;
        }

        transaction.Commit();
        return count;
    }

    public int InsertHost(HostInfo host)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Hosts (IpAddress, Hostname, Alias, SystemType, GroupName, Note,
                               IsAlive, Port22, Port3389, Port23, DiscoveredByScan,
                               RdpPort, SshPort, ExpiryDate, LastSeen, MacAddress, MacVendor, Fingerprint)
            VALUES (@ip, @host, @alias, @sys, @grp, @note, @alive, @p22, @p3389, @p23, @scanned,
                    @rdp, @ssh, @exp, @seen, @mac, @vendor, @fingerprint);
            SELECT last_insert_rowid();
            """;
        AddHostParameters(command, host);
        command.Parameters.AddWithValue("@exp", host.ExpiryDate.HasValue ? (object)host.ExpiryDate.Value.ToString("o", CultureInfo.InvariantCulture) : DBNull.Value);
        long id = (long)(command.ExecuteScalar() ?? 0L);

        // 网关跟着主机走：新增主机时一并落库，避免"配了但没保存"。
        SaveHostGateway((int)id, host.Gateway);

        return (int)id;
    }

    public void UpdateHost(HostInfo host)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            UPDATE Hosts SET
                IpAddress = @ip,
                Hostname = @host,
                Alias = @alias,
                SystemType = @sys,
                GroupName = @grp,
                Note = @note,
                IsAlive = @alive,
                Port22 = @p22,
                Port3389 = @p3389,
                Port23 = @p23,
                DiscoveredByScan = @scanned,
                RdpPort = @rdp,
                SshPort = @ssh,
                ExpiryDate = @exp,
                LastSeen = @seen,
                MacAddress = @mac,
                MacVendor = @vendor,
                Fingerprint = @fingerprint
            WHERE Id = @id;
            """;
        AddHostParameters(command, host);
        command.Parameters.AddWithValue("@exp", host.ExpiryDate.HasValue ? (object)host.ExpiryDate.Value.ToString("o", CultureInfo.InvariantCulture) : DBNull.Value);
        command.Parameters.AddWithValue("@id", host.Id);
        command.ExecuteNonQuery();

        // 网关跟着主机走：编辑主机时一并落库，避免「填了但没保存」。
        SaveHostGateway(host.Id, host.Gateway);
    }

    /// <summary>更新主机的单个可编辑属性（别名/系统类型/备注/过期日期）。</summary>
    public void UpdateHostField(int hostId, string field, string? value)
    {
        string column = field switch
        {
            "Alias" => "Alias",
            "SystemType" => "SystemType",
            "Note" => "Note",
            "ExpiryDate" => "ExpiryDate",
            _ => throw new ArgumentException(
                Core.LocalizationService.Format("L.Db.Err.UnsupportedField", field), nameof(field))
        };

        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = $"UPDATE Hosts SET {column} = @value WHERE Id = @id";
        command.Parameters.AddWithValue("@value", (object?)value ?? DBNull.Value);
        command.Parameters.AddWithValue("@id", hostId);
        command.ExecuteNonQuery();
    }

    /// <summary>更新主机在线状态（右键手动标记）。</summary>
    public void SetHostAlive(int hostId, bool isAlive)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "UPDATE Hosts SET IsAlive = @alive WHERE Id = @id";
        command.Parameters.AddWithValue("@alive", isAlive ? 1 : 0);
        command.Parameters.AddWithValue("@id", hostId);
        command.ExecuteNonQuery();
    }

    /// <summary>
    /// 把指定主机加入某个已存在的分组（清空分组名请用空字符串）。
    /// </summary>
    public void SetHostGroup(int hostId, string groupName)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "UPDATE Hosts SET GroupName = @grp WHERE Id = @id";
        command.Parameters.AddWithValue("@grp", groupName ?? string.Empty);
        command.Parameters.AddWithValue("@id", hostId);
        command.ExecuteNonQuery();
    }

    public void DeleteHost(int hostId)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM Hosts WHERE Id = @id";
        command.Parameters.AddWithValue("@id", hostId);
        command.ExecuteNonQuery();
    }

    /// <summary>
    /// 端口扫描专用更新：仅更新指定端口标志，不改动在线状态与人工字段。
    /// </summary>
    public void UpdatePortStatus(string ipAddress, bool? port22Open, bool? port3389Open)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Hosts (IpAddress, Hostname, IsAlive, Port22, Port3389, DiscoveredByScan, LastSeen)
            VALUES (@ip, '', 0, COALESCE(@p22, 0), COALESCE(@p3389, 0), 1, @seen)
            ON CONFLICT(IpAddress) DO UPDATE SET
                Port22 = COALESCE(@p22, Hosts.Port22),
                Port3389 = COALESCE(@p3389, Hosts.Port3389),
                LastSeen = excluded.LastSeen;
            """;
        command.Parameters.AddWithValue("@ip", ipAddress);
        command.Parameters.AddWithValue("@p22", port22Open.HasValue ? (object)(port22Open.Value ? 1 : 0) : DBNull.Value);
        command.Parameters.AddWithValue("@p3389", port3389Open.HasValue ? (object)(port3389Open.Value ? 1 : 0) : DBNull.Value);
        command.Parameters.AddWithValue("@seen", DateTime.Now.ToString("o", CultureInfo.InvariantCulture));
        command.ExecuteNonQuery();
    }

    /// <summary>
    /// 批量回写端口状态（单个事务）。
    ///
    /// 扫描 /16 这类大网段时会有数万个目标，逐个 UpdatePortStatus 意味着
    /// 数万次独立事务与磁盘同步，既慢又长时间占用写锁。
    /// 这里合并成一个事务，写入耗时降到可接受范围。
    /// </summary>
    public int UpdatePortStatusBatch(
        IEnumerable<(string IpAddress, bool? Port22Open, bool? Port3389Open)> items)
    {
        int count = 0;
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        string timestamp = DateTime.Now.ToString("o", CultureInfo.InvariantCulture);

        foreach ((string ipAddress, bool? port22Open, bool? port3389Open) in items)
        {
            if (string.IsNullOrWhiteSpace(ipAddress))
            {
                continue;
            }

            using SqliteCommand command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO Hosts (IpAddress, Hostname, IsAlive, Port22, Port3389, DiscoveredByScan, LastSeen)
                VALUES (@ip, '', 0, COALESCE(@p22, 0), COALESCE(@p3389, 0), 1, @seen)
                ON CONFLICT(IpAddress) DO UPDATE SET
                    Port22 = COALESCE(@p22, Hosts.Port22),
                    Port3389 = COALESCE(@p3389, Hosts.Port3389),
                    LastSeen = excluded.LastSeen;
                """;
            command.Parameters.AddWithValue("@ip", ipAddress);
            command.Parameters.AddWithValue(
                "@p22", port22Open.HasValue ? (object)(port22Open.Value ? 1 : 0) : DBNull.Value);
            command.Parameters.AddWithValue(
                "@p3389", port3389Open.HasValue ? (object)(port3389Open.Value ? 1 : 0) : DBNull.Value);
            command.Parameters.AddWithValue("@seen", timestamp);
            command.ExecuteNonQuery();
            count++;
        }

        transaction.Commit();
        return count;
    }

    /// <summary>
    /// 按 IP 写入主机元数据（用于导入）：已存在时只更新“导入文件里确实有值”的人工字段，
    /// 保留扫描结果与未在文件中出现的原值。
    /// 这样导入一份只有 IP 列的清单不会把已有的别名/分组/备注清空。
    /// </summary>
    public int UpsertHostMetadata(IEnumerable<HostInfo> hosts)
    {
        int count = 0;
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);
        foreach (HostInfo host in hosts)
        {
            if (string.IsNullOrWhiteSpace(host.IpAddress))
            {
                continue;
            }

            using SqliteCommand command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO Hosts (IpAddress, Hostname, Alias, SystemType, GroupName, Note,
                                   IsAlive, Port22, Port3389, RdpPort, SshPort, ExpiryDate, LastSeen)
                VALUES (@ip, @host, @alias, @sys, @grp, @note, 0, 0, 0,
                        CASE WHEN @rdp > 0 THEN @rdp ELSE 3389 END,
                        CASE WHEN @ssh > 0 THEN @ssh ELSE 22 END, @exp, NULL)
                ON CONFLICT(IpAddress) DO UPDATE SET
                    Hostname = CASE WHEN excluded.Hostname <> '' THEN excluded.Hostname ELSE Hosts.Hostname END,
                    Alias = CASE WHEN excluded.Alias <> '' THEN excluded.Alias ELSE Hosts.Alias END,
                    SystemType = CASE WHEN excluded.SystemType <> '' AND excluded.SystemType <> '未知'
                                      THEN excluded.SystemType ELSE Hosts.SystemType END,
                    GroupName = CASE WHEN excluded.GroupName <> '' THEN excluded.GroupName ELSE Hosts.GroupName END,
                    Note = CASE WHEN excluded.Note <> '' THEN excluded.Note ELSE Hosts.Note END,
                    RdpPort = CASE WHEN @rdp > 0 THEN @rdp ELSE Hosts.RdpPort END,
                    SshPort = CASE WHEN @ssh > 0 THEN @ssh ELSE Hosts.SshPort END,
                    ExpiryDate = COALESCE(excluded.ExpiryDate, Hosts.ExpiryDate);
                """;
            command.Parameters.AddWithValue("@ip", host.IpAddress.Trim());
            command.Parameters.AddWithValue("@host", host.Hostname ?? string.Empty);
            command.Parameters.AddWithValue("@alias", host.Alias ?? string.Empty);
            command.Parameters.AddWithValue("@sys", host.SystemType ?? string.Empty);
            command.Parameters.AddWithValue("@grp", host.GroupName ?? string.Empty);
            command.Parameters.AddWithValue("@note", host.Note ?? string.Empty);
            command.Parameters.AddWithValue("@rdp", host.RdpPort);
            command.Parameters.AddWithValue("@ssh", host.SshPort);
            command.Parameters.AddWithValue("@exp", host.ExpiryDate.HasValue
                ? host.ExpiryDate.Value.ToString("o", CultureInfo.InvariantCulture)
                : DBNull.Value);
            command.ExecuteNonQuery();
            count++;
        }

        transaction.Commit();
        return count;
    }

    /// <summary>
    /// 确保连接过的主机存在于主机库中。已存在时保持原样（不覆盖别名/分组/备注等人工字段）。
    /// 返回 true 表示新建了一条记录。
    /// </summary>
    public bool EnsureHostExists(string ipAddress, int rdpPort, int sshPort)
    {
        if (string.IsNullOrWhiteSpace(ipAddress))
        {
            return false;
        }

        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Hosts (IpAddress, Hostname, IsAlive, Port22, Port3389, RdpPort, SshPort, LastSeen)
            VALUES (@ip, '', 0, 0, 0, @rdp, @ssh, @seen)
            ON CONFLICT(IpAddress) DO NOTHING;
            """;
        command.Parameters.AddWithValue("@ip", ipAddress.Trim());
        command.Parameters.AddWithValue("@rdp", rdpPort is >= 1 and <= 65535 ? rdpPort : 3389);
        command.Parameters.AddWithValue("@ssh", sshPort is >= 1 and <= 65535 ? sshPort : 22);
        command.Parameters.AddWithValue("@seen", DateTime.Now.ToString("o", CultureInfo.InvariantCulture));
        return command.ExecuteNonQuery() > 0;
    }

    // ===== 凭据管理：密码以密文形式存取，加密/解密由 CredentialService 负责 =====

    private static void AddHostParameters(SqliteCommand command, HostInfo host)
    {
        command.Parameters.AddWithValue("@ip", host.IpAddress);
        command.Parameters.AddWithValue("@host", host.Hostname);
        command.Parameters.AddWithValue("@alias", host.Alias);
        command.Parameters.AddWithValue("@sys", host.SystemType);
        command.Parameters.AddWithValue("@grp", host.GroupName);
        command.Parameters.AddWithValue("@note", host.Note);
        command.Parameters.AddWithValue("@alive", host.IsAlive ? 1 : 0);
        command.Parameters.AddWithValue("@p22", host.IsPort22Open ? 1 : 0);
        command.Parameters.AddWithValue("@p3389", host.IsPort3389Open ? 1 : 0);
        command.Parameters.AddWithValue("@p23", host.IsPort23Open ? 1 : 0);
        command.Parameters.AddWithValue("@scanned", host.DiscoveredByScan ? 1 : 0);
        command.Parameters.AddWithValue("@rdp", host.RdpPort);
        command.Parameters.AddWithValue("@ssh", host.SshPort);
        command.Parameters.AddWithValue("@seen", host.LastSeen.HasValue ? (object)host.LastSeen.Value.ToString("o", CultureInfo.InvariantCulture) : DBNull.Value);
        command.Parameters.AddWithValue("@mac", host.MacAddress ?? string.Empty);
        command.Parameters.AddWithValue("@vendor", host.MacVendor ?? string.Empty);
        command.Parameters.AddWithValue("@fingerprint", host.Fingerprint ?? string.Empty);
    }

    private static HostInfo ReadHost(SqliteDataReader reader)
    {
        return new HostInfo
        {
            Id = reader.GetInt32(reader.GetOrdinal("Id")),
            IpAddress = reader.GetString(reader.GetOrdinal("IpAddress")),
            Hostname = GetString(reader, "Hostname"),
            Alias = GetString(reader, "Alias"),
            SystemType = GetString(reader, "SystemType"),
            GroupName = GetString(reader, "GroupName"),
            Note = GetString(reader, "Note"),
            IsAlive = reader.GetInt32(reader.GetOrdinal("IsAlive")) == 1,
            IsPort22Open = reader.GetInt32(reader.GetOrdinal("Port22")) == 1,
            IsPort3389Open = reader.GetInt32(reader.GetOrdinal("Port3389")) == 1,
            IsPort23Open = GetInt(reader, "Port23") == 1,
            DiscoveredByScan = GetInt(reader, "DiscoveredByScan") == 1,
            RdpPort = reader.GetInt32(reader.GetOrdinal("RdpPort")),
            SshPort = reader.GetInt32(reader.GetOrdinal("SshPort")),
            ExpiryDate = ReadDate(reader, "ExpiryDate"),
            LastSeen = ReadDate(reader, "LastSeen"),
            MacAddress = GetString(reader, "MacAddress"),
            MacVendor = GetString(reader, "MacVendor"),
            Fingerprint = GetString(reader, "Fingerprint")
        };
    }

}
