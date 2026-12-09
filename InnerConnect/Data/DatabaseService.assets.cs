using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;
using InnerConnect.Models;
using Microsoft.Data.Sqlite;

namespace InnerConnect.Data;

/// <summary>
/// DatabaseService 分片 —— 详细资产（硬件 / 系统 / 软件）。
///
/// 一台主机一份，扫描一次覆盖上一次。
/// 分三段存 JSON：读的时候只读需要的段，不用把整个资产库都塞进内存。
/// </summary>
public sealed partial class DatabaseService
{
    /// <summary>
    /// 读取某台主机的详细资产；没扫过返回 null。
    /// </summary>
    public HostAssetProfile? GetHostAsset(int hostId)
    {
        if (hostId <= 0)
        {
            return null;
        }

        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText =
            "SELECT HostId, ScannedAt, Scanner, Hardware, SystemInfo, Software, Warnings FROM HostAssets WHERE HostId = @id;";
        command.Parameters.AddWithValue("@id", hostId);

        using SqliteDataReader reader = command.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        return new HostAssetProfile
        {
            HostId = reader.GetInt32(0),
            ScannedAt = ParseScanTime(reader.GetString(1)),
            Scanner = reader.GetString(2),
            Hardware = ReadItems(reader.GetString(3)),
            System = ReadItems(reader.GetString(4)),
            Software = ReadItems(reader.GetString(5)),
            Warnings = ReadStrings(reader.GetString(6))
        };
    }

    /// <summary>保存（覆盖）某台主机的详细资产。</summary>
    public void SaveHostAsset(HostAssetProfile profile)
    {
        if (profile.HostId <= 0)
        {
            return;
        }

        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO HostAssets (HostId, ScannedAt, Scanner, Hardware, SystemInfo, Software, Warnings)
            VALUES (@id, @scannedAt, @scanner, @hardware, @system, @software, @warnings)
            ON CONFLICT(HostId) DO UPDATE SET
                ScannedAt = excluded.ScannedAt,
                Scanner = excluded.Scanner,
                Hardware = excluded.Hardware,
                SystemInfo = excluded.SystemInfo,
                Software = excluded.Software,
                Warnings = excluded.Warnings;
            """;

        command.Parameters.AddWithValue("@id", profile.HostId);
        command.Parameters.AddWithValue(
            "@scannedAt", profile.ScannedAt.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("@scanner", profile.Scanner ?? string.Empty);
        command.Parameters.AddWithValue("@hardware", WriteItems(profile.Hardware));
        command.Parameters.AddWithValue("@system", WriteItems(profile.System));
        command.Parameters.AddWithValue("@software", WriteItems(profile.Software));
        command.Parameters.AddWithValue("@warnings", WriteStrings(profile.Warnings));

        command.ExecuteNonQuery();
    }

    /// <summary>删除某台主机的详细资产。</summary>
    public void DeleteHostAsset(int hostId)
    {
        if (hostId <= 0)
        {
            return;
        }

        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM HostAssets WHERE HostId = @id";
        command.Parameters.AddWithValue("@id", hostId);
        command.ExecuteNonQuery();
    }

    private static string WriteItems(List<HostAssetItem> items) =>
        JsonSerializer.Serialize(items ?? new List<HostAssetItem>());

    private static List<HostAssetItem> ReadItems(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return new List<HostAssetItem>();
        }

        try
        {
            return JsonSerializer.Deserialize<List<HostAssetItem>>(json) ?? new List<HostAssetItem>();
        }
        catch (JsonException)
        {
            // 库里的内容坏了就当没有：不能因为一段 JSON 读不出来就打不开整个详情窗口。
            return new List<HostAssetItem>();
        }
    }

    private static string WriteStrings(List<string> values) =>
        JsonSerializer.Serialize(values ?? new List<string>());

    private static List<string> ReadStrings(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return new List<string>();
        }

        try
        {
            return JsonSerializer.Deserialize<List<string>>(json) ?? new List<string>();
        }
        catch (JsonException)
        {
            return new List<string>();
        }
    }

    private static DateTime ParseScanTime(string text) =>
        DateTime.TryParse(
            text,
            CultureInfo.InvariantCulture,
            DateTimeStyles.None,
            out DateTime value)
            ? value
            : DateTime.MinValue;
}
