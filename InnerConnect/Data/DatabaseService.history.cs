using System;
using System.Collections.Generic;
using System.Globalization;
using InnerConnect.Models;
using Microsoft.Data.Sqlite;

namespace InnerConnect.Data;

/// <summary>
/// DatabaseService 分片 —— 安全扫描历史记录。
///
/// 只存摘要（时间、类型、目标数、各级别计数），不存发现明细：
/// 明细体积大且会随时间失效，留着反而误导。
/// </summary>
public sealed partial class DatabaseService
{
    public List<ScanHistoryEntry> GetScanHistory(string? scanType, int limit = 200)
    {
        List<ScanHistoryEntry> entries = new();
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();

        string type = scanType?.Trim() ?? string.Empty;
        command.CommandText = """
            SELECT * FROM ScanHistory
            WHERE (@type = '' OR ScanType = @type)
            ORDER BY ScannedAt DESC, Id DESC
            LIMIT @limit;
            """;
        command.Parameters.AddWithValue("@type", type);
        command.Parameters.AddWithValue("@limit", Math.Max(1, limit));

        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            entries.Add(ReadScanHistory(reader));
        }

        return entries;
    }

    /// <summary>写入一条历史记录，返回自增 Id。</summary>
    public int InsertScanHistory(ScanHistoryEntry entry)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO ScanHistory
                (ScannedAt, ScanType, TargetSummary, TargetCount,
                 CriticalCount, HighCount, MediumCount, LowCount, InfoCount,
                 UncertainCount, VulnDatabaseInfo, ReportPath)
            VALUES
                (@at, @type, @targets, @targetCount,
                 @critical, @high, @medium, @low, @info,
                 @uncertain, @vulnDb, @report);
            SELECT last_insert_rowid();
            """;
        AddScanHistoryParameters(command, entry);
        return Convert.ToInt32(command.ExecuteScalar() ?? 0L, CultureInfo.InvariantCulture);
    }

    /// <summary>更新报告路径（生成 PDF 后回填）。</summary>
    public void UpdateScanHistoryReportPath(int id, string reportPath)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "UPDATE ScanHistory SET ReportPath = @path WHERE Id = @id";
        command.Parameters.AddWithValue("@path", reportPath ?? string.Empty);
        command.Parameters.AddWithValue("@id", id);
        command.ExecuteNonQuery();
    }

    public void DeleteScanHistory(int id)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM ScanHistory WHERE Id = @id";
        command.Parameters.AddWithValue("@id", id);
        command.ExecuteNonQuery();
    }

    /// <summary>清理指定时间之前的记录。</summary>
    public int DeleteScanHistoryBefore(DateTime cutoff)
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM ScanHistory WHERE ScannedAt < @cutoff";
        command.Parameters.AddWithValue("@cutoff", cutoff.ToString("o", CultureInfo.InvariantCulture));
        return command.ExecuteNonQuery();
    }

    public void ClearScanHistory()
    {
        using LockedConnection writeLock = OpenWriteConnection();
        SqliteConnection connection = writeLock.Connection;
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM ScanHistory";
        command.ExecuteNonQuery();
    }

    public int GetScanHistoryCount()
    {
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM ScanHistory";
        return Convert.ToInt32(command.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    /// <summary>取现有的扫描类型（去重），用于筛选下拉框。</summary>
    public List<string> GetScanHistoryTypes()
    {
        List<string> types = new();
        using SqliteConnection connection = OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT DISTINCT ScanType FROM ScanHistory
            WHERE ScanType <> ''
            ORDER BY ScanType;
            """;

        using SqliteDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            types.Add(reader.GetString(0));
        }

        return types;
    }

    private static void AddScanHistoryParameters(SqliteCommand command, ScanHistoryEntry entry)
    {
        command.Parameters.AddWithValue("@at", entry.ScannedAt.ToString("o", CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("@type", entry.ScanType ?? string.Empty);
        command.Parameters.AddWithValue("@targets", entry.TargetSummary ?? string.Empty);
        command.Parameters.AddWithValue("@targetCount", entry.TargetCount);
        command.Parameters.AddWithValue("@critical", entry.CriticalCount);
        command.Parameters.AddWithValue("@high", entry.HighCount);
        command.Parameters.AddWithValue("@medium", entry.MediumCount);
        command.Parameters.AddWithValue("@low", entry.LowCount);
        command.Parameters.AddWithValue("@info", entry.InfoCount);
        command.Parameters.AddWithValue("@uncertain", entry.UncertainCount);
        command.Parameters.AddWithValue("@vulnDb", entry.VulnDatabaseInfo ?? string.Empty);
        command.Parameters.AddWithValue("@report", entry.ReportPath ?? string.Empty);
    }

    private static ScanHistoryEntry ReadScanHistory(SqliteDataReader reader)
    {
        return new ScanHistoryEntry
        {
            Id = reader.GetInt32(reader.GetOrdinal("Id")),
            ScannedAt = ReadDate(reader, "ScannedAt") ?? DateTime.MinValue,
            ScanType = GetString(reader, "ScanType"),
            TargetSummary = GetString(reader, "TargetSummary"),
            TargetCount = GetInt(reader, "TargetCount"),
            CriticalCount = GetInt(reader, "CriticalCount"),
            HighCount = GetInt(reader, "HighCount"),
            MediumCount = GetInt(reader, "MediumCount"),
            LowCount = GetInt(reader, "LowCount"),
            InfoCount = GetInt(reader, "InfoCount"),
            UncertainCount = GetInt(reader, "UncertainCount"),
            VulnDatabaseInfo = GetString(reader, "VulnDatabaseInfo"),
            ReportPath = GetString(reader, "ReportPath")
        };
    }
}