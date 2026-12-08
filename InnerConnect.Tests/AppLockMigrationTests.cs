using System;
using System.IO;
using System.Linq;
using InnerConnect.Data;
using InnerConnect.Services;
using Microsoft.Data.Sqlite;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 程序锁的迁移与恢复。
///
/// ## 背景
///
/// 旧版本把数据库放在 <c>%LocalAppData%\InnerConnect</c>，新版本改到程序目录下，
/// 首次启动会把旧库整个拷过来——**连程序锁一起拷**。
///
/// 实测后果：用户在新位置启动，被要求输入**旧版本**设过的密码，
/// 而他根本不知道这回事；删掉新库重来又会再次迁移、再被锁上，成了死循环。
///
/// 现在的约定：
/// - **数据迁移，程序锁不迁移**（锁是本机界面门禁，不是数据）；
/// - 忘记密码有恢复路径：<c>InnerConnect.exe --reset-lock</c>，只清锁、不动数据。
/// </summary>
public sealed class AppLockMigrationTests
{
    /// <summary>
    /// 迁移必须跳过程序锁，但把其它设置与数据带过去。
    /// </summary>
    [Fact]
    public void 迁移数据但不迁移程序锁()
    {
        using TempWorkspace workspace = new();

        string legacyFolder = Path.Combine(workspace.Root, "legacy");
        Directory.CreateDirectory(legacyFolder);
        string legacyPath = Path.Combine(legacyFolder, "innerconnect.db");

        CreateLegacyDatabase(legacyPath, lockEnabled: true, generalValue: "{\"MstscPath\":\"C:\\\\Windows\\\\System32\\\\mstsc.exe\"}");

        string newFolder = Path.Combine(workspace.Root, "new");
        DatabaseService.MigrateFromLegacyLocation(newFolder, legacyFolder);

        string newPath = Path.Combine(newFolder, "innerconnect.db");
        Assert.True(File.Exists(newPath), "旧库没有迁移过来");

        using SqliteConnection connection = new($"Data Source={newPath}");
        connection.Open();

        // 程序锁必须没有跟过来。
        Assert.Null(ReadSetting(connection, "AppLock"));

        // 但要留下标记，设置页据此提示用户重新设置。
        Assert.Equal("1", ReadSetting(connection, "AppLock.SkippedByMigration"));

        // 其它设置与数据必须完好。
        Assert.Contains("mstsc.exe", ReadSetting(connection, "General") ?? string.Empty);
        Assert.Equal("10.0.0.9", ReadHostIp(connection));
        Assert.Equal("旧备注", ReadHostNote(connection));
    }

    /// <summary>
    /// 旧库本来就没有程序锁时，不该留下「未迁移」的标记（那是虚惊一场）。
    /// </summary>
    [Fact]
    public void 旧库没有锁时不留下迁移标记()
    {
        using TempWorkspace workspace = new();

        string legacyFolder = Path.Combine(workspace.Root, "legacy");
        Directory.CreateDirectory(legacyFolder);
        string legacyPath = Path.Combine(legacyFolder, "innerconnect.db");

        CreateLegacyDatabase(legacyPath, lockEnabled: false, generalValue: "{}");

        string newFolder = Path.Combine(workspace.Root, "new");
        DatabaseService.MigrateFromLegacyLocation(newFolder, legacyFolder);

        using SqliteConnection connection = new($"Data Source={Path.Combine(newFolder, "innerconnect.db")}");
        connection.Open();

        Assert.Null(ReadSetting(connection, "AppLock.SkippedByMigration"));
    }

    /// <summary>
    /// 只检测、不搬：没点「导入」之前，新位置必须没有数据库。
    ///
    /// 这是「新装的程序应该是空的」这条约定的守卫——原先是无条件自动迁移，
    /// 结果新副本里莫名多出几年前的资产，还被旧版设过的程序锁挡在门外。
    /// </summary>
    [Fact]
    public void 未导入时新位置不得出现数据库()
    {
        using TempWorkspace workspace = new();

        string legacyFolder = Path.Combine(workspace.Root, "legacy");
        Directory.CreateDirectory(legacyFolder);
        string legacyPath = Path.Combine(legacyFolder, "innerconnect.db");

        CreateLegacyDatabase(legacyPath, lockEnabled: true, generalValue: "{}");

        string newFolder = Path.Combine(workspace.Root, "new");
        Directory.CreateDirectory(newFolder);

        // 只做检测：这一步不碰文件系统里的库。
        Assert.True(
            DatabaseService.TryFindLegacyDatabase(out string found, legacyFolder),
            "应当检测到旧库");
        Assert.Equal(legacyPath, found);

        // 没有调用迁移，新位置就该是空的。
        Assert.False(File.Exists(Path.Combine(newFolder, "innerconnect.db")));
    }

    /// <summary>
    /// 旧库检测必须指向真实存在的旧位置，而不是随便一个路径。
    /// </summary>
    [Fact]
    public void 旧库位置固定在用户数据目录()
    {
        string expected = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "InnerConnect",
            "innerconnect.db");

        Assert.Equal(expected, Path.Combine(DatabaseService.LegacyFolder, "innerconnect.db"));
    }

    /// <summary>
    /// 恢复路径必须只清锁，不动其它数据。
    /// </summary>
    [Fact]
    public void 重置只清锁不动数据()
    {
        using TempWorkspace workspace = new();

        string databasePath = Path.Combine(workspace.Root, "innerconnect.db");
        CreateLegacyDatabase(databasePath, lockEnabled: true, generalValue: "{\"MstscPath\":\"keep-me\"}");
        InsertSetting(databasePath, "AppLock.SkippedByMigration", "1");

        // 用真实的 DatabaseService（显式路径，不触发迁移）与 AppLockService 走一遍。
        DatabaseService database = new(databasePath);
        AppLockService service = new(database);

        Assert.True(service.IsEnabled, "前置条件：锁应当是启用的");
        Assert.True(service.WasSkippedByMigration);

        service.Reset();

        Assert.False(service.IsEnabled, "重置后不应再处于启用状态");

        using SqliteConnection connection = new($"Data Source={databasePath}");
        connection.Open();

        // 锁被清空了，但其它设置还在。
        string? lockJson = ReadSetting(connection, "AppLock");
        Assert.NotNull(lockJson);
        Assert.DoesNotContain("\"Enabled\":true", lockJson, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("keep-me", ReadSetting(connection, "General") ?? string.Empty);
    }

    // ---------- 辅助 ----------

    private static void CreateLegacyDatabase(string path, bool lockEnabled, string generalValue)
    {
        using SqliteConnection connection = new($"Data Source={path}");
        connection.Open();

        Execute(connection, "CREATE TABLE AppSettings (Key TEXT PRIMARY KEY, Value TEXT NOT NULL);");
        Execute(connection, "CREATE TABLE Hosts (Id INTEGER PRIMARY KEY AUTOINCREMENT, IpAddress TEXT NOT NULL UNIQUE, Note TEXT NOT NULL DEFAULT '');");
        Execute(connection, "INSERT INTO Hosts (IpAddress, Note) VALUES ('10.0.0.9', '旧备注');");

        InsertSetting(path, "General", generalValue);
        if (lockEnabled)
        {
            InsertSetting(path, "AppLock", "{\"Enabled\":true,\"Salt\":\"c2FsdA==\",\"PasswordHash\":\"aGFzaA==\",\"Iterations\":210000}");
        }
    }

    private static void InsertSetting(string databasePath, string key, string value)
    {
        using SqliteConnection connection = new($"Data Source={databasePath}");
        connection.Open();
        Execute(connection, "INSERT OR REPLACE INTO AppSettings (Key, Value) VALUES (@key, @value);", ("@key", key), ("@value", value));
    }

    private static string? ReadSetting(SqliteConnection connection, string key)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT Value FROM AppSettings WHERE Key = @key";
        command.Parameters.AddWithValue("@key", key);
        return command.ExecuteScalar() as string;
    }

    private static string ReadHostNote(SqliteConnection connection)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT Note FROM Hosts WHERE IpAddress = '10.0.0.9'";
        return command.ExecuteScalar() as string ?? string.Empty;
    }

    private static string ReadHostIp(SqliteConnection connection)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT IpAddress FROM Hosts WHERE IpAddress = '10.0.0.9'";
        return command.ExecuteScalar() as string ?? string.Empty;
    }

    private static void Execute(SqliteConnection connection, string sql, params (string Name, object Value)[] parameters)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;

        foreach ((string name, object value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        command.ExecuteNonQuery();
    }

    /// <summary>临时目录：建在测试输出目录的子目录里，不碰系统临时目录。</summary>
    private sealed class TempWorkspace : IDisposable
    {
        public TempWorkspace()
        {
            Root = Path.Combine(
                AppContext.BaseDirectory,
                "tmp-applock-" + Guid.NewGuid().ToString("N").Substring(0, 8));

            Directory.CreateDirectory(Root);
        }

        public string Root { get; }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Root))
                {
                    Directory.Delete(Root, recursive: true);
                }
            }
            catch (IOException)
            {
                // 清理失败不影响测试结论。
            }
        }
    }
}
