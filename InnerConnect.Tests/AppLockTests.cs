using System;
using System.IO;
using System.Linq;
using InnerConnect.Data;
using InnerConnect.Services;
using Microsoft.Data.Sqlite;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 数据的位置与程序锁的恢复。
///
/// ## 约定
///
/// 数据**只在程序目录下的 data\ 里**：有就用、没有就建。
/// 程序不检测、不读取、不写入用户的个人目录（%LocalAppData% 等）——
/// 旧版本留在那里的文件就当它不存在，需要的话用户自己复制过来。
///
/// 程序锁是本机的界面门禁：忘记密码有恢复命令
/// <c>InnerConnect.exe --reset-lock</c>，只清锁，不动数据。
/// </summary>
public sealed class AppLockTests
{
    /// <summary>
    /// 恢复路径必须只清锁，不动其它数据。
    /// </summary>
    [Fact]
    public void 重置只清锁不动数据()
    {
        using TempWorkspace workspace = new();

        string databasePath = Path.Combine(workspace.Root, "innerconnect.db");
        CreateDatabase(databasePath, lockEnabled: true, generalValue: "{\"MstscPath\":\"keep-me\"}");

        // 用真实的 DatabaseService（显式路径）与 AppLockService 走一遍。
        DatabaseService database = new(databasePath);
        AppLockService service = new(database);

        Assert.True(service.IsEnabled, "前置条件：锁应当是启用的");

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

    /// <summary>
    /// 程序不得再检测或搬运旧位置的数据。
    ///
    /// 旧版本的库在 %LocalAppData%\InnerConnect。现在数据只在程序目录下，
    /// 那份文件由用户自己处置——程序连看都不该看，
    /// 否则又会出现「弹窗问要不要导入、用户点了否、数据照样被搬进来」这类坑。
    /// </summary>
    [Fact]
    public void 程序不再引用用户个人目录()
    {
        foreach (string relative in new[]
                 {
                     Path.Combine("InnerConnect", "Data", "DatabaseService.cs"),
                     Path.Combine("InnerConnect", "App.xaml.cs")
                 })
        {
            string source = File.ReadAllText(FindRepoFile(relative));

            // 只允许在注释里提到旧位置（说明为什么不再迁移）。
            string code = StripComments(source);

            Assert.DoesNotContain("LocalApplicationData", code, StringComparison.Ordinal);
            Assert.DoesNotContain("AppData", code, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// 数据路径必须来自程序目录（不是用户目录）。
    /// </summary>
    [Fact]
    public void 数据路径取自程序目录()
    {
        string source = File.ReadAllText(FindRepoFile(
            Path.Combine("InnerConnect", "Data", "DatabaseService.cs")));

        Assert.Contains("AppDomain.CurrentDomain.BaseDirectory", source, StringComparison.Ordinal);
        Assert.Contains("\"data\"", source, StringComparison.Ordinal);
    }

    // ---------- 辅助 ----------

    /// <summary>去掉行注释与块注释，只留真正的代码。</summary>
    private static string StripComments(string source)
    {
        string withoutBlocks = System.Text.RegularExpressions.Regex.Replace(
            source, @"(?s)/\*.*?\*/", string.Empty);

        return string.Join(
            "\n",
            withoutBlocks.Split('\n')
                .Select(line =>
                {
                    int index = line.IndexOf("//", StringComparison.Ordinal);
                    return index >= 0 ? line[..index] : line;
                }));
    }

    private static void CreateDatabase(string path, bool lockEnabled, string generalValue)
    {
        using SqliteConnection connection = new($"Data Source={path}");
        connection.Open();

        Execute(connection, "CREATE TABLE AppSettings (Key TEXT PRIMARY KEY, Value TEXT NOT NULL);");
        Execute(connection, "CREATE TABLE Hosts (Id INTEGER PRIMARY KEY AUTOINCREMENT, IpAddress TEXT NOT NULL UNIQUE, Note TEXT NOT NULL DEFAULT '');");
        Execute(connection, "INSERT INTO Hosts (IpAddress, Note) VALUES ('10.0.0.9', '旧备注');");

        Execute(connection, "INSERT OR REPLACE INTO AppSettings (Key, Value) VALUES (@key, @value);", ("@key", "General"), ("@value", generalValue));

        if (lockEnabled)
        {
            Execute(
                connection,
                "INSERT OR REPLACE INTO AppSettings (Key, Value) VALUES (@key, @value);",
                ("@key", "AppLock"),
                ("@value", "{\"Enabled\":true,\"Salt\":\"c2FsdA==\",\"PasswordHash\":\"aGFzaA==\",\"Iterations\":210000}"));
        }
    }

    private static string? ReadSetting(SqliteConnection connection, string key)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT Value FROM AppSettings WHERE Key = @key";
        command.Parameters.AddWithValue("@key", key);
        return command.ExecuteScalar() as string;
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

    private static string FindRepoFile(string relativePath)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, "InnerConnect", relativePath);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到仓库文件：{relativePath}");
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
