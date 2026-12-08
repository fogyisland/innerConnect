using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using InnerConnect.Data;
using Microsoft.Data.Sqlite;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 新装的程序必须是空的：只有表结构，没有任何数据。
///
/// ## 为什么钉这条
///
/// 数据库里的表全是**运行时产生**的东西——资产库、分组、凭据、扫描记录、
/// 命令与连接审计、漏洞库条目、设置项。发布包里不该有它们（发布脚本会拦），
/// 新建的空库里也不该有（否则「刚装上怎么就有 7 台主机、41 万条漏洞」）。
///
/// 尤其是漏洞库：同步一次就是几十 MB、几十万条公开条目，
/// 它必须由用户自己决定要不要同步、要不要过滤厂商。
///
/// 所以这里逐表断言：新建的库里每张表都是 0 行。
/// </summary>
public sealed class FreshDatabaseTests
{
    [Fact]
    public void 新建的库里每张表都没有数据()
    {
        string root = Path.Combine(
            AppContext.BaseDirectory,
            "tmp-freshdb-" + Guid.NewGuid().ToString("N").Substring(0, 8));

        Directory.CreateDirectory(root);

        try
        {
            string databasePath = Path.Combine(root, "innerconnect.db");

            // 显式路径的构造：不会碰程序目录，也不会触发旧库迁移。
            DatabaseService database = new(databasePath);

            using SqliteConnection connection = new($"Data Source={databasePath}");
            connection.Open();

            List<string> tables = new();
            using (SqliteCommand command = connection.CreateCommand())
            {
                command.CommandText =
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;";
                using SqliteDataReader reader = command.ExecuteReader();
                while (reader.Read())
                {
                    tables.Add(reader.GetString(0));
                }
            }

            Assert.NotEmpty(tables);

            foreach (string table in tables)
            {
                using SqliteCommand command = connection.CreateCommand();
                command.CommandText = $"SELECT COUNT(*) FROM \"{table}\";";
                long rows = Convert.ToInt64(command.ExecuteScalar());

                Assert.True(rows == 0, $"新库里的 {table} 表有 {rows} 行，新装的程序应当是空的");
            }

            // 表结构本身必须齐全——空库也要能直接用。
            foreach (string required in new[]
                     {
                         "Hosts", "HostGroups", "Credentials", "ScanHistory",
                         "CommandLogs", "ConnectionLogs", "VulnEntries", "AppSettings"
                     })
            {
                Assert.Contains(required, tables);
            }
        }
        finally
        {
            try
            {
                Directory.Delete(root, recursive: true);
            }
            catch (IOException)
            {
                // 清理失败不影响结论。
            }
        }
    }

    /// <summary>
    /// 发布包里不能有数据库文件——这条由发布脚本把关，这里再钉一道源码级的。
    ///
    /// 工程文件一旦把 <c>data\</c> 或 <c>*.db</c> 声明成随构建复制的内容，
    /// <c>dotnet publish</c> 就会把它打进包里，发布脚本的检查会当场拦下。
    /// </summary>
    [Fact]
    public void 工程文件不得把数据目录纳入发布内容()
    {
        string csproj = File.ReadAllText(FindRepoFile(
            Path.Combine("InnerConnect", "InnerConnect.csproj")));

        foreach (string forbidden in new[] { "data\\**", "data/**", "*.db" })
        {
            Assert.DoesNotContain(forbidden, csproj, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>
    /// 旧库迁移**只能**由用户同意后触发。
    ///
    /// 这条是踩过坑才写下来的：原先构造函数无条件迁移，
    /// 于是「弹窗问用户、用户选了否、构造函数照样把旧库搬过来」——
    /// 询问框形同虚设，新装的程序里照样凭空多出几年前的资产。
    ///
    /// 所以这里从源码层面钉住：数据服务里不得有迁移的**调用**，
    /// 迁移只能出现在「用户点了是」的那条路径上。
    /// </summary>
    [Fact]
    public void 旧库迁移只能由用户同意后触发()
    {
        string dataService = File.ReadAllText(FindRepoFile(
            Path.Combine("InnerConnect", "Data", "DatabaseService.cs")));
        string app = File.ReadAllText(FindRepoFile(
            Path.Combine("InnerConnect", "App.xaml.cs")));

        // 数据服务里只允许有定义，不允许有调用。
        int calls = CountOccurrences(dataService, "MigrateFromLegacyLocation(") - 1;
        Assert.True(calls <= 0, "数据服务里仍有旧库迁移的调用，用户没同意也会被搬过来");

        // 同意后的那条路径必须真的调用迁移。
        Assert.Contains("MigrateFromLegacyLocation(", app, StringComparison.Ordinal);
        Assert.Contains("MessageBoxResult.Yes", app, StringComparison.Ordinal);
    }

    private static int CountOccurrences(string text, string needle)
    {
        int count = 0;
        int index = 0;

        while ((index = text.IndexOf(needle, index, StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += needle.Length;
        }

        return count;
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
}
