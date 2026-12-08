using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using InnerConnect.Core;
using InnerConnect.Data;
using InnerConnect.Models;
using InnerConnect.Services;
using Microsoft.Data.Sqlite;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 配置文件（ini）与从旧数据库迁移的设置。
///
/// ## 为什么分两处存
///
/// - **配置**（路径、端口、超时、网关、语言、漏洞库策略、程序锁）在
///   程序目录的 <c>config\settings.ini</c>：文本、可手改、可 diff。
/// - **数据**（资产库、凭据、审计记录、漏洞库条目）仍在 SQLite。
///
/// ## 迁移
///
/// 早期版本把配置以 JSON 存在数据库里。首次运行要导入 ini 并清掉旧记录——
/// 留着会出现两个数据源，「改了设置没生效」极难排查。
/// </summary>
public sealed class ConfigFileTests
{
    // ===== ini 本身的读写 =====

    [Fact]
    public void ini写入后能读回()
    {
        using TempFolder folder = new();

        IniSettingsStore store = new(Path.Combine(folder.Root, "settings.ini"));

        store.Set("General", "MstscPath", @"C:\Windows\System32\mstsc.exe");
        store.Set("General", "RdpPort", "3389");
        store.Set("General", "备注", "带 = 与 ; 的值 ; x=1");

        IniSettingsStore reloaded = new(Path.Combine(folder.Root, "settings.ini"));

        Assert.Equal(@"C:\Windows\System32\mstsc.exe", reloaded.Get("General", "MstscPath"));
        Assert.Equal("3389", reloaded.Get("General", "RdpPort"));
        Assert.Equal("带 = 与 ; 的值 ; x=1", reloaded.Get("General", "备注"));
    }

    [Fact]
    public void ini的节与键大小写不敏感()
    {
        using TempFolder folder = new();

        IniSettingsStore store = new(Path.Combine(folder.Root, "settings.ini"));
        store.Set("General", "RdpPort", "3389");

        Assert.Equal("3389", store.Get("general", "rdpport"));
        Assert.Equal("3389", store.Get("GENERAL", "RDPPORT"));
    }

    [Fact]
    public void ini忽略注释与空行()
    {
        using TempFolder folder = new();

        string path = Path.Combine(folder.Root, "settings.ini");
        File.WriteAllText(path, """
            ; 这是注释
            # 这也是注释

            [General]
            RdpPort=3389
            ; 键值对之间可以有注释
            SshPort=22
            """);

        IniSettingsStore store = new(path);

        Assert.Equal("3389", store.Get("General", "RdpPort"));
        Assert.Equal("22", store.Get("General", "SshPort"));
        Assert.Null(store.Get("General", "TelnetPort"));
    }

    [Fact]
    public void ini的数值与布尔读取能容错()
    {
        using TempFolder folder = new();

        IniSettingsStore store = new(Path.Combine(folder.Root, "settings.ini"));

        store.Set("General", "RdpPort", "3389");
        store.Set("General", "坏值", "不是数字");
        store.Set("General", "McpEnabled", "true");
        store.Set("General", "McpAllowRemoteControl", "0");

        Assert.Equal(3389, store.GetInt("General", "RdpPort"));
        Assert.Null(store.GetInt("General", "坏值"));
        Assert.Null(store.GetInt("General", "不存在"));
        Assert.True(store.GetBool("General", "McpEnabled"));
        Assert.False(store.GetBool("General", "McpAllowRemoteControl"));
        Assert.Null(store.GetBool("General", "坏值"));
    }

    [Fact]
    public void ini的写是原子的不留半截文件()
    {
        using TempFolder folder = new();

        string path = Path.Combine(folder.Root, "settings.ini");
        IniSettingsStore store = new(path);

        store.Set("General", "RdpPort", "3389");

        // 文件必须能被完整解析，且不残留临时文件。
        string content = File.ReadAllText(path);
        Assert.Contains("[General]", content, StringComparison.Ordinal);
        Assert.DoesNotContain("RdpPort=3389" + "\n", content + "\n\n", StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(folder.Root, "*.tmp"));
    }

    // ===== 设置项的存取 =====

    [Fact]
    public void 设置项保存后能完整读回()
    {
        using TempFolder folder = new();

        IniSettingsStore config = new(Path.Combine(folder.Root, "settings.ini"));
        SettingsService settings = new(config);
        settings.Load();

        AppSettings edited = settings.Current.Clone();
        edited.RdpPort = 3390;
        edited.MaxConcurrency = 32;
        edited.McpEnabled = true;
        edited.RdpGatewayMode = RdpGatewayMode.Detect;
        edited.RdpGatewayHostname = "gateway.corp.local:443";

        settings.Apply(edited, new[]
        {
            new CustomTool { Name = "记事本", Command = "notepad.exe", Arguments = "{host}", IsEnabled = true }
        });

        SettingsService reloaded = new(config);
        reloaded.Load();

        Assert.Equal(3390, reloaded.Current.RdpPort);
        Assert.Equal(32, reloaded.Current.MaxConcurrency);
        Assert.True(reloaded.Current.McpEnabled);
        Assert.Equal(RdpGatewayMode.Detect, reloaded.Current.RdpGatewayMode);
        Assert.Equal("gateway.corp.local:443", reloaded.Current.RdpGatewayHostname);

        Assert.Single(reloaded.Tools);
        Assert.Equal("记事本", reloaded.Tools[0].Name);
        Assert.True(reloaded.Tools[0].IsEnabled);
    }

    /// <summary>
    /// 网关模式必须以**枚举名**存储：存本地化显示文本的话，
    /// 换个语言就解析不出来，用户的设置会「自己变回去」。
    /// </summary>
    [Fact]
    public void 网关模式存的是稳定枚举名()
    {
        using TempFolder folder = new();

        IniSettingsStore config = new(Path.Combine(folder.Root, "settings.ini"));
        SettingsService settings = new(config);
        settings.Load();

        AppSettings edited = settings.Current.Clone();
        edited.RdpGatewayMode = RdpGatewayMode.Always;
        settings.Apply(edited, settings.Tools);

        string stored = config.Get(SettingsService.GatewaySection, nameof(AppSettings.RdpGatewayMode));

        Assert.Equal("Always", stored);
        Assert.Equal(RdpGatewayMode.Always, RdpGatewayModeText.Parse(stored));
    }

    // ===== 旧数据库设置的迁移 =====

    [Fact]
    public void 旧数据库里的设置会被导入并清空()
    {
        using TempFolder folder = new();

        string databasePath = Path.Combine(folder.Root, "innerconnect.db");
        CreateLegacyDatabase(databasePath);

        DatabaseService database = new(databasePath);
        IniSettingsStore config = new(Path.Combine(folder.Root, "settings.ini"));

        ConfigMigration.Run(config, database);

        // 通用设置与工具进来了。
        Assert.Equal("3389", config.Get(SettingsService.GeneralSection, nameof(AppSettings.RdpPort)));
        Assert.True(config.HasSection(SettingsService.ToolSectionPrefix + "1"));
        Assert.Equal("记事本", config.Get(SettingsService.ToolSectionPrefix + "1", nameof(CustomTool.Name)));

        // 语言、程序锁、漏洞库策略也进来了。
        Assert.Equal("English", config.Get("App", "Language"));
        Assert.True(config.GetBool(AppLockService.Section, "Enabled") ?? false);
        Assert.Equal("7", config.Get(VulnPolicyStore.Section, "IntervalDays"));

        // 旧记录被清掉了：只留一个数据源。
        using SqliteConnection connection = new($"Data Source={databasePath}");
        connection.Open();
        Assert.Equal(string.Empty, ReadSetting(connection, "General"));
        Assert.Equal(string.Empty, ReadSetting(connection, "AppLanguage"));
        Assert.Equal(string.Empty, ReadSetting(connection, "VulnPolicy.IntervalDays"));
    }

    [Fact]
    public void 已经迁移过就不重复迁移()
    {
        using TempFolder folder = new();

        string databasePath = Path.Combine(folder.Root, "innerconnect.db");
        CreateLegacyDatabase(databasePath);

        DatabaseService database = new(databasePath);
        IniSettingsStore config = new(Path.Combine(folder.Root, "settings.ini"));

        ConfigMigration.Run(config, database);

        // 用户改了配置文件里的值，再启动时不能被旧数据覆盖。
        config.Set(SettingsService.GeneralSection, nameof(AppSettings.RdpPort), "9999");

        ConfigMigration.Run(config, database);

        Assert.Equal("9999", config.Get(SettingsService.GeneralSection, nameof(AppSettings.RdpPort)));
    }

    // ===== 辅助 =====

    private static void CreateLegacyDatabase(string path)
    {
        using SqliteConnection connection = new($"Data Source={path}");
        connection.Open();

        Execute(connection, "CREATE TABLE IF NOT EXISTS AppSettings (Key TEXT PRIMARY KEY, Value TEXT NOT NULL);");

        string general = System.Text.Json.JsonSerializer.Serialize(new AppSettings { RdpPort = 3389 });
        string tools = System.Text.Json.JsonSerializer.Serialize(new[]
        {
            new CustomTool { Name = "记事本", Command = "notepad.exe", Arguments = "{host}", IsEnabled = true }
        });

        Insert(connection, "General", general);
        Insert(connection, "CustomTools", tools);
        Insert(connection, "AppLanguage", "English");
        Insert(connection, "AppLock", "{\"Enabled\":true,\"Salt\":\"c2FsdA==\",\"PasswordHash\":\"aGFzaA==\",\"Iterations\":210000}");
        Insert(connection, "VulnPolicy.IntervalDays", "7");
        Insert(connection, "VulnPolicy.YearSpan", "3");
    }

    private static void Insert(SqliteConnection connection, string key, string value)
    {
        Execute(connection, "INSERT OR REPLACE INTO AppSettings (Key, Value) VALUES (@key, @value);", ("@key", key), ("@value", value));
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

    /// <summary>临时目录：建在测试输出目录的子目录里，不碰系统临时目录。</summary>
    private sealed class TempFolder : IDisposable
    {
        public TempFolder()
        {
            Root = Path.Combine(
                AppContext.BaseDirectory,
                "tmp-config-" + Guid.NewGuid().ToString("N").Substring(0, 8));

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
                // 清理失败不影响结论。
            }
        }
    }
}
