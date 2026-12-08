using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using InnerConnect.Data;
using InnerConnect.Models;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// RDP 网关库。
///
/// ## 为什么是「库」而不是设置里的一个全局项
///
/// 网关是**共享资源**：同一个网关后面可能挂着几十台机器。
/// 每台机器各填一遍地址与账号既啰嗦又容易填错（少填一个域就登不上）。
///
/// 所以：
/// - 网关存在网关库里（可复用的命名条目），在「工具 → 网关设置」里维护；
/// - **主机不绑定网关**；
/// - 连接时挑一个，默认**不走网关**。
/// </summary>
public sealed class GatewayLibraryTests
{
    [Fact]
    public void 网关能增删改查()
    {
        using TempWorkspace workspace = new();

        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        int id = database.InsertGateway(new RdpGatewayProfile
        {
            Name = "华东网关",
            Hostname = "gw-east.corp.local:443",
            UseSameCredential = false,
            UserName = "gwuser",
            Domain = "CORP"
        });

        Assert.True(id > 0);

        List<RdpGatewayProfile> all = database.GetRdpGateways();
        Assert.Single(all);
        Assert.Equal("华东网关", all[0].Name);
        Assert.Equal("gw-east.corp.local:443", all[0].Hostname);
        Assert.False(all[0].UseSameCredential);
        Assert.Equal("gwuser", all[0].UserName);
        Assert.Equal("CORP", all[0].Domain);

        RdpGatewayProfile entry = all[0];
        entry.Hostname = "gw-east2.corp.local:443";
        database.UpdateGateway(entry);

        Assert.Equal("gw-east2.corp.local:443", database.GetRdpGateway(id)!.Hostname);

        database.DeleteGateway(id);

        Assert.Empty(database.GetRdpGateways());
    }

    [Fact]
    public void 网关按名称排序()
    {
        using TempWorkspace workspace = new();

        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        database.InsertGateway(new RdpGatewayProfile { Name = "z 网关", Hostname = "z.local" });
        database.InsertGateway(new RdpGatewayProfile { Name = "a 网关", Hostname = "a.local" });

        List<string> names = database.GetRdpGateways().Select(g => g.Name).ToList();

        Assert.Equal("a 网关", names[0]);
        Assert.Equal("z 网关", names[1]);
    }

    /// <summary>
    /// 转成连接参数时，密码必须为空。
    ///
    /// 网关密码不落盘：每次连接时由用户在连接窗口输入。
    /// </summary>
    [Fact]
    public void 转连接参数时密码始终为空()
    {
        RdpGatewayProfile profile = new()
        {
            Name = "网关",
            Hostname = "gw.local",
            UseSameCredential = false,
            UserName = "gwuser"
        };

        RdpGatewaySettings settings = profile.ToConnectionSettings();

        Assert.True(settings.IsEnabled);
        Assert.Equal("gw.local", settings.Hostname);
        Assert.Equal(string.Empty, settings.Password);
    }

    /// <summary>
    /// 「按服务器设置自动判断」要传对标志，否则会强制走网关。
    /// </summary>
    [Fact]
    public void 自动判断模式会带上对应标志()
    {
        RdpGatewayProfile detect = new()
        {
            Name = "网关",
            Hostname = "gw.local",
            Mode = RdpGatewayMode.Detect
        };

        Assert.True(detect.ToConnectionSettings().UseDetectMode);

        RdpGatewayProfile always = new()
        {
            Name = "网关",
            Hostname = "gw.local",
            Mode = RdpGatewayMode.Always
        };

        Assert.False(always.ToConnectionSettings().UseDetectMode);
    }

    /// <summary>
    /// 模式存的是**枚举名**，不是本地化显示文本。
    ///
    /// 存显示文本的话换个语言就解析不出来，用户的设置会「自己变回去」。
    /// </summary>
    [Fact]
    public void 模式存的是枚举名()
    {
        using TempWorkspace workspace = new();

        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        int id = database.InsertGateway(new RdpGatewayProfile
        {
            Name = "网关",
            Hostname = "gw.local",
            Mode = RdpGatewayMode.Detect
        });

        Assert.Equal(RdpGatewayMode.Detect, database.GetRdpGateway(id)!.Mode);
        Assert.Equal("Detect", RdpGatewayModeText.ToStorageText(RdpGatewayMode.Detect));
    }

    /// <summary>
    /// 设置里不再有全局网关——主机不绑定网关，连接时才选。
    /// </summary>
    [Fact]
    public void 设置里不再有全局网关()
    {
        foreach (System.Reflection.PropertyInfo property in typeof(AppSettings).GetProperties())
        {
            Assert.DoesNotContain("RdpGateway", property.Name, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// 下拉框第一项必须是「不使用网关」。
    ///
    /// 把网关库里的第一个网关当成默认项，用户没选也会走网关——
    /// 看起来是直连、实际绕了一圈网关，安全边界被悄悄绕过。
    /// </summary>
    [Fact]
    public void 下拉框第一项是不使用网关()
    {
        List<RdpGatewayProfile> gateways = new()
        {
            new RdpGatewayProfile { Id = 1, Name = "网关甲", Hostname = "a.local" },
            new RdpGatewayProfile { Id = 2, Name = "网关乙", Hostname = "b.local" }
        };

        List<RdpGatewayChoice> choices = RdpGatewayChoice.BuildList(gateways, "不使用网关");

        Assert.Equal(3, choices.Count);
        Assert.True(choices[0].IsNone);
        Assert.Null(choices[0].Profile);
        Assert.Equal("不使用网关", choices[0].DisplayName);
        Assert.Equal("网关甲", choices[1].DisplayName);
        Assert.Equal("网关乙", choices[2].DisplayName);
        Assert.False(choices[1].IsNone);
    }

    /// <summary>网关库里一条都没有时，下拉框也要有「不使用网关」这一项（不能是空白）。</summary>
    [Fact]
    public void 空的网关库也有不使用网关这一项()
    {
        List<RdpGatewayChoice> choices = RdpGatewayChoice.BuildList(
            Array.Empty<RdpGatewayProfile>(), "不使用网关");

        Assert.Single(choices);
        Assert.True(choices[0].IsNone);
    }

    /// <summary>
    /// 网关库里的条目一定是「要用的」，没有「不使用」这个状态。
    ///
    /// 存成 None 的话，使用方式就变成空值，下次读出来只能靠默认值兜底。
    /// </summary>
    [Fact]
    public void 模式为无时按始终使用落库()
    {
        using TempWorkspace workspace = new();

        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        int id = database.InsertGateway(new RdpGatewayProfile
        {
            Name = "网关",
            Hostname = "gw.local",
            Mode = RdpGatewayMode.None
        });

        Assert.Equal(RdpGatewayMode.Always, database.GetRdpGateway(id)!.Mode);
    }

    /// <summary>
    /// 旧设置里的那个全局网关要搬进网关库——不能丢用户的地址。
    /// </summary>
    [Fact]
    public void 旧设置里的全局网关会搬进网关库()
    {
        using TempWorkspace workspace = new();

        string databasePath = Path.Combine(workspace.Root, "innerconnect.db");
        DatabaseService database = new(databasePath);

        // 旧版本把网关存在数据库 General JSON 里。
        using (Microsoft.Data.Sqlite.SqliteConnection connection = new($"Data Source={databasePath}"))
        {
            connection.Open();
            using Microsoft.Data.Sqlite.SqliteCommand command = connection.CreateCommand();
            command.CommandText = """
                CREATE TABLE IF NOT EXISTS AppSettings (Key TEXT PRIMARY KEY, Value TEXT NOT NULL);
                INSERT OR REPLACE INTO AppSettings (Key, Value) VALUES ('General', @value);
                """;
            command.Parameters.AddWithValue("@value", """
                {"MsMscPath":"C:\\Windows\\System32\\mstsc.exe","RdpGatewayMode":"Always","RdpGatewayHostname":"gw-old.corp.local:443","RdpGatewayUserName":"gwuser","RdpGatewayDomain":"CORP","RdpGatewayUseSameCredential":false}
                """);
            command.ExecuteNonQuery();
        }

        Core.IniSettingsStore config = new(Path.Combine(workspace.Root, "config", "settings.ini"));
        Services.ConfigMigration.Run(config, database);

        List<RdpGatewayProfile> gateways = database.GetRdpGateways();

        Assert.Single(gateways);
        Assert.Equal("gw-old.corp.local:443", gateways[0].Hostname);
        Assert.Equal("gwuser", gateways[0].UserName);
        Assert.Equal("CORP", gateways[0].Domain);
        Assert.False(gateways[0].UseSameCredential);
    }

    /// <summary>
    /// ini 里的旧 [Gateway] 节也要搬进网关库，搬完把节删掉——
    /// 留着会让人以为设置里那个网关还生效。
    /// </summary>
    [Fact]
    public void ini里的旧网关节会搬进库并删除()
    {
        using TempWorkspace workspace = new();

        string databasePath = Path.Combine(workspace.Root, "innerconnect.db");
        DatabaseService database = new(databasePath);

        Core.IniSettingsStore config = new(Path.Combine(workspace.Root, "config", "settings.ini"));
        config.SetSection("Gateway", new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["RdpGatewayMode"] = "Always",
            ["RdpGatewayHostname"] = "gw-ini.corp.local",
            ["RdpGatewayUseSameCredential"] = "true",
            ["RdpGatewayUserName"] = string.Empty,
            ["RdpGatewayDomain"] = string.Empty
        });

        Services.ConfigMigration.Run(config, database);

        List<RdpGatewayProfile> gateways = database.GetRdpGateways();

        Assert.Single(gateways);
        Assert.Equal("gw-ini.corp.local", gateways[0].Hostname);
        Assert.False(config.HasSection("Gateway"));
    }

    private sealed class TempWorkspace : IDisposable
    {
        public TempWorkspace()
        {
            Root = Path.Combine(
                AppContext.BaseDirectory,
                "tmp-gwlib-" + Guid.NewGuid().ToString("N").Substring(0, 8));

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
