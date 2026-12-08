using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using InnerConnect.Data;
using InnerConnect.Models;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 主机自己的 RDP 网关。
///
/// ## 为什么要有按主机的网关
///
/// 网关不是全局一个：有的网段走 A 网关、有的走 B 网关。
/// 只有一个全局设置时，只能每次连接手工改一遍——很容易漏改，
/// 于是「以为走了网关、实际直连」，安全边界被悄悄绕过。
///
/// 约定：
/// - 网关存在**主机**上（HostGateways 表），跟着主机走；
/// - 设置里的全局网关退回到「默认网关」：没单独配过的主机用它；
/// - 连接时优先级：主机自己的 → 全局默认 → 直连。
/// </summary>
public sealed class HostGatewayTests
{
    [Fact]
    public void 网关配置能存能读()
    {
        using TempWorkspace workspace = new();

        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        HostInfo host = new() { IpAddress = "10.0.0.10" };
        int hostId = database.InsertHost(host);

        HostGatewayProfile profile = new()
        {
            Mode = RdpGatewayMode.Always,
            Hostname = "gw-a.corp.local:443",
            UseSameCredential = false,
            UserName = "gwuser",
            Domain = "CORP"
        };

        database.SaveHostGateway(hostId, profile);

        HostGatewayProfile? loaded = database.GetHostGateway(hostId);

        Assert.NotNull(loaded);
        Assert.Equal(RdpGatewayMode.Always, loaded!.Mode);
        Assert.Equal("gw-a.corp.local:443", loaded.Hostname);
        Assert.False(loaded.UseSameCredential);
        Assert.Equal("gwuser", loaded.UserName);
        Assert.Equal("CORP", loaded.Domain);
    }

    [Fact]
    public void 没配网关时读回来是空()
    {
        using TempWorkspace workspace = new();

        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        int hostId = database.InsertHost(new HostInfo { IpAddress = "10.0.0.11" });

        Assert.Null(database.GetHostGateway(hostId));
    }

    [Fact]
    public void 主机列表会带上各自的网关()
    {
        using TempWorkspace workspace = new();

        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        int withGateway = database.InsertHost(new HostInfo { IpAddress = "10.0.0.20" });
        int withoutGateway = database.InsertHost(new HostInfo { IpAddress = "10.0.0.21" });

        database.SaveHostGateway(withGateway, new HostGatewayProfile
        {
            Mode = RdpGatewayMode.Always,
            Hostname = "gw-b.corp.local"
        });

        List<HostInfo> hosts = database.GetAllHosts();

        HostInfo configured = hosts.First(h => h.IpAddress == "10.0.0.20");
        HostInfo plain = hosts.First(h => h.IpAddress == "10.0.0.21");

        Assert.True(configured.HasOwnGateway);
        Assert.Equal("gw-b.corp.local", configured.Gateway.Hostname);

        Assert.False(plain.HasOwnGateway);
    }

    [Fact]
    public void 编辑主机会更新网关()
    {
        using TempWorkspace workspace = new();

        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        int hostId = database.InsertHost(new HostInfo { IpAddress = "10.0.0.30" });

        database.SaveHostGateway(hostId, new HostGatewayProfile
        {
            Mode = RdpGatewayMode.Always,
            Hostname = "gw-c.corp.local"
        });

        HostInfo edited = database.GetAllHosts().First(h => h.Id == hostId);
        edited.Gateway = new HostGatewayProfile
        {
            Mode = RdpGatewayMode.Detect,
            Hostname = "gw-d.corp.local"
        };

        database.UpdateHost(edited);

        HostGatewayProfile? reloaded = database.GetHostGateway(hostId);

        Assert.NotNull(reloaded);
        Assert.Equal(RdpGatewayMode.Detect, reloaded!.Mode);
        Assert.Equal("gw-d.corp.local", reloaded.Hostname);
    }

    [Fact]
    public void 模式为不使用时会清掉这一行()
    {
        using TempWorkspace workspace = new();

        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        int hostId = database.InsertHost(new HostInfo { IpAddress = "10.0.0.40" });

        database.SaveHostGateway(hostId, new HostGatewayProfile
        {
            Mode = RdpGatewayMode.Always,
            Hostname = "gw-e.corp.local"
        });

        database.SaveHostGateway(hostId, new HostGatewayProfile { Mode = RdpGatewayMode.None });

        Assert.Null(database.GetHostGateway(hostId));
    }

    /// <summary>
    /// 网关模式存的是**枚举名**，不是本地化显示文本。
    ///
    /// 存显示文本的话换个语言就解析不出来，用户的设置会「自己变回去」。
    /// </summary>
    [Fact]
    public void 网关模式存的是枚举名()
    {
        using TempWorkspace workspace = new();

        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        int hostId = database.InsertHost(new HostInfo { IpAddress = "10.0.0.50" });

        database.SaveHostGateway(hostId, new HostGatewayProfile
        {
            Mode = RdpGatewayMode.Detect,
            Hostname = "gw-f.corp.local"
        });

        HostGatewayProfile? loaded = database.GetHostGateway(hostId);

        Assert.NotNull(loaded);
        Assert.Equal(RdpGatewayMode.Detect, loaded!.Mode);
    }

    private sealed class TempWorkspace : IDisposable
    {
        public TempWorkspace()
        {
            Root = Path.Combine(
                AppContext.BaseDirectory,
                "tmp-gateway-" + Guid.NewGuid().ToString("N").Substring(0, 8));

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
