using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;
using InnerConnect.Views;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 本轮扫描修复的回归测试：
/// - 配置删除必须落盘、最后键被删时清掉空节；
/// - MCP 明文服务只允许回环地址；
/// - HTTP 指纹保留 Server 头的版本号，摘要格式也能提取版本；
/// - 单模块失败时 Module 保持稳定原值（界面筛选靠它）；
/// - 漏洞批量写入复用命令、同步统计被筛选丢弃的条数；
/// - 结果窗口的主机反查不能按 IP 子串误匹配。
/// </summary>
public sealed class ProjectScanRegressionTests
{
    // ===== IniSettingsStore =====

    [Fact]
    public void 配置删除键必须落盘_不能只在内存里删掉()
    {
        using TempFolder folder = new();
        string path = Path.Combine(folder.Root, "settings.ini");

        IniSettingsStore store = new(path);
        store.Set("General", "RdpPort", "3389");
        store.Set("General", "SshPort", "22");
        store.Set("General", "SshPort", null);

        // 重新打开：从磁盘读到的必须已经没有该键
        IniSettingsStore reloaded = new(path);

        Assert.Equal("3389", reloaded.Get("General", "RdpPort"));
        Assert.Null(reloaded.Get("General", "SshPort"));
        Assert.DoesNotContain("SshPort=", File.ReadAllText(path), StringComparison.Ordinal);
    }

    [Fact]
    public void 配置删除最后一个键时一并清掉空节()
    {
        using TempFolder folder = new();
        string path = Path.Combine(folder.Root, "settings.ini");

        IniSettingsStore store = new(path);
        store.Set("AppLock", "Enabled", "true");
        store.Set("AppLock", "Enabled", null);

        IniSettingsStore reloaded = new(path);

        Assert.False(reloaded.HasSection("AppLock"));
        Assert.DoesNotContain("[AppLock]", File.ReadAllText(path), StringComparison.Ordinal);
    }

    // ===== MCP 绑定地址 =====

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("localhost", true)]
    [InlineData("::1", true)]
    [InlineData("127.1.2.3", true)]
    [InlineData("0.0.0.0", false)]
    [InlineData("192.168.1.10", false)]
    [InlineData("10.0.0.5", false)]
    public void MCP明文服务只允许回环绑定(string host, bool expected)
    {
        Assert.Equal(expected, McpServerService.IsLoopbackBindHost(host));
    }

    [Fact]
    public void MCP非回环地址启动时必须拒绝()
    {
        AppServices.Database.Initialize();
        using McpServerService server = new(AppServices.Database);

        bool started = server.Start("0.0.0.0", 18920, allowRemoteControl: false, out string error);

        Assert.False(started);
        Assert.False(string.IsNullOrWhiteSpace(error));
        Assert.False(server.IsRunning);
    }

    [Fact]
    public void 设置校验拒绝把MCP绑定到非回环地址()
    {
        AppSettings settings = new() { McpHost = "0.0.0.0", McpPort = 18920 };

        Assert.Throws<ArgumentOutOfRangeException>(() => SettingsService.ValidateForTest(settings));
    }

    // ===== HTTP 指纹与漏洞比对输入 =====

    [Fact]
    public void HTTP指纹_保留Server头的版本号以便漏洞比对()
    {
        const string Response =
            "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n";

        ServiceFingerprint? fingerprint = ServiceFingerprintService.BuildHttpFingerprint(80, Response);

        Assert.NotNull(fingerprint);
        Assert.Equal("nginx/1.24.0", fingerprint!.Product);

        // 从指纹提取出来的标识必须带版本，否则区间比对永远命中不了
        SoftwareIdentity? identity = VulnMatcher.ExtractIdentity(fingerprint);
        Assert.NotNull(identity);
        Assert.Equal("f5", identity!.Vendor);
        Assert.Equal("nginx_open_source", identity.Product);
        Assert.Equal("1.24.0", identity.Version);
    }

    [Fact]
    public void HTTP摘要_逐段解析也能取到带版本的产品()
    {
        // 写入层拼的摘要形如「Nginx / HTTP / nginx/1.24.0 / 标题「...」」
        const string Summary = "Nginx / HTTP / nginx/1.24.0 / 标题「Welcome」";

        SoftwareIdentity? identity = VersionNormalizer.FromHttpSummary(Summary);

        Assert.NotNull(identity);
        Assert.Equal("f5", identity!.Vendor);
        Assert.Equal("nginx_open_source", identity.Product);
        Assert.Equal("1.24.0", identity.Version);
    }

    [Fact]
    public void HTTP摘要_只有品类名时保留识别结果但不带版本()
    {
        SoftwareIdentity? identity = VersionNormalizer.FromHttpSummary("Nginx / HTTP / 标题「Welcome」");

        Assert.NotNull(identity);
        Assert.Equal("nginx_open_source", identity!.Product);
        Assert.Empty(identity.Version);
        Assert.False(identity.HasReliableVersion);
    }

    // ===== 安全检测编排：模块名稳定原值 =====

    [Fact]
    public async Task 单模块失败时模块名保持稳定原值而非本地化阶段名()
    {
        List<SecurityFinding> all = new();

        await SecurityScanRunner.RunModuleAsync(
            "暴露面",
            _ => throw new InvalidOperationException("模拟模块崩了"),
            new[] { "10.0.0.1" },
            all,
            System.Threading.CancellationToken.None);

        SecurityFinding finding = Assert.Single(all);
        Assert.Equal("暴露面", finding.Module);
        Assert.Equal(SecuritySeverity.Info, finding.Severity);
        Assert.Contains("暴露面", finding.Item, StringComparison.Ordinal);
    }

    // ===== 结果窗口主机反查 =====

    [Fact]
    public void 漏洞结果主机反查_按IP精确匹配不得按子串误配()
    {
        Dictionary<string, HostInfo> hosts = new(StringComparer.OrdinalIgnoreCase)
        {
            ["10.0.0.1"] = new HostInfo { IpAddress = "10.0.0.1", Alias = "主控" },
            ["10.0.0.10"] = new HostInfo { IpAddress = "10.0.0.10", Alias = "十号机" }
        };

        // 证据前缀是 10.0.0.10，旧实现用 Contains 会先命中 10.0.0.1
        VulnMatch match = new()
        {
            Entry = new VulnEntry { CveId = "CVE-2024-1", Severity = VulnSeverity.High },
            Identity = new SoftwareIdentity
            {
                Vendor = "openbsd",
                Product = "openssh",
                Version = "8.9p1",
                Evidence = "10.0.0.10｜SSH-2.0-OpenSSH_8.9p1"
            }
        };

        string host = VulnScanResultWindow.ResolveHostNameForTest(match, hosts);

        Assert.Equal("十号机", host);
    }

    // ===== 辅助 =====

    private sealed class TempFolder : IDisposable
    {
        public TempFolder()
        {
            Root = Path.Combine(
                AppContext.BaseDirectory,
                "tmp-scan-reg-" + Guid.NewGuid().ToString("N").Substring(0, 8));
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
