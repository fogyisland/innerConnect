using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 内置 HTTP MCP 服务端协议、安全边界与端到端 HTTP 集成测试，以及帮助菜单清理回归测试。
/// </summary>
public sealed class McpServerServiceTests
{
    [Fact]
    public void 帮助菜单已移除弱口令清单说明()
    {
        string mainXaml = ReadSourceFile(Path.Combine("InnerConnect", "MainWindow.xaml"));

        // 菜单文案现在走资源键，不再硬编码中文。
        // 这里改为断言「不再引用那个命令」，比匹配中文字符串更稳。
        Assert.DoesNotContain("OpenDictionaryGuideCommand", mainXaml, StringComparison.Ordinal);
    }

    [Fact]
    public void 客户端配置用例按是否配置密钥生成正确JSON()
    {
        string noAuth = McpServerService.BuildClientConfigExample("127.0.0.1", 18920, string.Empty);
        JsonObject noAuthObj = JsonNode.Parse(noAuth)!.AsObject();
        JsonObject server1 = noAuthObj["mcpServers"]!["innerconnect"]!.AsObject();
        Assert.Equal("http", server1["type"]!.GetValue<string>());
        Assert.Equal("http://127.0.0.1:18920/mcp", server1["url"]!.GetValue<string>());
        Assert.False(server1.ContainsKey("headers"));

        string withAuth = McpServerService.BuildClientConfigExample("127.0.0.1", 19001, "ic_testkey");
        JsonObject withAuthObj = JsonNode.Parse(withAuth)!.AsObject();
        JsonObject server2 = withAuthObj["mcpServers"]!["innerconnect"]!.AsObject();
        Assert.Equal("http://127.0.0.1:19001/mcp", server2["url"]!.GetValue<string>());
        Assert.Equal("Bearer ic_testkey", server2["headers"]!["Authorization"]!.GetValue<string>());
    }

    [Fact]
    public void 设置保存支持MCP字段且不触发敏感词拦截()
    {
        // 用临时配置文件：测试不能改用户真实的 config\settings.ini。
        string configFolder = Path.Combine(
            AppContext.BaseDirectory,
            "tmp-mcpsettings-" + Guid.NewGuid().ToString("N").Substring(0, 8));

        Directory.CreateDirectory(configFolder);

        try
        {
            IniSettingsStore config = new(Path.Combine(configFolder, "settings.ini"));
            SettingsService settings = new(config);
            settings.Load();

            AppSettings edited = settings.Current.Clone();
            edited.McpEnabled = false;
            edited.McpHost = "127.0.0.1";
            edited.McpPort = 18921;
            edited.McpAllowRemoteControl = true;

            settings.Apply(edited, settings.Tools);
            settings.Load();

            Assert.Equal(18921, settings.Current.McpPort);
            Assert.Equal("127.0.0.1", settings.Current.McpHost);

            // 设置落在配置文件里，不在数据库里。
            Assert.True(File.Exists(config.Path));
            Assert.Contains("18921", File.ReadAllText(config.Path), StringComparison.Ordinal);
        }
        finally
        {
            try
            {
                Directory.Delete(configFolder, recursive: true);
            }
            catch (IOException)
            {
                // 清理失败不影响结论。
            }
        }
    }

    [Fact]
    public async Task JsonRpc握手与工具列表严格遵守远程控制开关()
    {
        AppServices.Database.Initialize();
        using McpServerService server = new(AppServices.Database);

        // 1. initialize
        string? initResp = await server.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}""",
            allowRemoteControl: true,
            CancellationToken.None);

        Assert.NotNull(initResp);
        JsonObject initJson = JsonNode.Parse(initResp!)!.AsObject();
        Assert.Equal("innerconnect", initJson["result"]!["serverInfo"]!["name"]!.GetValue<string>());
        Assert.Equal(McpServerService.ProtocolVersion, initJson["result"]!["protocolVersion"]!.GetValue<string>());

        // 2. notification 无需响应（返回 null -> HTTP 202）
        string? notifResp = await server.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
            allowRemoteControl: true,
            CancellationToken.None);
        Assert.Null(notifResp);

        // 3. tools/list 开启远程控制 -> 12 个工具（包含 RDP/SSH/Telnet 连接与 SSH 命令）
        string? listAll = await server.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":2,"method":"tools/list"}""",
            allowRemoteControl: true,
            CancellationToken.None);
        JsonArray toolsAll = JsonNode.Parse(listAll!)!["result"]!["tools"]!.AsArray();
        Assert.Equal(12, toolsAll.Count);
        Assert.Contains(toolsAll, t => t!["name"]!.GetValue<string>() == "innerconnect_open_connection");
        Assert.Contains(toolsAll, t => t!["name"]!.GetValue<string>() == "innerconnect_run_ssh_command");

        // 4. tools/list 关闭远程控制 -> 10 个只读工具，且强行调用远程连接必须被拒绝
        string? listReadOnly = await server.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":3,"method":"tools/list"}""",
            allowRemoteControl: false,
            CancellationToken.None);
        JsonArray toolsReadOnly = JsonNode.Parse(listReadOnly!)!["result"]!["tools"]!.AsArray();
        Assert.Equal(10, toolsReadOnly.Count);
        Assert.DoesNotContain(toolsReadOnly, t => t!["name"]!.GetValue<string>() == "innerconnect_open_connection");

        string? blockedCall = await server.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"innerconnect_open_connection","arguments":{"protocol":"rdp","host":"10.0.0.1"}}}""",
            allowRemoteControl: false,
            CancellationToken.None);
        JsonObject blockedObj = JsonNode.Parse(blockedCall!)!["result"]!.AsObject();
        Assert.True(blockedObj["isError"]!.GetValue<bool>());
    }

    [Fact]
    public async Task 凭据列表工具绝不泄露密码明文()
    {
        AppServices.Database.Initialize();
        using McpServerService server = new(AppServices.Database);

        string? resp = await server.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"innerconnect_list_credentials","arguments":{}}}""",
            allowRemoteControl: true,
            CancellationToken.None);

        Assert.NotNull(resp);
        JsonObject obj = JsonNode.Parse(resp!)!["result"]!.AsObject();
        Assert.False(obj["isError"]!.GetValue<bool>());
        string text = obj["content"]![0]!["text"]!.GetValue<string>();
        Assert.Contains("credential_id", text, StringComparison.Ordinal);
        Assert.DoesNotContain("\"password\":", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void 按服务器名称反查主机与自动推断协议_重名时拒绝盲猜()
    {
        var hosts = new System.Collections.Generic.List<HostInfo>
        {
            new()
            {
                Id = 1, Alias = "财务服务器", Hostname = "FIN-SRV01", IpAddress = "10.0.1.10",
                SystemType = "Windows", IsPort3389Open = true, RdpPort = 3389
            },
            new()
            {
                Id = 2, Alias = "官网节点A", Hostname = "web-01", IpAddress = "10.0.2.21",
                SystemType = "Linux", IsPort22Open = true, SshPort = 2222
            },
            new()
            {
                Id = 3, Alias = "官网节点B", Hostname = "web-02", IpAddress = "10.0.2.22",
                SystemType = "Linux", IsPort22Open = true, SshPort = 22
            }
        };

        // 1. 直接说「财务服务器」-> 唯一命中 10.0.1.10，自动识别 RDP
        Assert.True(McpToolDispatcher.TryResolveHostTarget("财务服务器", 0, hosts, out string ip1, out HostInfo? h1, out _));
        Assert.Equal("10.0.1.10", ip1);
        Assert.True(McpToolDispatcher.TryResolveProtocol(string.Empty, h1, out string proto1, out _));
        Assert.Equal("RDP", proto1);

        // 2. 模糊唯一命中「web-01」-> 10.0.2.21，自动识别 SSH
        Assert.True(McpToolDispatcher.TryResolveHostTarget("web-01", 0, hosts, out string ip2, out HostInfo? h2, out _));
        Assert.Equal("10.0.2.21", ip2);
        Assert.Equal(2222, h2!.SshPort);
        Assert.True(McpToolDispatcher.TryResolveProtocol(string.Empty, h2, out string proto2, out _));
        Assert.Equal("SSH", proto2);

        // 3. 模糊命中多台「官网节点」-> 拒绝盲猜并列出候选
        Assert.False(McpToolDispatcher.TryResolveHostTarget("官网节点", 0, hosts, out _, out _, out string ambErr));
        Assert.Contains("10.0.2.21", ambErr);
        Assert.Contains("10.0.2.22", ambErr);

        // 4. 未入库 IP -> 直接放行临时直连
        Assert.True(McpToolDispatcher.TryResolveHostTarget("192.168.1.99", 0, hosts, out string ip4, out HostInfo? h4, out _));
        Assert.Equal("192.168.1.99", ip4);
        Assert.Null(h4);
    }

    [Fact]
    public async Task 真实HTTP服务端支持健康检查_Bearer鉴权拦截与MCP调用()
    {
        AppServices.Database.Initialize();
        int port = FindFreeLoopbackPort();
        string originalKey = AppServices.McpServer.LoadAuthKey();

        using McpServerService server = new(AppServices.Database);
        try
        {
            const string testKey = "ic_integration_secret_12345";
            server.SaveAuthKey(testKey);
            bool started = server.Start("127.0.0.1", port, allowRemoteControl: true, out string error);
            Assert.True(started, error);

            using HttpClient http = new() { Timeout = TimeSpan.FromSeconds(5) };

            // 1. GET /health
            HttpResponseMessage health = await http.GetAsync($"http://127.0.0.1:{port}/health");
            Assert.Equal(HttpStatusCode.OK, health.StatusCode);
            string healthBody = await health.Content.ReadAsStringAsync();
            Assert.Contains("\"status\":\"ok\"", healthBody, StringComparison.Ordinal);
            Assert.Contains("\"toolsCount\":12", healthBody, StringComparison.Ordinal);

            // 2. POST /mcp 不带 Bearer 应返回 401
            using HttpRequestMessage unauthReq = new(HttpMethod.Post, $"http://127.0.0.1:{port}/mcp")
            {
                Content = new StringContent("""{"jsonrpc":"2.0","id":1,"method":"ping"}""", Encoding.UTF8, "application/json")
            };
            HttpResponseMessage unauthResp = await http.SendAsync(unauthReq);
            Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);

            // 3. POST /mcp 带正确 Bearer 发送 tools/list 应返回 200
            using HttpRequestMessage authReq = new(HttpMethod.Post, $"http://127.0.0.1:{port}/mcp")
            {
                Content = new StringContent("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""", Encoding.UTF8, "application/json")
            };
            authReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", testKey);
            HttpResponseMessage authResp = await http.SendAsync(authReq);
            Assert.Equal(HttpStatusCode.OK, authResp.StatusCode);
            string body = await authResp.Content.ReadAsStringAsync();
            Assert.Contains("innerconnect_open_connection", body, StringComparison.Ordinal);
            Assert.Contains("innerconnect_generate_report", body, StringComparison.Ordinal);
        }
        finally
        {
            server.Stop();
            AppServices.McpServer.SaveAuthKey(originalKey);
        }
    }

    private static int FindFreeLoopbackPort()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static string ReadSourceFile(string relativePath)
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            string candidate = Path.Combine(dir.FullName, relativePath);
            if (File.Exists(candidate))
            {
                return File.ReadAllText(candidate);
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException($"找不到源文件：{relativePath}");
    }
}
