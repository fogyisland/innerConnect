using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 网络查询的三个「假结果」陷阱。
///
/// 这三条都不是崩溃型缺陷，而是**看起来有结果、实际结论是错的**：
/// <list type="number">
/// <item>DoH 的 Answer 数组混入 CNAME，不过滤会让 MX 结果里出现 <c>MX = github.com.</c>；</item>
/// <item>NXDOMAIN 被当成「域名存在但不收邮件」，把不存在的域名说成能查到；</item>
/// <item>超时抛的 TaskCanceledException 继承自 OperationCanceledException，
///       被上层 catch 后显示「查询已取消」——用户没点取消。</item>
/// </list>
/// 用假的 HttpMessageHandler 驱动，不依赖真实网络。
/// </summary>
public class NetworkToolServiceTests
{
    /// <summary>固定返回一段 JSON 的桩处理器。</summary>
    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpResponseMessage> _factory;

        public StubHandler(Func<HttpResponseMessage> factory) => _factory = factory;

        public string? LastRequestUri { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequestUri = request.RequestUri?.ToString();
            return Task.FromResult(_factory());
        }
    }

    /// <summary>永远不返回、直到被取消才抛出的处理器，用于模拟超时。</summary>
    private sealed class TimeoutHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            // 模拟 HttpClient.Timeout：内部用 CancelAfter 触发，
            // 抛出的正是 TaskCanceledException（继承自 OperationCanceledException）。
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            throw new InvalidOperationException("不可达");
        }
    }

    private static NetworkToolService BuildService(string json, out StubHandler handler)
    {
        handler = new StubHandler(() => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/dns-json")
        });

        return new NetworkToolService(new HttpClient(handler));
    }

    private const string MxWithCnameJson = """
    {
      "Status": 0,
      "Answer": [
        { "name": "www.github.com.", "type": 5, "TTL": 3600, "data": "github.com." },
        { "name": "github.com.", "type": 15, "TTL": 3600, "data": "10 inbound-smtp.us-east-1.amazonaws.com." }
      ]
    }
    """;

    [Fact]
    public async Task QueryMx_只保留MX类型记录_CNAME不得混入()
    {
        NetworkToolService service = BuildService(MxWithCnameJson, out _);

        List<NetworkQueryResult> results = await service.QueryMxAsync(
            "www.github.com", CancellationToken.None);

        List<string> mx = results.Where(item => item.Category == "MX").Select(item => item.Value).ToList();

        Assert.Single(mx);
        Assert.Equal("10 inbound-smtp.us-east-1.amazonaws.com.", mx[0]);

        // CNAME 不能被伪装成 MX 记录。
        Assert.DoesNotContain(results, item => item.Category == "MX" && item.Value.Contains("github.com."));
    }

    [Fact]
    public async Task QueryMx_被过滤的记录要如实说明条数()
    {
        NetworkToolService service = BuildService(MxWithCnameJson, out _);

        List<NetworkQueryResult> results = await service.QueryMxAsync(
            "www.github.com", CancellationToken.None);

        NetworkQueryResult note = Assert.Single(results, item => item.Category == "说明");
        Assert.Contains("1 条", note.Value);
        Assert.Contains("type=5", note.Detail);
    }

    [Fact]
    public async Task QueryMx_NXDOMAIN要说域名不存在_不能说成不收邮件()
    {
        const string json = """
        { "Status": 3, "Answer": [] }
        """;

        NetworkToolService service = BuildService(json, out _);

        List<NetworkQueryResult> results = await service.QueryMxAsync(
            "this-domain-should-not-exist.invalid", CancellationToken.None);

        NetworkQueryResult error = Assert.Single(results);
        Assert.Equal("错误", error.Category);
        Assert.Equal("域名不存在", error.Value);

        // 关键反向断言：不能出现「可能不收邮件」这类把不存在说成存在的措辞。
        Assert.DoesNotContain("不收邮件", error.Value + error.Detail);
    }

    [Fact]
    public async Task QueryMx_域名存在但无MX_才提示可能不收邮件()
    {
        const string json = """
        {
          "Status": 0,
          "Answer": [
            { "name": "example.com.", "type": 1, "TTL": 300, "data": "93.184.216.34" }
          ]
        }
        """;

        NetworkToolService service = BuildService(json, out _);

        List<NetworkQueryResult> results = await service.QueryMxAsync(
            "example.com", CancellationToken.None);

        // 有 A 记录说明域名存在，此时「未查询到 MX」是合理结论。
        NetworkQueryResult mx = Assert.Single(results, item => item.Category == "MX");
        Assert.Contains("未查询到", mx.Value);
        Assert.Contains("type=1", mx.Detail);
    }

    [Fact]
    public async Task QueryMx_查询端点要带上记录类型()
    {
        NetworkToolService service = BuildService(MxWithCnameJson, out StubHandler handler);

        await service.QueryMxAsync("example.com", CancellationToken.None);
        Assert.NotNull(handler.LastRequestUri);
        Assert.Contains("type=MX", handler.LastRequestUri);

        await service.QueryNsAsync("example.com", CancellationToken.None);
        Assert.Contains("type=NS", handler.LastRequestUri);
    }

    [Fact]
    public async Task QueryNs_只保留NS类型记录()
    {
        const string json = """
        {
          "Status": 0,
          "Answer": [
            { "name": "example.com.", "type": 5, "TTL": 300, "data": "cdn.example.net." },
            { "name": "example.com.", "type": 2, "TTL": 172800, "data": "a.iana-servers.net." },
            { "name": "example.com.", "type": 2, "TTL": 172800, "data": "b.iana-servers.net." }
          ]
        }
        """;

        NetworkToolService service = BuildService(json, out _);

        List<NetworkQueryResult> results = await service.QueryNsAsync(
            "example.com", CancellationToken.None);

        List<string> ns = results.Where(item => item.Category == "NS").Select(item => item.Value).ToList();

        Assert.Equal(2, ns.Count);
        Assert.Contains("a.iana-servers.net.", ns);
        Assert.DoesNotContain(ns, value => value.Contains("cdn.example.net."));
    }

    [Fact]
    public async Task QueryMx_超时不能被当成用户取消()
    {
        HttpClient http = new(new TimeoutHandler())
        {
            Timeout = TimeSpan.FromMilliseconds(80)
        };

        NetworkToolService service = new(http);

        // 不能用 Assert.ThrowsAsync<OperationCanceledException> 通过就算数：
        // 关键断言是「不抛异常，而是返回一条超时说明」。
        List<NetworkQueryResult> results = await service.QueryMxAsync(
            "example.com", CancellationToken.None);

        NetworkQueryResult error = Assert.Single(results);
        Assert.Equal("错误", error.Category);
        Assert.Contains("超时", error.Value);
    }

    [Fact]
    public async Task QueryMx_用户主动取消仍然向上抛()
    {
        HttpClient http = new(new TimeoutHandler()) { Timeout = TimeSpan.FromSeconds(30) };
        NetworkToolService service = new(http);

        using CancellationTokenSource cancellation = new();
        cancellation.CancelAfter(60);

        // 用户取消与超时走同一个异常类型，只能靠令牌是否已取消来区分。
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => service.QueryMxAsync("example.com", cancellation.Token));
    }

    [Fact]
    public async Task QueryMx_HTTP错误要报失败而不是无记录()
    {
        StubHandler handler = new(() => new HttpResponseMessage(HttpStatusCode.InternalServerError));
        NetworkToolService service = new(new HttpClient(handler));

        List<NetworkQueryResult> results = await service.QueryMxAsync(
            "example.com", CancellationToken.None);

        NetworkQueryResult error = Assert.Single(results);
        Assert.Equal("错误", error.Category);
        Assert.Contains("500", error.Detail);
    }

    [Fact]
    public async Task QueryMx_空输入不发起请求()
    {
        NetworkToolService service = BuildService(MxWithCnameJson, out StubHandler handler);

        List<NetworkQueryResult> results = await service.QueryMxAsync("   ", CancellationToken.None);

        Assert.Empty(results);
        Assert.Null(handler.LastRequestUri);
    }

    [Fact]
    public async Task Resolve_超长主机名要拦下_不能漏成英文异常()
    {
        NetworkToolService service = BuildService(MxWithCnameJson, out _);

        // 实测 .NET 在 >255 字符时抛 ArgumentOutOfRangeException（不是 SocketException），
        // 原实现只 catch SocketException，英文原文会直接显示在界面上。
        string tooLong = new string('a', 300) + ".com";

        List<NetworkQueryResult> results = await service.ResolveAsync(tooLong, CancellationToken.None);

        NetworkQueryResult error = Assert.Single(results);
        Assert.Equal("主机名过长", error.Value);
        Assert.Contains("255", error.Detail);
    }

    [Fact]
    public async Task QueryMx_超长域名要拦下()
    {
        NetworkToolService service = BuildService(MxWithCnameJson, out StubHandler handler);

        List<NetworkQueryResult> results = await service.QueryMxAsync(
            new string('a', 300), CancellationToken.None);

        Assert.Equal("域名过长", Assert.Single(results).Value);
        Assert.Null(handler.LastRequestUri);
    }

    [Theory]
    [InlineData("abc:def:ghi")]       // Invalid port specified
    [InlineData("http://")]           // hostname could not be parsed
    [InlineData("http://[")]
    public async Task Http头_非法网址要给人话_不能抛英文异常(string input)
    {
        // 实测这些输入抛的是 UriFormatException，原实现只 catch HttpRequestException，
        // 于是 "Invalid port specified." 会原样出现在状态栏。
        StubHandler handler = new(() => new HttpResponseMessage(HttpStatusCode.OK));
        NetworkToolService service = new(new HttpClient(handler));

        List<NetworkQueryResult> results = await service.GetHttpHeadersAsync(
            input, CancellationToken.None);

        NetworkQueryResult error = Assert.Single(results);
        Assert.Equal("网址格式不正确", error.Value);
        Assert.Null(handler.LastRequestUri);
    }

    [Theory]
    [InlineData(SocketError.HostNotFound, "不存在")]
    [InlineData(SocketError.NoData, "没有对应的记录")]
    [InlineData(SocketError.TryAgain, "暂时无法应答")]
    public void DescribeSocketError_区分失败原因(SocketError code, string expected)
    {
        // 这三种错误都被 .NET 归入 SocketException，直接取 Message 只会得到
        // 「未知的主机」，分辨不出域名不存在还是 DNS 不可达。
        string text = NetworkToolService.DescribeSocketError(new SocketException((int)code));

        Assert.Contains(expected, text);
    }
}
