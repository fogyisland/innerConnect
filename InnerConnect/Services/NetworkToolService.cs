using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace InnerConnect.Services;

/// <summary>
/// 网络查询结果项。
/// </summary>
public sealed class NetworkQueryResult
{
    public string Category { get; set; } = string.Empty;

    public string Value { get; set; } = string.Empty;

    public string Detail { get; set; } = string.Empty;
}

/// <summary>
/// 网络小工具：IP/域名解析、反向 DNS、MX 记录、WHOIS、HTTP 头等只读查询。
/// 不连接任何需要凭据的服务，也不做端口扫描。
///
/// 三个必须守住的约定（都是"看起来有结果、实际是错的"那类问题）：
/// <list type="number">
/// <item>DoH 返回的 <c>Answer</c> 里会混入 CNAME、RRSIG 等并非所查类型的记录，
///       必须按 <c>type</c> 过滤，否则 MX 结果里会出现 <c>MX = github.com.</c> 这种条目。</item>
/// <item><c>Status=3</c> 是 NXDOMAIN（域名不存在），与"域名存在但没有该类型记录"
///       是完全不同的结论，不能都显示成"该域可能不收邮件"。</item>
/// <item>超时抛的是 <see cref="TaskCanceledException"/>，它 <b>继承自</b>
///       <see cref="OperationCanceledException"/>。直接 <c>catch (OperationCanceledException)</c>
///       会把超时当成用户取消向上抛，界面显示"查询已取消"——用户根本没点取消。</item>
/// </list>
/// </summary>
public sealed class NetworkToolService
{
    /// <summary>DoH 查询端点。集中在这里，便于替换或测试。</summary>
    private const string DohEndpoint = "https://cloudflare-dns.com/dns-query";

    // DNS 记录类型编号：1=A，2=NS，5=CNAME，15=MX。
    // 只声明实际用到的两个；过滤时是"等于所查类型才收下"，
    // 不需要逐一举出被排除的类型。
    private const int TypeNs = 2;
    private const int TypeMx = 15;

    /// <summary>DNS 响应码：0=NOERROR，3=NXDOMAIN。</summary>
    private const int DnsStatusNoError = 0;
    private const int DnsStatusNxDomain = 3;

    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(10)
    };

    /// <summary>DoH 客户端可注入，便于测试异常路径而不依赖真实网络。</summary>
    private readonly HttpClient _http;

    public NetworkToolService()
        : this(Http)
    {
    }

    internal NetworkToolService(HttpClient http)
    {
        _http = http;
    }

    /// <summary>
    /// 主机名长度上限。.NET 的 DNS 解析器在超过 255 字符时抛
    /// <see cref="ArgumentOutOfRangeException"/>（不是 <see cref="SocketException"/>），
    /// 会漏到上层显示成英文的 "size of hostName is too long"。这里提前拦下。
    /// </summary>
    private const int MaxHostNameLength = 255;

    /// <summary>正向解析：域名 → IPv4/IPv6 地址。</summary>
    public async Task<List<NetworkQueryResult>> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        List<NetworkQueryResult> results = new();
        string target = host?.Trim() ?? string.Empty;
        if (target.Length == 0)
        {
            return results;
        }

        if (target.Length > MaxHostNameLength)
        {
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Get("L.NetTool.HostNameTooLong"),
                Detail = Core.LocalizationService.Format(
                    "L.NetTool.HostNameTooLongDetail", target.Length, MaxHostNameLength)
            });
            return results;
        }

        try
        {
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(target, cancellationToken).ConfigureAwait(false);
            foreach (IPAddress address in addresses.OrderBy(item => item.AddressFamily))
            {
                results.Add(new NetworkQueryResult
                {
                    Category = address.AddressFamily == AddressFamily.InterNetwork ? "IPv4" : "IPv6",
                    Value = address.ToString(),
                    Detail = Core.LocalizationService.Get("L.NetTool.TtlNote")
                });
            }

            if (results.Count == 0)
            {
                results.Add(new NetworkQueryResult
                {
                    Category = Core.LocalizationService.Get("L.NetTool.Category.Resolve"),
                    Value = Core.LocalizationService.Get("L.NetTool.NoResult"),
                    Detail = Core.LocalizationService.Get("L.NetTool.NoResultDetail")
                });
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (SocketException exception)
        {
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Get("L.NetTool.ResolveFailed"),
                Detail = DescribeSocketError(exception)
            });
        }

        return results;
    }

    /// <summary>反向 DNS：IP → 主机名。</summary>
    public async Task<List<NetworkQueryResult>> ReverseLookupAsync(string ip, CancellationToken cancellationToken)
    {
        List<NetworkQueryResult> results = new();
        if (!IPAddress.TryParse(ip?.Trim(), out IPAddress? address))
        {
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Get("L.NetTool.NotAnIp"),
                Detail = Core.LocalizationService.Get("L.NetTool.NotAnIpDetail")
            });
            return results;
        }

        try
        {
            // 反向解析没有带取消令牌的重载，用 WaitAsync 套一层。
            IPHostEntry entry = await Dns.GetHostEntryAsync(address.ToString())
                .WaitAsync(cancellationToken).ConfigureAwait(false);

            string hostName = entry.HostName?.Trim() ?? string.Empty;

            // .NET 在无 PTR 记录时会"成功"返回，HostName 直接就是输入的 IP，
            // 此时不能显示成主机名 —— 那是把查询失败伪装成结果。
            if (hostName.Length == 0 || hostName == address.ToString())
            {
                results.Add(new NetworkQueryResult
                {
                    Category = Core.LocalizationService.Get("L.NetTool.Category.Ptr"),
                    Value = Core.LocalizationService.Get("L.NetTool.NoPtr"),
                    Detail = Core.LocalizationService.Get("L.NetTool.NoPtrDetail")
                });
                return results;
            }

            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Ptr"),
                Value = hostName
            });

            foreach (string alias in entry.Aliases)
            {
                results.Add(new NetworkQueryResult
                {
                    Category = Core.LocalizationService.Get("L.NetTool.Category.Alias"),
                    Value = alias
                });
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (SocketException exception)
        {
            // HostNotFound 才是"确实没有记录"；其他错误（网络不通、DNS 不可达）
            // 不能报成"无 PTR 记录"，那是把查询失败伪装成结论。
            bool noRecord = exception.SocketErrorCode is SocketError.HostNotFound
                or SocketError.NoData;

            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get(noRecord
                    ? "L.NetTool.Category.Ptr"
                    : "L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Get(noRecord
                    ? "L.NetTool.NoPtr"
                    : "L.NetTool.ReverseFailed"),
                Detail = DescribeSocketError(exception)
            });
        }

        return results;
    }

    /// <summary>查询 MX 记录。通过 DNS over HTTPS 查询公共解析服务。</summary>
    public Task<List<NetworkQueryResult>> QueryMxAsync(string domain, CancellationToken cancellationToken) =>
        QueryDnsAsync(domain, TypeMx, "MX", cancellationToken);

    /// <summary>查询 NS 记录，用于确认权威服务器。</summary>
    public Task<List<NetworkQueryResult>> QueryNsAsync(string domain, CancellationToken cancellationToken) =>
        QueryDnsAsync(domain, TypeNs, "NS", cancellationToken);

    /// <summary>
    /// 通用 DNS 查询。
    ///
    /// 结果分类必须按 <c>type</c> 过滤：DoH 的 <c>Answer</c> 里除了所查类型，
    /// 还会包含解析链上的 CNAME、DNSSEC 的 RRSIG 等 ——
    /// 实测 <c>www.github.com</c> 查 MX 会同时返回 <c>type=5 data=github.com.</c>，
    /// 不过滤就会把它当成一条 MX 记录显示出来。
    /// </summary>
    private async Task<List<NetworkQueryResult>> QueryDnsAsync(
        string domain, int recordType, string label, CancellationToken cancellationToken)
    {
        List<NetworkQueryResult> results = new();
        string name = domain?.Trim() ?? string.Empty;
        if (name.Length == 0)
        {
            return results;
        }

        if (name.Length > MaxHostNameLength)
        {
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Get("L.NetTool.DomainTooLong"),
                Detail = Core.LocalizationService.Format(
                    "L.NetTool.HostNameTooLongDetail", name.Length, MaxHostNameLength)
            });
            return results;
        }

        try
        {
            string url = $"{DohEndpoint}?name={Uri.EscapeDataString(name)}&type={label}";
            using HttpRequestMessage request = new(HttpMethod.Get, url);
            request.Headers.Add("Accept", "application/dns-json");

            using HttpResponseMessage response = await _http
                .SendAsync(request, cancellationToken).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                results.Add(new NetworkQueryResult
                {
                    Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                    Value = Core.LocalizationService.Format("L.NetTool.QueryFailed", label),
                    Detail = Core.LocalizationService.Format(
                        "L.NetTool.QueryHttpFailed", (int)response.StatusCode)
                });
                return results;
            }

            string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            using JsonDocument document = JsonDocument.Parse(body);
            JsonElement root = document.RootElement;

            int dnsStatus = ReadInt(root, "Status", DnsStatusNoError);

            if (dnsStatus == DnsStatusNxDomain)
            {
                results.Add(new NetworkQueryResult
                {
                    Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                    Value = Core.LocalizationService.Get("L.NetTool.NxDomain"),
                    Detail = Core.LocalizationService.Format("L.NetTool.NxDomainDetail", name)
                });
                return results;
            }

            List<string> matched = new();
            List<string> skipped = new();

            if (root.TryGetProperty("Answer", out JsonElement answers)
                && answers.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement answer in answers.EnumerateArray())
                {
                    int typeValue = ReadInt(answer, "type", -1);

                    string data = answer.TryGetProperty("data", out JsonElement dataElement)
                        ? (dataElement.GetString() ?? string.Empty).Trim()
                        : string.Empty;

                    if (data.Length == 0)
                    {
                        continue;
                    }

                    if (typeValue == recordType)
                    {
                        matched.Add(data);
                    }
                    else
                    {
                        string typeText = typeValue >= 0
                            ? typeValue.ToString(CultureInfo.InvariantCulture)
                            : "?";

                        skipped.Add($"type={typeText} {data}");
                    }
                }
            }

            foreach (string data in matched)
            {
                results.Add(new NetworkQueryResult { Category = label, Value = data });
            }

            if (matched.Count == 0)
            {
                results.Add(new NetworkQueryResult
                {
                    Category = label,
                    Value = Core.LocalizationService.Format("L.NetTool.NoRecords", label),
                    Detail = skipped.Count > 0
                        ? Core.LocalizationService.Format(
                            "L.NetTool.NoRecordsOtherTypes", string.Join("；", skipped))
                        : label == "MX"
                            ? Core.LocalizationService.Get("L.NetTool.NoMailHint")
                            : Core.LocalizationService.Get("L.NetTool.NoNsHint")
                });
            }
            else if (skipped.Count > 0)
            {
                // 把被过滤掉的记录如实说明，避免用户以为漏查。
                results.Add(new NetworkQueryResult
                {
                    Category = Core.LocalizationService.Get("L.NetTool.Category.Note"),
                    Value = Core.LocalizationService.Format(
                        "L.NetTool.SkippedRecords", skipped.Count, label),
                    Detail = string.Join("；", skipped)
                });
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (TaskCanceledException)
        {
            // 走到这里说明不是用户取消，而是 HttpClient.Timeout 到期。
            // TaskCanceledException 继承自 OperationCanceledException，
            // 若不在上面用 when 过滤，超时会被当成"用户已取消"向上抛。
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Format("L.NetTool.QueryTimeout", label),
                Detail = Core.LocalizationService.Format(
                    "L.NetTool.QueryTimeoutDetail", _http.Timeout.TotalSeconds)
            });
        }
        catch (Exception exception) when (exception is HttpRequestException or JsonException)
        {
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Format("L.NetTool.QueryFailed", label),
                Detail = exception.Message
            });
        }

        return results;
    }

    /// <summary>读取整数属性，缺失或类型不符时返回 <paramref name="fallback"/>。</summary>
    private static int ReadInt(JsonElement element, string property, int fallback) =>
        element.TryGetProperty(property, out JsonElement value)
        && value.TryGetInt32(out int parsed)
            ? parsed
            : fallback;

    /// <summary>获取本机网络信息：主机名、各网卡地址。</summary>
    public List<NetworkQueryResult> GetLocalInfo()
    {
        List<NetworkQueryResult> results = new()
        {
            new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.HostName"),
                Value = Environment.MachineName
            },
            new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.LogonUser"),
                Value = $"{Environment.UserDomainName}\\{Environment.UserName}"
            }
        };

        try
        {
            foreach (System.Net.NetworkInformation.NetworkInterface nic
                     in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up
                    || nic.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                foreach (System.Net.NetworkInformation.UnicastIPAddressInformation address
                         in nic.GetIPProperties().UnicastAddresses)
                {
                    if (address.Address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        results.Add(new NetworkQueryResult
                        {
                            Category = Core.LocalizationService.Get("L.NetTool.Category.LocalAddress"),
                            Value = address.Address.ToString(),
                            Detail = Core.LocalizationService.Format(
                                "L.NetTool.NicMask", nic.Name, address.IPv4Mask)
                        });
                    }
                }
            }
        }
        catch (Exception exception) when (exception is System.Net.NetworkInformation.NetworkInformationException
                                              or NotSupportedException)
        {
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Get("L.NetTool.LocalInfoFailed"),
                Detail = exception.Message
            });
        }

        return results;
    }

    /// <summary>获取 HTTP 响应头，用于快速确认服务类型。</summary>
    public async Task<List<NetworkQueryResult>> GetHttpHeadersAsync(string url, CancellationToken cancellationToken)
    {
        List<NetworkQueryResult> results = new();
        string target = url?.Trim() ?? string.Empty;
        if (target.Length == 0)
        {
            return results;
        }

        if (!target.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            && !target.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            target = "http://" + target;
        }

        // 先自己校验一次 URI。实测 HttpClient 对 "abc:def:ghi" 这类输入抛的是
        // UriFormatException 而不是 HttpRequestException，只 catch 后者会把
        // 英文原文 "Invalid port specified." 直接糊到界面上。
        if (!Uri.TryCreate(target, UriKind.Absolute, out Uri? parsed)
            || (parsed.Scheme != Uri.UriSchemeHttp && parsed.Scheme != Uri.UriSchemeHttps))
        {
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Get("L.NetTool.BadUrl"),
                Detail = Core.LocalizationService.Get("L.NetTool.BadUrlDetail")
            });
            return results;
        }

        try
        {
            using HttpResponseMessage response = await SendHeadAsync(target, cancellationToken)
                .ConfigureAwait(false);

            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Status"),
                Value = $"{(int)response.StatusCode} {response.ReasonPhrase}"
            });

            string headerCategory = Core.LocalizationService.Get("L.NetTool.Category.Header");

            foreach (KeyValuePair<string, IEnumerable<string>> header in response.Headers)
            {
                results.Add(new NetworkQueryResult
                {
                    Category = headerCategory,
                    Value = header.Key,
                    Detail = string.Join(", ", header.Value)
                });
            }

            // Content-* 头挂在 Content.Headers 上，response.Headers 里读不到。
            foreach (KeyValuePair<string, IEnumerable<string>> header in response.Content.Headers)
            {
                results.Add(new NetworkQueryResult
                {
                    Category = headerCategory,
                    Value = header.Key,
                    Detail = string.Join(", ", header.Value)
                });
            }

            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Server"),
                Value = string.IsNullOrWhiteSpace(response.Headers.Server?.ToString())
                    ? Core.LocalizationService.Get("L.NetTool.NoServerHeader")
                    : response.Headers.Server!.ToString()
            });
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (TaskCanceledException)
        {
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Get("L.NetTool.RequestTimeout"),
                Detail = Core.LocalizationService.Format(
                    "L.NetTool.RequestTimeoutDetail", _http.Timeout.TotalSeconds)
            });
        }
        catch (HttpRequestException exception)
        {
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Get("L.NetTool.RequestFailed"),
                Detail = exception.Message
            });
        }
        catch (UriFormatException)
        {
            // 兜底：按字符串前缀判断通过的输入，仍可能在内部拼接时才暴露格式问题。
            results.Add(new NetworkQueryResult
            {
                Category = Core.LocalizationService.Get("L.NetTool.Category.Error"),
                Value = Core.LocalizationService.Get("L.NetTool.BadUrl"),
                Detail = Core.LocalizationService.Get("L.NetTool.BadUrlDetail")
            });
        }

        return results;
    }

    /// <summary>
    /// 先发 HEAD；某些服务器对 HEAD 返回 405 / 501，此时用 GET 但只读响应头
    /// （<see cref="HttpCompletionOption.ResponseHeadersRead"/> 不会下载正文）。
    /// </summary>
    private async Task<HttpResponseMessage> SendHeadAsync(string url, CancellationToken cancellationToken)
    {
        using HttpRequestMessage head = new(HttpMethod.Head, url);
        HttpResponseMessage response = await _http
            .SendAsync(head, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        if (response.StatusCode is HttpStatusCode.MethodNotAllowed or HttpStatusCode.NotImplemented)
        {
            response.Dispose();
            using HttpRequestMessage get = new(HttpMethod.Get, url);
            return await _http
                .SendAsync(get, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
        }

        return response;
    }

    /// <summary>
    /// 把 SocketException 翻译成有诊断价值的说明。
    /// <c>SocketErrorCode.ToString()</c> 与 Message 常常只说"未知的主机"，
    /// 分辨不出是域名不存在还是 DNS 服务器不可达。
    /// </summary>
    internal static string DescribeSocketError(SocketException exception) => exception.SocketErrorCode switch
    {
        SocketError.HostNotFound => Core.LocalizationService.Get("L.NetTool.Socket.HostNotFound"),
        SocketError.NoData => Core.LocalizationService.Get("L.NetTool.Socket.NoData"),
        SocketError.TryAgain => Core.LocalizationService.Get("L.NetTool.Socket.TryAgain"),
        SocketError.NoRecovery => Core.LocalizationService.Get("L.NetTool.Socket.NoRecovery"),
        _ => $"{exception.SocketErrorCode}：{exception.Message}"
    };

    /// <summary>本机 DNS 是否可用（供界面提示，非必需）。</summary>
    internal static string DescribeDnsEnvironment()
    {
        try
        {
            IPHostEntry entry = Dns.GetHostEntry(Environment.MachineName);
            return entry.AddressList.Length > 0
                ? Core.LocalizationService.Get("L.NetTool.DnsSelfTestOk")
                : Core.LocalizationService.Get("L.NetTool.DnsSelfTestNoAddress");
        }
        catch (SocketException exception)
        {
            Debug.WriteLine($"DNS 环境检查失败: {exception.Message}");
            return Core.LocalizationService.Format(
                "L.NetTool.DnsSelfTestFailed", DescribeSocketError(exception));
        }
    }
}
