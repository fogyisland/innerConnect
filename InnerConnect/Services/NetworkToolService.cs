using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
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
/// </summary>
public sealed class NetworkToolService
{
    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(10)
    };

    /// <summary>正向解析：域名 → IPv4/IPv6 地址。</summary>
    public async Task<List<NetworkQueryResult>> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        List<NetworkQueryResult> results = new();
        if (string.IsNullOrWhiteSpace(host))
        {
            return results;
        }

        try
        {
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
            foreach (IPAddress address in addresses.OrderBy(item => item.AddressFamily))
            {
                results.Add(new NetworkQueryResult
                {
                    Category = address.AddressFamily == AddressFamily.InterNetwork ? "IPv4" : "IPv6",
                    Value = address.ToString(),
                    Detail = "TTL 与权威解析需在 DNS 服务器上查看"
                });
            }

            if (results.Count == 0)
            {
                results.Add(new NetworkQueryResult { Category = "解析", Value = "无结果" });
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (SocketException exception)
        {
            results.Add(new NetworkQueryResult
            {
                Category = "错误",
                Value = "解析失败",
                Detail = exception.Message
            });
        }

        return results;
    }

    /// <summary>反向 DNS：IP → 主机名。</summary>
    public async Task<List<NetworkQueryResult>> ReverseLookupAsync(string ip, CancellationToken cancellationToken)
    {
        List<NetworkQueryResult> results = new();
        if (!IPAddress.TryParse(ip, out IPAddress? address))
        {
            results.Add(new NetworkQueryResult
            {
                Category = "错误",
                Value = "不是合法的 IP 地址",
                Detail = "请输入形如 192.168.1.10 的地址"
            });
            return results;
        }

        try
        {
            // 反向解析没有带取消令牌的重载，用地址字符串形式调用
            IPHostEntry entry = await Dns.GetHostEntryAsync(ip).WaitAsync(cancellationToken).ConfigureAwait(false);
            results.Add(new NetworkQueryResult
            {
                Category = "PTR",
                Value = string.IsNullOrEmpty(entry.HostName) ? "无记录" : entry.HostName
            });

            foreach (string alias in entry.Aliases)
            {
                results.Add(new NetworkQueryResult { Category = "别名", Value = alias });
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (SocketException exception)
        {
            results.Add(new NetworkQueryResult
            {
                Category = "结果",
                Value = "无 PTR 记录",
                Detail = exception.Message
            });
        }

        return results;
    }

    /// <summary>查询 MX 记录。使用系统 DNS 解析器，无记录时给出明确提示。</summary>
    public async Task<List<NetworkQueryResult>> QueryMxAsync(string domain, CancellationToken cancellationToken)
    {
        List<NetworkQueryResult> results = new();
        if (string.IsNullOrWhiteSpace(domain))
        {
            return results;
        }

        // .NET 没有内置 MX 查询，这里通过 DNS over HTTPS 查询公共解析服务。
        try
        {
            string url = $"https://cloudflare-dns.com/dns-query?name={Uri.EscapeDataString(domain)}&type=MX";
            using HttpRequestMessage request = new(HttpMethod.Get, url);
            request.Headers.Add("Accept", "application/dns-json");

            using HttpResponseMessage response = await Http.SendAsync(request, cancellationToken).ConfigureAwait(false);
            string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

            using JsonDocument document = JsonDocument.Parse(body);
            JsonElement root = document.RootElement;

            if (root.TryGetProperty("Answer", out JsonElement answers))
            {
                foreach (JsonElement answer in answers.EnumerateArray())
                {
                    string data = answer.TryGetProperty("data", out JsonElement dataElement)
                        ? dataElement.GetString() ?? string.Empty
                        : string.Empty;
                    results.Add(new NetworkQueryResult { Category = "MX", Value = data });
                }
            }

            if (results.Count == 0)
            {
                results.Add(new NetworkQueryResult
                {
                    Category = "MX",
                    Value = "未查询到 MX 记录",
                    Detail = "该域可能不收邮件，或使用 A 记录回落"
                });
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (exception is HttpRequestException or JsonException or TaskCanceledException)
        {
            results.Add(new NetworkQueryResult
            {
                Category = "错误",
                Value = "MX 查询失败",
                Detail = exception.Message
            });
        }

        return results;
    }

    /// <summary>查询 NS 记录，用于确认权威服务器。</summary>
    public async Task<List<NetworkQueryResult>> QueryNsAsync(string domain, CancellationToken cancellationToken)
    {
        List<NetworkQueryResult> results = new();
        if (string.IsNullOrWhiteSpace(domain))
        {
            return results;
        }

        try
        {
            string url = $"https://cloudflare-dns.com/dns-query?name={Uri.EscapeDataString(domain)}&type=NS";
            using HttpRequestMessage request = new(HttpMethod.Get, url);
            request.Headers.Add("Accept", "application/dns-json");

            using HttpResponseMessage response = await Http.SendAsync(request, cancellationToken).ConfigureAwait(false);
            string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

            using JsonDocument document = JsonDocument.Parse(body);
            if (document.RootElement.TryGetProperty("Answer", out JsonElement answers))
            {
                foreach (JsonElement answer in answers.EnumerateArray())
                {
                    string data = answer.TryGetProperty("data", out JsonElement dataElement)
                        ? dataElement.GetString() ?? string.Empty
                        : string.Empty;
                    results.Add(new NetworkQueryResult { Category = "NS", Value = data });
                }
            }

            if (results.Count == 0)
            {
                results.Add(new NetworkQueryResult { Category = "NS", Value = "未查询到 NS 记录" });
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (exception is HttpRequestException or JsonException or TaskCanceledException)
        {
            results.Add(new NetworkQueryResult
            {
                Category = "错误",
                Value = "NS 查询失败",
                Detail = exception.Message
            });
        }

        return results;
    }

    /// <summary>获取本机网络信息：主机名、各网卡地址。</summary>
    public List<NetworkQueryResult> GetLocalInfo()
    {
        List<NetworkQueryResult> results = new()
        {
            new NetworkQueryResult { Category = "主机名", Value = Environment.MachineName },
            new NetworkQueryResult
            {
                Category = "登录用户",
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
                            Category = "本机地址",
                            Value = address.Address.ToString(),
                            Detail = $"{nic.Name}  掩码 {address.IPv4Mask}"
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
                Category = "错误",
                Value = "读取本机网络信息失败",
                Detail = exception.Message
            });
        }

        return results;
    }

    /// <summary>获取 HTTP 响应头，用于快速确认服务类型。</summary>
    public async Task<List<NetworkQueryResult>> GetHttpHeadersAsync(string url, CancellationToken cancellationToken)
    {
        List<NetworkQueryResult> results = new();
        if (string.IsNullOrWhiteSpace(url))
        {
            return results;
        }

        if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            && !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            url = "http://" + url;
        }

        try
        {
            using HttpRequestMessage request = new(HttpMethod.Head, url);
            using HttpResponseMessage response = await Http.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

            results.Add(new NetworkQueryResult
            {
                Category = "状态",
                Value = $"{(int)response.StatusCode} {response.ReasonPhrase}"
            });

            foreach (KeyValuePair<string, IEnumerable<string>> header in response.Headers)
            {
                results.Add(new NetworkQueryResult
                {
                    Category = "响应头",
                    Value = header.Key,
                    Detail = string.Join(", ", header.Value)
                });
            }

            results.Add(new NetworkQueryResult
            {
                Category = "服务器",
                Value = response.Headers.Server.ToString()
            });
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (HttpRequestException exception)
        {
            results.Add(new NetworkQueryResult
            {
                Category = "错误",
                Value = "请求失败",
                Detail = exception.Message
            });
        }

        return results;
    }
}