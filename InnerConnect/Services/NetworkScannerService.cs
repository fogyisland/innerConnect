using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 扫描结果 + 是否被用户取消。取消时依然返回已完成的探测结果，
/// 避免“扫了几千个地址，点一下停止就全部丢失、也没有落库”。
/// </summary>
public sealed class ScanOutcome<T>
{
    public List<T> Items { get; init; } = new();

    public bool IsCanceled { get; init; }

    public int ScannedCount { get; init; }

    public int TotalCount { get; init; }
}

/// <summary>
/// 主机存活探测与端口扫描。所有探测均受超时与取消令牌约束，并通过并发度限制避免资源耗尽。
/// </summary>
public sealed class NetworkScannerService
{
    private readonly SettingsService _settings;

    public NetworkScannerService(SettingsService settings)
    {
        _settings = settings;
    }

    /// <summary>
    /// 逐主机探测：先 Ping；Ping 不通时检测 22/3389 端口。Ping 通时也检测端口以填充状态标志。
    /// 只有 Ping 通或至少有一个端口开放时才返回结果。
    /// </summary>
    public async Task<ScanOutcome<HostInfo>> ScanHostsAsync(
        IEnumerable<string> hosts,
        IProgress<ScanProgress> progress,
        CancellationToken cancellationToken)
    {
        List<string> targets = hosts.ToList();
        progress.Report(new ScanProgress { Total = targets.Count, Message = "正在初始化扫描..." });

        ConcurrentBag<HostInfo> found = new();
        int scanned = 0;
        int foundCount = 0;
        bool canceled = false;

        ParallelOptions options = new()
        {
            // MaxDegreeOfParallelism 必须 >= 1，否则 Parallel 直接抛异常。
            MaxDegreeOfParallelism = Math.Max(1, _settings.Current.MaxConcurrency),
            // 必须显式传取消令牌，否则“停止”按钮无法中断正在执行的 ForEachAsync。
            CancellationToken = cancellationToken
        };

        try
        {
            await Parallel.ForEachAsync(targets, options, async (target, token) =>
            {
                // 每个目标单独建联合令牌：既响应“停止”按钮，也响应本目标的超时。
                using CancellationTokenSource timeout =
                    CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(Math.Max(1000, _settings.Current.PingTimeoutMs * 3));

                HostInfo? host;
                try
                {
                    host = await ProbeHostAsync(target, timeout.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // 单个目标超时：算扫过但未发现，不中断整个扫描。
                    if (token.IsCancellationRequested)
                    {
                        throw;
                    }

                    host = null;
                }

                if (host is not null)
                {
                    found.Add(host);
                    Interlocked.Increment(ref foundCount);
                }

                int completed = Interlocked.Increment(ref scanned);
                progress.Report(new ScanProgress
                {
                    Total = targets.Count,
                    Scanned = completed,
                    Found = foundCount,
                    Current = target,
                    Message = $"已扫描 {completed}/{targets.Count}，发现 {foundCount} 台"
                });
            }).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            canceled = true;
        }

        return new ScanOutcome<HostInfo>
        {
            Items = found.OrderBy(item => IpSortKey(item.IpAddress)).ToList(),
            IsCanceled = canceled,
            ScannedCount = scanned,
            TotalCount = targets.Count
        };
    }

    /// <summary>
    /// 对给定主机列表与端口列表做笛卡尔积扫描。
    ///
    /// 并发单位是“主机×端口”这一个待测组合，而不是“主机”。
    /// 否则只扫一台主机的几千个端口时并发度恒为 1，速度慢到不可用。
    /// </summary>
    public async Task<ScanOutcome<PortScanResult>> ScanPortsAsync(
        IEnumerable<string> hosts,
        IReadOnlyList<int> ports,
        IProgress<ScanProgress> progress,
        CancellationToken cancellationToken)
    {
        List<string> targets = hosts.ToList();
        int total = targets.Count * ports.Count;
        progress.Report(new ScanProgress { Total = total, Message = "正在初始化端口扫描..." });

        // 先把全部组合摊平，才能让每个“主机+端口”独立占用一个并发槽位。
        List<(string Host, int Port)> pairs = new(total);
        foreach (string host in targets)
        {
            foreach (int port in ports)
            {
                pairs.Add((host, port));
            }
        }

        ConcurrentBag<PortScanResult> results = new();
        int scanned = 0;
        int foundCount = 0;
        bool canceled = false;

        ParallelOptions options = new()
        {
            MaxDegreeOfParallelism = Math.Max(1, _settings.Current.MaxConcurrency),
            CancellationToken = cancellationToken
        };

        try
        {
            await Parallel.ForEachAsync(pairs, options, async (pair, token) =>
            {
                bool isOpen = await IsPortOpenAsync(
                    pair.Host, pair.Port, _settings.Current.PortTimeoutMs, token).ConfigureAwait(false);

                results.Add(new PortScanResult
                {
                    IpAddress = pair.Host,
                    Port = pair.Port,
                    IsOpen = isOpen,
                    Service = PortScanResult.GetServiceName(pair.Port)
                });

                if (isOpen)
                {
                    Interlocked.Increment(ref foundCount);
                }

                int completed = Interlocked.Increment(ref scanned);
                progress.Report(new ScanProgress
                {
                    Total = total,
                    Scanned = completed,
                    Found = foundCount,
                    Current = $"{pair.Host}:{pair.Port}",
                    Message = $"已检测 {completed}/{total}，开放 {foundCount} 个端口"
                });
            }).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            canceled = true;
        }

        return new ScanOutcome<PortScanResult>
        {
            Items = results.OrderBy(item => IpSortKey(item.IpAddress)).ThenBy(item => item.Port).ToList(),
            IsCanceled = canceled,
            ScannedCount = scanned,
            TotalCount = total
        };
    }

    private async Task<HostInfo?> ProbeHostAsync(string target, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        bool isAlive = await PingAsync(target, _settings.Current.PingTimeoutMs).ConfigureAwait(false);

        // 端口探测用 ping 之外的时间预算，避免主机不在线时三个探测串行累加到超时。
        // 只关心 22 / 3389 / 23 这三个能建立远程连接的端口：
        // 其他端口（如 80/445）即使开放，本程序也没有对应的连接方式。
        Task<bool> sshTask = IsPortOpenAsync(target, 22, _settings.Current.PortTimeoutMs, cancellationToken);
        Task<bool> rdpTask = IsPortOpenAsync(target, 3389, _settings.Current.PortTimeoutMs, cancellationToken);
        Task<bool> telnetTask = IsPortOpenAsync(target, 23, _settings.Current.PortTimeoutMs, cancellationToken);
        await Task.WhenAll(sshTask, rdpTask, telnetTask).ConfigureAwait(false);
        bool port22Open = sshTask.Result;
        bool port3389Open = rdpTask.Result;
        bool port23Open = telnetTask.Result;

        // 关键：只有 22 / 3389 / 23 至少一个可达才收录。
        // 仅 ping 通但三个端口全不通的主机，既连不上、也判断不出系统，
        // 收录进来只会让「全部主机」列表变脏，而且没有任何可执行的操作。
        if (!port22Open && !port3389Open && !port23Open)
        {
            return null;
        }

        // 只有 Ping 通才做反向解析：解析一个不在线的主机纯属浪费超时预算。
        string hostname = isAlive
            ? await ResolveHostNameAsync(target, cancellationToken).ConfigureAwait(false)
            : string.Empty;

        return new HostInfo
        {
            IpAddress = target,
            Hostname = hostname,
            IsAlive = isAlive,
            IsPort22Open = port22Open,
            IsPort3389Open = port3389Open,
            IsPort23Open = port23Open,
            DiscoveredByScan = true,
            SystemType = SystemTypes.InferFromPorts(port22Open, port3389Open),
            LastSeen = DateTime.Now
        };
    }

    private static async Task<bool> PingAsync(string target, int timeoutMs)
    {
        try
        {
            using Ping ping = new();
            PingReply reply = await ping.SendPingAsync(target, timeoutMs).ConfigureAwait(false);
            return reply.Status == IPStatus.Success;
        }
        catch (PingException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private async Task<string> ResolveHostNameAsync(string target, CancellationToken cancellationToken)
    {
        try
        {
            Task<IPHostEntry> resolveTask = Dns.GetHostEntryAsync(target);
            Task completed = await Task.WhenAny(
                resolveTask, Task.Delay(_settings.Current.DnsTimeoutMs, cancellationToken)).ConfigureAwait(false);

            if (completed == resolveTask && resolveTask.Status == TaskStatus.RanToCompletion)
            {
                return resolveTask.Result.HostName;
            }

            // 超时的解析任务不 await，避免未观察异常；这里主动观察掉。
            _ = resolveTask.ContinueWith(
                task => _ = task.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted,
                TaskScheduler.Default);
            return string.Empty;
        }
        catch (OperationCanceledException)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            return string.Empty;
        }
        catch (SocketException)
        {
            return string.Empty;
        }
        catch (ArgumentException)
        {
            return string.Empty;
        }
    }

    private static async Task<bool> IsPortOpenAsync(string target, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeoutMs);
        try
        {
            using TcpClient client = new();
            await client.ConnectAsync(target, port, timeoutSource.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (SocketException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static uint IpSortKey(string value)
    {
        if (!IPAddress.TryParse(value, out IPAddress? address))
        {
            return 0;
        }

        byte[] bytes = address.GetAddressBytes();
        return bytes.Length == 4
            ? ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3]
            : 0;
    }
}
