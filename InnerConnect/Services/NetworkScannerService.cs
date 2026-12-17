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
    /// <summary>
    /// 进度上报的最小间隔。扫描 6 万地址时每条都 Report 会产生数万次 UI 调度，
    /// 界面线程忙于刷新进度条，反而看不到结果。按时间和百分比双重节流：
    /// 时间到了、或已跨过 1% 的台阶，才真正上报一次。
    /// </summary>
    private static readonly TimeSpan ProgressInterval = TimeSpan.FromMilliseconds(120);

    private readonly SettingsService _settings;
    private readonly MacAddressService _macService = new();
    private readonly ServiceFingerprintService _fingerprintService = new();

    public NetworkScannerService(SettingsService settings)
    {
        _settings = settings;
    }

    /// <summary>
    /// 进度节流器：time gate + 百分比台阶。最终一条由调用方强制上报，保证 100% 不会丢。
    /// 并发调用来自多个线程，因此内部用锁串行化。
    /// </summary>
    private sealed class ProgressThrottle
    {
        private readonly object _gate = new();
        private long _lastTicks;
        private int _lastPercent = -1;

        public bool ShouldReport(int completed, int total)
        {
            int percent = total <= 0 ? 100 : (int)(completed * 100L / total);

            lock (_gate)
            {
                long now = Environment.TickCount64;
                bool timeReached = now - _lastTicks >= ProgressInterval.TotalMilliseconds;
                bool stepReached = percent != _lastPercent;

                // 两个条件任一满足就上报：时间到了保证慢速扫描也有反馈，
                // 百分比跨台阶保证快速扫描的进度跟得上。上限被"最多 100 个台阶"
                // 和"每 120ms 一次"双重约束，不会产生海量刷新。
                if (timeReached || stepReached)
                {
                    _lastTicks = now;
                    _lastPercent = percent;
                    return true;
                }

                return false;
            }
        }
    }

    /// <summary>
    /// 逐主机探测：先 Ping（用于填充在线状态与反解主机名），再检测 22 / 3389 / 23。
    /// 收录规则只看端口：三个端口至少一个可达才返回结果，仅 Ping 通不收录
    /// （这类主机连不上、也判断不出系统，收录只会污染列表）。
    /// </summary>
    public async Task<ScanOutcome<HostInfo>> ScanHostsAsync(
        IEnumerable<string> hosts,
        IProgress<ScanProgress> progress,
        CancellationToken cancellationToken)
    {
        List<string> targets = hosts.ToList();
        progress.Report(new ScanProgress { Total = targets.Count, Message = Core.LocalizationService.Get("L.Scan.InitHostScan") });

        ConcurrentBag<HostInfo> found = new();
        int scanned = 0;
        int foundCount = 0;
        bool canceled = false;
        ProgressThrottle throttle = new();

        // 待上报的新主机缓冲：进度回调本身按时间节流，
        // 这里把"自上次上报以来发现的主机"一起带出去，界面就能边扫边显示。
        // 用锁而不是无锁队列，是因为取出时要求"清空并切片"这一操作原子完成，
        // 否则会漏掉或重复上报同一台主机。
        object pendingGate = new();
        List<HostInfo> pending = new();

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
                // 预算 = Ping + 端口探测 + 指纹探测（三者串行发生）+ 余量。
                // 只按 Ping 的倍数给会把时间卡得太紧，导致指纹阶段被误判成超时，
                // 反而让主机显示成"没有系统信息"。
                using CancellationTokenSource timeout =
                    CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(ComputePerHostBudget());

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

                    lock (pendingGate)
                    {
                        pending.Add(host);
                    }
                }

                int completed = Interlocked.Increment(ref scanned);
                if (throttle.ShouldReport(completed, targets.Count))
                {
                    List<HostInfo> batch;
                    lock (pendingGate)
                    {
                        batch = pending.ToList();
                        pending.Clear();
                    }

                    progress.Report(new ScanProgress
                    {
                        Total = targets.Count,
                        Scanned = completed,
                        Found = foundCount,
                        Current = target,
                        NewHosts = batch,
                        Message = Core.LocalizationService.Format("L.Scan.HostProgress", completed, targets.Count, foundCount)
                    });
                }
            }).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            canceled = true;
        }

        // 收尾上报一次：节流可能吞掉最后几条，缺了这一条进度条会停在 99% 之前。
        // 同时把缓冲区里还没上报的主机一起带出去，避免最后几台在扫描期间不显示。
        List<HostInfo> tail;
        lock (pendingGate)
        {
            tail = pending.ToList();
            pending.Clear();
        }

        progress.Report(new ScanProgress
        {
            Total = targets.Count,
            Scanned = scanned,
            Found = foundCount,
            Current = string.Empty,
            NewHosts = tail,
            Message = canceled
                ? Core.LocalizationService.Format("L.Scan.HostStopped", scanned, targets.Count, foundCount)
                : Core.LocalizationService.Format("L.Scan.HostDone", targets.Count, foundCount)
        });

        return new ScanOutcome<HostInfo>
        {
            Items = AttachMacAddresses(found.OrderBy(item => IpSortKey(item.IpAddress)).ToList()),
            IsCanceled = canceled,
            ScannedCount = scanned,
            TotalCount = targets.Count
        };
    }

    /// <summary>
    /// 给扫描结果补上 MAC 地址与厂商。
    ///
    /// 必须在所有探测结束后**统一读一次** ARP 表：
    /// 探测过程中随时读，表里还没记录对方（或记录的是过期项），
    /// 而且并发读取没有意义。探测完成后本机 ARP 缓存已包含刚通信过的主机。
    ///
    /// 跨网段目标不会出现在 ARP 表里（协议限制），此时 MAC 留空，
    /// 界面显示为空而不是编造。
    /// </summary>
    private List<HostInfo> AttachMacAddresses(List<HostInfo> hosts)
    {
        if (hosts.Count == 0)
        {
            return hosts;
        }

        Dictionary<string, string> arp = _macService.GetArpTable();
        if (arp.Count == 0)
        {
            return hosts;
        }

        foreach (HostInfo host in hosts)
        {
            if (!arp.TryGetValue(host.IpAddress, out string? mac) || string.IsNullOrEmpty(mac))
            {
                continue;
            }

            host.MacAddress = mac;
            host.MacVendor = _macService.LookupVendor(mac);
        }

        return hosts;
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
        progress.Report(new ScanProgress { Total = total, Message = Core.LocalizationService.Get("L.Scan.InitPortScan") });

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
        ProgressThrottle throttle = new();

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
                if (throttle.ShouldReport(completed, total))
                {
                    progress.Report(new ScanProgress
                    {
                        Total = total,
                        Scanned = completed,
                        Found = foundCount,
                        Current = $"{pair.Host}:{pair.Port}",
                        Message = Core.LocalizationService.Format("L.Scan.PortProgress", completed, total, foundCount)
                    });
                }
            }).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            canceled = true;
        }

        progress.Report(new ScanProgress
        {
            Total = total,
            Scanned = scanned,
            Found = foundCount,
            Current = string.Empty,
            Message = canceled
                ? Core.LocalizationService.Format("L.Scan.PortStopped", scanned, total, foundCount)
                : Core.LocalizationService.Format("L.Scan.PortDone", total, foundCount)
        });

        return new ScanOutcome<PortScanResult>
        {
            Items = results.OrderBy(item => IpSortKey(item.IpAddress)).ThenBy(item => item.Port).ToList(),
            IsCanceled = canceled,
            ScannedCount = scanned,
            TotalCount = total
        };
    }

    /// <summary>
    /// 单个目标的探测时间预算。
    ///
    /// 探测分三段串行：Ping → 三端口并发探测 → 已开放端口的指纹抓取。
    /// 每段各自有超时，总预算必须覆盖三段之和，否则最后一段会被外层
    /// 的联合令牌提前取消，表现为"端口开着但没有任何系统信息"。
    /// </summary>
    private int ComputePerHostBudget()
    {
        int ping = Math.Max(300, _settings.Current.PingTimeoutMs);
        int portProbe = Math.Max(300, _settings.Current.PortTimeoutMs);
        int fingerprint = Math.Clamp(_settings.Current.PortTimeoutMs, 400, 1500);

        // 三端口并发算一段，指纹也并发算一段；末尾留 500ms 余量给 DNS 反解等。
        return ping + portProbe + fingerprint + 500;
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
        // Task.WhenAll 已完成后取 Result 不会阻塞，这里只是从已结束的任务里读值。
        bool port22Open = await sshTask.ConfigureAwait(false);
        bool port3389Open = await rdpTask.ConfigureAwait(false);
        bool port23Open = await telnetTask.ConfigureAwait(false);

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

        // 端口探测只能说明"这个端口开着"，说不出是什么系统、什么服务。
        // 对已确认开放的端口再抓一次 banner，把结果落到 Fingerprint 与 SystemType。
        // 只探测已开放的端口，不额外扩大探测面，也不会拖慢不可达主机。
        List<ServiceFingerprint> fingerprints = await CollectFingerprintsAsync(
            target, port22Open, port3389Open, port23Open, cancellationToken).ConfigureAwait(false);

        return new HostInfo
        {
            IpAddress = target,
            Hostname = hostname,
            IsAlive = isAlive,
            IsPort22Open = port22Open,
            IsPort3389Open = port3389Open,
            IsPort23Open = port23Open,
            DiscoveredByScan = true,
            SystemType = ResolveSystemType(port22Open, port3389Open, fingerprints),
            Fingerprint = ComposeFingerprint(fingerprints),
            Fingerprints = fingerprints,
            LastSeen = DateTime.Now
        };
    }

    /// <summary>
    /// 对已开放的端口并发抓取服务指纹。
    ///
    /// 超时取「设置里的端口超时」与 CAP 的较小值：banner 探测是锦上添花，
    /// 不该因为某台主机不响应而把单台探测时长翻三倍。
    /// </summary>
    private async Task<List<ServiceFingerprint>> CollectFingerprintsAsync(
        string target, bool port22Open, bool port3389Open, bool port23Open,
        CancellationToken cancellationToken)
    {
        List<int> openPorts = new(3);
        if (port22Open)
        {
            openPorts.Add(22);
        }

        if (port3389Open)
        {
            openPorts.Add(3389);
        }

        if (port23Open)
        {
            openPorts.Add(23);
        }

        if (openPorts.Count == 0)
        {
            return new List<ServiceFingerprint>();
        }

        int timeout = Math.Clamp(_settings.Current.PortTimeoutMs, 400, 1500);

        List<Task<ServiceFingerprint?>> tasks = openPorts
            .Select(port => _fingerprintService.ProbeAsync(target, port, timeout, cancellationToken))
            .ToList();

        ServiceFingerprint?[] results;
        try
        {
            results = await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // 用户点了「停止」：让上层按"扫描被取消"处理，不吞掉。
            throw;
        }
        catch (Exception exception) when (exception is SocketException
                                              or System.IO.IOException)
        {
            // 本目标的探测超时或连接异常：指纹只是补充信息，
            // 不能因此把已经确认开放端口的主机整个丢弃。
            // 返回空列表，让 SystemType 回落到端口推断。
            return new List<ServiceFingerprint>();
        }

        return results.Where(item => item is not null).Select(item => item!).ToList();
    }

    /// <summary>
    /// 决定写入「系统类型」列的值。
    ///
    /// 优先级：RDP（最确定的 Windows 证据）> 网络设备指纹 > 其余指纹 > 端口推断。
    ///
    /// 「网络设备」要排在通用系统之前：一台路由器通常同时开着 22（dropbear）
    /// 和 23（Telnet），按端口顺序第一个命中的是 SSH，若直接采用就会把
    /// 路由器显示成 Linux 服务器——界面上看着合理，实际是错的。
    /// </summary>
    private static string ResolveSystemType(
        bool port22Open, bool port3389Open, IReadOnlyList<ServiceFingerprint> fingerprints)
    {
        // RDP 是最确定的证据：Windows 远程桌面。即使同时开着 22 也仍然是 Windows。
        if (port3389Open)
        {
            return SystemTypes.Windows;
        }

        // 先找「网络设备」这一类：它是比 Linux/Windows 更具体的结论。
        foreach (ServiceFingerprint fingerprint in fingerprints)
        {
            if (string.Equals(fingerprint.SystemType, SystemTypes.NetworkDevice, StringComparison.Ordinal))
            {
                return SystemTypes.NetworkDevice;
            }
        }

        // 再取第一个非"其他"的结论（端口顺序固定，结果可复现）。
        foreach (ServiceFingerprint fingerprint in fingerprints)
        {
            if (!string.Equals(fingerprint.SystemType, SystemTypes.Other, StringComparison.Ordinal))
            {
                return fingerprint.SystemType;
            }
        }

        return SystemTypes.InferFromPorts(port22Open, port3389Open);
    }

    /// <summary>
    /// 把多个端口的指纹合成一行摘要，写入 HostInfo.Fingerprint。
    /// 形如「SSH 2.0 / OpenSSH 8.9p1 / Ubuntu | Telnet / 提示「login:」」。
    /// </summary>
    private static string ComposeFingerprint(IReadOnlyList<ServiceFingerprint> fingerprints)
    {
        if (fingerprints.Count == 0)
        {
            return string.Empty;
        }

        return string.Join(" | ", fingerprints.Select(item => item.Detail));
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
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // 用户点停止：必须向上传播，不能被记成「端口未开放」。
            throw;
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
