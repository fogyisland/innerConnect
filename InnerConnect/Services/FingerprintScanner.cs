using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 资产指纹：由 22/3389/445 等端口结果推断系统类型与可能角色，用于补全分组。
/// 只做端口探测，不读取任何业务数据。
///
/// 端口探测必须并发：12 个端口串行、每个最多等 <see cref="SecurityScanOptions.TimeoutMs"/>，
/// 一台不可达主机就要 24 秒（实测黑洞地址 192.0.2.1 = 24.09s），
/// 100 台就是 40 分钟。这里按 <see cref="SecurityScanOptions.Concurrency"/> 限流并发探测，
/// 单主机耗时降到约一个超时周期。
/// </summary>
public sealed class FingerprintScanner
{
    private static readonly (int Port, string Name)[] Probes =
    {
        (22, "SSH"),
        (135, "RPC"),
        (139, "NetBIOS"),
        (445, "SMB"),
        (3389, "RDP"),
        (5985, "WinRM"),
        (80, "HTTP"),
        (443, "HTTPS"),
        (1433, "SQL Server"),
        (3306, "MySQL"),
        (6379, "Redis"),
        (9200, "Elasticsearch")
    };

    private readonly SecurityScanOptions _options;

    /// <summary>
    /// 探测实现。默认走真实 TCP，测试可替换为确定性桩。
    ///
    /// 为什么不直接用真实地址做测试：连不通的地址并不保证连不通 ——
    /// 实测本机访问 192.0.2.1（TEST-NET-1，按 RFC 5737 不可路由）时，
    /// 部分端口会被网络侧的 TCP 拦截设备接受连接，导致"不可达"的假设不成立。
    /// </summary>
    private readonly Func<string, int, int, CancellationToken, Task<bool>> _probe;

    public FingerprintScanner(SecurityScanOptions options)
        : this(options, TcpProbe.IsOpenAsync)
    {
    }

    internal FingerprintScanner(
        SecurityScanOptions options,
        Func<string, int, int, CancellationToken, Task<bool>> probe)
    {
        _options = options;
        _probe = probe;
    }

    public async Task<List<SecurityFinding>> ScanAsync(
        IReadOnlyList<string> targets,
        IProgress<SecurityProgress> progress,
        CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        int completed = 0;
        foreach (string target in targets)
        {
            cancellationToken.ThrowIfCancellationRequested();

            List<int> open = await ProbePortsAsync(target, cancellationToken).ConfigureAwait(false);

            // 端口全不通时仍产出一条记录：它说明「这台主机查过了、确实没有可识别的服务」，
            // 与「模块没跑」是两件事，报告里必须能区分。
            findings.Add(new SecurityFinding
            {
                Module = "资产指纹",
                Target = target,
                Item = open.Count == 0
                    ? "系统推断：未知，角色：未识别"
                    : $"系统推断：{InferSystem(open)}，角色：{InferRole(open)}",
                Severity = SecuritySeverity.Info,
                Evidence = open.Count == 0
                    ? "所有探测端口均不可达。"
                    : "开放端口：" + string.Join(", ", open.Select(port => $"{port}({NameOf(port)})")),
                Recommendation = open.Count == 0
                    ? "主机可能已关机、被防火墙拦截，或不在该网段；建议确认存活状态。"
                    : "可用于补全分组与系统类型；建议人工确认后再落库。"
            });

            completed++;
            progress.Report(new SecurityProgress
            {
                Phase = "资产指纹",
                Completed = completed,
                Total = targets.Count,
                Findings = findings.Count,
                Current = target
            });
        }

        return findings;
    }

    /// <summary>
    /// 并发探测单主机的全部端口，结果按 <see cref="Probes"/> 原顺序返回，保证输出稳定。
    /// </summary>
    private async Task<List<int>> ProbePortsAsync(string target, CancellationToken cancellationToken)
    {
        int limit = Math.Max(1, _options.Concurrency);
        using SemaphoreSlim gate = new(limit, limit);

        Task<bool>[] tasks = Probes.Select(async probe =>
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return await _probe(target, probe.Port, _options.TimeoutMs, cancellationToken)
                    .ConfigureAwait(false);
            }
            finally
            {
                gate.Release();
            }
        }).ToArray();

        bool[] results = await Task.WhenAll(tasks).ConfigureAwait(false);

        List<int> open = new();
        for (int i = 0; i < results.Length; i++)
        {
            if (results[i])
            {
                open.Add(Probes[i].Port);
            }
        }

        return open;
    }

    private static string InferSystem(List<int> open)
    {
        bool windows = open.Contains(135) || open.Contains(445) || open.Contains(3389) || open.Contains(5985);
        bool linux = open.Contains(22);

        if (windows && linux)
        {
            return "Windows 与 Linux 特征并存（可能为跳板机或虚拟化宿主）";
        }

        if (windows)
        {
            return "Windows";
        }

        if (linux)
        {
            return "Linux / Unix";
        }

        return "未知";
    }

    private static string InferRole(List<int> open)
    {
        List<string> roles = new();
        if (open.Contains(1433) || open.Contains(3306))
        {
            roles.Add("数据库服务器");
        }

        if (open.Contains(6379) || open.Contains(9200))
        {
            roles.Add("缓存/检索中间件");
        }

        if (open.Contains(80) || open.Contains(443))
        {
            roles.Add("Web 服务器");
        }

        if (open.Contains(3389))
        {
            roles.Add("可远程桌面");
        }

        if (open.Contains(445) || open.Contains(139))
        {
            roles.Add("文件共享");
        }

        return roles.Count == 0 ? "未识别" : string.Join("、", roles);
    }

    private static string NameOf(int port) =>
        Probes.FirstOrDefault(item => item.Port == port).Name ?? "未知";
}
