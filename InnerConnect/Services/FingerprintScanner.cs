using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 资产指纹：由 22/3389/445 等端口结果推断系统类型与可能角色，用于补全分组。
/// 只做端口探测，不读取任何业务数据。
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

    public FingerprintScanner(SecurityScanOptions options)
    {
        _options = options;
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
            List<int> open = new();
            foreach ((int port, string _) in Probes)
            {
                if (await TcpProbe.IsOpenAsync(target, port, _options.TimeoutMs, cancellationToken).ConfigureAwait(false))
                {
                    open.Add(port);
                }
            }

            findings.Add(new SecurityFinding
            {
                Module = "资产指纹",
                Target = target,
                Item = $"系统推断：{InferSystem(open)}，角色：{InferRole(open)}",
                Severity = SecuritySeverity.Info,
                Evidence = open.Count == 0
                    ? "所有探测端口均不可达。"
                    : "开放端口：" + string.Join(", ", open.Select(port => $"{port}({NameOf(port)})")),
                Recommendation = "可用于补全分组与系统类型；建议人工确认后再落库。"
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