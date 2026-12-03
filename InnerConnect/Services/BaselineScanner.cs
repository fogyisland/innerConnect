using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Management;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 主机基线核查：通过 WMI/CIM 只读读取补丁、防火墙、远程桌面、共享。
/// 需要目标主机开放 WMI（135/RPC）并提供具备读取权限的账号。
/// </summary>
public sealed class BaselineScanner
{
    private readonly SecurityScanOptions _options;

    public BaselineScanner(SecurityScanOptions options)
    {
        _options = options;
    }

    public Task<List<SecurityFinding>> ScanAsync(
        IReadOnlyList<string> targets,
        IProgress<SecurityProgress> progress,
        CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            List<SecurityFinding> findings = new();
            int completed = 0;
            foreach (string target in targets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    findings.AddRange(ScanHost(target, cancellationToken));
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    findings.Add(new SecurityFinding
                    {
                        Module = "基线",
                        Target = target,
                        Item = "WMI 只读采集失败",
                        Severity = SecuritySeverity.Info,
                        Evidence = exception.Message,
                        Recommendation = "确认目标开放 135/RPC、账号具备远程 WMI 读取权限；非 Windows 主机可忽略。"
                    });
                }

                completed++;
                progress.Report(new SecurityProgress
                {
                    Phase = "主机基线",
                    Completed = completed,
                    Total = targets.Count,
                    Findings = findings.Count,
                    Current = target
                });
            }

            return findings;
        }, cancellationToken);
    }

    private List<SecurityFinding> ScanHost(string target, CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        ConnectionOptions options = new()
        {
            Impersonation = ImpersonationLevel.Impersonate,
            EnablePrivileges = true,
            Timeout = TimeSpan.FromSeconds(20)
        };

        if (!string.IsNullOrWhiteSpace(_options.UserName))
        {
            options.Username = string.IsNullOrWhiteSpace(_options.Domain)
                ? _options.UserName
                : $"{_options.Domain}\\{_options.UserName}";
            options.Password = _options.Password;
        }

        ManagementScope scope = new($@"\\{target}\root\cimv2", options);
        scope.Connect();
        cancellationToken.ThrowIfCancellationRequested();

        CheckOperatingSystem(scope, target, findings);
        cancellationToken.ThrowIfCancellationRequested();
        CheckFirewall(scope, target, findings);
        cancellationToken.ThrowIfCancellationRequested();
        CheckRdp(target, findings);
        cancellationToken.ThrowIfCancellationRequested();
        CheckShares(scope, target, findings);

        return findings;
    }

    private static void CheckOperatingSystem(ManagementScope scope, string target, List<SecurityFinding> findings)
    {
        using ManagementObjectSearcher searcher = new(scope, new ObjectQuery(
            "SELECT Caption, Version, LastBootUpTime FROM Win32_OperatingSystem"));
        foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
        {
            string caption = Convert.ToString(item["Caption"]) ?? string.Empty;
            string version = Convert.ToString(item["Version"]) ?? string.Empty;

            if (version.StartsWith("6.1", StringComparison.Ordinal))
            {
                findings.Add(new SecurityFinding
                {
                    Module = "基线",
                    Target = target,
                    Item = "操作系统已停止支持（Windows 7 / Server 2008 R2）",
                    Severity = SecuritySeverity.Critical,
                    Evidence = $"{caption} ({version})",
                    Recommendation = "升级到受支持的操作系统版本。"
                });
            }
            else if (version.StartsWith("6.3", StringComparison.Ordinal))
            {
                findings.Add(new SecurityFinding
                {
                    Module = "基线",
                    Target = target,
                    Item = "操作系统已停止支持（Windows 8.1 / Server 2012 R2）",
                    Severity = SecuritySeverity.High,
                    Evidence = $"{caption} ({version})",
                    Recommendation = "升级到受支持的操作系统版本。"
                });
            }
        }

        using ManagementObjectSearcher hotfixSearcher = new(scope, new ObjectQuery(
            "SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"));
        DateTime? latest = null;
        int count = 0;
        foreach (ManagementObject item in hotfixSearcher.Get().Cast<ManagementObject>())
        {
            count++;
            string installedOn = Convert.ToString(item["InstalledOn"]) ?? string.Empty;
            if (DateTime.TryParse(installedOn, out DateTime date) && (latest is null || date > latest))
            {
                latest = date;
            }
        }

        if (count == 0)
        {
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = "无法读取补丁记录",
                Severity = SecuritySeverity.Medium,
                Evidence = "Win32_QuickFixEngineering 返回 0 条。",
                Recommendation = "确认 WSUS/Windows Update 是否正常，或改用 MSU 目录核查。"
            });
        }
        else if (latest.HasValue && (DateTime.Now - latest.Value).TotalDays > 90)
        {
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = $"最近补丁距今超过 90 天（{latest:yyyy-MM-dd}）",
                Severity = SecuritySeverity.Medium,
                Evidence = $"共 {count} 条补丁记录，最近一次 {latest:yyyy-MM-dd}。",
                Recommendation = "核对补丁策略与更新通道，确认是否漏装累积更新。"
            });
        }
    }

    private static void CheckFirewall(ManagementScope scope, string target, List<SecurityFinding> findings)
    {
        try
        {
            ManagementScope firewallScope = new(
                $@"\\{scope.Path.Server}\root\StandardCimv2", scope.Options);
            using ManagementObjectSearcher searcher = new(firewallScope, new ObjectQuery(
                "SELECT Name, Enabled FROM MSFT_NetFirewallProfile"));
            foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
            {
                bool enabled = Convert.ToBoolean(item["Enabled"]);
                string name = Convert.ToString(item["Name"]) ?? string.Empty;
                if (!enabled)
                {
                    findings.Add(new SecurityFinding
                    {
                        Module = "基线",
                        Target = target,
                        Item = $"防火墙配置未启用：{name}",
                        Severity = SecuritySeverity.Medium,
                        Evidence = $"MSFT_NetFirewallProfile.Enabled = False（{name}）。",
                        Recommendation = "启用该配置文件防火墙，并仅放行业务端口。"
                    });
                }
            }
        }
        catch (ManagementException exception)
        {
            Debug.WriteLine($"防火墙读取失败 {target}: {exception.Message}");
        }
    }

    private static void CheckRdp(string target, List<SecurityFinding> findings)
    {
        try
        {
            using ManagementObjectSearcher searcher = new(
                new ManagementScope($@"\\{target}\root\cimv2\TerminalServices"),
                new ObjectQuery("SELECT fDenyTSConnections FROM Win32_TSGeneralSetting"));
            foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
            {
                int deny = Convert.ToInt32(item["fDenyTSConnections"]);
                if (deny == 0)
                {
                    findings.Add(new SecurityFinding
                    {
                        Module = "基线",
                        Target = target,
                        Item = "远程桌面已启用",
                        Severity = SecuritySeverity.Info,
                        Evidence = "fDenyTSConnections = 0。",
                        Recommendation = "确认 3389 仅对管理网段开放，并启用 NLA。"
                    });
                }
            }
        }
        catch (ManagementException exception)
        {
            Debug.WriteLine($"RDP 配置读取失败 {target}: {exception.Message}");
        }
    }

    private static void CheckShares(ManagementScope scope, string target, List<SecurityFinding> findings)
    {
        using ManagementObjectSearcher searcher = new(scope, new ObjectQuery(
            "SELECT Name, Path, Type FROM Win32_Share WHERE Type = 0"));
        foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
        {
            string name = Convert.ToString(item["Name"]) ?? string.Empty;
            string path = Convert.ToString(item["Path"]) ?? string.Empty;
            bool isSensitive = path.TrimEnd('\\').EndsWith(":", StringComparison.Ordinal)
                || path.Contains("Users", StringComparison.OrdinalIgnoreCase)
                || path.Contains("Windows", StringComparison.OrdinalIgnoreCase);

            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = $"存在共享目录：{name}",
                Severity = isSensitive ? SecuritySeverity.Medium : SecuritySeverity.Low,
                Evidence = $"Path={path}",
                Recommendation = "确认共享 ACL 遵循最小权限；避免共享整个磁盘或系统目录。"
            });
        }
    }
}