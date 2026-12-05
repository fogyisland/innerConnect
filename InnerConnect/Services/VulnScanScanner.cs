using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Core;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 已知漏洞比对：把主机库里的服务指纹与本地漏洞库对照，产出发现项。
///
/// ## 数据来源
///
/// 指纹来自**主机库**（终端扫描时抓的 banner 与 WMI 信息），不是本模块现场探测——
/// 安全检测的「资产指纹」模块只探端口、不抓 banner，现场重新抓一遍会拖慢整轮检测
/// 且与主机库里的结果不一致。
///
/// ## 结论的可靠性（重要）
///
/// 命中**不等于**主机真的有这个漏洞：
/// - 发行版会 backport 安全补丁而版本号不变；
/// - Windows 的 build 修订号扫描拿不到，无法区分已打/未打补丁。
///
/// 因此不可靠的命中**降一级**并明确标注「需人工确认」，
/// 绝不能直接按 CVSS 判成严重——那会让用户去修不存在的问题。
/// </summary>
public sealed class VulnScanScanner
{
    /// <summary>模块名，用于安全检测的模块筛选。</summary>
    public const string ModuleName = "已知漏洞";

    private readonly SecurityScanOptions _options;
    private readonly VulnMatcher _matcher = new();

    public VulnScanScanner(SecurityScanOptions options)
    {
        _options = options;
    }

    public Task<List<SecurityFinding>> ScanAsync(
        IReadOnlyList<string> targets,
        IProgress<SecurityProgress> progress,
        CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();

        // 库为空时必须明说"没比对"，不能报成"没有漏洞"——
        // 那是把「没查过」呈现成「没问题」，与登录审计静默截断同一类错误。
        int entryCount = AppServices.Database.GetVulnEntryCount();
        if (entryCount == 0)
        {
            findings.Add(new SecurityFinding
            {
                Module = ModuleName,
                Target = targets.Count == 1 ? targets[0] : $"{targets.Count} 个目标",
                Item = "漏洞库为空，未执行比对",
                Severity = SecuritySeverity.Info,
                Evidence = "本地漏洞库没有任何条目。",
                Recommendation = "前往「漏洞库」页同步 NVD 数据或手动录入后再重新检测；"
                    + "在此之前不应据此认为主机没有已知漏洞。"
            });

            progress.Report(new SecurityProgress
            {
                Phase = ModuleName,
                Completed = targets.Count,
                Total = targets.Count,
                Findings = findings.Count,
                Current = string.Empty
            });

            return Task.FromResult(findings);
        }

        // 一次性把主机库读进内存：逐个目标查库会让每台主机都扫一遍全表。
        Dictionary<string, HostInfo> hostsByAddress = AppServices.Database.GetAllHosts()
            .Where(host => !string.IsNullOrWhiteSpace(host.IpAddress))
            .GroupBy(host => host.IpAddress.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.First(), StringComparer.OrdinalIgnoreCase);

        int completed = 0;

        foreach (string target in targets)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!hostsByAddress.TryGetValue(target.Trim(), out HostInfo? host))
            {
                findings.Add(BuildNoHostFinding(target));
            }
            else
            {
                List<SoftwareIdentity> identities = VulnMatcher.ExtractIdentities(host);

                if (identities.Count == 0)
                {
                    findings.Add(BuildNoFingerprintFinding(target, host));
                }
                else
                {
                    foreach (SoftwareIdentity identity in identities)
                    {
                        List<VulnMatch> matches = _matcher.Match(identity);
                        findings.AddRange(matches.Select(match => BuildMatchFinding(target, match)));
                    }
                }
            }

            completed++;
            progress.Report(new SecurityProgress
            {
                Phase = ModuleName,
                Completed = completed,
                Total = targets.Count,
                Findings = findings.Count,
                Current = target
            });
        }

        return Task.FromResult(findings);
    }

    private static SecurityFinding BuildMatchFinding(string target, VulnMatch match)
    {
        VulnEntry entry = match.Entry;
        SecuritySeverity severity = MapSeverity(entry.Severity);

        // 不可靠命中降一级：把「拿不准」当成「确认有问题」会让用户去修不存在的问题。
        // 但降到 Info 就失去意义了，因此最低降到 Low。
        if (!match.IsReliable && severity > SecuritySeverity.Low)
        {
            severity -= 1;
        }

        List<string> evidence = new()
        {
            $"识别到的软件：{match.Identity}",
            $"依据：{match.Identity.Evidence}",
            $"受影响版本范围：{entry.VersionRangeText}"
        };

        if (entry.CvssScore > 0)
        {
            evidence.Add($"CVSS：{entry.CvssScore:F1}（{VulnSeverity.ToDisplay(entry.Severity)}）");
        }

        if (!string.IsNullOrWhiteSpace(entry.Description))
        {
            string description = entry.Description.Length > 300
                ? entry.Description[..300] + "…"
                : entry.Description;
            evidence.Add($"描述：{description}");
        }

        if (!match.IsReliable)
        {
            evidence.Add($"**该结论不确定**：{match.UncertaintyReason}");
        }

        string recommendation = match.IsReliable
            ? "核实该版本是否在受影响范围内，并按厂商公告升级或打补丁。"
            : "**需人工核实**：该结论未经证实，请在主机上核对实际版本与补丁状态后再决定是否处置。"
                + "版本号命中不等于漏洞存在（发行版可能已 backport 修复，"
                + "且扫描拿不到补丁修订号）。";

        return new SecurityFinding
        {
            Module = ModuleName,
            Target = target,
            Item = match.IsReliable
                ? $"{entry.CveId}：{match.Identity.Product} {match.Identity.Version}"
                : $"{entry.CveId}：{match.Identity.Product} {match.Identity.Version}（需人工确认）",
            Severity = severity,
            Evidence = string.Join("\r\n", evidence),
            Recommendation = recommendation
        };
    }

    private static SecurityFinding BuildNoHostFinding(string target) => new()
    {
        Module = ModuleName,
        Target = target,
        Item = "主机不在资产库中，无法比对",
        Severity = SecuritySeverity.Info,
        Evidence = "漏洞比对依赖终端扫描时采集的服务指纹，目标未在主机库里。",
        Recommendation = "先在「终端扫描」页扫描该目标（需要同网段才能拿到 banner 与 WMI 信息），再重新检测。"
    };

    private static SecurityFinding BuildNoFingerprintFinding(string target, HostInfo host) => new()
    {
        Module = ModuleName,
        Target = target,
        Item = "没有可用的服务指纹，无法比对",
        Severity = SecuritySeverity.Info,
        Evidence = string.IsNullOrWhiteSpace(host.Fingerprint)
            ? "该主机在资产库中没有指纹信息（可能只做过端口探测，或扫描时未抓到 banner）。"
            : $"指纹「{host.Fingerprint}」无法映射到已知软件（可能是内网自研服务或未收录的产品）。",
        Recommendation = "重新扫描该主机以采集指纹；若为自研服务，"
            + "可在「漏洞库」页手动录入对应条目后再比对。"
    };

    /// <summary>
    /// 漏洞级别 → 安全检测级别。
    ///
    /// 未知级别按 Medium 处理而不是 Info：未知不等于无风险，
    /// 但也不能凭空升到高危。
    /// </summary>
    internal static SecuritySeverity MapSeverity(string vulnSeverity) => vulnSeverity switch
    {
        VulnSeverity.Critical => SecuritySeverity.Critical,
        VulnSeverity.High => SecuritySeverity.High,
        VulnSeverity.Medium => SecuritySeverity.Medium,
        VulnSeverity.Low => SecuritySeverity.Low,
        VulnSeverity.Info => SecuritySeverity.Info,
        _ => SecuritySeverity.Medium
    };
}
