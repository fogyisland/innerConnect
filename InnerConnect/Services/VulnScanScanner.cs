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
                Target = targets.Count == 1
                    ? targets[0]
                    : Core.LocalizationService.Format("L.VulnScan.DbEmpty.MultiTarget", targets.Count),
                Item = Core.LocalizationService.Get("L.VulnScan.DbEmpty.Item"),
                Severity = SecuritySeverity.Info,
                Evidence = Core.LocalizationService.Get("L.VulnScan.DbEmpty.Evidence"),
                Recommendation = Core.LocalizationService.Get("L.VulnScan.DbEmpty.Recommendation")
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
            Core.LocalizationService.Format("L.VulnScan.Evidence.Software", match.Identity),
            Core.LocalizationService.Format("L.VulnScan.Evidence.Basis", match.Identity.Evidence),
            Core.LocalizationService.Format("L.VulnScan.Evidence.Range", entry.VersionRangeText)
        };

        if (entry.CvssScore > 0)
        {
            evidence.Add(Core.LocalizationService.Format(
                "L.VulnScan.Evidence.Cvss",
                entry.CvssScore,
                VulnSeverity.ToDisplay(entry.Severity)));
        }

        if (!string.IsNullOrWhiteSpace(entry.Description))
        {
            string description = entry.Description.Length > 300
                ? entry.Description[..300] + "…"
                : entry.Description;
            evidence.Add(Core.LocalizationService.Format(
                "L.VulnScan.Evidence.Description", description));
        }

        if (!match.IsReliable)
        {
            evidence.Add(Core.LocalizationService.Format(
                "L.VulnScan.Evidence.Uncertain", match.UncertaintyReason));
        }

        string recommendation = Core.LocalizationService.Get(match.IsReliable
            ? "L.VulnScan.Rec.Reliable"
            : "L.VulnScan.Rec.Uncertain");

        string item = Core.LocalizationService.Format(
            "L.VulnScan.Item.Reliable",
            entry.CveId, match.Identity.Product, match.Identity.Version);

        if (!match.IsReliable)
        {
            item += Core.LocalizationService.Get("L.VulnScan.Item.UncertainSuffix");
        }

        return new SecurityFinding
        {
            Module = ModuleName,
            Target = target,
            Item = item,
            Severity = severity,
            Evidence = string.Join("\r\n", evidence),
            Recommendation = recommendation,

            // 「需人工确认」是机器可读标记：PDF 报告按它统计条数，
            // 不能靠 Item 文本（那会随语言变化，英文报告里统计会静默变成 0）。
            IsUncertain = !match.IsReliable
        };
    }

    private static SecurityFinding BuildNoHostFinding(string target) => new()
    {
        Module = ModuleName,
        Target = target,
        Item = Core.LocalizationService.Get("L.VulnScan.NoHost.Item"),
        Severity = SecuritySeverity.Info,
        Evidence = Core.LocalizationService.Get("L.VulnScan.NoHost.Evidence"),
        Recommendation = Core.LocalizationService.Get("L.VulnScan.NoHost.Recommendation"),
        IsUncertain = false
    };

    private static SecurityFinding BuildNoFingerprintFinding(string target, HostInfo host) => new()
    {
        Module = ModuleName,
        Target = target,
        Item = Core.LocalizationService.Get("L.VulnScan.NoFingerprint.Item"),
        Severity = SecuritySeverity.Info,
        Evidence = string.IsNullOrWhiteSpace(host.Fingerprint)
            ? Core.LocalizationService.Get("L.VulnScan.NoFingerprint.EvidenceEmpty")
            : Core.LocalizationService.Format(
                "L.VulnScan.NoFingerprint.EvidenceUnmapped", host.Fingerprint),
        Recommendation = Core.LocalizationService.Get("L.VulnScan.NoFingerprint.Recommendation"),
        IsUncertain = false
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
