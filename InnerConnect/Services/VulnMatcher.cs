using System;
using System.Collections.Generic;
using System.Linq;
using InnerConnect.Core;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 一条漏洞命中记录。
/// </summary>
public sealed class VulnMatch
{
    public VulnEntry Entry { get; init; } = new();

    /// <summary>命中的软件标识（来自扫描指纹）。</summary>
    public SoftwareIdentity Identity { get; init; } = new();

    /// <summary>
    /// 命中是否可靠。
    ///
    /// 为 false 时表示版本区间判断存在已知的不确定性
    /// （例如 Windows 缺少 build 修订号），报告里必须标注「需人工确认」。
    /// </summary>
    public bool IsReliable { get; init; } = true;

    /// <summary>不可靠的原因说明；可靠时为空。</summary>
    public string UncertaintyReason { get; init; } = string.Empty;

    public string CveId => Entry.CveId;

    public string Severity => Entry.Severity;

    /// <summary>一行摘要，用于列表展示。</summary>
    public string Summary =>
        $"{Entry.CveId} · {VulnSeverity.ToDisplay(Entry.Severity)}"
        + (Entry.CvssScore > 0 ? $"（CVSS {Entry.CvssScore:F1}）" : string.Empty)
        + $" · {Identity}";
}

/// <summary>
/// 把扫描指纹与本地漏洞库比对。
///
/// ## 只查本地库
///
/// 比对全程在本机完成，不向任何外部服务发送主机、IP 或版本信息。
/// 库里没有的产品直接返回空——**不猜、不联网**。
///
/// ## 误报控制
///
/// - 版本形态无法可靠比较时返回 <see cref="VersionMatchResult.Inconclusive"/>，
///   一律当作不命中。
/// - 版本区间两端都为空的条目（NVD 表示"全部版本受影响"）会命中，
///   但对缺少精确版本的主机不命中（避免把"只知道开了 22 端口"当成"OpenSSH 全版本受影响"）。
/// - 主机版本比区间端点短（缺修订号）时仍判命中，但标记为不可靠并说明原因。
/// </summary>
public sealed class VulnMatcher
{
    /// <summary>
    /// 对一个软件标识做比对。
    /// </summary>
    public List<VulnMatch> Match(SoftwareIdentity identity)
    {
        List<VulnMatch> matches = new();

        if (identity is null || string.IsNullOrWhiteSpace(identity.Product))
        {
            return matches;
        }

        // 不再每次调用都 COUNT(*) 全表：400k 条的表上 count(*) 代价不低，
        // 而扫描时每台主机每个产品都会走这里。库为空时下面的按产品查询
        // 本身就会返回空列表，行为不变。
        List<VulnEntry> candidates = AppServices.Database.GetVulnEntriesByProduct(identity.Product);
        if (candidates.Count == 0)
        {
            return matches;
        }

        foreach (VulnEntry entry in candidates)
        {
            // vendor 必须一致：库里 `http_server` 有 oracle / apache / ibm 三个厂商，
            // 不带 vendor 会把 Apache 的漏洞报给 Oracle HTTP Server。
            if (!string.IsNullOrWhiteSpace(entry.Vendor)
                && !string.Equals(entry.Vendor, identity.Vendor, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool hasBound = !string.IsNullOrWhiteSpace(entry.VersionStart)
                || !string.IsNullOrWhiteSpace(entry.VersionEnd);

            // "全部版本"条目：只有拿到可靠版本的主机才判命中。
            // 否则一台只知道"开了 22 端口"的主机会被报成"OpenSSH 全版本受影响"。
            if (!hasBound)
            {
                if (!identity.HasReliableVersion || string.IsNullOrWhiteSpace(identity.Version))
                {
                    continue;
                }

                matches.Add(new VulnMatch
                {
                    Entry = entry,
                    Identity = identity,
                    IsReliable = false,
                    UncertaintyReason = Core.LocalizationService.Get(
                        "L.VulnMatcher.NoVersionRange")
                });
                continue;
            }

            // 区间判断需要主机版本；没有版本就无法判断，不命中。
            if (string.IsNullOrWhiteSpace(identity.Version))
            {
                continue;
            }

            VersionMatchResult result = VersionComparer.IsInRange(
                identity.Version,
                entry.VersionStart,
                entry.VersionEnd,
                entry.StartInclusive,
                entry.EndInclusive);

            if (result != VersionMatchResult.Match)
            {
                continue;
            }

            // 主机版本比区间端点短：缺少修订号，命中不可靠。
            bool truncated = VersionComparer.IsTruncatedAgainst(identity.Version, entry.VersionEnd)
                || VersionComparer.IsTruncatedAgainst(identity.Version, entry.VersionStart);

            matches.Add(new VulnMatch
            {
                Entry = entry,
                Identity = identity,
                IsReliable = !truncated,
                UncertaintyReason = truncated
                    ? Core.LocalizationService.Format(
                        "L.VulnMatcher.TruncatedVersion",
                        identity.Version, entry.VersionRangeText)
                    : string.Empty
            });
        }

        List<VulnMatch> ordered = matches
            .OrderBy(match => VulnSeverity.Rank(match.Severity))
            .ThenByDescending(match => match.Entry.CvssScore)
            .ThenBy(match => match.CveId, StringComparer.Ordinal)
            .ToList();

        // 描述在命中之后才取：候选可能有几万条，命中的通常只有几条。
        // 比对时一并把描述拉进来，一次查询要分配近 80 MB（实测 linux_kernel 4 万条）。
        FillDescriptions(ordered);

        return ordered;
    }

    /// <summary>给命中的条目补上描述文字。</summary>
    private static void FillDescriptions(IReadOnlyList<VulnMatch> matches)
    {
        if (matches.Count == 0)
        {
            return;
        }

        Dictionary<string, string> descriptions = AppServices.Database.GetVulnDescriptions(
            matches.Select(match => match.CveId).Distinct(StringComparer.OrdinalIgnoreCase).ToList());

        ApplyDescriptions(matches, descriptions);
    }

    /// <summary>
    /// 把描述写回命中的条目。抽成可单测的纯函数：它保证「比对时不取描述、
    /// 命中后一定有描述」这条约定不会被悄悄改掉。
    /// </summary>
    internal static void ApplyDescriptions(
        IEnumerable<VulnMatch> matches,
        IReadOnlyDictionary<string, string> descriptions)
    {
        foreach (VulnMatch match in matches)
        {
            if (descriptions.TryGetValue(match.CveId, out string? description))
            {
                match.Entry.Description = description;
            }
        }
    }

    /// <summary>
    /// 从主机指纹提取所有可用的软件标识。
    ///
    /// 指纹来源：SSH banner、HTTP Server 头、RDP/SMB 协商、Windows WMI 信息。
    /// 拿不到的都跳过——不猜。
    /// </summary>
    public static List<SoftwareIdentity> ExtractIdentities(HostInfo host)
    {
        List<SoftwareIdentity> identities = new();

        if (host is null)
        {
            return identities;
        }

        // 指纹摘要形如「SSH 2.0 / OpenSSH 8.9p1 / Ubuntu | Telnet（明文协议）」，
        // 结构化明细（本次扫描结果）优先；只有摘要时按分隔符拆开再试。
        if (host.Fingerprints.Count > 0)
        {
            foreach (ServiceFingerprint fingerprint in host.Fingerprints)
            {
                SoftwareIdentity? identity = ExtractIdentity(fingerprint);
                if (identity is not null)
                {
                    identities.Add(identity);
                }
            }
        }
        else if (!string.IsNullOrWhiteSpace(host.Fingerprint))
        {
            foreach (string part in host.Fingerprint.Split(" | ", StringSplitOptions.RemoveEmptyEntries))
            {
                // 摘要与原始 banner 格式不同，必须分开解析：
                // 摘要是「SSH 2.0 / OpenSSH 8.9p1 / Ubuntu」，banner 是「SSH-2.0-OpenSSH_8.9p1」。
                // 拿摘要去套 banner 的正则会一个标识都提取不出来（实测为 0）。
                SoftwareIdentity? identity = part.StartsWith("SSH", StringComparison.OrdinalIgnoreCase)
                    ? VersionNormalizer.FromSshSummary(part)
                    : VersionNormalizer.FromHttpSummary(part);

                if (identity is not null)
                {
                    identities.Add(identity);
                }
            }
        }

        // 同一软件可能从多处提取到（结构化明细与摘要重复），去重。
        return identities
            .GroupBy(item => $"{item.Vendor}|{item.Product}|{item.Version}", StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .ToList();
    }

    /// <summary>从单条服务指纹提取软件标识；抽出来便于单元测试驱动。</summary>
    internal static SoftwareIdentity? ExtractIdentity(ServiceFingerprint fingerprint)
    {
        if (fingerprint is null)
        {
            return null;
        }

        return fingerprint.Protocol switch
        {
            "SSH" => VersionNormalizer.FromSshBanner(fingerprint.RawBanner)
                ?? VersionNormalizer.FromSshSummary(fingerprint.Detail),
            // HTTP 的 Product 保留原始 Server 头（如 nginx/1.24.0），从中取版本；
            // 没有 Server 头时其次重新解析 Detail 摘要。
            "HTTP" => VersionNormalizer.FromHttpServerHeader(fingerprint.Product)
                ?? VersionNormalizer.FromHttpSummary(fingerprint.Detail),
            _ => null
        };
    }
}
