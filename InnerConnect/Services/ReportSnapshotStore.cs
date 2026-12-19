using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using InnerConnect.Core;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 报告快照类型：每种检查模块独立落盘，互不串台，程序重启后仍可重新汇编正式综合报告。
/// </summary>
public enum SnapshotModuleKind
{
    AdAudit,
    SecurityScan,
    VulnScan,
    PasswordAudit
}

/// <summary>
/// 持久化保存的单次检查快照（严格只保存脱敏后的只读检测结论，绝不含口令明文或完整哈希）。
/// </summary>
public sealed class SavedReportSnapshot
{
    public string Id { get; set; } = string.Empty;

    public SnapshotModuleKind Kind { get; set; }

    public DateTime CapturedAt { get; set; } = DateTime.Now;

    public string Title { get; set; } = string.Empty;

    public string ScopeSummary { get; set; } = string.Empty;

    public string RiskSummary { get; set; } = string.Empty;

    // 各类模块载体（仅对应 Kind 有值）
    public AdAuditResult? AdAudit { get; set; }

    public AdPolicyReadResult? PolicyRead { get; set; }

    public List<AdAccountCompliance> Accounts { get; set; } = new();

    public bool AccountsTruncated { get; set; }

    public List<OfflineAuditEntry> OfflineEntries { get; set; } = new();

    public List<SecurityFinding> SecurityFindings { get; set; } = new();

    public List<string> SecurityTargets { get; set; } = new();

    public List<string> SecurityModules { get; set; } = new();

    [JsonIgnore]
    public string KindText => Kind switch
    {
        SnapshotModuleKind.AdAudit => Core.LocalizationService.Get("L.Snapshot.Kind.AdAudit"),
        SnapshotModuleKind.SecurityScan => Core.LocalizationService.Get("L.Snapshot.Kind.SecurityScan"),
        SnapshotModuleKind.VulnScan => Core.LocalizationService.Get("L.Snapshot.Kind.VulnScan"),
        SnapshotModuleKind.PasswordAudit => Core.LocalizationService.Get("L.Snapshot.Kind.PasswordAudit"),
        _ => Core.LocalizationService.Get("L.Snapshot.Kind.Other")
    };

    [JsonIgnore]
    public string CapturedAtText => CapturedAt.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
}

/// <summary>
/// 供 PdfReportService 渲染使用的显式输入数据包（既可来自单次专项扫描，也可来自多份历史快照合并）。
/// </summary>
public sealed class ReportInputData
{
    public AdAuditResult? AdAudit { get; set; }

    public DateTime? AdAuditAt { get; set; }

    public AdPolicyReadResult? PolicyRead { get; set; }

    public IReadOnlyList<AdAccountCompliance> Accounts { get; set; } = Array.Empty<AdAccountCompliance>();

    public DateTime? AccountsAt { get; set; }

    public bool AccountsTruncated { get; set; }

    public IReadOnlyList<OfflineAuditEntry> OfflineEntries { get; set; } = Array.Empty<OfflineAuditEntry>();

    public DateTime? OfflineAuditAt { get; set; }

    public IReadOnlyList<SecurityFinding> SecurityFindings { get; set; } = Array.Empty<SecurityFinding>();

    public DateTime? SecurityAt { get; set; }

    public int SecurityTargetCount { get; set; }

    public IReadOnlyList<string> SecurityTargets { get; set; } = Array.Empty<string>();

    public IReadOnlyList<string> SecurityModules { get; set; } = Array.Empty<string>();

    /// <summary>从内存 ReportDataStore 构建输入包（兼容原有默认入口）。</summary>
    public static ReportInputData FromMemoryStore() => new()
    {
        AdAudit = ReportDataStore.LastAdAudit,
        AdAuditAt = ReportDataStore.LastAdAuditAt,
        PolicyRead = ReportDataStore.LastPolicyRead,
        Accounts = ReportDataStore.LastAccounts,
        AccountsAt = ReportDataStore.LastAccountReadAt,
        AccountsTruncated = ReportDataStore.LastAccountsTruncated,
        OfflineEntries = ReportDataStore.LastOfflineAuditEntries,
        OfflineAuditAt = ReportDataStore.LastOfflineAuditAt,
        SecurityFindings = ReportDataStore.LastSecurityFindings,
        SecurityAt = ReportDataStore.LastSecurityAt,
        SecurityTargetCount = ReportDataStore.LastSecurityTargetCount,
        SecurityTargets = ReportDataStore.LastSecurityTargets,
        SecurityModules = ReportDataStore.LastSecurityModules
    };
}

/// <summary>
/// 审计与扫描结果的本地持久化快照仓库（程序目录 data/report-snapshots）。
///
/// 解决原先 ReportDataStore 仅存内存的两大问题：
/// 1. 程序重启后数据全部清空，无法再次出报告；
/// 2. 无法把不同时间段/不同网段的多份扫描与 AD 审计合并汇编成一份正式综合评估报告。
/// </summary>
public sealed class ReportSnapshotStore
{
    private const int MaxRetainedSnapshots = 60;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly string _directory;

    public ReportSnapshotStore(string? directory = null)
    {
        _directory = string.IsNullOrWhiteSpace(directory)
            ? Core.AppPaths.DataFolder + System.IO.Path.DirectorySeparatorChar + "report-snapshots"
            : directory;
    }

    public string DirectoryPath => _directory;

    public SavedReportSnapshot SaveAdAudit(
        AdAuditResult audit,
        AdPolicyReadResult? policyRead,
        IReadOnlyList<AdAccountCompliance>? accounts,
        bool accountsTruncated)
    {
        List<AdAccountCompliance> accountList = accounts?.ToList() ?? new List<AdAccountCompliance>();
        int critical = audit.Findings.Count(f => !f.IsUnknown && f.Severity == FindingSeverity.Critical);
        int high = audit.Findings.Count(f => !f.IsUnknown && f.Severity == FindingSeverity.High);
        int unknown = audit.Findings.Count(f => f.IsUnknown);
        int riskyAccounts = accountList.Count(a => a.Enabled && a.Risks.Count > 0);

        SavedReportSnapshot snapshot = new()
        {
            Id = NewSnapshotId("ad"),
            Kind = SnapshotModuleKind.AdAudit,
            CapturedAt = DateTime.Now,
            Title = Core.LocalizationService.Format("L.Snapshot.AdTitle", audit.DomainName),
            ScopeSummary = Core.LocalizationService.Format(
                "L.Snapshot.AdScope",
                audit.DomainController, audit.UserCount, audit.ComputerCount)
                + (accountList.Count > 0
                    ? Core.LocalizationService.Format("L.Snapshot.AdScopeAccounts", accountList.Count)
                    : string.Empty),
            RiskSummary = Core.LocalizationService.Format(
                    "L.Snapshot.AdRisk", audit.Findings.Count, critical, high)
                + (unknown > 0
                    ? Core.LocalizationService.Format("L.Snapshot.AdRiskUnknown", unknown)
                    : string.Empty)
                + (riskyAccounts > 0
                    ? Core.LocalizationService.Format("L.Snapshot.AdRiskAccounts", riskyAccounts)
                    : Core.LocalizationService.Get("L.Snapshot.AdRiskEnd")),
            AdAudit = audit,
            PolicyRead = policyRead,
            Accounts = accountList,
            AccountsTruncated = accountsTruncated
        };

        Persist(snapshot);
        return snapshot;
    }

    public SavedReportSnapshot SaveSecurityScan(
        IReadOnlyList<SecurityFinding> findings,
        IReadOnlyList<string> targets,
        IReadOnlyList<string> modules)
    {
        int critical = findings.Count(f => f.Severity == SecuritySeverity.Critical);
        int high = findings.Count(f => f.Severity == SecuritySeverity.High);
        int medium = findings.Count(f => f.Severity == SecuritySeverity.Medium);

        SavedReportSnapshot snapshot = new()
        {
            Id = NewSnapshotId("sec"),
            Kind = SnapshotModuleKind.SecurityScan,
            CapturedAt = DateTime.Now,
            Title = targets.Count == 1
                ? Core.LocalizationService.Format("L.Snapshot.SecTitleOne", targets[0])
                : Core.LocalizationService.Format("L.Snapshot.SecTitleMany", targets.Count),
            ScopeSummary = BuildTargetScopeSummary(targets, modules),
            RiskSummary = Core.LocalizationService.Format(
                "L.Snapshot.SecRisk", findings.Count, critical, high, medium),
            SecurityFindings = findings.ToList(),
            SecurityTargets = targets.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            SecurityModules = modules.Distinct(StringComparer.Ordinal).ToList()
        };

        Persist(snapshot);
        return snapshot;
    }

    public SavedReportSnapshot SaveVulnScan(
        IReadOnlyList<VulnMatch> matches,
        IReadOnlyList<HostInfo> targets)
    {
        List<SecurityFinding> findings = ConvertVulnMatchesToFindings(matches);
        List<string> targetList = targets
            .Select(h => string.IsNullOrWhiteSpace(h.IpAddress) ? h.DisplayName : h.IpAddress)
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        int critical = findings.Count(f => f.Severity == SecuritySeverity.Critical);
        int high = findings.Count(f => f.Severity == SecuritySeverity.High);
        int uncertain = matches.Count(m => !m.IsReliable);

        SavedReportSnapshot snapshot = new()
        {
            Id = NewSnapshotId("vuln"),
            Kind = SnapshotModuleKind.VulnScan,
            CapturedAt = DateTime.Now,
            Title = targets.Count == 1
                ? Core.LocalizationService.Format("L.Snapshot.VulnTitleOne", targets[0].DisplayName)
                : Core.LocalizationService.Format("L.Snapshot.VulnTitleMany", targets.Count),
            ScopeSummary = BuildTargetScopeSummary(targetList, new[] { VulnScanScanner.ModuleName }),
            RiskSummary = Core.LocalizationService.Format(
                    "L.Snapshot.VulnRisk", findings.Count, critical, high)
                + (uncertain > 0
                    ? Core.LocalizationService.Format("L.Snapshot.VulnRiskUncertain", uncertain)
                    : string.Empty)
                + Core.LocalizationService.Get("L.Snapshot.AdRiskEnd"),
            SecurityFindings = findings,
            SecurityTargets = targetList,
            SecurityModules = new List<string> { VulnScanScanner.ModuleName }
        };

        Persist(snapshot);
        return snapshot;
    }

    public SavedReportSnapshot SavePasswordAudit(
        IReadOnlyList<OfflineAuditEntry> entries,
        string sourceLabel)
    {
        int critical = entries.Count(e => e.IsCracked && e.Strength == PasswordStrength.Critical);
        int weak = entries.Count(e => e.IsCracked && e.Strength == PasswordStrength.Weak);

        SavedReportSnapshot snapshot = new()
        {
            Id = NewSnapshotId("pwd"),
            Kind = SnapshotModuleKind.PasswordAudit,
            CapturedAt = DateTime.Now,
            Title = Core.LocalizationService.Format("L.Snapshot.PwdTitle", sourceLabel),
            ScopeSummary = Core.LocalizationService.Format("L.Snapshot.PwdScope", entries.Count),
            RiskSummary = Core.LocalizationService.Format("L.Snapshot.PwdRisk", critical, weak),
            OfflineEntries = entries.ToList()
        };

        Persist(snapshot);
        return snapshot;
    }

    /// <summary>按时间倒序读取全部本地快照。</summary>
    public List<SavedReportSnapshot> LoadAll()
    {
        if (!Directory.Exists(_directory))
        {
            return new List<SavedReportSnapshot>();
        }

        List<SavedReportSnapshot> list = new();
        foreach (string file in Directory.GetFiles(_directory, "*.json"))
        {
            try
            {
                string json = File.ReadAllText(file, Encoding.UTF8);
                SavedReportSnapshot? item = JsonSerializer.Deserialize<SavedReportSnapshot>(json, JsonOptions);
                if (item is not null && !string.IsNullOrWhiteSpace(item.Id))
                {
                    list.Add(item);
                }
            }
            catch
            {
                // 单份损坏快照不影响其他快照加载。
            }
        }

        return list
            .OrderByDescending(item => item.CapturedAt)
            .ThenByDescending(item => item.Id, StringComparer.Ordinal)
            .ToList();
    }

    public void Delete(string snapshotId)
    {
        if (string.IsNullOrWhiteSpace(snapshotId))
        {
            return;
        }

        string path = GetSnapshotPath(snapshotId);
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    public void ClearAll()
    {
        if (!Directory.Exists(_directory))
        {
            return;
        }

        foreach (string file in Directory.GetFiles(_directory, "*.json"))
        {
            try
            {
                File.Delete(file);
            }
            catch
            {
                // 忽略被占用的文件
            }
        }
    }

    /// <summary>
    /// 把多份历史快照合并为一个统一的 ReportInputData，供正式综合报告生成与总整改台账导出。
    /// 支持合并多次不同网段的安全检测、漏洞扫描、AD 审计与口令强度审计。
    /// </summary>
    public static ReportInputData MergeSnapshots(IEnumerable<SavedReportSnapshot> snapshots)
    {
        List<SavedReportSnapshot> ordered = snapshots
            .OrderByDescending(s => s.CapturedAt)
            .ToList();

        ReportInputData merged = new();

        // AD 域审计：取最新一份为主域配置与账号，如选了多份则合并去重后的发现项。
        List<SavedReportSnapshot> adSnapshots = ordered
            .Where(s => s.Kind == SnapshotModuleKind.AdAudit && s.AdAudit is not null)
            .ToList();
        if (adSnapshots.Count > 0)
        {
            SavedReportSnapshot latestAd = adSnapshots[0];
            merged.AdAudit = latestAd.AdAudit;
            merged.AdAuditAt = latestAd.CapturedAt;
            merged.PolicyRead = latestAd.PolicyRead;
            merged.Accounts = latestAd.Accounts;
            merged.AccountsAt = latestAd.CapturedAt;
            merged.AccountsTruncated = latestAd.AccountsTruncated;
        }

        // 安全检测 + 漏洞扫描：跨批次合并所有发现项、去重目标主机与启用模块。
        List<SavedReportSnapshot> secSnapshots = ordered
            .Where(s => s.Kind is SnapshotModuleKind.SecurityScan or SnapshotModuleKind.VulnScan)
            .ToList();
        if (secSnapshots.Count > 0)
        {
            List<SecurityFinding> combinedFindings = new();
            HashSet<string> seenKeys = new(StringComparer.OrdinalIgnoreCase);
            HashSet<string> targets = new(StringComparer.OrdinalIgnoreCase);
            HashSet<string> modules = new(StringComparer.Ordinal);

            foreach (SavedReportSnapshot snap in secSnapshots)
            {
                foreach (string target in snap.SecurityTargets)
                {
                    if (!string.IsNullOrWhiteSpace(target))
                    {
                        targets.Add(target);
                    }
                }

                foreach (string mod in snap.SecurityModules)
                {
                    if (!string.IsNullOrWhiteSpace(mod))
                    {
                        modules.Add(mod);
                    }
                }

                foreach (SecurityFinding finding in snap.SecurityFindings)
                {
                    string key = $"{finding.Module}|{finding.Target}|{finding.Item}|{finding.Severity}";
                    if (seenKeys.Add(key))
                    {
                        combinedFindings.Add(finding);
                    }

                    if (!string.IsNullOrWhiteSpace(finding.Target))
                    {
                        targets.Add(finding.Target);
                    }
                }
            }

            merged.SecurityFindings = combinedFindings
                .OrderByDescending(f => f.Severity)
                .ThenBy(f => f.Module, StringComparer.Ordinal)
                .ThenBy(f => f.Target, StringComparer.OrdinalIgnoreCase)
                .ToList();

            // 跨批次合并时时间取**最早**那份。
            //
            // 取最新会让读者以为「这些发现都是那一刻的状态」，
            // 而实际上早批次的发现可能早已修复。报告里写「自 X 起累计」
            // 比写「截至 X」诚实——后者会高估数据的新鲜度。
            merged.SecurityAt = secSnapshots
                .OrderBy(s => s.CapturedAt)
                .First()
                .CapturedAt;
            merged.SecurityTargets = targets.OrderBy(t => t, StringComparer.OrdinalIgnoreCase).ToList();
            merged.SecurityTargetCount = merged.SecurityTargets.Count;
            merged.SecurityModules = modules.OrderBy(m => m, StringComparer.Ordinal).ToList();
        }

        // 口令强度审计：按账号去重，同一账号只保留最新一次结果。
        //
        // ## 为什么不能按「账号+哈希前缀」去重
        //
        // 账号改过密码后，两次审计的哈希前缀不同，按组合去重会把同一个账号
        // 留下两条：一条旧密码判「极弱」，一条新密码判「强」。
        // 报告里同一个账号出现两次且结论相反，读者无法判断该信谁。
        //
        // 正确口径：同一账号以**最新一次**审计为准。用户改完密码重新跑，
        // 报告就应该反映改后的状态。
        //
        // snapshots 已按 CapturedAt 倒序，所以第一次遇到的就是最新的。
        List<SavedReportSnapshot> pwdSnapshots = ordered
            .Where(s => s.Kind == SnapshotModuleKind.PasswordAudit && s.OfflineEntries.Count > 0)
            .ToList();
        if (pwdSnapshots.Count > 0)
        {
            List<OfflineAuditEntry> combinedPwd = new();
            HashSet<string> seenAccounts = new(StringComparer.OrdinalIgnoreCase);

            foreach (SavedReportSnapshot snap in pwdSnapshots)
            {
                foreach (OfflineAuditEntry entry in snap.OfflineEntries)
                {
                    // 账号为空时退回用哈希前缀区分，避免所有空账号被并成一条。
                    string key = string.IsNullOrWhiteSpace(entry.Account)
                        ? $"#{entry.HashPrefix}"
                        : entry.Account.Trim();

                    if (seenAccounts.Add(key))
                    {
                        combinedPwd.Add(entry);
                    }
                }
            }

            merged.OfflineEntries = combinedPwd;

            // 时间取**最早**那份：合并了多批次时，说「截至 X」不如说「自 X 起」。
            // 取最新会让读者以为所有数据都是那一刻采集的，早批次的结论会被高估新鲜度。
            merged.OfflineAuditAt = pwdSnapshots
                .OrderBy(s => s.CapturedAt)
                .First()
                .CapturedAt;
        }

        return merged;
    }

    /// <summary>
    /// 把漏洞扫描的 VulnMatch 转换为标准 SecurityFinding，
    /// 彻底解决原先漏洞扫描自动归档 PDF 里无漏洞明细的问题。
    /// </summary>
    public static List<SecurityFinding> ConvertVulnMatchesToFindings(IReadOnlyList<VulnMatch> matches)
    {
        List<SecurityFinding> list = new();
        foreach (VulnMatch match in matches)
        {
            SecuritySeverity severity = MapVulnSeverity(match.Severity, match.IsReliable);
            string suffix = match.IsReliable
                ? string.Empty
                : Core.LocalizationService.Get("L.VulnScan.Item.UncertainSuffix");

            (string hostTarget, string rawEvidence) = SplitHostEvidence(match.Identity.Evidence);
            string target = string.IsNullOrWhiteSpace(hostTarget)
                ? match.Identity.ToString()
                : hostTarget;

            string title = $"{match.CveId} · {match.Identity.Product} {match.Identity.Version}{suffix}".Trim();

            string evidence = Core.LocalizationService.Format("L.Snapshot.VulnEvidence.Hit", match.Identity)
                + (!string.IsNullOrWhiteSpace(rawEvidence)
                    ? Core.LocalizationService.Format("L.Snapshot.VulnEvidence.Paren", rawEvidence)
                    : string.Empty)
                + (match.Entry.CvssScore > 0
                    ? Core.LocalizationService.Format(
                        "L.Snapshot.VulnEvidence.Cvss", match.Entry.CvssScore)
                    : string.Empty)
                + (!string.IsNullOrWhiteSpace(match.Entry.Description)
                    ? "；" + match.Entry.Description
                    : string.Empty)
                + (!match.IsReliable && !string.IsNullOrWhiteSpace(match.UncertaintyReason)
                    ? Core.LocalizationService.Format(
                        "L.Snapshot.VulnEvidence.UncertainReason", match.UncertaintyReason)
                    : string.Empty);

            string recommendation = !string.IsNullOrWhiteSpace(match.Entry.VersionEnd)
                ? Core.LocalizationService.Format(
                    "L.Snapshot.VulnRec.WithVersionEnd",
                    match.Identity.Product, match.Entry.VersionEnd)
                : Core.LocalizationService.Format(
                    "L.Snapshot.VulnRec.WithoutVersionEnd",
                    match.Identity.Product, match.CveId);

            list.Add(new SecurityFinding
            {
                Module = VulnScanScanner.ModuleName,
                Target = target,
                Item = title,
                Severity = severity,
                Evidence = evidence,
                Recommendation = recommendation,

                // 机器可读标记：PDF 按它统计「需人工确认」条数，不靠 Item 文本。
                IsUncertain = !match.IsReliable
            });
        }

        return list;
    }

    private static (string Host, string Evidence) SplitHostEvidence(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return (string.Empty, string.Empty);
        }

        int sep = raw.IndexOf('｜');
        if (sep > 0)
        {
            return (raw[..sep].Trim(), raw[(sep + 1)..].Trim());
        }

        return (string.Empty, raw.Trim());
    }

    private static SecuritySeverity MapVulnSeverity(string severity, bool isReliable)
    {
        SecuritySeverity mapped = severity?.ToUpperInvariant() switch
        {
            "CRITICAL" => SecuritySeverity.Critical,
            "HIGH" => SecuritySeverity.High,
            "MEDIUM" => SecuritySeverity.Medium,
            "LOW" => SecuritySeverity.Low,
            _ => SecuritySeverity.Info
        };

        // 不可靠命中下调一级，与 VulnScanScanner 准确性边界保持一致。
        if (!isReliable && mapped > SecuritySeverity.Low)
        {
            return mapped - 1;
        }

        return mapped;
    }

    private static string BuildTargetScopeSummary(
        IReadOnlyList<string> targets, IReadOnlyList<string> modules)
    {
        string targetPart = targets.Count == 0
            ? Core.LocalizationService.Get("L.History.NoTargets")
            : targets.Count <= 3
                ? string.Join("、", targets)
                : Core.LocalizationService.Format(
                    "L.Snapshot.TargetsAndMore",
                    string.Join("、", targets.Take(2)), targets.Count);

        return modules.Count > 0
            ? Core.LocalizationService.Format(
                "L.Snapshot.TargetScope",
                targetPart,
                string.Join("、", modules.Select(Core.LocalizationService.GetModuleDisplayText)))
            : targetPart;
    }

    private void Persist(SavedReportSnapshot snapshot)
    {
        try
        {
            Directory.CreateDirectory(_directory);
            string path = GetSnapshotPath(snapshot.Id);
            string tempPath = path + ".tmp";
            string json = JsonSerializer.Serialize(snapshot, JsonOptions);
            File.WriteAllText(tempPath, json, new UTF8Encoding(false));
            File.Move(tempPath, path, overwrite: true);
            PruneOldSnapshots();
        }
        catch (Exception exception)
        {
            System.Diagnostics.Debug.WriteLine("保存报告快照失败：" + exception.Message);
        }
    }

    private void PruneOldSnapshots()
    {
        try
        {
            FileInfo[] files = new DirectoryInfo(_directory)
                .GetFiles("*.json")
                .OrderByDescending(f => f.LastWriteTimeUtc)
                .ToArray();

            for (int i = MaxRetainedSnapshots; i < files.Length; i++)
            {
                files[i].Delete();
            }
        }
        catch
        {
            // 清理失败不影响主流程
        }
    }

    private string GetSnapshotPath(string snapshotId)
    {
        string safe = string.Concat(snapshotId.Where(c => char.IsLetterOrDigit(c) || c is '-' or '_'));
        return Path.Combine(_directory, safe + ".json");
    }

    private static string NewSnapshotId(string prefix) =>
        $"{prefix}_{DateTime.Now:yyyyMMdd_HHmmss}_{Guid.NewGuid().ToString("N")[..6]}";
}
