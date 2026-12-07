using System;
using System.Collections.Generic;
using InnerConnect.Models;

namespace InnerConnect.Core;

/// <summary>
/// 跨模块的结果暂存，供 PDF 报告汇总使用。
/// 只保存检测结论，不保存任何口令或哈希明文。
/// </summary>
public static class ReportDataStore
{
    public static AdAuditResult? LastAdAudit { get; set; }

    public static DateTime? LastAdAuditAt { get; set; }

    public static AdPolicyReadResult? LastPolicyRead { get; set; }

    public static IReadOnlyList<AdAccountCompliance> LastAccounts { get; set; } = Array.Empty<AdAccountCompliance>();

    public static DateTime? LastAccountReadAt { get; set; }

    public static bool LastAccountsTruncated { get; set; }

    /// <summary>最近一次离线审计或本机口令审计结果（不含明文与完整哈希）。</summary>
    public static IReadOnlyList<OfflineAuditEntry> LastOfflineAuditEntries { get; set; } = Array.Empty<OfflineAuditEntry>();

    public static DateTime? LastOfflineAuditAt { get; set; }

    public static IReadOnlyList<SecurityFinding> LastSecurityFindings { get; set; } = Array.Empty<SecurityFinding>();

    public static DateTime? LastSecurityAt { get; set; }

    public static int LastSecurityTargetCount { get; set; }

    public static IReadOnlyList<string> LastSecurityTargets { get; set; } = Array.Empty<string>();

    public static IReadOnlyList<string> LastSecurityModules { get; set; } = Array.Empty<string>();

    public static void Clear()
    {
        LastAdAudit = null;
        LastAdAuditAt = null;
        LastPolicyRead = null;
        LastAccounts = Array.Empty<AdAccountCompliance>();
        LastAccountReadAt = null;
        LastAccountsTruncated = false;
        LastOfflineAuditEntries = Array.Empty<OfflineAuditEntry>();
        LastOfflineAuditAt = null;
        LastSecurityFindings = Array.Empty<SecurityFinding>();
        LastSecurityAt = null;
        LastSecurityTargetCount = 0;
        LastSecurityTargets = Array.Empty<string>();
        LastSecurityModules = Array.Empty<string>();
    }
}