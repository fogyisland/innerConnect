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

    public static IReadOnlyList<SecurityFinding> LastSecurityFindings { get; set; } = Array.Empty<SecurityFinding>();

    public static DateTime? LastSecurityAt { get; set; }

    public static int LastSecurityTargetCount { get; set; }

    public static void Clear()
    {
        LastAdAudit = null;
        LastAdAuditAt = null;
        LastPolicyRead = null;
        LastAccounts = Array.Empty<AdAccountCompliance>();
        LastAccountReadAt = null;
        LastSecurityFindings = Array.Empty<SecurityFinding>();
        LastSecurityAt = null;
        LastSecurityTargetCount = 0;
    }
}