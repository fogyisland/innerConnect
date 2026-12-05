using System;

namespace InnerConnect.Models;

/// <summary>安全检测发现级别。</summary>
public enum SecuritySeverity
{
    Info,
    Low,
    Medium,
    High,
    Critical
}

/// <summary>一条安全检测发现项。</summary>
public sealed class SecurityFinding
{
    public string Module { get; set; } = string.Empty;

    public string Target { get; set; } = string.Empty;

    public string Item { get; set; } = string.Empty;

    public SecuritySeverity Severity { get; set; } = SecuritySeverity.Info;

    public string Evidence { get; set; } = string.Empty;

    public string Recommendation { get; set; } = string.Empty;

    public string SeverityText => Severity switch
    {
        SecuritySeverity.Critical => "严重",
        SecuritySeverity.High => "高",
        SecuritySeverity.Medium => "中",
        SecuritySeverity.Low => "低",
        _ => "提示"
    };
}

/// <summary>安全检测请求参数（全部为只读检测）。</summary>
public sealed class SecurityScanOptions
{
    public List<string> Targets { get; set; } = new();

    public int TimeoutMs { get; set; } = 2000;

    public int Concurrency { get; set; } = 16;

    public bool CheckExposure { get; set; } = true;

    public bool CheckCertificates { get; set; } = true;

    public bool CheckBaseline { get; set; } = true;

    public bool CheckLogonAudit { get; set; } = true;

    public bool CheckFingerprint { get; set; } = true;

    /// <summary>
    /// 已知漏洞比对：把主机库里的服务指纹与本地漏洞库对照。
    ///
    /// 依赖主机库里已有的指纹（终端扫描时采集），不在本轮重新抓 banner。
    /// 漏洞库为空时该模块只会产出一条「未执行比对」的提示，不会报"无漏洞"。
    /// </summary>
    public bool CheckKnownVulnerabilities { get; set; }

    /// <summary>SNMP 社团字候选（仅做一次 GET，不会遍历）。</summary>
    public List<string> SnmpCommunities { get; set; } = new() { "public", "private" };

    /// <summary>登录审计回看天数。</summary>
    public int LogonAuditDays { get; set; } = 7;

    /// <summary>WinRM / WMI 使用的账号（留空表示当前账号）。</summary>
    public string UserName { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;

    public string Domain { get; set; } = string.Empty;
}

/// <summary>安全检测进度。</summary>
public sealed class SecurityProgress
{
    public string Phase { get; set; } = string.Empty;
    public int Completed { get; set; }
    public int Total { get; set; }
    public int Findings { get; set; }
    public string Current { get; set; } = string.Empty;

    public double Percent => Total == 0 ? 0 : (double)Completed / Total * 100;
}
