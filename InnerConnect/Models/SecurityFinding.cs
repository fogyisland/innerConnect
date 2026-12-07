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

    /// <summary>
    /// 这条发现是否「需人工确认」（漏洞比对命中但版本信息不完整）。
    ///
    /// ## 为什么要有这个字段
    ///
    /// 原本这个标记只以「（需人工确认）」后缀的形式拼在 <see cref="Item"/> 里，
    /// PDF 报告靠 <c>item.Item.Contains("需人工确认")</c> 统计条数。
    /// <c>Item</c> 是要随语言变化的显示文本——一旦本地化，
    /// 英文报告里这个统计会**静默变成 0**，读者会以为没有需要核实的条目。
    ///
    /// 三态：
    /// - <c>true</c> / <c>false</c>：由产生方明确设置，统计以它为准；
    /// - <c>null</c>：升级前落盘的旧快照没有这个字段，退回按文本判断。
    /// </summary>
    public bool? IsUncertain { get; set; }

    /// <summary>
    /// 严重级别的显示文本。
    ///
    /// 走资源字典而不是硬编码中文：界面与 PDF 报告都用它。
    /// </summary>
    public string SeverityText => Severity switch
    {
        SecuritySeverity.Critical => Core.LocalizationService.Get("L.Common.Severity.Critical"),
        SecuritySeverity.High => Core.LocalizationService.Get("L.Common.Severity.High"),
        SecuritySeverity.Medium => Core.LocalizationService.Get("L.Common.Severity.Medium"),
        SecuritySeverity.Low => Core.LocalizationService.Get("L.Common.Severity.Low"),
        _ => Core.LocalizationService.Get("L.Common.Severity.Info")
    };

    /// <summary>
    /// 严重级别的稳定标识，供界面配色与报告分组使用。
    ///
    /// ## 为什么需要它
    ///
    /// <c>SeverityText</c> 随语言变化。若拿它做分组依据或配色匹配，
    /// 切到英文后 PDF 报告按级别分组会全部落空——
    /// 表现为「报告里一条发现都没有」，而且不报错。
    ///
    /// 分组一律用 <see cref="Severity"/> 枚举，显示才用 SeverityText。
    /// </summary>
    public string SeverityKey => Severity switch
    {
        SecuritySeverity.Critical => "Critical",
        SecuritySeverity.High => "High",
        SecuritySeverity.Medium => "Medium",
        SecuritySeverity.Low => "Low",
        _ => "Info"
    };

    /// <summary>
    /// 模块名的显示文本（随语言变化）。
    ///
    /// <see cref="Module"/> 本身是中文业务数据（"基线"、"证书"、"暴露面"…），
    /// 直接进入 PDF 报告，不能翻译——那会让报告与筛选都失效。
    /// 这里单独提供一个显示用的映射，界面显示它，报告仍用原值。
    /// </summary>
    public string ModuleText => Core.LocalizationService.GetModuleDisplayText(Module);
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
