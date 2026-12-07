namespace InnerConnect.Services;

/// <summary>
/// 安全检测模块名的显示映射。
///
/// ## 为什么单独一个文件
///
/// 安全检测各扫描器产生的模块名（"基线"、"证书"、"暴露面"…）是
/// **中文业务数据**：它们直接进 PDF 报告的表格，也用于界面筛选。
///
/// 翻译它们会让两处同时失效：
/// - 报告里的模块列变成英文，与其它中文内容混排；
/// - 筛选按中文原值匹配，却匹配不到显示为英文的结果——筛出空列表。
///
/// 所以约定（与「审计发现标题」一致）：
/// - **数据**保持中文原值，用于匹配、分组、写入报告；
/// - **显示**通过这里的映射转换，界面与报告标题都用它。
///
/// 新增扫描器时，记得在这里补一条，否则英文界面会露出中文模块名。
/// </summary>
public static class LocalizationModules
{
    /// <summary>
    /// 模块原值 → 显示文本的资源键。
    ///
    /// 键的顺序按界面下拉框的排列顺序，便于核对是否漏项。
    /// </summary>
    private static readonly (string Value, string ResourceKey)[] Map =
    {
        ("暴露面", "L.Security.ModuleFilter.Exposure"),
        ("证书", "L.Security.ModuleFilter.Certificates"),
        ("协议", "L.Security.ModuleFilter.Protocols"),
        ("基线", "L.Security.ModuleFilter.Baseline"),
        ("登录审计", "L.Security.ModuleFilter.LogonAudit"),
        ("资产指纹", "L.Security.ModuleFilter.Fingerprint"),
        ("SMB", "L.Security.ModuleFilter.Smb"),
        ("中间件", "L.Security.ModuleFilter.Middleware"),
        ("SNMP", "L.Security.ModuleFilter.Snmp"),
        ("已知漏洞", "L.Security.ModuleFilter.KnownVuln")
    };

    /// <summary>
    /// 取模块名的显示文本。
    ///
    /// 未登记的模块名原样返回——不猜、不丢。
    /// 新扫描器没登记时，界面显示中文总比显示空白好。
    /// </summary>
    public static string DisplayText(string? module)
    {
        if (string.IsNullOrWhiteSpace(module))
        {
            return string.Empty;
        }

        foreach ((string value, string resourceKey) in Map)
        {
            if (string.Equals(value, module, StringComparison.Ordinal))
            {
                return Core.LocalizationService.Get(resourceKey, value);
            }
        }

        return module;
    }

    /// <summary>
    /// 全部已登记的模块原值。用于校验映射是否覆盖完整。
    /// </summary>
    public static IReadOnlyList<string> KnownValues { get; } =
        Map.Select(item => item.Value).ToList();
}
