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
        ("已知漏洞", "L.Security.ModuleFilter.KnownVuln"),

        // 下面三个是「启用模块清单」里的写法（SecurityScanOptions 勾选项），
        // 与发现项的 Module 写法不同但含义相同，一并登记，
        // 否则 PDF 的「涉及检测模块」在英文下会露出中文。
        // 「登录审计」「资产指纹」两种写法一致，复用上面的条目。
        ("暴露面检测", "L.Security.ScopeName.Exposure"),
        ("证书与协议", "L.Security.ScopeName.Certificates"),
        ("主机基线", "L.Security.ScopeName.Baseline")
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

/// <summary>
/// AD 审计发现「分类」字段的显示映射。
///
/// ## 为什么需要它
///
/// <c>AdFinding.Category</c> 是中文业务数据，被两处按原值使用：
/// <c>AdAuditService</c> 用它排序，<c>PdfReportService.ad.cs</c> 用它 <c>GroupBy</c> 分组。
/// 翻译这个字段会让分组键变成分散的中英混合值——英文报告里每个分类各成一组，
/// 汇总表直接散架。
///
/// 所以与模块名同一套约定：**原值不动，显示走映射**。
/// 分类共 9 个，新增检测项时记得在这里补一条。
/// </summary>
public static class LocalizationAdCategories
{
    private static readonly (string Value, string ResourceKey)[] Map =
    {
        ("密码策略", "L.AdAudit.Category.PasswordPolicy"),
        ("锁定策略", "L.AdAudit.Category.LockoutPolicy"),
        ("域信息", "L.AdAudit.Category.DomainInfo"),
        ("AD CS 证书服务", "L.AdAudit.Category.AdCs"),
        ("Kerberos", "L.AdAudit.Category.Kerberos"),
        ("权限", "L.AdAudit.Category.Permissions"),
        ("委派", "L.AdAudit.Category.Delegation"),
        ("域基础设施", "L.AdAudit.Category.Infrastructure"),
        ("账号", "L.AdAudit.Category.Accounts")
    };

    /// <summary>
    /// 取分类的显示文本。未登记的分类原样返回——不猜、不丢。
    /// </summary>
    public static string DisplayText(string? category)
    {
        if (string.IsNullOrWhiteSpace(category))
        {
            return string.Empty;
        }

        foreach ((string value, string resourceKey) in Map)
        {
            if (string.Equals(value, category, StringComparison.Ordinal))
            {
                return Core.LocalizationService.Get(resourceKey, value);
            }
        }

        return category;
    }

    /// <summary>
    /// 全部已登记的分类原值。用于校验映射是否覆盖完整。
    /// </summary>
    public static IReadOnlyList<string> KnownValues { get; } =
        Map.Select(item => item.Value).ToList();
}

/// <summary>
/// AD 审计「检查范围」名称的显示映射。
///
/// ## 为什么需要它
///
/// <c>AdAuditService.ScopePasswordPolicy</c> 等 5 个常量会被写进
/// <c>AdAuditResult.EnabledScopes</c> / <c>SkippedScopes</c>（并落盘成快照），
/// <c>PolicyGapService</c> 按原值判断「用户是不是主动跳过了这一项」。
/// 翻译它们会让「跳过」判定失效——用户明明取消勾选，基线却仍按已检查处理。
///
/// 所以与分类同一套约定：原值不动，PDF 里的「未勾选跳过」列表走映射显示。
/// </summary>
public static class LocalizationAdScopes
{
    private static readonly (string Value, string ResourceKey)[] Map =
    {
        ("密码与锁定策略", "L.AdAudit.Scope.PasswordPolicy"),
        ("用户账号与特权/Kerberos", "L.AdAudit.Scope.Users"),
        ("计算机与成员服务器委派", "L.AdAudit.Scope.Computers"),
        ("域基础设施与信任", "L.AdAudit.Scope.Infrastructure"),
        ("AD CS 证书模板", "L.AdAudit.Scope.Adcs")
    };

    /// <summary>取范围名的显示文本。未登记的原样返回——不猜、不丢。</summary>
    public static string DisplayText(string? scope)
    {
        if (string.IsNullOrWhiteSpace(scope))
        {
            return string.Empty;
        }

        foreach ((string value, string resourceKey) in Map)
        {
            if (string.Equals(value, scope, StringComparison.Ordinal))
            {
                return Core.LocalizationService.Get(resourceKey, value);
            }
        }

        return scope;
    }

    /// <summary>全部已登记的范围原值。用于校验映射是否覆盖完整。</summary>
    public static IReadOnlyList<string> KnownValues { get; } =
        Map.Select(item => item.Value).ToList();
}
