namespace InnerConnect.Services;

/// <summary>
/// 扫描类型的显示映射。
///
/// ## 为什么需要它
///
/// <c>ScanHistoryService.TypeSecurityScan</c> 等 4 个常量会被写进
/// <c>ScanHistory.ScanType</c> 并落库，<c>ReportViewModel</c> 按原值做筛选匹配
/// （<c>GetScanHistoryTypes()</c> 返回的也是库里的原值）。
/// 翻译它们会让筛选彻底失效——用户在中文界面下归档的记录，
/// 在英文界面下按类型筛选会一条都选不出来。
///
/// 所以与模块名、AD 分类同一套约定：**原值不动，显示走映射**。
/// 新增扫描种类时记得在这里补一条，否则英文界面的「类型」列会露出中文。
/// </summary>
public static class LocalizationScanTypes
{
    private static readonly (string Value, string ResourceKey)[] Map =
    {
        ("安全检测", "L.Report.ScanType.SecurityScan"),
        ("漏洞扫描", "L.Report.ScanType.VulnScan"),
        ("AD 体检", "L.Report.ScanType.AdAudit"),
        ("安全评估报告", "L.Report.ScanType.ManualReport")
    };

    /// <summary>取扫描类型的显示文本。未登记的原样返回——不猜、不丢。</summary>
    public static string DisplayText(string? scanType)
    {
        if (string.IsNullOrWhiteSpace(scanType))
        {
            return string.Empty;
        }

        foreach ((string value, string resourceKey) in Map)
        {
            if (string.Equals(value, scanType, StringComparison.Ordinal))
            {
                return Core.LocalizationService.Get(resourceKey, value);
            }
        }

        return scanType;
    }

    /// <summary>全部已登记的类型原值。用于校验映射是否覆盖完整。</summary>
    public static IReadOnlyList<string> KnownValues { get; } =
        Map.Select(item => item.Value).ToList();
}

/// <summary>
/// 系统类型的显示映射。
///
/// ## 为什么需要它
///
/// <c>HostInfo.SystemType</c> 只允许取 <c>SystemTypes</c> 的五个固定值
/// （未知 / Windows / Linux / 网络设备 / 其他），并且**会落库**：
/// 分组页按原值筛选、右键菜单按原值写回、CSV 导入导出按原值往返。
/// 翻译它会同时破坏筛选与导入导出——从中文界面导出的清单，
/// 在英文界面下导入会得到一堆「未知」。
///
/// 所以原值不动，界面与首页饼图显示时走这里的映射。
///
/// 注意 <c>Windows</c> / <c>Linux</c> 两种语言下写法相同，
/// 映射里仍保留条目：它们要靠映射命中才能与「未知」这类中文值走同一条路径，
/// 漏登记时英文界面会露出中文。
/// </summary>
public static class LocalizationSystemTypes
{
    private static readonly (string Value, string ResourceKey)[] Map =
    {
        ("未知", "L.SystemType.Unknown"),
        ("Windows", "L.SystemType.Windows"),
        ("Linux", "L.SystemType.Linux"),
        ("网络设备", "L.SystemType.NetworkDevice"),
        ("其他", "L.SystemType.Other")
    };

    /// <summary>取系统类型的显示文本。未登记的原样返回——不猜、不丢。</summary>
    public static string DisplayText(string? systemType)
    {
        if (string.IsNullOrWhiteSpace(systemType))
        {
            return string.Empty;
        }

        foreach ((string value, string resourceKey) in Map)
        {
            if (string.Equals(value, systemType, StringComparison.Ordinal))
            {
                return Core.LocalizationService.Get(resourceKey, value);
            }
        }

        return systemType;
    }

    /// <summary>全部已登记的系统类型原值。用于校验映射是否覆盖完整。</summary>
    public static IReadOnlyList<string> KnownValues { get; } =
        Map.Select(item => item.Value).ToList();
}

/// <summary>
/// 命令审计「状态」的显示映射。
///
/// ## 为什么需要它
///
/// <c>CommandLogs.Status</c> 会落库：内嵌 SSH 写「已执行」，
/// MCP 写「MCP 已执行」「MCP 执行失败」「MCP 退出码 N」。
/// 翻译写入方会让历史记录变成中英混合——审计记录要能跨语言环境长期保存，
/// 值必须稳定。
///
/// 所以写入方保持中文原值，「审计中心」的状态列与 CSV 导出走这里的映射。
/// </summary>
public static class LocalizationCommandStatuses
{
    private static readonly (string Value, string ResourceKey)[] Map =
    {
        ("已执行", "L.CommandLog.Executed"),
        ("MCP 已执行", "L.CommandLog.McpExecuted"),
        ("MCP 执行失败", "L.CommandLog.McpFailed")
    };

    /// <summary>退出码状态的前缀，后面跟一个整数。</summary>
    private const string McpExitCodePrefix = "MCP 退出码 ";

    /// <summary>取状态的显示文本。未登记的原样返回——不猜、不丢。</summary>
    public static string DisplayText(string? status)
    {
        if (string.IsNullOrWhiteSpace(status))
        {
            return string.Empty;
        }

        foreach ((string value, string resourceKey) in Map)
        {
            if (string.Equals(value, status, StringComparison.Ordinal))
            {
                return Core.LocalizationService.Get(resourceKey, value);
            }
        }

        // 退出码是「前缀 + 数字」，数字部分不能进映射表，只能按前缀识别后格式化。
        if (status.StartsWith(McpExitCodePrefix, StringComparison.Ordinal)
            && int.TryParse(status[McpExitCodePrefix.Length..], out int exitCode))
        {
            return Core.LocalizationService.Format("L.CommandLog.McpExitCode", exitCode);
        }

        return status;
    }

    /// <summary>全部已登记的状态原值。用于校验映射是否覆盖完整。</summary>
    public static IReadOnlyList<string> KnownValues { get; } =
        Map.Select(item => item.Value).ToList();
}

/// <summary>
/// 连接审计「方式」与「结果」的显示映射。
///
/// ## 为什么需要它
///
/// <c>ConnectionLogs.Mode</c> / <c>Result</c> 会落库。写入方必须写**稳定的中文原值**，
/// 否则切换语言后审计列表会中英混排，而且历史记录无法回译。
///
/// ## 为什么要额外登记英文别名
///
/// 更早一版曾把这两个字段按当时语言直接写库，所以库里可能已经存在
/// 英文行（External / Started / Built-in RDP…）。它们同样是本程序自己写进去的
/// 取值，数量有限且不会增长，登记成别名后老行也能按当前语言显示。
/// 认不出的值原样返回——不猜、不丢。
/// </summary>
public static class LocalizationConnectionAudit
{
    // ===== 稳定原值（写入方一律用这些常量） =====
    public const string ModeExternal = "外部连接";
    public const string ModeRdpBuiltIn = "内置 RDP";
    public const string ModeSshBuiltIn = "内置 SSH";
    public const string ModeMcpRdp = "MCP 内置 RDP";
    public const string ModeMcpSsh = "MCP 内置 SSH";
    public const string ModeMcpExternal = "MCP 外部连接";
    public const string ModeMcpConnect = "MCP 连接";

    public const string ResultStarted = "已发起";
    public const string ResultFailed = "失败";
    public const string ResultCreated = "已创建";
    public const string ResultReconnect = "重连";

    private static readonly (string Value, string ResourceKey)[] ModeMap =
    {
        (ModeExternal, "L.Remote.Audit.External"),
        (ModeRdpBuiltIn, "L.Remote.Audit.RdpBuiltIn"),
        (ModeSshBuiltIn, "L.Remote.Audit.SshBuiltIn"),
        (ModeMcpRdp, "L.Remote.Audit.McpRdp"),
        (ModeMcpSsh, "L.Remote.Audit.McpSsh"),
        (ModeMcpExternal, "L.Remote.Audit.McpExternal"),
        (ModeMcpConnect, "L.Remote.Audit.McpConnect"),

        // 历史遗留：曾按英文界面写库的行。
        ("External", "L.Remote.Audit.External"),
        ("Built-in RDP", "L.Remote.Audit.RdpBuiltIn"),
        ("Built-in SSH", "L.Remote.Audit.SshBuiltIn"),
        ("MCP built-in RDP", "L.Remote.Audit.McpRdp"),
        ("MCP built-in SSH", "L.Remote.Audit.McpSsh"),
        ("MCP external", "L.Remote.Audit.McpExternal"),
        ("MCP connection", "L.Remote.Audit.McpConnect")
    };

    private static readonly (string Value, string ResourceKey)[] ResultMap =
    {
        (ResultStarted, "L.Remote.Audit.Started"),
        (ResultFailed, "L.Remote.Audit.Failed"),
        (ResultCreated, "L.Remote.Audit.Created"),
        (ResultReconnect, "L.Remote.Audit.Reconnect"),

        // 历史遗留：曾按英文界面写库的行。
        ("Started", "L.Remote.Audit.Started"),
        ("Failed", "L.Remote.Audit.Failed"),
        ("Created", "L.Remote.Audit.Created"),
        ("Reconnect", "L.Remote.Audit.Reconnect")
    };

    /// <summary>取「方式」的显示文本。未登记的原样返回。</summary>
    public static string DisplayMode(string? mode) => Display(mode, ModeMap);

    /// <summary>取「结果」的显示文本。未登记的原样返回。</summary>
    public static string DisplayResult(string? result) => Display(result, ResultMap);

    /// <summary>全部已登记的「方式」原值（含历史英文别名）。</summary>
    public static IReadOnlyList<string> KnownModes { get; } =
        ModeMap.Select(item => item.Value).ToList();

    /// <summary>全部已登记的「结果」原值（含历史英文别名）。</summary>
    public static IReadOnlyList<string> KnownResults { get; } =
        ResultMap.Select(item => item.Value).ToList();

    private static string Display(string? value, (string Value, string ResourceKey)[] map)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        foreach ((string known, string resourceKey) in map)
        {
            if (string.Equals(known, value, StringComparison.Ordinal))
            {
                return Core.LocalizationService.Get(resourceKey, known);
            }
        }

        return value;
    }
}
