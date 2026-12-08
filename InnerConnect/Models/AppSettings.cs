namespace InnerConnect.Models;

/// <summary>
/// 应用设置：内置工具路径/地址、默认端口、扫描超时与分页大小、RDP 网关。
/// </summary>
public sealed class AppSettings
{
    public string MsMscPath { get; set; } = @"C:\Windows\System32\mstsc.exe";

    public string TelnetPath { get; set; } = @"C:\Windows\System32\telnet.exe";

    public string SshPath { get; set; } = @"C:\Windows\System32\OpenSSH\ssh.exe";

    public string CmdPath { get; set; } = @"C:\Windows\System32\cmd.exe";

    public int RdpPort { get; set; } = 3389;

    public int SshPort { get; set; } = 22;

    public int TelnetPort { get; set; } = 23;

    public int PingTimeoutMs { get; set; } = 400;

    public int PortTimeoutMs { get; set; } = 300;

    public int DnsTimeoutMs { get; set; } = 700;

    public int MaxConcurrency { get; set; } = 64;

    public int PageSize { get; set; } = 30;

    /// <summary>空闲自动锁定分钟数；0 表示不自动锁定。仅在启用程序锁时生效。</summary>
    public int AutoLockMinutes { get; set; } = 10;

    /// <summary>
    /// 默认 RDP 网关模式。默认 <see cref="RdpGatewayMode.None"/>，即直连——
    /// 没有网关的环境不应该被强制填写网关信息。
    /// </summary>
    public RdpGatewayMode RdpGatewayMode { get; set; } = RdpGatewayMode.None;

    /// <summary>默认网关地址（形如 <c>gateway.corp.local:443</c>）。</summary>
    public string RdpGatewayHostname { get; set; } = string.Empty;

    /// <summary>
    /// 默认是否与目标机共用凭据。
    ///
    /// **不保存网关密码**：设置文件是明文的 JSON，存密码等于明文留存。
    /// 密码只在每次连接时由用户输入。
    /// </summary>
    public bool RdpGatewayUseSameCredential { get; set; } = true;

    /// <summary>默认网关账号（共用凭据时留空）。</summary>
    public string RdpGatewayUserName { get; set; } = string.Empty;

    /// <summary>默认网关域。</summary>
    public string RdpGatewayDomain { get; set; } = string.Empty;

    /// <summary>
    /// hashcat.exe 的路径（口令审计页用）。
    ///
    /// 留空表示「还没指定」，由口令审计页自行探测常见位置。
    /// 不设默认值：hashcat 不在系统目录里，猜一个假路径等于给用户误导。
    /// </summary>
    public string HashcatPath { get; set; } = string.Empty;

    /// <summary>
    /// 口令字典存放目录。
    ///
    /// 留空时回落到「程序目录\dictionaries」。
    /// 只存目录而不是清单：每次打开时扫一遍目录，
    /// 用户往里丢新字典就能直接看到，不用再手动登记。
    /// </summary>
    public string DictionaryFolder { get; set; } = string.Empty;

    /// <summary>是否启用内置 HTTP MCP 接口（供外部 AI 客户端调用本程序能力）。默认关闭。</summary>
    public bool McpEnabled { get; set; }

    /// <summary>MCP HTTP 服务监听地址，默认仅绑定本机回环 127.0.0.1 以防局域网未授权访问。</summary>
    public string McpHost { get; set; } = "127.0.0.1";

    /// <summary>MCP HTTP 服务监听端口（默认 18920，端点为 http://127.0.0.1:18920/mcp）。</summary>
    public int McpPort { get; set; } = 18920;

    /// <summary>是否允许 AI 通过 MCP 发起远程协议连接（RDP/SSH/Telnet）与受控 SSH 命令。</summary>
    public bool McpAllowRemoteControl { get; set; } = true;

    public AppSettings Clone() => (AppSettings)MemberwiseClone();
}

/// <summary>
/// RDP 网关的默认使用方式。
///
/// 用枚举而不是布尔：除了「直连 / 使用网关」，实际环境还有「按服务器设置自动判断」，
/// 布尔装不下三种状态，硬塞会逼着用户二选一。
/// </summary>
public enum RdpGatewayMode
{
    /// <summary>直连，不使用网关（默认）。</summary>
    None = 0,

    /// <summary>始终使用网关。</summary>
    Always = 1,

    /// <summary>由服务器设置决定（检测到策略时使用网关）。</summary>
    Detect = 2
}

/// <summary>
/// 网关模式的展示文本，供下拉框绑定。
///
/// ## 为什么不是 const
///
/// 这三个值要随语言变化，所以走资源字典而不是编译期常量。
/// <see cref="Parse"/> 必须和 <see cref="All"/> 用同一套取值——
/// 下拉框选中项来自 <c>All</c>，若两边不一致，选中「使用网关」会被
/// 静默解析成「直连」（安全边界被绕过，且不报错）。
/// </summary>
public static class RdpGatewayModeText
{
    public static string None => Core.LocalizationService.Get("L.Settings.Gateway.Mode.None");

    public static string Always => Core.LocalizationService.Get("L.Settings.Gateway.Mode.Always");

    public static string Detect => Core.LocalizationService.Get("L.Settings.Gateway.Mode.Detect");

    public static string[] All => new[] { None, Always, Detect };

    public static RdpGatewayMode Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return RdpGatewayMode.None;
        }

        // 优先按枚举名解析（配置文件里存的就是枚举名，如 None / Always / Detect）。
        // 存本地化显示文本是不行的：语言一变就解析不出来，配置会「自己变回去」。
        if (Enum.TryParse(text, ignoreCase: true, out RdpGatewayMode parsed))
        {
            return parsed;
        }

        // 兼容早期版本写进去的显示文本。
        if (string.Equals(text, Always, StringComparison.Ordinal))
        {
            return RdpGatewayMode.Always;
        }

        if (string.Equals(text, Detect, StringComparison.Ordinal))
        {
            return RdpGatewayMode.Detect;
        }

        return RdpGatewayMode.None;
    }

    /// <summary>写入配置文件用的稳定表示（枚举名，不随语言变化）。</summary>
    public static string ToStorageText(RdpGatewayMode mode) => mode switch
    {
        RdpGatewayMode.Always => nameof(RdpGatewayMode.Always),
        RdpGatewayMode.Detect => nameof(RdpGatewayMode.Detect),
        _ => nameof(RdpGatewayMode.None)
    };

    public static string Format(RdpGatewayMode mode) => mode switch
    {
        RdpGatewayMode.Always => Always,
        RdpGatewayMode.Detect => Detect,
        _ => None
    };
}
