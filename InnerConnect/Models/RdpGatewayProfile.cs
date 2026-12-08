namespace InnerConnect.Models;

/// <summary>
/// 一台命名网关。
///
/// ## 为什么是「库」而不是「每台机器各配一个」
///
/// 真实环境里网关是**共享资源**：同一个网关后面可能挂着几十台机器，
/// 每台机器各填一遍地址与账号，既啰嗦又容易填错（少填一个域就登不上）。
///
/// 所以网关做成可复用的命名条目：建一次，之后连接哪台机器都可以选它。
/// 主机本身**不绑定**网关——需要走哪个网关是连接时的选择，默认不走网关。
/// </summary>
public sealed class RdpGatewayProfile
{
    /// <summary>网关 Id（0 表示尚未入库）。</summary>
    public int Id { get; set; }

    /// <summary>
    /// 网关名称。自己起一个好认的名字，例如「华东网关」「总部网关」。
    /// </summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// 使用方式。
    ///
    /// 「始终使用」一定经过网关；「按服务器设置自动判断」先看服务器要求，
    /// 没要求时可能直连——同一个网关后面有的机器要求走、有的不要求时更合适。
    /// </summary>
    public RdpGatewayMode Mode { get; set; } = RdpGatewayMode.Always;

    /// <summary>网关地址，可带端口。形如 <c>gateway.corp.local</c> 或 <c>gateway.corp.local:443</c>。</summary>
    public string Hostname { get; set; } = string.Empty;

    /// <summary>
    /// 是否与目标机共用凭据。
    ///
    /// 很多环境里网关账号与目标机账号相同，勾选后可以少填一组。
    /// </summary>
    public bool UseSameCredential { get; set; } = true;

    /// <summary>网关认证账号。</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary>网关认证域，本地账号留空。</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>配置是否可用于连接。</summary>
    public bool IsValid => !string.IsNullOrWhiteSpace(Hostname);

    /// <summary>转成连接时用的对象（密码不落盘，由连接窗口补填）。</summary>
    public RdpGatewaySettings ToConnectionSettings() => new()
    {
        IsEnabled = true,
        Hostname = Hostname ?? string.Empty,
        UseSameCredentialAsHost = UseSameCredential,
        UserName = UserName ?? string.Empty,
        Domain = Domain ?? string.Empty,
        UseDetectMode = Mode == RdpGatewayMode.Detect,
        Password = string.Empty
    };

    public RdpGatewayProfile Clone() => (RdpGatewayProfile)MemberwiseClone();
}
