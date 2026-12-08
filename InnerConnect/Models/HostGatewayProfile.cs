namespace InnerConnect.Models;

/// <summary>
/// 某台主机自己的 RDP 网关配置。
///
/// ## 为什么要有「按主机」
///
/// 真实环境里网关不是全局一个：有些网段走 A 网关、有些走 B 网关，
/// 甚至同一台机器从不同入口连要走不同网关。
/// 设置里只有一个全局网关时，只能靠每次连接时手工改一遍——
/// 用的人很快就懒得对了，于是「以为走了网关、实际直连」，安全边界被悄悄绕过。
///
/// 所以网关要能**跟着主机走**：在主机编辑里配好这台机器用哪个网关，
/// 连接时自动带上；全局设置退回到「默认网关」的角色——
///
/// 没单独配过的主机用它。
/// </summary>
public sealed class HostGatewayProfile
{
    /// <summary>
    /// 使用方式。不使用网关时本配置整体无效（留空即可）。
    /// </summary>
    public RdpGatewayMode Mode { get; set; } = RdpGatewayMode.None;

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

    /// <summary>是否已经配了可用的网关。</summary>
    public bool IsConfigured =>
        Mode != RdpGatewayMode.None && !string.IsNullOrWhiteSpace(Hostname);

    /// <summary>转成连接时用的对象（密码不落盘，由连接窗口补填）。</summary>
    public RdpGatewaySettings ToConnectionSettings() => new()
    {
        IsEnabled = Mode != RdpGatewayMode.None,
        Hostname = Hostname ?? string.Empty,
        UseSameCredentialAsHost = UseSameCredential,
        UserName = UserName ?? string.Empty,
        Domain = Domain ?? string.Empty,
        UseDetectMode = Mode == RdpGatewayMode.Detect,
        Password = string.Empty
    };

    public HostGatewayProfile Clone() => (HostGatewayProfile)MemberwiseClone();
}
