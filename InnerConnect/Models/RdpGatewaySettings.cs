using System;

namespace InnerConnect.Models;

/// <summary>
/// RDP 网关配置。
///
/// ## 为什么需要网关
///
/// 目标机在内网、而你在外网时，中间通常由一台「远程桌面网关」（RD Gateway）
/// 提供 TLS 隧道与策略校验。此时客户端连的是网关地址，由网关转发到目标机。
///
/// ## 与「跳板机」的区别
///
/// 网关工作在 RDP 协议层（443 + TLS），由 Windows 的远程桌面服务原生支持；
/// 跳板机是「先 SSH 到一台机器，再从那里连」，属于另一种做法。
///
/// ## 安全约束
///
/// <see cref="Password"/> **只在内存中存在，绝不落盘**——
/// 与目标机密码同样处理。保存到数据库会扩大凭据泄露面。
/// </summary>
public sealed class RdpGatewaySettings
{
    /// <summary>是否启用网关。</summary>
    public bool IsEnabled { get; set; }

    /// <summary>网关地址，可带端口。形如 <c>gateway.corp.local</c> 或 <c>gateway.corp.local:443</c>。</summary>
    public string Hostname { get; set; } = string.Empty;

    /// <summary>网关认证账号。</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary>网关认证密码，仅内存使用。</summary>
    public string Password { get; set; } = string.Empty;

    /// <summary>网关认证域，本地账号留空。</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>
    /// 是否与目标机共用凭据。
    ///
    /// 很多环境里网关账号与目标机账号相同，勾选后可少填一组。
    /// </summary>
    public bool UseSameCredentialAsHost { get; set; } = true;

    /// <summary>
    /// 使用方式是否为「按服务器设置自动判断」。
    ///
    /// 为 false 时强制「始终使用网关」。
    /// 两种方式的区别：Detect 会先看服务器策略，服务器没要求时可能走直连，
    /// 适合「有些目标需要网关、有些不需要」的混合环境。
    /// </summary>
    public bool UseDetectMode { get; set; }

    /// <summary>
    /// 配置是否可用于连接。
    ///
    /// 启用网关但没填地址时必须拦下——否则 RDP 控件会静默回退到直连，
    /// 用户以为走了网关、实际没有，安全边界被绕过。
    /// </summary>
    public bool IsValid => !IsEnabled || !string.IsNullOrWhiteSpace(Hostname);

    /// <summary>规范化后的网关地址（去掉协议前缀与空白）。</summary>
    public string NormalizedHostname
    {
        get
        {
            string value = (Hostname ?? string.Empty).Trim();

            // 用户可能粘贴了 https:// 前缀，RDP 控件只接受 host[:port]。
            foreach (string prefix in new[] { "https://", "http://", "rdp://" })
            {
                if (value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    value = value[prefix.Length..];
                }
            }

            return value.TrimEnd('/');
        }
    }

    /// <summary>创建一份副本，避免把界面对象直接传进会话。</summary>
    public RdpGatewaySettings Clone() => new()
    {
        IsEnabled = IsEnabled,
        Hostname = Hostname,
        UserName = UserName,
        Password = Password,
        Domain = Domain,
        UseSameCredentialAsHost = UseSameCredentialAsHost,
        UseDetectMode = UseDetectMode
    };

    /// <summary>清空密码（连接完成后调用，减少明文驻留时间）。</summary>
    public void ClearPassword() => Password = string.Empty;
}

/// <summary>
/// RDP 网关的协议常量。
///
/// 取值来自 RDP 协议的 <c>GatewayUsageMethod</c> 与 <c>GatewayCredsSource</c> 定义，
/// 写错不会报错，只会让网关「看起来配了但没生效」，因此集中在这里。
/// </summary>
public static class RdpGatewayConstants
{
    /// <summary>不使用网关（直连）。</summary>
    public const uint UsageMethodDirect = 0;

    /// <summary>始终使用网关。</summary>
    public const uint UsageMethodAlways = 1;

    /// <summary>自动检测服务器设置后决定。</summary>
    public const uint UsageMethodDetect = 2;

    /// <summary>使用默认设置。</summary>
    public const uint UsageMethodDefault = 3;

    /// <summary>网关凭据来源：使用指定用户名密码。</summary>
    public const uint CredsSourceExplicit = 0;

    /// <summary>网关凭据来源：智能卡。</summary>
    public const uint CredsSourceSmartcard = 1;

    /// <summary>网关凭据来源：连接时由用户输入。</summary>
    public const uint CredsSourceUserPrompt = 4;

    /// <summary>网关档案使用方式：使用指定设置。</summary>
    public const uint ProfileUsageExplicit = 0;

    /// <summary>网关档案使用方式：自动检测。</summary>
    public const uint ProfileUsageDetect = 1;
}