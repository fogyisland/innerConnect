using System;
using InnerConnect.Models;

namespace InnerConnect.Core;

/// <summary>
/// 跨 ViewModel 的轻量事件总线：主机数据变更与设置变更。
/// </summary>
public static class AppEvents
{
    public static event Action? HostsChanged;

    public static event Action? SettingsChanged;

    /// <summary>请求以嵌入方式打开 RDP 会话（参数为主机信息）。</summary>
    public static event Action<HostInfo>? EmbeddedRdpRequested;

    /// <summary>请求以嵌入方式打开 SSH 会话（参数为主机信息）。</summary>
    public static event Action<HostInfo>? EmbeddedSshRequested;

    /// <summary>请求通过编程接口（如 MCP）免弹窗直连远程协议（RDP/SSH/Telnet）。</summary>
    public static event Action<DirectConnectionRequest>? DirectConnectionRequested;

    /// <summary>请求切换到指定的主标签页。</summary>
    public static event Action<int>? TabRequested;

    /// <summary>请求打开「安全报告」页的历史记录子页。</summary>
    public static event Action? ScanHistoryRequested;

    /// <summary>AD 体检完成（供策略差距分析使用）。</summary>
    public static event Action<AdAuditResult>? AdAuditCompleted;

    /// <summary>新增了一条命令审计记录。</summary>
    public static event Action? CommandLogged;

    /// <summary>新增了一条连接审计记录。</summary>
    public static event Action? ConnectionLogged;

    public static void RaiseHostsChanged() => HostsChanged?.Invoke();

    public static void RaiseSettingsChanged() => SettingsChanged?.Invoke();

    public static void RaiseEmbeddedRdpRequested(HostInfo host) => EmbeddedRdpRequested?.Invoke(host);

    public static void RaiseEmbeddedSshRequested(HostInfo host) => EmbeddedSshRequested?.Invoke(host);

    public static void RaiseDirectConnectionRequested(DirectConnectionRequest request) =>
        DirectConnectionRequested?.Invoke(request);

    public static void RaiseTabRequested(int index) => TabRequested?.Invoke(index);

    public static void RaiseScanHistoryRequested() => ScanHistoryRequested?.Invoke();

    public static void RaiseAdAuditCompleted(AdAuditResult result) => AdAuditCompleted?.Invoke(result);

    public static void RaiseConnectionLogged() => ConnectionLogged?.Invoke();

    public static void RaiseCommandLogged() => CommandLogged?.Invoke();
}

/// <summary>
/// 编程直连请求（供 MCP 工具对接 RDP / SSH / Telnet 协议使用）。
/// 密码仅驻留本次请求内存，连接建立后立即丢弃，不写入审计日志。
/// </summary>
public sealed class DirectConnectionRequest
{
    public string Protocol { get; set; } = ConnectionKinds.Rdp;
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; }
    public string UserName { get; set; } = string.Empty;
    public string Domain { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public bool Embedded { get; set; } = true;
    public RdpGatewaySettings? Gateway { get; set; }
    public bool Succeeded { get; set; }
    public string Message { get; set; } = string.Empty;
}
