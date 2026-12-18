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

    /// <summary>全局忙碌状态变化（true 表示有耗时操作正在跑）。</summary>
    public static event Action<bool>? BusyChanged;

    private static int _busyCount;
    private static readonly object BusyGate = new();

    /// <summary>当前是否有耗时操作在跑。</summary>
    public static bool IsBusy
    {
        get
        {
            lock (BusyGate)
            {
                return _busyCount > 0;
            }
        }
    }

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

    /// <summary>
    /// 占用一个「忙碌」名额。
    ///
    /// ## 为什么状态栏需要这个
    ///
    /// 状态栏原来永远显示一个绿点加「就绪」——哪怕正在跑 AD 体检、
    /// 生成 PDF、同步漏洞库。用户看到「就绪」会以为程序没反应，
    /// 或者干脆以为卡死了。
    ///
    /// ## 为什么是计数而不是布尔
    ///
    /// 几个操作可能重叠（一边同步漏洞库一边生成报告）。
    /// 用布尔的话，先结束的那个会把标志清掉，
    /// 另一个还在跑，状态栏却又显示「就绪」了。
    /// 计数保证只有全部结束才回到空闲。
    /// </summary>
    public static BusyScope EnterBusy()
    {
        lock (BusyGate)
        {
            _busyCount++;
        }

        BusyChanged?.Invoke(true);
        return new BusyScope();
    }

    private static void ExitBusy()
    {
        bool idle;

        lock (BusyGate)
        {
            if (_busyCount > 0)
            {
                _busyCount--;
            }

            idle = _busyCount == 0;
        }

        BusyChanged?.Invoke(idle);
    }

    /// <summary>占用一个忙碌名额的句柄：Dispose 时释放。</summary>
    public sealed class BusyScope : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            ExitBusy();
        }
    }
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
