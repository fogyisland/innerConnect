namespace InnerConnect.Models;

/// <summary>
/// 应用设置：内置工具路径/地址、默认端口、扫描超时与分页大小。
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

    public AppSettings Clone() => (AppSettings)MemberwiseClone();
}
