namespace InnerConnect.Models;

/// <summary>
/// 连接类型标识。自定义工具以其名称作为 kind 传入。
/// </summary>
public static class ConnectionKinds
{
    public const string Rdp = "RDP";
    public const string Ssh = "SSH";
    public const string Telnet = "TELNET";

    public static readonly string[] BuiltIn = { Rdp, Ssh, Telnet };
}
