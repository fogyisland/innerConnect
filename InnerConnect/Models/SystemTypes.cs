namespace InnerConnect.Models;

/// <summary>
/// 系统类型取值。使用字符串常量以便直接绑定，无需额外的枚举转换器。
/// </summary>
public static class SystemTypes
{
    public const string Unknown = "未知";
    public const string Windows = "Windows";
    public const string Linux = "Linux";
    public const string NetworkDevice = "网络设备";
    public const string Other = "其他";

    public static readonly string[] All = { Unknown, Windows, Linux, NetworkDevice, Other };

    public static string InferFromPorts(bool port22Open, bool port3389Open)
    {
        if (port3389Open)
        {
            return Windows;
        }

        if (port22Open)
        {
            return Linux;
        }

        return Unknown;
    }
}
