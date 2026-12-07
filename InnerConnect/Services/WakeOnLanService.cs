using System;
using System.Net;
using System.Net.Sockets;

namespace InnerConnect.Services;

/// <summary>
/// Wake-on-LAN 网络唤醒：向目标网卡发送魔术包，让关机/休眠的主机开机。
///
/// 协议要点：
/// - 包体 = 6 字节 0xFF + 目标 MAC 重复 16 次，共 102 字节；
/// - 通过 UDP 广播发出，常用端口 9（也兼容 7）；
/// - 目标机必须在 BIOS 与网卡驱动里启用 WOL，且关机时网卡保持供电。
///
/// 限制（必须在界面如实说明，不能让用户以为点了就一定能开机）：
/// - 只能在同一广播域/同一 VLAN 内工作，跨路由默认不通；
/// - 无线网卡多数不支持；
/// - 目标机关机后断电（拔电源/关插排）无法唤醒。
/// </summary>
public sealed class WakeOnLanService
{
    /// <summary>魔术包标准端口。</summary>
    private const int DefaultPort = 9;

    /// <summary>
    /// 发送魔术包。
    /// </summary>
    /// <param name="macAddress">目标网卡 MAC，支持 AA-BB-CC-DD-EE-FF 或 AA:BB:CC:DD:EE:FF。</param>
    /// <param name="broadcastAddress">
    /// 广播地址。传 null 时用全球广播 255.255.255.255。
    /// 跨网段场景可传该网段的定向广播（如 192.168.1.255），前提是路由器允许转发。
    /// </param>
    /// <returns>是否发送成功（只代表包已发出，不代表目标一定开机）。</returns>
    public bool Wake(string macAddress, string? broadcastAddress, out string error)
    {
        error = string.Empty;

        byte[]? mac = MacAddressService.TryParseMacBytes(macAddress);
        if (mac is null)
        {
            error = Core.LocalizationService.Get("L.Wol.BadMac");
            return false;
        }

        if (MacAddressService.IsMulticastOrBroadcast(macAddress))
        {
            error = Core.LocalizationService.Get("L.Wol.Multicast");
            return false;
        }

        byte[] packet = BuildMagicPacket(mac);

        IPAddress destination;
        if (string.IsNullOrWhiteSpace(broadcastAddress))
        {
            destination = IPAddress.Broadcast;
        }
        else if (!IPAddress.TryParse(broadcastAddress.Trim(), out IPAddress? parsed))
        {
            error = Core.LocalizationService.Format("L.Wol.BadBroadcast", broadcastAddress);
            return false;
        }
        else
        {
            destination = parsed;
        }

        try
        {
            using UdpClient client = new();
            // 允许向广播地址发送，否则 Socket 会直接抛异常。
            client.EnableBroadcast = true;
            client.Send(packet, packet.Length, new IPEndPoint(destination, DefaultPort));

            // 部分网卡只监听端口 7，补发一次提高成功率。
            client.Send(packet, packet.Length, new IPEndPoint(destination, 7));
            return true;
        }
        catch (SocketException exception)
        {
            error = Core.LocalizationService.Format("L.Wol.SendFailed", exception.Message);
            return false;
        }
        catch (ObjectDisposedException exception)
        {
            error = Core.LocalizationService.Format("L.Wol.SendFailed", exception.Message);
            return false;
        }
    }

    /// <summary>
    /// 构造魔术包：6 字节 0xFF + MAC 重复 16 次。
    /// 抽成静态方法便于单测。
    /// </summary>
    public static byte[] BuildMagicPacket(byte[] mac)
    {
        if (mac.Length != 6)
        {
            throw new ArgumentException(Core.LocalizationService.Get("L.Wol.MacMustBe6Bytes"), nameof(mac));
        }

        byte[] packet = new byte[6 + 16 * 6];

        for (int index = 0; index < 6; index++)
        {
            packet[index] = 0xFF;
        }

        for (int repeat = 0; repeat < 16; repeat++)
        {
            Array.Copy(mac, 0, packet, 6 + repeat * 6, 6);
        }

        return packet;
    }

    /// <summary>
    /// 由目标 IP 推导所在网段的定向广播地址，用于跨子网唤醒。
    /// 无法推导（非 IPv4 或掩码无效）时返回 null，调用方回退到全球广播。
    /// </summary>
    public static string? ResolveDirectedBroadcast(string ipAddress, string? subnetMask)
    {
        if (!IPAddress.TryParse(ipAddress, out IPAddress? ip)
            || ip.AddressFamily != AddressFamily.InterNetwork
            || !IPAddress.TryParse(subnetMask, out IPAddress? mask)
            || mask.AddressFamily != AddressFamily.InterNetwork)
        {
            return null;
        }

        byte[] ipBytes = ip.GetAddressBytes();
        byte[] maskBytes = mask.GetAddressBytes();
        byte[] broadcast = new byte[4];

        for (int index = 0; index < 4; index++)
        {
            broadcast[index] = (byte)(ipBytes[index] | ~maskBytes[index]);
        }

        return new IPAddress(broadcast).ToString();
    }
}