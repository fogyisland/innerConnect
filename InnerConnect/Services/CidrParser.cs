using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace InnerConnect.Services;

/// <summary>
/// CIDR 网段展开工具，供端口扫描使用。
///
/// 支持把 <c>10.0.1.1/16</c> 这类写法展开为网段内的具体地址，
/// 用于"一次扫多个网段"的场景。
/// </summary>
public static class CidrParser
{
    /// <summary>单个 CIDR 最多展开的地址数量，防止误输入 /8 导致内存爆炸。</summary>
    public const int MaxAddressesPerCidr = 65536;

    /// <summary>
    /// 判断一个字符串是否为 CIDR 写法（形如 10.0.0.0/24）。
    /// 注意：不带 "/" 的普通 IP 不算网段。
    /// </summary>
    public static bool IsCidr(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        string text = value.Trim();
        int slash = text.IndexOf('/');
        if (slash <= 0 || slash == text.Length - 1)
        {
            return false;
        }

        return IPAddress.TryParse(text[..slash], out _)
            && int.TryParse(text[(slash + 1)..], out int prefix)
            && prefix is >= 0 and <= 32;
    }

    /// <summary>
    /// 把 CIDR 展开为 IPv4 地址列表。
    ///
    /// 与网段扫描保持一致：自动排除网络地址与广播地址（/31 与 /32 除外）。
    /// 解析失败或超出上限时抛出 FormatException，由调用方转成界面提示。
    /// </summary>
    public static List<string> Expand(string cidr)
    {
        if (!TryParse(cidr, out IPAddress? network, out int prefixLength))
        {
            throw new FormatException(Core.LocalizationService.Format("L.Cidr.BadFormat", cidr));
        }

        long hostCount = CountHosts(prefixLength);
        if (hostCount > MaxAddressesPerCidr)
        {
            throw new FormatException(Core.LocalizationService.Format(
                "L.Cidr.TooLarge", cidr, hostCount, MaxAddressesPerCidr));
        }

        uint networkValue = ToUInt(network!.GetAddressBytes());
        List<string> addresses = new((int)hostCount);

        // 注意：C# 的 uint 移位会按 32 取模，0xFFFFFFFFu >> 32 实际等于 >> 0，
        // 会让 /32 的广播地址错误地变成 255.255.255.255，导致循环超长。
        // 因此 /32 必须单独处理。
        if (prefixLength >= 32)
        {
            addresses.Add(network!.ToString());
            return addresses;
        }

        uint broadcastValue = networkValue | (0xFFFFFFFFu >> prefixLength);

        // /31 没有传统意义上的网络/广播地址，两端都可用。
        if (prefixLength == 31)
        {
            addresses.Add(FromUInt(networkValue).ToString());
            addresses.Add(FromUInt(broadcastValue).ToString());
            return addresses;
        }

        for (uint value = networkValue + 1; value < broadcastValue; value++)
        {
            addresses.Add(FromUInt(value).ToString());
        }

        return addresses;
    }

    /// <summary>解析 CIDR，得到网段起始地址与前缀长度。</summary>
    public static bool TryParse(string cidr, out IPAddress? network, out int prefixLength)
    {
        network = null;
        prefixLength = 0;

        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        string text = cidr.Trim();
        int slash = text.IndexOf('/');
        if (slash <= 0 || slash == text.Length - 1)
        {
            return false;
        }

        if (!IPAddress.TryParse(text[..slash], out IPAddress? address)
            || address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        if (!int.TryParse(text[(slash + 1)..], out prefixLength)
            || prefixLength is < 0 or > 32)
        {
            return false;
        }

        // 统一按网络地址输出，避免 10.0.1.1/16 这种写法把主机位当成网段起点。
        byte[] bytes = address.GetAddressBytes();
        uint value = ToUInt(bytes);
        uint mask = prefixLength == 0 ? 0u : 0xFFFFFFFFu << (32 - prefixLength);
        network = FromUInt(value & mask);
        return true;
    }

    /// <summary>网段内可用地址数量（排除网络地址与广播地址）。</summary>
    public static long CountHosts(int prefixLength)
    {
        if (prefixLength >= 32)
        {
            return 1;
        }

        if (prefixLength == 31)
        {
            return 2;
        }

        return (1L << (32 - prefixLength)) - 2;
    }

    private static uint ToUInt(byte[] bytes) =>
        ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];

    private static IPAddress FromUInt(uint value) => new(new[]
    {
        (byte)(value >> 24),
        (byte)(value >> 16),
        (byte)(value >> 8),
        (byte)value
    });
}