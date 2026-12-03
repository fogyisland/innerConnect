using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 网卡枚举与 IPv4 网段计算。
/// </summary>
public sealed class NetworkAdapterService
{
    public List<NetworkAdapterInfo> GetAdapters()
    {
        List<NetworkAdapterInfo> result = new();
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
            {
                continue;
            }

            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
            {
                continue;
            }

            UnicastIPAddressInformation? ipv4 = nic.GetIPProperties().UnicastAddresses
                .FirstOrDefault(address => address.Address.AddressFamily == AddressFamily.InterNetwork);

            if (ipv4?.IPv4Mask is null || ipv4.IPv4Mask.Equals(IPAddress.Any))
            {
                continue;
            }

            result.Add(BuildAdapter(nic.Name, nic.Description, ipv4.Address, ipv4.IPv4Mask));
        }

        return result.OrderBy(item => item.Name).ToList();
    }

    /// <summary>
    /// 枚举网段内可扫描的主机地址（自动跳过网络地址与广播地址，/31 与 /32 除外）。
    /// </summary>
    public IEnumerable<string> EnumerateHostAddresses(NetworkAdapterInfo adapter)
    {
        uint network = ToUInt(adapter.NetworkAddress.GetAddressBytes());
        uint broadcast = ToUInt(adapter.BroadcastAddress.GetAddressBytes());

        if (adapter.PrefixLength >= 31)
        {
            for (uint value = network; value <= broadcast; value++)
            {
                yield return FromUInt(value).ToString();
            }

            yield break;
        }

        for (uint value = network + 1; value < broadcast; value++)
        {
            yield return FromUInt(value).ToString();
        }
    }

    private static NetworkAdapterInfo BuildAdapter(string name, string description, IPAddress address, IPAddress mask)
    {
        byte[] ipBytes = address.GetAddressBytes();
        byte[] maskBytes = mask.GetAddressBytes();
        byte[] networkBytes = new byte[4];
        byte[] broadcastBytes = new byte[4];
        int prefix = 0;

        for (int index = 0; index < 4; index++)
        {
            networkBytes[index] = (byte)(ipBytes[index] & maskBytes[index]);
            broadcastBytes[index] = (byte)(networkBytes[index] | ~maskBytes[index]);
            prefix += CountBits(maskBytes[index]);
        }

        int hostBits = 32 - prefix;
        long hostCount = prefix >= 31 ? (prefix == 31 ? 2 : 1) : (hostBits >= 31 ? 0 : (1L << hostBits) - 2);

        return new NetworkAdapterInfo
        {
            Name = name,
            Description = description,
            Address = address,
            Mask = mask,
            NetworkAddress = new IPAddress(networkBytes),
            BroadcastAddress = new IPAddress(broadcastBytes),
            PrefixLength = prefix,
            HostCount = hostCount
        };
    }

    private static int CountBits(byte value)
    {
        int count = 0;
        while (value != 0)
        {
            count += value & 1;
            value >>= 1;
        }

        return count;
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
