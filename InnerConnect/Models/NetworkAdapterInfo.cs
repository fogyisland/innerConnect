using System.Net;

namespace InnerConnect.Models;

/// <summary>
/// 网卡及其 IPv4 网段信息，由 NetworkAdapterService 计算填充。
/// </summary>
public sealed class NetworkAdapterInfo
{
    public string Name { get; set; } = string.Empty;

    public string Description { get; set; } = string.Empty;

    public IPAddress Address { get; set; } = IPAddress.Any;

    public IPAddress Mask { get; set; } = IPAddress.Any;

    public IPAddress NetworkAddress { get; set; } = IPAddress.Any;

    public IPAddress BroadcastAddress { get; set; } = IPAddress.Any;

    public long HostCount { get; set; }

    public int PrefixLength { get; set; }

    public string Display => $"{Name}  {Address}/{PrefixLength}  ({Description})";

    public string RangeText => $"{NetworkAddress} ~ {BroadcastAddress}";
}
