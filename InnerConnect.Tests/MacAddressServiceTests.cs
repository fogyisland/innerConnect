using System;
using System.Linq;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// MAC 地址解析与厂商识别。
///
/// 这类逻辑一旦写错不会崩，只会让 MAC 列永远空着或显示错厂商，
/// 因此把格式归一、字节解析、组播判定、OUI 匹配都钉住。
/// </summary>
public sealed class MacAddressServiceTests
{
    private readonly MacAddressService _service = new();

    [Theory]
    [InlineData("AA-BB-CC-DD-EE-FF", "AA-BB-CC-DD-EE-FF")]
    [InlineData("aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF")]
    [InlineData("aabbccddeeff", "AA-BB-CC-DD-EE-FF")]
    [InlineData("AA.BB.CC.DD.EE.FF", "AA-BB-CC-DD-EE-FF")]
    [InlineData("  aa-bb-cc-dd-ee-ff  ", "AA-BB-CC-DD-EE-FF")]
    public void NormalizeMac_接受常见写法并统一格式(string input, string expected)
    {
        Assert.Equal(expected, MacAddressService.NormalizeMac(input));
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("AA-BB-CC")]
    [InlineData("AA-BB-CC-DD-EE-FF-00")]
    [InlineData("GG-BB-CC-DD-EE-FF")]
    [InlineData("not a mac")]
    public void NormalizeMac_非法输入返回空串(string? input)
    {
        Assert.Equal(string.Empty, MacAddressService.NormalizeMac(input));
    }

    [Fact]
    public void TryParseMacBytes_返回6字节且顺序正确()
    {
        byte[]? bytes = MacAddressService.TryParseMacBytes("00-1A-2B-3C-4D-5E");

        Assert.NotNull(bytes);
        Assert.Equal(6, bytes!.Length);
        Assert.Equal(0x00, bytes[0]);
        Assert.Equal(0x1A, bytes[1]);
        Assert.Equal(0x2B, bytes[2]);
        Assert.Equal(0x3C, bytes[3]);
        Assert.Equal(0x4D, bytes[4]);
        Assert.Equal(0x5E, bytes[5]);
    }

    [Theory]
    [InlineData("01-00-5E-00-00-01", true)]   // IPv4 组播
    [InlineData("FF-FF-FF-FF-FF-FF", true)]   // 广播
    [InlineData("33-33-00-00-00-01", true)]   // IPv6 组播
    [InlineData("00-1A-2B-3C-4D-5E", false)]  // 正常单播
    [InlineData("AA-BB-CC-DD-EE-FF", false)]  // AA = 10101010，最低位 0
    public void IsMulticastOrBroadcast_正确区分组播地址(string mac, bool expected)
    {
        Assert.Equal(expected, MacAddressService.IsMulticastOrBroadcast(mac));
    }

    [Fact]
    public void IsMulticastOrBroadcast_非法输入按不可用处理()
    {
        Assert.True(MacAddressService.IsMulticastOrBroadcast("invalid"));
    }

    [Theory]
    [InlineData("00-50-56-A1-B2-C3", "VMware")]
    [InlineData("00-0C-29-11-22-33", "VMware")]
    [InlineData("08-00-27-AB-CD-EF", "VirtualBox")]
    [InlineData("00-15-5D-01-02-03", "Hyper-V")]
    [InlineData("3C-97-0E-11-22-33", "Intel")]
    [InlineData("00-1A-2B-01-02-03", "Cisco")]
    [InlineData("B8-27-EB-00-11-22", "Raspberry Pi")]
    public void LookupVendor_按OUI识别常见厂商(string mac, string expected)
    {
        Assert.Equal(expected, _service.LookupVendor(mac));
    }

    [Fact]
    public void LookupVendor_未知OUI返回空串而不是猜一个()
    {
        // 编造厂商名会让用户误判设备类型，宁可为空。
        Assert.Equal(string.Empty, _service.LookupVendor("02-00-00-00-00-01"));
    }

    [Fact]
    public void LookupVendor_容忍不同分隔符写法()
    {
        Assert.Equal("VMware", _service.LookupVendor("00:50:56:aa:bb:cc"));
        Assert.Equal("VMware", _service.LookupVendor("005056aabbcc"));
    }

    [Fact]
    public void LookupVendor_非法输入返回空串()
    {
        Assert.Equal(string.Empty, _service.LookupVendor(null));
        Assert.Equal(string.Empty, _service.LookupVendor(""));
        Assert.Equal(string.Empty, _service.LookupVendor("bad"));
    }
}

/// <summary>
/// Wake-on-LAN 魔术包构造与广播地址推导。
/// </summary>
public sealed class WakeOnLanServiceTests
{
    [Fact]
    public void BuildMagicPacket_长度102且前6字节全FF()
    {
        byte[] mac = { 0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E };
        byte[] packet = WakeOnLanService.BuildMagicPacket(mac);

        Assert.Equal(102, packet.Length);

        for (int index = 0; index < 6; index++)
        {
            Assert.Equal(0xFF, packet[index]);
        }
    }

    [Fact]
    public void BuildMagicPacket_MAC重复16次且顺序正确()
    {
        byte[] mac = { 0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E };
        byte[] packet = WakeOnLanService.BuildMagicPacket(mac);

        for (int repeat = 0; repeat < 16; repeat++)
        {
            for (int offset = 0; offset < 6; offset++)
            {
                Assert.Equal(mac[offset], packet[6 + repeat * 6 + offset]);
            }
        }
    }

    [Fact]
    public void BuildMagicPacket_非6字节抛异常()
    {
        Assert.Throws<ArgumentException>(() => WakeOnLanService.BuildMagicPacket(new byte[4]));
    }

    [Theory]
    [InlineData("192.168.1.10", "255.255.255.0", "192.168.1.255")]
    [InlineData("10.0.5.20", "255.255.0.0", "10.0.255.255")]
    [InlineData("172.16.8.1", "255.255.252.0", "172.16.11.255")]
    public void ResolveDirectedBroadcast_按掩码算出定向广播(
        string ip, string mask, string expected)
    {
        Assert.Equal(expected, WakeOnLanService.ResolveDirectedBroadcast(ip, mask));
    }

    [Theory]
    [InlineData("192.168.1.10", null)]
    [InlineData("192.168.1.10", "")]
    [InlineData("192.168.1.10", "not-a-mask")]
    [InlineData("::1", "255.255.255.0")]        // IPv6 不推导
    [InlineData("invalid", "255.255.255.0")]
    public void ResolveDirectedBroadcast_无法推导时返回null(string ip, string? mask)
    {
        Assert.Null(WakeOnLanService.ResolveDirectedBroadcast(ip, mask));
    }

    [Fact]
    public void Wake_非法MAC立即失败并给出原因()
    {
        WakeOnLanService service = new();

        bool ok = service.Wake("bad-mac", null, out string error);

        Assert.False(ok);
        Assert.Contains("MAC", error);
    }

    [Fact]
    public void Wake_组播地址被拒绝()
    {
        WakeOnLanService service = new();

        bool ok = service.Wake("01-00-5E-00-00-01", null, out string error);

        Assert.False(ok);
        Assert.Contains("组播", error);
    }

    [Fact]
    public void Wake_广播地址非法时失败()
    {
        WakeOnLanService service = new();

        bool ok = service.Wake("00-1A-2B-3C-4D-5E", "300.1.1.1", out string error);

        Assert.False(ok);
        Assert.Contains("广播地址", error);
    }
}