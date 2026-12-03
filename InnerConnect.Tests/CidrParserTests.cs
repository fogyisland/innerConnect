using System.Net;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// CIDR 解析边界测试。
///
/// 重点是 AGENTS.md 里记录的位运算陷阱：C# 的 uint 移位按 32 取模，
/// 0xFFFFFFFFu &gt;&gt; 32 实际等于 &gt;&gt; 0。/32 与 /31 必须走特判分支，
/// 一旦回归，/32 会算出 255.255.255.255 或直接死循环。
/// </summary>
public class CidrParserTests
{
    [Theory]
    [InlineData("10.0.0.0/24", true)]
    [InlineData("10.0.0.1/16", true)]
    [InlineData("192.168.1.1", false)]   // 不带斜杠不是网段
    [InlineData("10.0.0.0/33", false)]   // 前缀越界
    [InlineData("10.0.0.0/-1", false)]
    [InlineData("10.0.0.0/", false)]
    [InlineData("not-an-ip/24", false)]
    [InlineData("", false)]
    [InlineData("  ", false)]
    public void IsCidr_按预期识别(string value, bool expected)
    {
        Assert.Equal(expected, CidrParser.IsCidr(value));
    }

    [Fact]
    public void TryParse_归一化到网络地址()
    {
        bool ok = CidrParser.TryParse("10.0.1.1/16", out IPAddress? network, out int prefix);

        Assert.True(ok);
        Assert.Equal(16, prefix);
        Assert.Equal("10.0.0.0", network!.ToString());
    }

    [Theory]
    [InlineData(32, 1L)]
    [InlineData(31, 2L)]
    [InlineData(30, 2L)]
    [InlineData(24, 254L)]
    [InlineData(16, 65534L)]
    public void CountHosts_排除网络与广播地址(int prefix, long expected)
    {
        Assert.Equal(expected, CidrParser.CountHosts(prefix));
    }

    [Fact]
    public void Expand_32_只返回单个地址()
    {
        // /32 若没特判，广播地址会算错，展开结果异常。
        List<string> addresses = CidrParser.Expand("192.168.1.10/32");

        Assert.Single(addresses);
        Assert.Equal("192.168.1.10", addresses[0]);
    }

    [Fact]
    public void Expand_31_返回两端地址()
    {
        List<string> addresses = CidrParser.Expand("10.0.0.0/31");

        Assert.Equal(2, addresses.Count);
        Assert.Equal("10.0.0.0", addresses[0]);
        Assert.Equal("10.0.0.1", addresses[1]);
    }

    [Fact]
    public void Expand_24_排除网络地址与广播地址()
    {
        List<string> addresses = CidrParser.Expand("10.0.0.0/24");

        Assert.Equal(254, addresses.Count);
        Assert.Equal("10.0.0.1", addresses[0]);
        Assert.Equal("10.0.0.254", addresses[^1]);
        Assert.DoesNotContain("10.0.0.0", addresses);
        Assert.DoesNotContain("10.0.0.255", addresses);
    }

    [Fact]
    public void Expand_超限网段抛异常()
    {
        // /8 约 1677 万地址，远超 MaxAddressesPerCidr，必须立即拒绝而不是分配内存。
        Assert.Throws<FormatException>(() => CidrParser.Expand("10.0.0.0/8"));
    }

    [Fact]
    public void Expand_非法格式抛异常()
    {
        Assert.Throws<FormatException>(() => CidrParser.Expand("bad-input"));
    }
}
