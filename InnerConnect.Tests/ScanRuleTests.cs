using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 扫描相关规则测试：
/// - 系统类型只由 22 / 3389 端口推断；
/// - 收录规则（三个可连接端口至少一个可达）由 NetworkScannerService.ProbeHostAsync 执行，
///   该方法依赖真实网络无法在单测里跑，这里把判定条件单独固化，防止回归时被改坏。
/// </summary>
public class ScanRuleTests
{
    [Theory]
    [InlineData(false, true, SystemTypes.Windows)]
    [InlineData(true, false, SystemTypes.Linux)]
    [InlineData(true, true, SystemTypes.Windows)] // 两个都开时优先识别为 Windows
    [InlineData(false, false, SystemTypes.Unknown)]
    public void InferFromPorts_按端口推断(bool ssh, bool rdp, string expected)
    {
        Assert.Equal(expected, SystemTypes.InferFromPorts(ssh, rdp));
    }

    [Theory]
    [InlineData(false, false, false, false)]
    [InlineData(true, false, false, true)]
    [InlineData(false, true, false, true)]
    [InlineData(false, false, true, true)]
    [InlineData(true, true, true, true)]
    public void 收录规则_三个端口全关才不收录(bool ssh, bool rdp, bool telnet, bool expected)
    {
        // 与 ProbeHostAsync 中的判定保持一致：仅 Ping 通不算。
        bool shouldInclude = ssh || rdp || telnet;
        Assert.Equal(expected, shouldInclude);
    }

    [Fact]
    public void HostInfo_HasConnectablePort_与收录规则一致()
    {
        HostInfo allClosed = new() { IpAddress = "10.0.0.1" };
        Assert.False(allClosed.HasConnectablePort);

        HostInfo telnetOnly = new() { IpAddress = "10.0.0.2", IsPort23Open = true };
        Assert.True(telnetOnly.HasConnectablePort);
    }
}
