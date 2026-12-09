using System;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 外部 ssh 客户端的命令行拼装。
///
/// ## 为什么要有 <c>HostKeyAlgorithms=+ssh-rsa</c>
///
/// 老设备（路由器、交换机、旧版 Linux）只提供 <c>ssh-rsa</c>（SHA-1）主机密钥，
/// 而 OpenSSH 8.8 之后默认不再接受，直接就断了：
/// <c>Unable to negotiate with ... no matching host key type found. Their offer: ssh-rsa</c>。
///
/// 这里的 <c>+</c> 是「追加」不是「替换」：新设备的算法照旧优先，
/// 只是不再把老设备挡在门外。
///
/// 内置连接（SSH.NET）不受影响——实测它与只提供 ssh-rsa 的设备能正常握手，
/// 失败会停在认证阶段而不是密钥协商阶段。
/// </summary>
public sealed class RemoteConnectionSshCommandTests
{
    [Fact]
    public void 外部ssh命令要放开ssh_rsa主机密钥()
    {
        string command = RemoteConnectionService.BuildSshCommand("ssh", 22, "192.168.31.1");

        Assert.Contains("-o HostKeyAlgorithms=+ssh-rsa", command, StringComparison.Ordinal);
        Assert.Contains("-p 22", command, StringComparison.Ordinal);
        Assert.Contains("192.168.31.1", command, StringComparison.Ordinal);
    }

    [Fact]
    public void 端口用不变文化的写法()
    {
        string command = RemoteConnectionService.BuildSshCommand("ssh", 2222, "host.local");

        Assert.Contains("-p 2222", command, StringComparison.Ordinal);
        Assert.DoesNotContain("2.222", command, StringComparison.Ordinal);
    }

    [Fact]
    public void 路径带空格时加引号()
    {
        string command = RemoteConnectionService.BuildSshCommand(
            @"C:\Program Files\OpenSSH\ssh.exe", 22, "host.local");

        Assert.StartsWith("\"C:\\Program Files\\OpenSSH\\ssh.exe\"", command, StringComparison.Ordinal);
    }
}
