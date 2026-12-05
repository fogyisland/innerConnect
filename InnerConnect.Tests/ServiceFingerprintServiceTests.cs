using System;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 服务指纹的解析规则。
///
/// 这些判定全部只在"扫到开放端口之后"才执行，写错了不会抛异常——
/// 表现是「系统类型列永远是未知」或「Linux 主机被标成 Windows」，
/// 属于那种界面上看着正常、结论却相反的失效，因此逐条钉住。
/// </summary>
public sealed class ServiceFingerprintServiceTests
{
    // ===== SSH =====

    [Theory]
    [InlineData("SSH-2.0-OpenSSH_8.9p1", SystemTypes.Linux)]
    [InlineData("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1", SystemTypes.Linux)]
    [InlineData("SSH-2.0-OpenSSH_7.4", SystemTypes.Linux)]
    [InlineData("SSH-1.99-OpenSSH_3.9p1", SystemTypes.Linux)]
    public void ParseSshBanner_常规OpenSSH判为Linux(string banner, string expectedSystem)
    {
        var parsed = ServiceFingerprintService.ParseSshBanner(banner);

        Assert.NotNull(parsed);
        Assert.Equal(expectedSystem, parsed!.Value.SystemType);
    }

    [Theory]
    [InlineData("SSH-2.0-dropbear_2020.81")]
    [InlineData("SSH-2.0-dropbear_2019.78")]
    [InlineData("SSH-2.0-OpenSSH_7.4 dropbear")]
    public void ParseSshBanner_dropbear判为网络设备而不是Linux(string banner)
    {
        // dropbear 是嵌入式 SSH 的事实标准（OpenWrt / 群晖 / 摄像头）。
        // 归为 Linux 会让一台路由器在界面上显示成 Linux 服务器。
        var parsed = ServiceFingerprintService.ParseSshBanner(banner);

        Assert.NotNull(parsed);
        Assert.Equal(SystemTypes.NetworkDevice, parsed!.Value.SystemType);
    }

    [Theory]
    [InlineData("SSH-2.0-OpenSSH_for-Windows_SERVER_9.5")]
    [InlineData("SSH-2.0-OpenSSH_8.6p1 for Windows")]
    [InlineData("SSH-2.0-OpenSSH_Windows_8.1")]
    public void ParseSshBanner_Windows版OpenSSH识别为Windows(string banner)
    {
        // 这条方向一旦写反，Windows 主机会被标成 Linux，
        // 直接导致分组页按系统筛选时把机器分到错误的类别里。
        var parsed = ServiceFingerprintService.ParseSshBanner(banner);

        Assert.NotNull(parsed);
        Assert.Equal(SystemTypes.Windows, parsed!.Value.SystemType);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    [InlineData("220 mail.example.com ESMTP")]
    [InlineData("+OK POP3 ready")]
    public void ParseSshBanner_非SSH响应返回null(string? banner)
    {
        Assert.Null(ServiceFingerprintService.ParseSshBanner(banner!));
    }

    [Fact]
    public void ParseSshBanner_带发行版的Detail包含发行版名()
    {
        var parsed = ServiceFingerprintService.ParseSshBanner(
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1");

        Assert.NotNull(parsed);
        Assert.Contains("Ubuntu", parsed!.Value.Detail);
        Assert.Contains("OpenSSH", parsed.Value.Detail);
        Assert.Contains("SSH", parsed.Value.Detail);
    }

    [Fact]
    public void ParseSshBanner_无发行版时Detail仍含协议与产品()
    {
        var parsed = ServiceFingerprintService.ParseSshBanner("SSH-2.0-OpenSSH_7.4");

        Assert.NotNull(parsed);
        Assert.Contains("OpenSSH", parsed!.Value.Detail);
        Assert.DoesNotContain("发行版", parsed.Value.Detail);
    }

    [Theory]
    [InlineData("el7", "CentOS 7")]
    [InlineData("el8", "RHEL/CentOS 8")]
    [InlineData("el9", "RHEL/CentOS 9")]
    [InlineData("Debian-10", "Debian")]
    [InlineData("FreeBSD-13", "FreeBSD")]
    [InlineData("Synology", "Synology DSM")]
    public void DetectDistro_识别常见发行版(string software, string expected)
    {
        Assert.Equal(expected, ServiceFingerprintService.DetectDistro(software));
    }

    [Fact]
    public void DetectDistro_未知发行版返回空串而不是猜一个()
    {
        // 猜错会把一台普通 Linux 说成特定发行版，比留空更糟。
        Assert.Equal(string.Empty, ServiceFingerprintService.DetectDistro("OpenSSH_9.0"));
    }

    [Theory]
    [InlineData("OpenSSH_8.9p1", "OpenSSH 8.9p1")]
    [InlineData("dropbear_2020.81", "dropbear 2020.81")]
    [InlineData("noUnderscore", "noUnderscore")]
    public void ExtractSshProduct_拆出名与版本(string software, string expected)
    {
        Assert.Equal(expected, ServiceFingerprintService.ExtractSshProduct(software));
    }

    // ===== HTTP =====

    [Fact]
    public void ExtractHeader_忽略大小写并去掉首尾空白()
    {
        const string Response = "HTTP/1.1 200 OK\r\nserver:   nginx/1.24.0  \r\nContent-Length: 0\r\n\r\n";

        Assert.Equal("nginx/1.24.0", ServiceFingerprintService.ExtractHeader(Response, "Server"));
        Assert.Equal("nginx/1.24.0", ServiceFingerprintService.ExtractHeader(Response, "SERVER"));
    }

    [Fact]
    public void ExtractHeader_缺少该头时返回空串()
    {
        const string Response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

        Assert.Equal(string.Empty, ServiceFingerprintService.ExtractHeader(Response, "Server"));
    }

    [Theory]
    [InlineData("<html><head><title>ESXi 7.0</title></head></html>", "ESXi 7.0")]
    [InlineData("<TITLE>IIS Windows Server</TITLE>", "IIS Windows Server")]
    [InlineData("<html><body>no title</body></html>", "")]
    public void ExtractTitle_取出页面标题(string response, string expected)
    {
        Assert.Equal(expected, ServiceFingerprintService.ExtractTitle(response));
    }

    [Theory]
    [InlineData("", "", "VMware ESXi", "", "VMware ESXi")]
    [InlineData("nginx/1.24", "", "", "", "Nginx")]
    [InlineData("", "", "Tomcat Manager", "", "Tomcat")]
    [InlineData("", "PHP/8.2", "", "", "PHP")]
    [InlineData("", "", "Synology DiskStation", "", "Synology DSM")]
    [InlineData("", "", "登录 iDRAC", "", "Dell iDRAC")]
    public void IdentifyWebProduct_按特征识别产品(
        string server, string poweredBy, string title, string _, string expected)
    {
        Assert.Equal(expected,
            ServiceFingerprintService.IdentifyWebProduct(server, poweredBy, title, string.Empty));
    }

    [Fact]
    public void IdentifyWebProduct_无特征时返回空串()
    {
        // 认不出就留空，不能默认塞一个"Web 服务"当作产品名。
        Assert.Equal(string.Empty,
            ServiceFingerprintService.IdentifyWebProduct("custom", "", "首页", "hello"));
    }

    // ===== 系统类型归属 =====

    [Fact]
    public void ClassifySshSystemType_Windows优先于嵌入式()
    {
        // 顺序颠倒会把 Windows 上的 OpenSSH 误判成网络设备。
        Assert.Equal(SystemTypes.Windows,
            ServiceFingerprintService.ClassifySshSystemType("OpenSSH_for-Windows_9.5 dropbear"));
    }

    [Fact]
    public void ClassifySshSystemType_大小写不敏感()
    {
        Assert.Equal(SystemTypes.NetworkDevice,
            ServiceFingerprintService.ClassifySshSystemType("DropBear_2020.81"));
        Assert.Equal(SystemTypes.Windows,
            ServiceFingerprintService.ClassifySshSystemType("openssh_FOR-WINDOWS_9.5"));
    }

    [Fact]
    public void ClassifySshSystemType_未知实现归为Linux()
    {
        Assert.Equal(SystemTypes.Linux,
            ServiceFingerprintService.ClassifySshSystemType("OpenSSH_9.0"));
        Assert.Equal(SystemTypes.Linux,
            ServiceFingerprintService.ClassifySshSystemType("libssh_0.9"));
    }

    [Fact]
    public void IdentifyWebProduct_Microsoft_IIS两种写法都能识别()
    {
        Assert.Equal("IIS",
            ServiceFingerprintService.IdentifyWebProduct("Microsoft-IIS/10.0", "", "", ""));

        // 纯 "IIS" 也要命中（部分设备只回 Server: IIS）
        Assert.Equal("IIS",
            ServiceFingerprintService.IdentifyWebProduct("IIS", "", "", ""));
    }

    // ===== SMB =====

    /// <summary>
    /// 构造一个最小的 SMB2 协商响应字节数组，dialect 写在正确的偏移上。
    /// 布局：4 字节 NetBIOS 头 + 64 字节 SMB2 头 + 协商体（+0 StructureSize +2 SecurityMode +4 Dialect）。
    /// </summary>
    private static byte[] BuildSmb2Response(ushort dialect)
    {
        byte[] response = new byte[4 + 64 + 6];

        // NetBIOS 会话头：长度 = 后续字节数
        int payload = response.Length - 4;
        response[0] = 0x00;
        response[1] = (byte)(payload >> 16);
        response[2] = (byte)(payload >> 8);
        response[3] = (byte)payload;

        // SMB2 签名在偏移 4（不是 0）
        response[4] = 0xFE;
        response[5] = (byte)'S';
        response[6] = (byte)'M';
        response[7] = (byte)'B';

        // Command = NEGOTIATE(0)，Status = 0（已成功）
        // （两处保持默认 0 即可）

        // 协商体起点 = 68
        const int Body = 4 + 64;
        response[Body] = 65;               // StructureSize = 65
        response[Body + 1] = 0;
        response[Body + 2] = 0x03;         // SecurityMode = 3（签名启用 + 签名必需）
        response[Body + 3] = 0x00;
        response[Body + 4] = (byte)(dialect & 0xFF);
        response[Body + 5] = (byte)(dialect >> 8);

        return response;
    }

    [Theory]
    [InlineData(0x0202, "SMB 2.0.2")]
    [InlineData(0x0210, "SMB 2.1")]
    [InlineData(0x0300, "SMB 3.0")]
    [InlineData(0x0302, "SMB 3.0.2")]
    [InlineData(0x0311, "SMB 3.1.1")]
    public void DescribeSmbDialect_按偏移读出方言(ushort dialect, string expected)
    {
        Assert.Equal(expected, ServiceFingerprintService.DescribeSmbDialect(BuildSmb2Response(dialect)));
    }

    [Fact]
    public void DescribeSmbDialect_不会把SecurityMode当成方言()
    {
        // SecurityMode 固定为 3，若偏移错写成 +2/+3，这里会读成 "SMB 0x0003"。
        // 这类偏移错误不抛异常，只会让系统类型列显示无意义的值，因此单独钉住。
        string text = ServiceFingerprintService.DescribeSmbDialect(BuildSmb2Response(0x0311));

        Assert.Equal("SMB 3.1.1", text);
        Assert.DoesNotContain("0x0003", text);
    }

    [Fact]
    public void DescribeSmbDialect_未知方言如实显示十六进制()
    {
        Assert.Equal("SMB 0x0FF0",
            ServiceFingerprintService.DescribeSmbDialect(BuildSmb2Response(0x0FF0)));
    }

    [Fact]
    public void DescribeSmbDialect_构造的响应能通过ExposureScanner校验()
    {
        // 指纹探测复用 ExposureScanner 的响应校验，两者对同一份报文的判断必须一致，
        // 否则会出现"暴露面检测说是 SMB、指纹却说不是"的矛盾结论。
        Assert.True(ExposureScanner.IsSmb2NegotiateResponse(BuildSmb2Response(0x0311)));
    }

    // ===== 模型层 =====

    [Fact]
    public void HostInfo_HasFingerprint_随Fingerprint变化()
    {
        HostInfo host = new() { IpAddress = "10.0.0.1" };

        Assert.False(host.HasFingerprint);

        host.Fingerprint = "SSH 2.0 / OpenSSH 8.9p1";
        Assert.True(host.HasFingerprint);

        host.Fingerprint = "   ";
        Assert.False(host.HasFingerprint);
    }

    [Fact]
    public void HostInfo_HasDetailFingerprint_默认false()
    {
        HostInfo host = new() { IpAddress = "10.0.0.1" };

        Assert.False(host.HasDetailFingerprint);
        Assert.Empty(host.Fingerprints);
    }

    [Fact]
    public void HostInfo_Clone保留指纹()
    {
        HostInfo host = new()
        {
            IpAddress = "10.0.0.1",
            Fingerprint = "RDP / CredSSP/NLA"
        };

        HostInfo clone = host.Clone();

        Assert.Equal("RDP / CredSSP/NLA", clone.Fingerprint);
    }
}