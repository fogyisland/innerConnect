using System;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// RDP 网关配置模型。
///
/// 这里最危险的一条：**启用网关但地址为空时必须被拦下**。
/// 否则 RDP 控件会静默回退到直连，用户以为走了网关、实际没有，
/// 安全边界被绕过且没有任何提示。
/// </summary>
public sealed class RdpGatewaySettingsTests
{
    [Fact]
    public void 默认不启用网关()
    {
        RdpGatewaySettings gateway = new();

        Assert.False(gateway.IsEnabled);
        // 未启用时永远有效，不会拦住直连。
        Assert.True(gateway.IsValid);
    }

    [Fact]
    public void 启用但地址为空时无效()
    {
        RdpGatewaySettings gateway = new() { IsEnabled = true, Hostname = string.Empty };

        Assert.False(gateway.IsValid);
    }

    [Fact]
    public void 启用且地址非空时有效()
    {
        RdpGatewaySettings gateway = new()
        {
            IsEnabled = true,
            Hostname = "gateway.corp.local"
        };

        Assert.True(gateway.IsValid);
    }

    [Theory]
    [InlineData("gateway.corp.local", "gateway.corp.local")]
    [InlineData("  gateway.corp.local  ", "gateway.corp.local")]
    [InlineData("gateway.corp.local:443", "gateway.corp.local:443")]
    [InlineData("https://gateway.corp.local", "gateway.corp.local")]
    [InlineData("https://gateway.corp.local/", "gateway.corp.local")]
    [InlineData("http://gateway.corp.local:443", "gateway.corp.local:443")]
    [InlineData("rdp://gateway.corp.local", "gateway.corp.local")]
    public void NormalizedHostname_去掉协议前缀与空白(string input, string expected)
    {
        // 用户常直接粘贴带协议的地址，RDP 控件只接受 host[:port]。
        RdpGatewaySettings gateway = new() { Hostname = input };

        Assert.Equal(expected, gateway.NormalizedHostname);
    }

    [Fact]
    public void NormalizedHostname_空值时返回空串()
    {
        Assert.Equal(string.Empty, new RdpGatewaySettings { Hostname = string.Empty }.NormalizedHostname);
        Assert.Equal(string.Empty, new RdpGatewaySettings { Hostname = null! }.NormalizedHostname);
    }

    [Fact]
    public void Clone_复制全部字段()
    {
        RdpGatewaySettings source = new()
        {
            IsEnabled = true,
            Hostname = "gw.local",
            UserName = "gwuser",
            Password = "gwpass",
            Domain = "CORP",
            UseSameCredentialAsHost = false
        };

        RdpGatewaySettings clone = source.Clone();

        Assert.True(clone.IsEnabled);
        Assert.Equal("gw.local", clone.Hostname);
        Assert.Equal("gwuser", clone.UserName);
        Assert.Equal("gwpass", clone.Password);
        Assert.Equal("CORP", clone.Domain);
        Assert.False(clone.UseSameCredentialAsHost);
    }

    [Fact]
    public void Clone_是独立副本()
    {
        RdpGatewaySettings source = new() { IsEnabled = true, Hostname = "gw.local" };
        RdpGatewaySettings clone = source.Clone();

        clone.Hostname = "changed.local";

        Assert.Equal("gw.local", source.Hostname);
    }

    [Fact]
    public void ClearPassword_只清密码()
    {
        RdpGatewaySettings gateway = new()
        {
            IsEnabled = true,
            Hostname = "gw.local",
            UserName = "gwuser",
            Password = "secret"
        };

        gateway.ClearPassword();

        Assert.Equal(string.Empty, gateway.Password);
        Assert.Equal("gwuser", gateway.UserName);
        Assert.Equal("gw.local", gateway.Hostname);
    }

    [Fact]
    public void 默认与目标机共用凭据()
    {
        // 大多数环境里网关与目标机是同一套域账号，
        // 默认共用可以少填一组，避免用户以为必须重填。
        Assert.True(new RdpGatewaySettings().UseSameCredentialAsHost);
    }

    // ===== 协议常量 =====

    [Fact]
    public void 网关使用方式常量符合RDP协议定义()
    {
        // 写错不会报错，只会让网关「看着配了但没生效」。
        Assert.Equal(0u, RdpGatewayConstants.UsageMethodDirect);
        Assert.Equal(1u, RdpGatewayConstants.UsageMethodAlways);
        Assert.Equal(2u, RdpGatewayConstants.UsageMethodDetect);
        Assert.Equal(3u, RdpGatewayConstants.UsageMethodDefault);
    }

    [Fact]
    public void 网关凭据来源常量符合RDP协议定义()
    {
        Assert.Equal(0u, RdpGatewayConstants.CredsSourceExplicit);
        Assert.Equal(1u, RdpGatewayConstants.CredsSourceSmartcard);
        Assert.Equal(4u, RdpGatewayConstants.CredsSourceUserPrompt);
    }
}

/// <summary>
/// 证书导入的信息模型（不触碰真实证书存储的判定）。
/// </summary>
public sealed class CertificateInfoTests
{
    [Fact]
    public void 过期判定()
    {
        CertificateInfo info = new() { NotAfter = DateTime.Now.AddDays(-1) };

        Assert.True(info.IsExpired);
        Assert.False(info.IsNotYetValid);
    }

    [Fact]
    public void 尚未生效判定()
    {
        // 只看有效期上界会漏掉「尚未生效」的证书，它同样会导致连接失败。
        CertificateInfo info = new()
        {
            NotBefore = DateTime.Now.AddDays(1),
            NotAfter = DateTime.Now.AddYears(1)
        };

        Assert.True(info.IsNotYetValid);
        Assert.False(info.IsExpired);
    }

    [Fact]
    public void 正常证书两个标志都为假()
    {
        CertificateInfo info = new()
        {
            NotBefore = DateTime.Now.AddDays(-10),
            NotAfter = DateTime.Now.AddDays(10)
        };

        Assert.False(info.IsExpired);
        Assert.False(info.IsNotYetValid);
    }

    [Fact]
    public void 自签证书判定_主体等于颁发者()
    {
        CertificateInfo selfSigned = new()
        {
            Subject = "CN=gw.corp.local",
            Issuer = "CN=gw.corp.local"
        };

        Assert.True(CertificateImportService.IsSelfSigned(selfSigned));
    }

    [Fact]
    public void 自签证书判定_大小写不敏感()
    {
        CertificateInfo info = new()
        {
            Subject = "CN=GW.CORP.LOCAL",
            Issuer = "cn=gw.corp.local"
        };

        Assert.True(CertificateImportService.IsSelfSigned(info));
    }

    [Fact]
    public void CA签发的不算自签()
    {
        CertificateInfo info = new()
        {
            Subject = "CN=gw.corp.local",
            Issuer = "CN=Corp Internal CA"
        };

        Assert.False(CertificateImportService.IsSelfSigned(info));
    }
}