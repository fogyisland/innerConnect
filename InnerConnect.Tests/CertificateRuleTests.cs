using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 证书检查的判定规则。
///
/// 这些判定出错不会抛异常，只会让报告给出错误结论：
/// 把合格的证书报成"密钥不足"，用户会去改本来没问题的配置；
/// 把不合格的放过，报告就成了虚假的安全证明。
/// </summary>
public sealed class CertificateRuleTests
{
    private static X509Certificate2 CreateRsa(int keySize)
    {
        using RSA rsa = RSA.Create(keySize);
        CertificateRequest request = new(
            "CN=test-rsa", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));
    }

    private static X509Certificate2 CreateEcdsa(ECCurve curve, HashAlgorithmName hash)
    {
        using ECDsa ecdsa = ECDsa.Create(curve);
        CertificateRequest request = new("CN=test-ecdsa", ecdsa, hash);
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));
    }

    [Fact]
    public void RSA2048_不算弱密钥()
    {
        using X509Certificate2 certificate = CreateRsa(2048);
        Assert.False(CertificateScanner.IsWeakKeyLength(certificate, 2048));
    }

    [Fact]
    public void RSA1024_算弱密钥()
    {
        using X509Certificate2 certificate = CreateRsa(1024);
        Assert.True(CertificateScanner.IsWeakKeyLength(certificate, 1024));
    }

    [Fact]
    public void ECDSA_P256_不算弱密钥()
    {
        // P-256 是业界推荐值，安全强度约等于 RSA 2048。
        // 原来用统一阈值 2048 判定，会把它报成「密钥长度不足（256 位）」，
        // 而同一发现的建议文案恰恰在推荐 P-256 —— 自相矛盾。
        using X509Certificate2 certificate = CreateEcdsa(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256);

        using ECDsa? key = certificate.GetECDsaPublicKey();
        Assert.NotNull(key);
        Assert.Equal(256, key!.KeySize);

        Assert.False(CertificateScanner.IsWeakKeyLength(certificate, key.KeySize));
    }

    [Fact]
    public void ECDSA_P384_不算弱密钥()
    {
        using X509Certificate2 certificate = CreateEcdsa(ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384);

        using ECDsa? key = certificate.GetECDsaPublicKey();
        Assert.NotNull(key);
        Assert.False(CertificateScanner.IsWeakKeyLength(certificate, key!.KeySize));
    }

    [Fact]
    public void ECDSA_P192_算弱密钥()
    {
        // P-192 低于 256 位下限，属于确实该报的情况。
        // .NET 的 NamedCurves 已不提供 P-192，用显式 OID 构造
        // （1.2.840.10045.3.1.1 = prime192v1）。
        ECCurve curve = ECCurve.CreateFromOid(
            new System.Security.Cryptography.Oid("1.2.840.10045.3.1.1"));

        using X509Certificate2 certificate = CreateEcdsa(curve, HashAlgorithmName.SHA256);

        using ECDsa? key = certificate.GetECDsaPublicKey();
        Assert.NotNull(key);
        Assert.Equal(192, key!.KeySize);
        Assert.True(CertificateScanner.IsWeakKeyLength(certificate, key.KeySize));
    }

    [Fact]
    public void 无法识别算法时不判定为弱密钥()
    {
        // keySize = 0 表示取不到公钥信息（不支持的算法 / 解析失败），
        // 此时报"密钥不足"属于误报，应当跳过。
        using X509Certificate2 certificate = CreateRsa(2048);
        Assert.False(CertificateScanner.IsWeakKeyLength(certificate, 0));
    }

    // SHA-1 无法通过 .NET 自带 API 签发（"SHA1 is not a known hash algorithm"），
    // 因此直接对判定函数的纯逻辑部分喂 OID。

    [Theory]
    [InlineData("1.2.840.113549.1.1.5", "sha1RSA")]      // RSA-SHA1
    [InlineData("1.2.840.10045.4.1", "ecdsa-with-SHA1")]  // ECDSA-SHA1
    [InlineData("1.2.840.10040.4.3", "dsa-with-sha1")]    // DSA-SHA1
    public void 三种SHA1签名OID均被识别(string oid, string friendlyName)
    {
        // 原判定只比对 RSA 的 OID，ECDSA-SHA1 和 DSA-SHA1 会被漏掉。
        Assert.True(CertificateScanner.IsSha1Algorithm(oid, friendlyName));
    }

    [Fact]
    public void OID未知时回退到FriendlyName判定()
    {
        // 部分环境拿不到 OID，只能靠名字。大小写与连字符写法都要覆盖。
        Assert.True(CertificateScanner.IsSha1Algorithm(null, "sha1RSA"));
        Assert.True(CertificateScanner.IsSha1Algorithm(null, "SHA1"));
        Assert.True(CertificateScanner.IsSha1Algorithm(null, "sha-1WithRSAEncryption"));
        Assert.True(CertificateScanner.IsSha1Algorithm("", "some-sha1-name"));
    }

    [Theory]
    [InlineData("1.2.840.113549.1.1.11", "sha256RSA")]
    [InlineData("1.2.840.113549.1.1.12", "sha384RSA")]
    [InlineData("1.2.840.10045.4.3.2", "ecdsa-with-SHA256")]
    public void SHA256及以上不被误判(string oid, string friendlyName)
    {
        Assert.False(CertificateScanner.IsSha1Algorithm(oid, friendlyName));
    }

    [Fact]
    public void SHA1判定在无可判定信息时返回false()
    {
        // OID 与 FriendlyName 都为空时必须当作"不是 SHA-1"，
        // 宁可漏报也不能把好证书报成 SHA-1。
        Assert.False(CertificateScanner.IsSha1Algorithm(null, null));
        Assert.False(CertificateScanner.IsSha1Algorithm("", ""));
    }

    [Fact]
    public void 真实SHA256证书不被判为SHA1()
    {
        // 端到端确认：证书对象 → IsSha1Signed → 纯函数这条链路取到的 OID 正确。
        using X509Certificate2 certificate = CreateRsa(2048);
        Assert.False(CertificateScanner.IsSha1Signed(certificate));
    }

    [Fact]
    public void 真实ECDSA_SHA256证书不被判为SHA1()
    {
        using X509Certificate2 certificate = CreateEcdsa(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256);
        Assert.False(CertificateScanner.IsSha1Signed(certificate));
    }

    [Fact]
    public void 自签名证书的主体与签发者一致()
    {
        // 扫描器用 Subject == Issuer 判断自签名。这里确认该前提对真实自签名证书成立，
        // 避免为了"更严谨"去引入无用的 DN 解析。
        using X509Certificate2 certificate = CreateRsa(2048);
        Assert.Equal(certificate.Subject, certificate.Issuer);
    }

    // ── 异常路径：握手失败 / 探测未完成 ──────────────────────────────
    //
    // 这些分支只在网络异常时出现，连真实服务器无法稳定复现，
    // 因此直接构造探测结果来验证映射逻辑。

    private static CertificateScanner.CertificateProbeResult ProbeWithoutCertificate(
        string? error, params string[] weakProtocols)
    {
        CertificateScanner.CertificateProbeResult probe = new() { Error = error };
        probe.WeakProtocols.AddRange(weakProtocols);
        return probe;
    }

    [Fact]
    public void 握手失败且探测到弱协议_不再报握手失败()
    {
        // 主机只支持 TLS 1.0 而客户端已禁用该协议时，主握手必然失败。
        // 这时若同时报「握手失败（低）」和「支持弱协议（高）」，
        // 前者的建议「检查是否启用 TLS 安全层」是错的 —— 真正原因是协议太旧。
        CertificateScanner.CertificateProbeResult probe =
            ProbeWithoutCertificate("Authentication failed", "TLS 1.0");

        List<SecurityFinding> findings = new();
        CertificateScanner.EvaluateProbe(findings, "10.0.0.1", 443, probe);

        Assert.DoesNotContain(findings, f => f.Item.Contains("握手失败"));
        SecurityFinding weak = Assert.Single(findings, f => f.Item.Contains("支持弱 TLS 协议"));
        Assert.Equal(SecuritySeverity.High, weak.Severity);
        Assert.Contains("TLS 1.0", weak.Item);
    }

    [Fact]
    public void 握手失败且未探测到弱协议_报握手失败()
    {
        CertificateScanner.CertificateProbeResult probe =
            ProbeWithoutCertificate("连接被拒绝");

        List<SecurityFinding> findings = new();
        CertificateScanner.EvaluateProbe(findings, "10.0.0.1", 443, probe);

        SecurityFinding finding = Assert.Single(findings);
        Assert.Contains("握手失败", finding.Item);
        Assert.Equal(SecuritySeverity.Low, finding.Severity);
        Assert.Contains("连接被拒绝", finding.Evidence);
    }

    [Fact]
    public void 弱协议探测未完成_必须单独提示()
    {
        // 超时 / 连接被拒 ≠ 不支持旧协议。原实现两者都返回 false，
        // 报告会把"没查出来"呈现为"没问题"，是典型的反向结论。
        CertificateScanner.CertificateProbeResult probe =
            ProbeWithoutCertificate("连接超时");
        probe.ProtocolProbeFailed = true;

        List<SecurityFinding> findings = new();
        CertificateScanner.EvaluateProbe(findings, "10.0.0.1", 443, probe);

        SecurityFinding finding = Assert.Single(findings, f => f.Item.Contains("弱协议探测未完成"));
        Assert.Equal(SecuritySeverity.Info, finding.Severity);
    }

    [Fact]
    public void 探测到弱协议同时探测未完成_两条都要报()
    {
        // TLS 1.0 协商成功、TLS 1.1 探测超时：结论是"支持 1.0"，
        // 同时要说明"1.1 未确认"，两者都不能丢。
        CertificateScanner.CertificateProbeResult probe =
            ProbeWithoutCertificate(null, "TLS 1.0");
        probe.ProtocolProbeFailed = true;

        List<SecurityFinding> findings = new();
        CertificateScanner.EvaluateProbe(findings, "10.0.0.1", 443, probe);

        Assert.Contains(findings, f => f.Item.Contains("支持弱 TLS 协议"));
        Assert.Contains(findings, f => f.Item.Contains("弱协议探测未完成"));
    }

    [Fact]
    public void 正常证书的探测结果不产生弱协议发现()
    {
        using X509Certificate2 certificate = CreateRsa(2048);

        // 自签名由探测阶段（TLS 回调里比较 Subject/Issuer）记录，
        // 评估阶段直接读这个标记，不再重复比较 DN。
        CertificateScanner.CertificateProbeResult probe = new()
        {
            Certificate = certificate,
            IsSelfSigned = true
        };

        List<SecurityFinding> findings = new();
        CertificateScanner.EvaluateProbe(findings, "10.0.0.1", 443, probe);

        // 一张刚签发的 2048 位 SHA-256 自签名证书：只该有"自签名"这一条低危发现。
        SecurityFinding finding = Assert.Single(findings);
        Assert.Contains("自签名", finding.Item);
        Assert.Equal(SecuritySeverity.Low, finding.Severity);
        Assert.DoesNotContain(findings, f => f.Module == "协议");
    }

    [Fact]
    public void 过期证书报高级别发现()
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            "CN=expired", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-365), DateTimeOffset.UtcNow.AddDays(-1));

        CertificateScanner.CertificateProbeResult probe = new() { Certificate = certificate };
        List<SecurityFinding> findings = new();
        CertificateScanner.EvaluateProbe(findings, "10.0.0.1", 443, probe);

        SecurityFinding expired = Assert.Single(findings, f => f.Item.Contains("已过期"));
        Assert.Equal(SecuritySeverity.High, expired.Severity);
        // 已过期就不该再报"30 天内过期"
        Assert.DoesNotContain(findings, f => f.Item.Contains("30 天内过期"));
    }

    [Fact]
    public void 尚未生效的证书被报出()
    {
        // 原逻辑只看 NotAfter，一张未来才生效的证书会被判为完全正常。
        using RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            "CN=future", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(10), DateTimeOffset.UtcNow.AddDays(365));

        CertificateScanner.CertificateProbeResult probe = new() { Certificate = certificate };
        List<SecurityFinding> findings = new();
        CertificateScanner.EvaluateProbe(findings, "10.0.0.1", 443, probe);

        SecurityFinding notYet = Assert.Single(findings, f => f.Item.Contains("尚未生效"));
        Assert.Equal(SecuritySeverity.High, notYet.Severity);
        Assert.DoesNotContain(findings, f => f.Item.Contains("已过期"));
    }
}
