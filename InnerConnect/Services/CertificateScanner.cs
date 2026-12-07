using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 证书与协议检查：证书有效期、签名算法、密钥长度，以及 TLS 1.0/1.1 是否仍可协商。
/// 只做 TLS 握手，不发送任何应用层数据。
/// </summary>
public sealed class CertificateScanner
{
    private static readonly int[] Ports = { 443, 3389 };
    private readonly SecurityScanOptions _options;

    public CertificateScanner(SecurityScanOptions options)
    {
        _options = options;
    }

    public async Task<List<SecurityFinding>> ScanAsync(
        IReadOnlyList<string> targets,
        IProgress<SecurityProgress> progress,
        CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        int completed = 0;

        foreach (string target in targets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                findings.AddRange(await ScanHostAsync(target, cancellationToken).ConfigureAwait(false));
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception exception)
            {
                Debug.WriteLine($"证书检查失败 {target}: {exception.Message}");
            }

            completed++;
            progress.Report(new SecurityProgress
            {
                Phase = Core.LocalizationService.Get("L.ScanPhase.Certificates"),
                Completed = completed,
                Total = targets.Count,
                Findings = findings.Count,
                Current = target
            });
        }

        return findings;
    }

    private async Task<List<SecurityFinding>> ScanHostAsync(string target, CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        foreach (int port in Ports)
        {
            if (!await TcpProbe.IsOpenAsync(target, port, _options.TimeoutMs, cancellationToken).ConfigureAwait(false))
            {
                continue;
            }

            CertificateProbeResult probe = await ProbeAsync(target, port, cancellationToken).ConfigureAwait(false);
            try
            {
                EvaluateProbe(findings, target, port, probe);
            }
            finally
            {
                // X509Certificate2 持有非托管句柄。扫描目标多时若不解构，
                // 句柄会一路累积到 GC 才释放。
                probe.Certificate?.Dispose();
            }
        }

        return findings;
    }

    /// <summary>
    /// 把一次 TLS 探测结果转换为安全发现。
    ///
    /// 独立于网络调用，便于对异常路径（握手失败、探测未完成）做确定性验证 ——
    /// 这些分支靠连真实服务器很难稳定复现。
    /// </summary>
    public static void EvaluateProbe(
        List<SecurityFinding> findings, string target, int port, CertificateProbeResult probe)
    {
        if (probe.Certificate is null)
        {
            // 握手失败往往恰恰意味着"只支持被系统禁用的旧协议"。
            // 这种情况下"握手失败"的排查建议（检查是否启用 TLS 安全层）是错的，
            // 真正的原因是协议太旧 —— 由弱协议发现来说明。
            if (probe.WeakProtocols.Count == 0)
            {
                findings.Add(new SecurityFinding
                {
                    Module = "证书",
                    Target = target,
                    Item = Core.LocalizationService.Format("L.Cert.HandshakeFailed.Item", port),
                    Severity = SecuritySeverity.Low,
                    Evidence = probe.Error ?? Core.LocalizationService.Get(
                        "L.Cert.HandshakeFailed.UnknownReason"),
                    Recommendation = Core.LocalizationService.Get(
                        "L.Cert.HandshakeFailed.Recommendation"),
                    IsUncertain = false
                });
            }

            // 拿不到证书也要看协议探测结果，不能提前 return。
            AddProtocolFindings(findings, target, port, probe);
            return;
        }

        X509Certificate2 certificate = probe.Certificate;
        string subject = certificate.Subject;
        string issuer = certificate.Issuer;

        // 尚未生效的证书同样会导致客户端拒绝连接，但原逻辑只看 NotAfter，
        // 一张"未来才生效"的证书会被判为完全正常——漏报。
        if (certificate.NotBefore > DateTime.Now)
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = Core.LocalizationService.Format("L.Cert.NotYetValid.Item", port),
                Severity = SecuritySeverity.High,
                Evidence = Core.LocalizationService.Format(
                    "L.Cert.NotYetValid.Evidence", subject, certificate.NotBefore),
                Recommendation = Core.LocalizationService.Get("L.Cert.NotYetValid.Recommendation"),
                IsUncertain = false
            });
        }

        if (certificate.NotAfter < DateTime.Now)
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = Core.LocalizationService.Format("L.Cert.Expired.Item", port),
                Severity = SecuritySeverity.High,
                Evidence = Core.LocalizationService.Format(
                    "L.Cert.Expiry.Evidence", subject, certificate.NotAfter),
                Recommendation = Core.LocalizationService.Get("L.Cert.Expired.Recommendation"),
                IsUncertain = false
            });
        }
        else if (certificate.NotAfter < DateTime.Now.AddDays(30))
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = Core.LocalizationService.Format("L.Cert.ExpiringSoon.Item", port),
                Severity = SecuritySeverity.Medium,
                Evidence = Core.LocalizationService.Format(
                    "L.Cert.Expiry.Evidence", subject, certificate.NotAfter),
                Recommendation = Core.LocalizationService.Get("L.Cert.ExpiringSoon.Recommendation"),
                IsUncertain = false
            });
        }

        if (IsSha1Signed(certificate))
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = Core.LocalizationService.Format("L.Cert.Sha1.Item", port),
                Severity = SecuritySeverity.Medium,
                Evidence = $"SignatureAlgorithm={certificate.SignatureAlgorithm.FriendlyName}。",
                Recommendation = Core.LocalizationService.Get("L.Cert.Sha1.Recommendation"),
                IsUncertain = false
            });
        }

        int keySize = GetKeySize(certificate);
        bool keyWeak = IsWeakKeyLength(certificate, keySize);
        if (keyWeak)
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = Core.LocalizationService.Format(
                    "L.Cert.WeakKey.Item",
                    port, certificate.PublicKey.Oid.FriendlyName, keySize),
                Severity = SecuritySeverity.Medium,
                Evidence = $"PublicKey={certificate.PublicKey.Oid.FriendlyName}，KeySize={keySize}，"
                    + Core.LocalizationService.Get("L.Cert.WeakKey.EvidenceMin"),
                Recommendation = Core.LocalizationService.Get("L.Cert.WeakKey.Recommendation"),
                IsUncertain = false
            });
        }

        if (probe.IsSelfSigned)
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = Core.LocalizationService.Format("L.Cert.SelfSigned.Item", port),
                Severity = SecuritySeverity.Low,
                Evidence = $"Subject={subject}，Issuer={issuer}。",
                Recommendation = Core.LocalizationService.Get("L.Cert.SelfSigned.Recommendation"),
                IsUncertain = false
            });
        }

        AddProtocolFindings(findings, target, port, probe);
    }

    /// <summary>
    /// 弱协议发现的生成。
    ///
    /// 从证书评估里拆出来，因为它在**证书缺失时同样要执行**：
    /// 主机只支持 TLS 1.0 而系统已禁用该协议时，主握手必然失败，
    /// 但弱协议探测仍能成功 —— 这是最该报 High 的情形，
    /// 不能被"握手失败 → continue"顺手丢掉。
    /// </summary>
    private static void AddProtocolFindings(
        List<SecurityFinding> findings, string target, int port, CertificateProbeResult probe)
    {
        List<string> weakProtocols = probe.WeakProtocols;
        if (weakProtocols.Count > 0)
        {
            findings.Add(new SecurityFinding
            {
                Module = "协议",
                Target = target,
                Item = Core.LocalizationService.Format(
                    "L.Cert.WeakProtocol.Item", port, string.Join("、", weakProtocols)),
                Severity = SecuritySeverity.High,
                Evidence = Core.LocalizationService.Format(
                    "L.Cert.WeakProtocol.Evidence", string.Join(", ", weakProtocols)),
                Recommendation = Core.LocalizationService.Get("L.Cert.WeakProtocol.Recommendation"),
                IsUncertain = false
            });
        }

        // 探测本身失败（超时 / 连接被拒）不等于"不支持旧协议"。
        // 原实现两者都返回 false，报告会把"没查出来"当成"没问题"。
        if (probe.ProtocolProbeFailed)
        {
            findings.Add(new SecurityFinding
            {
                Module = "协议",
                Target = target,
                Item = Core.LocalizationService.Format("L.Cert.ProbeInconclusive.Item", port),
                Severity = SecuritySeverity.Info,
                Evidence = Core.LocalizationService.Get("L.Cert.ProbeInconclusive.Evidence"),
                Recommendation = Core.LocalizationService.Get(
                    "L.Cert.ProbeInconclusive.Recommendation"),

                // 探测未完成 ≠ 不支持：必须让报告把它算进「需人工确认」。
                IsUncertain = true
            });
        }
    }

    /// <summary>
    /// 签名算法是否为 SHA-1。
    ///
    /// 只比对 RSA 的 OID（1.2.840.113549.1.1.5）会漏掉 ECDSA-SHA1（1.2.840.10045.4.1）
    /// 和 DSA-SHA1（1.2.840.10040.4.3）。FriendlyName 在不同 Windows 语言版本上
    /// 取值不一致，甚至可能为空，不能作为唯一依据。
    /// </summary>
    public static bool IsSha1Signed(X509Certificate2 certificate)
    {
        System.Security.Cryptography.Oid algorithm = certificate.SignatureAlgorithm;
        return IsSha1Algorithm(algorithm.Value, algorithm.FriendlyName);
    }

    /// <summary>
    /// SHA-1 判定的纯逻辑部分，独立于证书对象。
    ///
    /// .NET 已拒绝用自带 API 签发 SHA-1 证书（"SHA1 is not a known hash algorithm"），
    /// 无法通过生成证书来覆盖这条规则，因此单测直接喂 OID。
    /// </summary>
    public static bool IsSha1Algorithm(string? oid, string? friendlyName)
    {
        // RSA-SHA1 / ECDSA-SHA1 / DSA-SHA1
        if (oid is "1.2.840.113549.1.1.5"
            or "1.2.840.10045.4.1"
            or "1.2.840.10040.4.3")
        {
            return true;
        }

        return friendlyName is not null
            && (friendlyName.Contains("sha1", StringComparison.OrdinalIgnoreCase)
                || friendlyName.Contains("sha-1", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// 密钥强度是否不达标。
    ///
    /// **RSA 与 ECC 的位数不能直接比较**：RSA 2048 位 ≈ ECC 256 位 ≈ 112 位安全强度。
    /// 用统一的 2048 阈值去卡 ECDSA，会把 P-256（业界推荐值）判成"密钥不足"，
    /// 而同类发现的建议文案恰恰在推荐 P-256 —— 自己推荐的东西自己判不合格。
    ///
    /// 阈值取 NIST SP 800-57 的常见下限：RSA ≥ 2048，ECC ≥ 256。
    /// 无法识别的算法（keySize = 0）不判定，避免误报。
    /// </summary>
    public static bool IsWeakKeyLength(X509Certificate2 certificate, int keySize)
    {
        if (keySize <= 0)
        {
            return false;
        }

        try
        {
            using System.Security.Cryptography.RSA? rsa = certificate.GetRSAPublicKey();
            if (rsa is not null)
            {
                return keySize < 2048;
            }

            using System.Security.Cryptography.ECDsa? ecdsa = certificate.GetECDsaPublicKey();
            if (ecdsa is not null)
            {
                return keySize < 256;
            }
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return false;
        }

        return false;
    }

    private static int GetKeySize(X509Certificate2 certificate)
    {
        try
        {
            using System.Security.Cryptography.RSA? rsa = certificate.GetRSAPublicKey();
            if (rsa is not null)
            {
                return rsa.KeySize;
            }

            using System.Security.Cryptography.ECDsa? ecdsa = certificate.GetECDsaPublicKey();
            if (ecdsa is not null)
            {
                return ecdsa.KeySize;
            }
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return 0;
        }

        return 0;
    }

    private async Task<CertificateProbeResult> ProbeAsync(string host, int port, CancellationToken cancellationToken)
    {
        CertificateProbeResult result = new();

        // 主握手单独包一层：它的失败不能中断后面的弱协议探测。
        // 只支持 TLS 1.0 的主机在系统禁用旧协议后主握手必然失败，
        // 而这种主机恰恰是最需要报告的。
        try
        {
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_options.TimeoutMs * 2);
            using TcpClient client = new();
            await client.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
            using SslStream ssl = new(
                client.GetStream(),
                leaveInnerStreamOpen: false,
                (_, certificate, _, _) =>
                {
                    if (certificate is not null)
                    {
                        result.Certificate = new X509Certificate2(certificate);
                        result.IsSelfSigned = certificate.Subject == certificate.Issuer;
                    }

                    return true;
                });

            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.None,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, timeout.Token).ConfigureAwait(false);
            result.NegotiatedProtocol = ssl.SslProtocol.ToString();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // 用户点了取消。区分于超时：超时是采样失败（要报告"未完成"），
            // 取消是用户意图（直接向上抛，不产生假发现）。
            throw;
        }
        catch (OperationCanceledException)
        {
            result.Error = Core.LocalizationService.Get("L.Cert.Probe.Timeout");
        }
        catch (AuthenticationException exception)
        {
            result.Error = exception.Message;
        }
        catch (SocketException exception)
        {
            result.Error = exception.Message;
        }

        // 主握手失败也继续探测旧协议：这里拿到的才是关键结论。
        // 逐个尝试旧协议（.NET 8 中若系统已禁用会抛异常，属正常情况）
#pragma warning disable SYSLIB0039 // 主动探测旧 TLS 以报告风险，属预期用法
        (SslProtocols Protocol, string Name)[] legacyProtocols =
        {
            (SslProtocols.Tls, "TLS 1.0"),
            (SslProtocols.Tls11, "TLS 1.1")
        };
#pragma warning restore SYSLIB0039

        foreach ((SslProtocols protocol, string name) in legacyProtocols)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ProtocolProbeOutcome outcome =
                await TryProtocolAsync(host, port, protocol, cancellationToken).ConfigureAwait(false);
            if (outcome == ProtocolProbeOutcome.Supported)
            {
                result.WeakProtocols.Add(name);
            }
            else if (outcome == ProtocolProbeOutcome.Inconclusive)
            {
                // 超时 / 连接被拒：没查出来，不等于不支持。
                result.ProtocolProbeFailed = true;
            }
        }

        return result;
    }

    private enum ProtocolProbeOutcome
    {
        /// <summary>协商成功，该协议可用。</summary>
        Supported,

        /// <summary>服务器明确拒绝该协议 —— 结论可靠。</summary>
        NotSupported,

        /// <summary>超时 / 拒绝连接 / 平台不支持 —— 未能得出结论。</summary>
        Inconclusive
    }

    private async Task<ProtocolProbeOutcome> TryProtocolAsync(
        string host, int port, SslProtocols protocol, CancellationToken cancellationToken)
    {
        try
        {
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_options.TimeoutMs);
            using TcpClient client = new();
            await client.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
            using SslStream ssl = new(client.GetStream(), leaveInnerStreamOpen: false, (_, _, _, _) => true);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = protocol,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, timeout.Token).ConfigureAwait(false);
            return ProtocolProbeOutcome.Supported;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return ProtocolProbeOutcome.Inconclusive;
        }
        catch (AuthenticationException)
        {
            // 服务器在握手中明确拒绝，说明该协议确实不可用。
            return ProtocolProbeOutcome.NotSupported;
        }
        catch (SocketException)
        {
            return ProtocolProbeOutcome.Inconclusive;
        }
        catch (PlatformNotSupportedException)
        {
            return ProtocolProbeOutcome.Inconclusive;
        }
    }

    /// <summary>
    /// 一次 TLS 探测的结果。字段全部公开以便对异常路径做单元测试 ——
    /// "握手失败但探测到弱协议"这类组合靠真实网络很难稳定构造。
    /// </summary>
    public sealed class CertificateProbeResult
    {
        public X509Certificate2? Certificate { get; set; }

        public bool IsSelfSigned { get; set; }

        public string NegotiatedProtocol { get; set; } = string.Empty;

        public List<string> WeakProtocols { get; } = new();

        /// <summary>旧协议探测超时 / 连接被拒，未能得出结论（区别于"确认不支持"）。</summary>
        public bool ProtocolProbeFailed { get; set; }

        public string? Error { get; set; }
    }
}