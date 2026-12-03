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
                Phase = "证书与协议",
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
            if (probe.Certificate is null)
            {
                findings.Add(new SecurityFinding
                {
                    Module = "证书",
                    Target = target,
                    Item = $"{port} 端口 TLS 握手失败",
                    Severity = SecuritySeverity.Low,
                    Evidence = probe.Error ?? "未知原因",
                    Recommendation = "确认该端口是否应为 TLS 服务；若为 RDP，检查是否启用了 TLS 安全层。"
                });
                continue;
            }

            EvaluateCertificate(findings, target, port, probe);
        }

        return findings;
    }

    private static void EvaluateCertificate(
        List<SecurityFinding> findings, string target, int port, CertificateProbeResult probe)
    {
        X509Certificate2 certificate = probe.Certificate!;
        string subject = certificate.Subject;
        string issuer = certificate.Issuer;

        if (certificate.NotAfter < DateTime.Now)
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = $"{port} 端口证书已过期",
                Severity = SecuritySeverity.High,
                Evidence = $"Subject={subject}，到期时间 {certificate.NotAfter:yyyy-MM-dd}。",
                Recommendation = "更新证书；过期证书会导致客户端告警或连接被拒。"
            });
        }
        else if (certificate.NotAfter < DateTime.Now.AddDays(30))
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = $"{port} 端口证书将在 30 天内过期",
                Severity = SecuritySeverity.Medium,
                Evidence = $"Subject={subject}，到期时间 {certificate.NotAfter:yyyy-MM-dd}。",
                Recommendation = "提前安排证书续期。"
            });
        }

        if (certificate.SignatureAlgorithm.FriendlyName?.Contains("sha1", StringComparison.OrdinalIgnoreCase) == true
            || certificate.SignatureAlgorithm.Value?.Contains("1.2.840.113549.1.1.5", StringComparison.Ordinal) == true)
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = $"{port} 端口证书使用 SHA-1 签名",
                Severity = SecuritySeverity.Medium,
                Evidence = $"SignatureAlgorithm={certificate.SignatureAlgorithm.FriendlyName}。",
                Recommendation = "改用 SHA-256 及以上签名算法。"
            });
        }

        int keySize = GetKeySize(certificate);
        if (keySize > 0 && keySize < 2048)
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = $"{port} 端口证书密钥长度不足（{keySize} 位）",
                Severity = SecuritySeverity.Medium,
                Evidence = $"PublicKey={certificate.PublicKey.Oid.FriendlyName}，KeySize={keySize}。",
                Recommendation = "至少使用 RSA 2048 位或 ECDSA P-256。"
            });
        }

        if (probe.IsSelfSigned)
        {
            findings.Add(new SecurityFinding
            {
                Module = "证书",
                Target = target,
                Item = $"{port} 端口使用自签名证书",
                Severity = SecuritySeverity.Low,
                Evidence = $"Subject={subject}，Issuer={issuer}。",
                Recommendation = "内网服务建议使用内部 CA 签发，便于集中轮换与吊销。"
            });
        }

        List<string> weakProtocols = probe.WeakProtocols;
        if (weakProtocols.Count > 0)
        {
            findings.Add(new SecurityFinding
            {
                Module = "协议",
                Target = target,
                Item = $"{port} 端口支持弱 TLS 协议：{string.Join("、", weakProtocols)}",
                Severity = SecuritySeverity.High,
                Evidence = $"协商成功：{string.Join(", ", weakProtocols)}。",
                Recommendation = "禁用 TLS 1.0/1.1，仅保留 TLS 1.2/1.3。"
            });
        }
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
                bool supported = await TryProtocolAsync(host, port, protocol, cancellationToken).ConfigureAwait(false);
                if (supported)
                {
                    result.WeakProtocols.Add(name);
                }
            }
        }
        catch (OperationCanceledException)
        {
            result.Error = "连接超时。";
        }
        catch (AuthenticationException exception)
        {
            result.Error = exception.Message;
        }
        catch (SocketException exception)
        {
            result.Error = exception.Message;
        }

        return result;
    }

    private async Task<bool> TryProtocolAsync(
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
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (AuthenticationException)
        {
            return false;
        }
        catch (SocketException)
        {
            return false;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }
    }

    private sealed class CertificateProbeResult
    {
        public X509Certificate2? Certificate { get; set; }

        public bool IsSelfSigned { get; set; }

        public string NegotiatedProtocol { get; set; } = string.Empty;

        public List<string> WeakProtocols { get; } = new();

        public string? Error { get; set; }
    }
}