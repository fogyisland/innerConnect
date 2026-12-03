using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 安全检测编排器：按开关依次运行 5 个只读模块，汇总发现项。
/// </summary>
public sealed class SecurityScanRunner
{
    public async Task<List<SecurityFinding>> RunAsync(
        SecurityScanOptions options,
        IReadOnlyList<string> targets,
        IProgress<SecurityProgress> progress,
        CancellationToken cancellationToken)
    {
        List<SecurityFinding> all = new();

        if (options.CheckExposure)
        {
            ExposureScanner scanner = new(options);
            all.AddRange(await scanner.ScanAsync(targets, progress, cancellationToken).ConfigureAwait(false));
        }

        if (options.CheckCertificates)
        {
            CertificateScanner scanner = new(options);
            all.AddRange(await scanner.ScanAsync(targets, progress, cancellationToken).ConfigureAwait(false));
        }

        if (options.CheckBaseline)
        {
            BaselineScanner scanner = new(options);
            all.AddRange(await scanner.ScanAsync(targets, progress, cancellationToken).ConfigureAwait(false));
        }

        if (options.CheckLogonAudit)
        {
            LogonAuditScanner scanner = new(options);
            all.AddRange(await scanner.ScanAsync(targets, progress, cancellationToken).ConfigureAwait(false));
        }

        if (options.CheckFingerprint)
        {
            FingerprintScanner scanner = new(options);
            all.AddRange(await scanner.ScanAsync(targets, progress, cancellationToken).ConfigureAwait(false));
        }

        return all
            .OrderByDescending(item => item.Severity)
            .ThenBy(item => item.Module)
            .ThenBy(item => item.Target)
            .ToList();
    }
}