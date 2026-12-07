using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 安全检测编排器：按开关依次运行 5 个只读模块，汇总发现项。
///
/// 单个模块抛异常不能中断整轮检测：各扫描器内部已经对单主机异常做了兜底，
/// 说明"一台上不了不影响其他"是有意设计；编排器这一层若直接让异常冒出去，
/// 后面 4 个模块根本不会运行，用户只会看到"检测到一半就停了"且没有任何提示。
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
            await RunModuleAsync(
                Core.LocalizationService.Get("L.ScanPhase.Exposure"),
                ct => new ExposureScanner(options).ScanAsync(targets, progress, ct),
                targets, all, cancellationToken).ConfigureAwait(false);
        }

        if (options.CheckCertificates)
        {
            await RunModuleAsync(
                Core.LocalizationService.Get("L.ScanPhase.Certificates"),
                ct => new CertificateScanner(options).ScanAsync(targets, progress, ct),
                targets, all, cancellationToken).ConfigureAwait(false);
        }

        if (options.CheckBaseline)
        {
            await RunModuleAsync(
                Core.LocalizationService.Get("L.ScanPhase.Baseline"),
                ct => new BaselineScanner(options).ScanAsync(targets, progress, ct),
                targets, all, cancellationToken).ConfigureAwait(false);
        }

        if (options.CheckLogonAudit)
        {
            await RunModuleAsync(
                Core.LocalizationService.Get("L.ScanPhase.LogonAudit"),
                ct => new LogonAuditScanner(options).ScanAsync(targets, progress, ct),
                targets, all, cancellationToken).ConfigureAwait(false);
        }

        if (options.CheckFingerprint)
        {
            await RunModuleAsync(
                Core.LocalizationService.Get("L.ScanPhase.Fingerprint"),
                ct => new FingerprintScanner(options).ScanAsync(targets, progress, ct),
                targets, all, cancellationToken).ConfigureAwait(false);
        }

        if (options.CheckKnownVulnerabilities)
        {
            await RunModuleAsync(
                VulnScanScanner.ModuleName,
                ct => new VulnScanScanner(options).ScanAsync(targets, progress, ct),
                targets, all, cancellationToken).ConfigureAwait(false);
        }

        return all
            .OrderByDescending(item => item.Severity)
            .ThenBy(item => item.Module)
            .ThenBy(item => item.Target)
            .ToList();
    }

    /// <summary>
    /// 执行单个模块。模块整体失败时产出一条 Info 级说明，而不是让异常中断后续模块。
    ///
    /// 取消例外：用户主动停止必须向上传播，不能被当成"模块失败"。
    /// </summary>
    private static async Task RunModuleAsync(
        string moduleName,
        Func<CancellationToken, Task<List<SecurityFinding>>> run,
        IReadOnlyList<string> targets,
        List<SecurityFinding> all,
        CancellationToken cancellationToken)
    {
        try
        {
            List<SecurityFinding> findings = await run(cancellationToken).ConfigureAwait(false);
            all.AddRange(findings);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            Debug.WriteLine($"{moduleName} 模块失败: {exception.Message}");
            all.Add(new SecurityFinding
            {
                Module = moduleName,
                Target = targets.Count == 1
                    ? targets[0]
                    : Core.LocalizationService.Format("L.ScanRunner.MultiTarget", targets.Count),
                Item = Core.LocalizationService.Format(
                    "L.ScanRunner.ModuleIncomplete.Item", moduleName),
                Severity = SecuritySeverity.Info,
                Evidence = exception.Message,
                Recommendation = Core.LocalizationService.Get(
                    "L.ScanRunner.ModuleIncomplete.Recommendation"),
                IsUncertain = false
            });
        }
    }
}