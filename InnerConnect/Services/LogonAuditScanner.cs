using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 登录审计汇总：读取目标主机安全日志中的 4624 / 4625 / 4740，按账号与来源统计异常。
/// 只读事件日志，不修改任何审计策略。
/// </summary>
public sealed class LogonAuditScanner
{
    private const int EventIdLogonSuccess = 4624;
    private const int EventIdLogonFailure = 4625;
    private const int EventIdAccountLocked = 4740;

    private readonly SecurityScanOptions _options;

    public LogonAuditScanner(SecurityScanOptions options)
    {
        _options = options;
    }

    public Task<List<SecurityFinding>> ScanAsync(
        IReadOnlyList<string> targets,
        IProgress<SecurityProgress> progress,
        CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            List<SecurityFinding> findings = new();
            int completed = 0;
            foreach (string target in targets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    findings.AddRange(ScanHost(target, cancellationToken));
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    findings.Add(new SecurityFinding
                    {
                        Module = "登录审计",
                        Target = target,
                        Item = "无法读取安全日志",
                        Severity = SecuritySeverity.Info,
                        Evidence = exception.Message,
                        Recommendation = "需管理员权限并开放远程事件日志读取；非 Windows 主机可忽略。"
                    });
                }

                completed++;
                progress.Report(new SecurityProgress
                {
                    Phase = "登录审计",
                    Completed = completed,
                    Total = targets.Count,
                    Findings = findings.Count,
                    Current = target
                });
            }

            return findings;
        }, cancellationToken);
    }

    private List<SecurityFinding> ScanHost(string target, CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        DateTime since = DateTime.Now.AddDays(-Math.Max(1, _options.LogonAuditDays));

        Dictionary<string, int> failureByUser = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, int> failureBySource = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, int> successByUser = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, int> lockedByUser = new(StringComparer.OrdinalIgnoreCase);

        // EventLogReader 属于 System.Diagnostics.EventLog，使用构造查询避免全量拉取。
        string query = $"*[System[(EventID={EventIdLogonSuccess} or EventID={EventIdLogonFailure} or EventID={EventIdAccountLocked})]]";

        using EventLogReader reader = new(new EventLogQuery(target, PathType.LogName, query));
        EventRecord? record;
        int processed = 0;
        while ((record = reader.ReadEvent()) is not null)
        {
            cancellationToken.ThrowIfCancellationRequested();
            processed++;
            if (processed > 20000)
            {
                break;
            }

            using (record)
            {
                if (record.TimeCreated.HasValue && record.TimeCreated.Value < since)
                {
                    continue;
                }

                string xml = record.ToXml();
                string? user = ExtractData(xml, "TargetUserName");
                if (string.IsNullOrEmpty(user) || user.EndsWith("$", StringComparison.Ordinal))
                {
                    continue;
                }

                switch (record.Id)
                {
                    case EventIdLogonFailure:
                        failureByUser[user] = failureByUser.GetValueOrDefault(user) + 1;
                        string? source = ExtractData(xml, "IpAddress");
                        if (!string.IsNullOrEmpty(source) && source != "-")
                        {
                            failureBySource[source] = failureBySource.GetValueOrDefault(source) + 1;
                        }
                        break;
                    case EventIdLogonSuccess:
                        successByUser[user] = successByUser.GetValueOrDefault(user) + 1;
                        break;
                    case EventIdAccountLocked:
                        lockedByUser[user] = lockedByUser.GetValueOrDefault(user) + 1;
                        break;
                }
            }
        }

        if (failureByUser.Count == 0 && lockedByUser.Count == 0)
        {
            return findings;
        }

        foreach (KeyValuePair<string, int> pair in failureByUser.OrderByDescending(item => item.Value).Take(10))
        {
            findings.Add(new SecurityFinding
            {
                Module = "登录审计",
                Target = target,
                Item = $"账号“{pair.Key}”登录失败 {pair.Value} 次",
                Severity = pair.Value >= 20 ? SecuritySeverity.High : SecuritySeverity.Medium,
                Evidence = $"统计窗口：最近 {_options.LogonAuditDays} 天，事件 4625。",
                Recommendation = "确认是否为密码喷洒或过期凭据；必要时重置口令并排查来源。"
            });
        }

        foreach (KeyValuePair<string, int> pair in failureBySource.OrderByDescending(item => item.Value).Take(5))
        {
            findings.Add(new SecurityFinding
            {
                Module = "登录审计",
                Target = target,
                Item = $"来源 {pair.Key} 产生 {pair.Value} 次登录失败",
                Severity = pair.Value >= 50 ? SecuritySeverity.High : SecuritySeverity.Low,
                Evidence = "按 4625 事件中的 IpAddress 聚合。",
                Recommendation = "确认该来源主机是否被入侵或存在错误配置的服务账号。"
            });
        }

        foreach (KeyValuePair<string, int> pair in lockedByUser)
        {
            findings.Add(new SecurityFinding
            {
                Module = "登录审计",
                Target = target,
                Item = $"账号“{pair.Key}”被锁定 {pair.Value} 次",
                Severity = SecuritySeverity.Medium,
                Evidence = "事件 4740。",
                Recommendation = "核对是否为弱口令尝试导致；关注锁定策略是否被攻击者利用造成拒绝服务。"
            });
        }

        return findings;
    }

    private static string? ExtractData(string xml, string name)
    {
        string open = $"<Data Name='{name}'>";
        int start = xml.IndexOf(open, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        start += open.Length;
        int end = xml.IndexOf("</Data>", start, StringComparison.Ordinal);
        return end > start ? xml.Substring(start, end - start) : null;
    }
}