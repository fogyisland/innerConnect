using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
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

    /// <summary>单台主机最多读取的事件条数。超出时在结论中标注数据不完整。</summary>
    private const int MaxRecords = 20000;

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
        int days = Math.Max(1, _options.LogonAuditDays);
        DateTime sinceLocal = DateTime.Now.AddDays(-days);

        Dictionary<string, int> failureByUser = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, int> failureBySource = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, int> successByUser = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, int> lockedByUser = new(StringComparer.OrdinalIgnoreCase);

        // 时间条件必须写进查询，不能"先全量读、再逐条跳过"。
        // EventLogReader 按时间从新到旧返回，安全日志里 4624 动辄每天上千条，
        // 若只读固定条数再过滤，实际覆盖的往往只有最近几小时，
        // 而报告仍按"最近 N 天"下结论——那是虚假的覆盖面。
        // 放进 XPath 后由事件日志服务在服务端裁剪，既准确又少传数据。
        string query = BuildQuery(days);

        using EventLogReader reader = new(new EventLogQuery(target, PathType.LogName, query));
        EventRecord? record;
        int processed = 0;
        bool truncated = false;
        while ((record = reader.ReadEvent()) is not null)
        {
            cancellationToken.ThrowIfCancellationRequested();
            processed++;
            if (processed > MaxRecords)
            {
                // 查询已按时间裁剪，走到这里说明该窗口内事件确实过多。
                // 不能静默丢弃：报告里必须标明"只统计了最近一部分"。
                truncated = true;
                record.Dispose();
                break;
            }

            using (record)
            {
                if (record.TimeCreated.HasValue && record.TimeCreated.Value < sinceLocal)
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
                    case EventIdLogonSuccess:
                        successByUser[user] = successByUser.GetValueOrDefault(user) + 1;
                        break;
                    case EventIdLogonFailure:
                        failureByUser[user] = failureByUser.GetValueOrDefault(user) + 1;
                        string? source = ExtractData(xml, "IpAddress");
                        if (!string.IsNullOrEmpty(source) && source != "-")
                        {
                            failureBySource[source] = failureBySource.GetValueOrDefault(source) + 1;
                        }
                        break;
                    case EventIdAccountLocked:
                        lockedByUser[user] = lockedByUser.GetValueOrDefault(user) + 1;
                        break;
                }
            }
        }

        // 截断时即使没有异常也必须留一条记录：
        // 否则"读到上限就停"会表现为"这台主机很干净"，是彻头彻尾的错误结论。
        if (truncated)
        {
            findings.Add(new SecurityFinding
            {
                Module = "登录审计",
                Target = target,
                Item = $"事件数量超过 {MaxRecords} 条，统计不完整",
                Severity = SecuritySeverity.Info,
                Evidence = $"已达单机读取上限 {MaxRecords} 条，仅覆盖最近 {days} 天窗口内的一部分；"
                    + "下方统计数据偏少，不代表实际风险低。",
                Recommendation = "缩短统计天数，或直接在目标主机上用事件查看器按账号筛选后核对。"
            });
        }

        if (failureByUser.Count == 0 && lockedByUser.Count == 0)
        {
            return findings;
        }

        string windowNote = truncated
            ? $"统计窗口：最近 {days} 天（已截断，仅含最近 {MaxRecords} 条事件），事件 4625。"
            : $"统计窗口：最近 {days} 天，事件 4625。";

        foreach (KeyValuePair<string, int> pair in failureByUser.OrderByDescending(item => item.Value).Take(10))
        {
            findings.Add(new SecurityFinding
            {
                Module = "登录审计",
                Target = target,
                Item = $"账号“{pair.Key}”登录失败 {pair.Value} 次",
                Severity = pair.Value >= 20 ? SecuritySeverity.High : SecuritySeverity.Medium,
                Evidence = windowNote,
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

    /// <summary>
    /// 构造事件日志 XPath 查询。
    ///
    /// 时间条件用 TimeCreated[@SystemTime&gt;=...]，该比较在事件日志服务端执行。
    /// 时间必须是 UTC 且带 Z 后缀——本地时间写进去会被当成 UTC，窗口整体偏移时区差。
    /// </summary>
    public static string BuildQuery(int days)
    {
        int clampedDays = Math.Max(1, days);
        DateTime sinceUtc = DateTime.UtcNow.AddDays(-clampedDays);
        string iso = sinceUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

        return "*[System["
            + $"(EventID={EventIdLogonSuccess} or EventID={EventIdLogonFailure} or EventID={EventIdAccountLocked})"
            + $" and TimeCreated[@SystemTime>='{iso}']"
            + "]]";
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