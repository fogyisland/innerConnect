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
                    // 失败原因必须说清楚，否则用户看到「无法读取安全日志」
                    // 只会以为是程序坏了，而实际是权限或远程服务配置的问题。
                    (string reason, string advice) = DescribeLogonAuditFailure(exception, target);

                    findings.Add(new SecurityFinding
                    {
                        Module = "登录审计",
                        Target = target,
                        Item = Core.LocalizationService.Get("L.LogonAudit.CannotRead.Item"),
                        Severity = SecuritySeverity.Info,
                        Evidence = reason,
                        Recommendation = advice,
                        IsUncertain = false
                    });
                }

                completed++;
                progress.Report(new SecurityProgress
                {
                    Phase = Core.LocalizationService.Get("L.ScanPhase.LogonAudit"),
                    Completed = completed,
                    Total = targets.Count,
                    Findings = findings.Count,
                    Current = target
                });
            }

            return findings;
        }, cancellationToken);
    }

    /// <summary>安全日志的通道名。写错会得到「指定的通道路径无效」。</summary>
    private const string SecurityLogName = "Security";

    /// <summary>
    /// 判断目标是否本机。
    ///
    /// 本机与远程的读取方式完全不同：本机直接用通道名 <c>Security</c>，
    /// 远程必须通过 <see cref="EventLogSession"/> 指定主机。
    /// 把主机名当成日志名传给 <c>EventLogQuery</c>，就会得到
    /// 「指定的通道路径无效」——这正是先前失败的原因。
    /// </summary>
    internal static bool IsLocalTarget(string? target)
    {
        if (string.IsNullOrWhiteSpace(target))
        {
            return true;
        }

        string value = target.Trim();

        if (value.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || value.Equals(".", StringComparison.Ordinal)
            || value.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // 本机 IP 也算本机。
        try
        {
            System.Net.IPAddress[] addresses =
                System.Net.Dns.GetHostAddresses(Environment.MachineName);

            System.Net.IPAddress? requested = System.Net.IPAddress.TryParse(value, out var parsed)
                ? parsed
                : null;

            if (requested is not null && System.Net.IPAddress.IsLoopback(requested))
            {
                return true;
            }

            if (requested is not null
                && addresses.Any(item => item.Equals(requested)))
            {
                return true;
            }
        }
        catch (Exception exception) when (exception is System.Net.Sockets.SocketException
                                              or ArgumentException)
        {
            // 解析失败就当远程处理，让上层给出远程读取的失败原因。
        }

        return false;
    }

    /// <summary>
    /// 创建事件日志读取器。
    ///
    /// 本机：<c>new EventLogQuery("Security", PathType.LogName, query)</c>
    /// 远程：<c>new EventLogQuery("Security", PathType.LogName, query)</c>
    ///       配合 <c>new EventLogReader(query, session)</c>，
    ///       session 指定目标主机。
    ///
    /// 远程读取安全日志的额外条件（失败时由上层如实说明）：
    /// 1. 目标开放 RemoteRegistry 服务；
    /// 2. 当前账号在目标上有读取安全日志的权限（通常需 Domain Admin）；
    /// 3. 目标防火墙允许「远程事件日志管理」。
    /// </summary>
    private static EventLogReader CreateReader(string target, bool isLocal, string query)
    {
        if (isLocal)
        {
            return new EventLogReader(
                new EventLogQuery(SecurityLogName, PathType.LogName, query));
        }

        // 远程：EventLogQuery 的 Session 属性指定目标主机。
        // 构造函数没有直接接收 session 的重载，必须走属性赋值。
        EventLogQuery remoteQuery = new(SecurityLogName, PathType.LogName, query)
        {
            Session = new EventLogSession(
                target.Trim(),
                null,
                null,
                null,
                SessionAuthentication.Default)
        };

        return new EventLogReader(remoteQuery);
    }

    /// <summary>
    /// 把读取失败翻译成「为什么失败 + 该怎么办」。
    ///
    /// ## 为什么不能只把异常消息丢给用户
    ///
    /// <c>UnauthorizedAccessException</c> 的原文只有
    /// 「Attempted to perform an unauthorized operation」，
    /// 用户看不出是「缺管理员权限」还是「目标没开服务」。
    /// 而本机与远程的解决办法完全不同：
    ///   - 本机：以管理员身份运行本程序
    ///   - 远程：目标开 RemoteRegistry、开放防火墙、账号有权限
    ///
    /// 这两条建议给错，用户会在错误的方向上白折腾。
    /// </summary>
    internal static (string Reason, string Advice) DescribeLogonAuditFailure(
        Exception exception, string target)
    {
        bool isLocal = IsLocalTarget(target);
        string where = isLocal
            ? Core.LocalizationService.Get("L.LogonAudit.Where.Local")
            : Core.LocalizationService.Format("L.LogonAudit.Where.Remote", target);

        return exception switch
        {
            UnauthorizedAccessException => (
                Core.LocalizationService.Format("L.LogonAudit.Error.AccessDenied", where),
                Core.LocalizationService.Get(isLocal
                    ? "L.LogonAudit.Error.AccessDeniedLocal"
                    : "L.LogonAudit.Error.AccessDeniedRemote")),

            EventLogNotFoundException => (
                Core.LocalizationService.Format("L.LogonAudit.Error.NoChannel", where),
                Core.LocalizationService.Get(isLocal
                    ? "L.LogonAudit.Error.NoChannelLocal"
                    : "L.LogonAudit.Error.NoChannelRemote")),

            EventLogException eventLogException => (
                Core.LocalizationService.Format(
                    "L.LogonAudit.Error.ReadFailed", where, eventLogException.Message),
                Core.LocalizationService.Get(isLocal
                    ? "L.LogonAudit.Error.ReadFailedLocal"
                    : "L.LogonAudit.Error.ReadFailedRemote")),

            System.Net.Sockets.SocketException => (
                Core.LocalizationService.Format("L.LogonAudit.Error.CannotConnect", where),
                Core.LocalizationService.Get("L.LogonAudit.Error.CannotConnectAdvice")),

            _ => (
                Core.LocalizationService.Format("L.LogonAudit.Error.Other", where, exception.Message),
                Core.LocalizationService.Get("L.LogonAudit.Error.OtherAdvice"))
        };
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

        // 判断是否本机。本机读取用 "Security" 这个通道名，
        // 远程读取必须走 EventLogSession 带主机参数——两件事混在一个参数里
        // 是先前「指定的通道路径无效」的根因。
        bool isLocal = IsLocalTarget(target);

        EventLogReader reader = CreateReader(target, isLocal, query);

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
                Item = Core.LocalizationService.Format("L.LogonAudit.Truncated.Item", MaxRecords),
                Severity = SecuritySeverity.Info,
                Evidence = Core.LocalizationService.Format(
                    "L.LogonAudit.Truncated.Evidence", MaxRecords, days),
                Recommendation = Core.LocalizationService.Get(
                    "L.LogonAudit.Truncated.Recommendation"),
                IsUncertain = false
            });
        }

        if (failureByUser.Count == 0 && lockedByUser.Count == 0)
        {
            return findings;
        }

        string windowNote = truncated
            ? Core.LocalizationService.Format("L.LogonAudit.Window.Truncated", days, MaxRecords)
            : Core.LocalizationService.Format("L.LogonAudit.Window.Normal", days);

        foreach (KeyValuePair<string, int> pair in failureByUser.OrderByDescending(item => item.Value).Take(10))
        {
            findings.Add(new SecurityFinding
            {
                Module = "登录审计",
                Target = target,
                Item = Core.LocalizationService.Format(
                    "L.LogonAudit.AccountFailures.Item", pair.Key, pair.Value),
                Severity = pair.Value >= 20 ? SecuritySeverity.High : SecuritySeverity.Medium,
                Evidence = windowNote,
                Recommendation = Core.LocalizationService.Get(
                    "L.LogonAudit.AccountFailures.Recommendation"),
                IsUncertain = false
            });
        }

        foreach (KeyValuePair<string, int> pair in failureBySource.OrderByDescending(item => item.Value).Take(5))
        {
            findings.Add(new SecurityFinding
            {
                Module = "登录审计",
                Target = target,
                Item = Core.LocalizationService.Format(
                    "L.LogonAudit.SourceFailures.Item", pair.Key, pair.Value),
                Severity = pair.Value >= 50 ? SecuritySeverity.High : SecuritySeverity.Low,
                Evidence = Core.LocalizationService.Get("L.LogonAudit.SourceFailures.Evidence"),
                Recommendation = Core.LocalizationService.Get(
                    "L.LogonAudit.SourceFailures.Recommendation"),
                IsUncertain = false
            });
        }

        foreach (KeyValuePair<string, int> pair in lockedByUser)
        {
            findings.Add(new SecurityFinding
            {
                Module = "登录审计",
                Target = target,
                Item = Core.LocalizationService.Format(
                    "L.LogonAudit.Lockouts.Item", pair.Key, pair.Value),
                Severity = SecuritySeverity.Medium,
                Evidence = Core.LocalizationService.Get("L.LogonAudit.Lockouts.Evidence"),
                Recommendation = Core.LocalizationService.Get("L.LogonAudit.Lockouts.Recommendation"),
                IsUncertain = false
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