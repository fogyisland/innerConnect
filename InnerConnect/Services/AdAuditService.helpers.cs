using System;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Linq;
using System.Net;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// Active Directory 只读安全体检。
///
/// 设计边界：
/// 1. 只做 LDAP 查询，不执行任何绑定失败重试、密码猜测、锁定触发或写操作。
/// 2. 不做在线弱口令猜解——那会触发账户锁定并留下攻击痕迹，应由离线审计完成。
/// 3. 不采集、不保存任何密码或哈希值。
/// 4. 属性"读不到"与"值为 0"严格区分，避免把权限不足误报为安全配置差。
/// </summary>

/// <summary>
/// AdAuditService 分片 —— 域信息采集、工具方法与内部数据类型。
/// </summary>
public sealed partial class AdAuditService
{
    private static int CountEntries(
        LdapConnection connection,
        SearchRequest request,
        CancellationToken cancellationToken)
    {
        int count = 0;
        for (int page = 0; page < MaxPages; page++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            SearchResponse response = (SearchResponse)connection.SendRequest(request);
            count += response.Entries.Count;

            PageResultResponseControl? pageResponse = response.Controls
                .OfType<PageResultResponseControl>()
                .FirstOrDefault();
            if (pageResponse is null || pageResponse.Cookie.Length == 0)
            {
                return count;
            }

            PageResultRequestControl pageRequest = request.Controls
                .OfType<PageResultRequestControl>()
                .First();
            pageRequest.Cookie = pageResponse.Cookie;
        }

        return count;
    }

    private static AdFinding UnknownFinding(
        string category, string title, string detail, string recommendation) => new()
    {
        Category = category,
        Title = title,
        Severity = FindingSeverity.Info,
        IsUnknown = true,
        Detail = detail,
        Recommendation = recommendation
    };

    private static string DifferentialNameToDns(string distinguishedName)
    {
        IEnumerable<string> parts = distinguishedName
            .Split(',')
            .Select(part => part.Trim())
            .Where(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
            .Select(part => part.Substring(3));

        return string.Join(".", parts);
    }

    private static string? GetString(SearchResultEntry entry, string attribute)
    {
        if (!entry.Attributes.Contains(attribute))
        {
            return null;
        }

        var values = entry.Attributes[attribute];
        if (values is null || values.Count == 0)
        {
            return null;
        }

        object? value = values[0];
        return value as string ?? Convert.ToString(value, CultureInfo.InvariantCulture);
    }

    private static int? GetInt(SearchResultEntry entry, string attribute)
    {
        if (!entry.Attributes.Contains(attribute))
        {
            return null;
        }

        var values = entry.Attributes[attribute];
        if (values is null || values.Count == 0)
        {
            return null;
        }

        object? value = values[0];
        if (value is null)
        {
            return null;
        }

        try
        {
            return Convert.ToInt32(value, CultureInfo.InvariantCulture);
        }
        catch (Exception exception) when (exception is FormatException or InvalidCastException or OverflowException)
        {
            return null;
        }
    }

    private static long? GetLong(SearchResultEntry entry, string attribute)
    {
        if (!entry.Attributes.Contains(attribute))
        {
            return null;
        }

        var values = entry.Attributes[attribute];
        if (values is null || values.Count == 0)
        {
            return null;
        }

        object? value = values[0];
        if (value is null)
        {
            return null;
        }

        try
        {
            return Convert.ToInt64(value, CultureInfo.InvariantCulture);
        }
        catch (Exception exception) when (exception is FormatException or InvalidCastException or OverflowException)
        {
            return null;
        }
    }

    private static List<string> GetStrings(SearchResultEntry entry, string attribute)
    {
        if (!entry.Attributes.Contains(attribute))
        {
            return new List<string>();
        }

        var values = entry.Attributes[attribute];
        if (values is null || values.Count == 0)
        {
            return new List<string>();
        }

        return values.GetValues(typeof(string))
            .Cast<string>()
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .ToList();
    }

    /// <summary>AD 时间属性为 100 纳秒间隔的负数，0 表示未设置/永不过期。</summary>
    private static long FileTimeToDays(long value) => Math.Abs(value) / TimeSpan.TicksPerDay;

    private static long FileTimeToMinutes(long value) => Math.Abs(value) / TimeSpan.TicksPerMinute;

    private static DateTime? FileTimeToDateTime(long? value)
    {
        if (!value.HasValue || value.Value <= 0)
        {
            return null;
        }

        try
        {
            return DateTime.FromFileTimeUtc(value.Value);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>从 LDAP 读取到的域策略原始值，null 表示"读不到"而非"0"。</summary>
    private sealed class PolicyReading
    {
        public int? MinLength { get; set; }
        public bool? ComplexityEnabled { get; set; }
        public int? HistoryLength { get; set; }
        public bool PasswordNeverExpires { get; set; }
        public long? MaxAgeDays { get; set; }
        public int? LockoutThreshold { get; set; }
        public int? LockoutMinutes { get; set; }
        public bool LockoutUntilAdmin { get; set; }
    }

    private sealed class UserRecord
    {
        public string SamAccountName { get; set; } = string.Empty;
        public string DistinguishedName { get; set; } = string.Empty;
        public string UserPrincipalName { get; set; } = string.Empty;
        public int UserAccountControl { get; set; }
        public long? PasswordLastSet { get; set; }
        public long? LastLogonTimestamp { get; set; }
        public DateTime? WhenCreated { get; set; }
        public List<string> ServicePrincipalNames { get; set; } = new();
        public List<string> MemberOf { get; set; } = new();
        public List<string> AllowedToDelegateTo { get; set; } = new();
        public int AdminCount { get; set; }

        public bool IsDisabled => (UserAccountControl & UacAccountDisabled) != 0;
        public bool IsComputer =>
            (UserAccountControl & UacWorkstationTrustAccount) != 0
            || (UserAccountControl & UacServerTrustAccount) != 0
            || (UserAccountControl & UacInterdomainTrustAccount) != 0;
        public bool PasswordNeverExpires => (UserAccountControl & UacDontExpirePasswd) != 0;
        public bool SmartCardRequired => (UserAccountControl & UacSmartCardRequired) != 0;
        public bool TrustedForDelegation => (UserAccountControl & UacTrustedForDelegation) != 0;
        public bool DontRequirePreauth => (UserAccountControl & UacDontRequirePreauth) != 0;
    }

}
