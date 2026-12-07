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

    /// <summary>
    /// 构造一条「读不到」的发现项。
    ///
    /// <paramref name="key"/> 必须是 <see cref="Models.AdFindingKeys"/> 里的常量：
    /// <c>PolicyGapService</c> 靠它把「读不到」与具体基线对上，
    /// 不能靠标题文本（标题会随语言变化）。
    /// </summary>
    private static AdFinding UnknownFinding(
        string key, string category, string title, string detail, string recommendation) => new()
    {
        Key = key,
        Category = category,
        Title = title,
        Severity = FindingSeverity.Info,
        IsUnknown = true,
        Detail = detail,
        Recommendation = recommendation
    };

    private static string DistinguishedNameToDns(string distinguishedName)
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

    /// <summary>
    /// 判断 AD 间隔时间属性是否表示「无限制 / 永不过期 / 直到管理员解锁」。
    /// 真实 Windows AD 中这类属性通常存为 long.MinValue (-9223372036854775808)，
    /// 也可能是 0。对 long.MinValue 直接调用 Math.Abs 会抛出 OverflowException。
    /// </summary>
    private static bool IsInfiniteInterval(long value) => value == 0 || value == long.MinValue;

    /// <summary>AD 时间属性为 100 纳秒间隔的负数，0 或 long.MinValue 表示未设置/永不过期。</summary>
    private static long FileTimeToDays(long value) =>
        IsInfiniteInterval(value) ? 0 : Math.Abs(value) / TimeSpan.TicksPerDay;

    private static long FileTimeToMinutes(long value) =>
        IsInfiniteInterval(value) ? 0 : Math.Abs(value) / TimeSpan.TicksPerMinute;

    private static int? SafeToPositiveInt(long value) =>
        value <= 0 ? null : value >= int.MaxValue ? int.MaxValue : (int)value;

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

    /// <summary>
    /// 解析 LDAP GeneralizedTime 字符串（whenCreated / whenChanged）。
    /// 这类属性不是 FILETIME：AD 返回 "yyyyMMddHHmmss.0Z"，部分实现省略小数位。
    /// 用 GetLong 读会得到 null，导致新账号宽限期判断永久失效。
    /// </summary>
    private static DateTime? GetGeneralizedTime(SearchResultEntry entry, string attribute) =>
        ParseGeneralizedTime(GetString(entry, attribute));

    /// <summary>把 LDAP GeneralizedTime 字符串解析成 UTC 时间。无法识别返回 null。</summary>
    private static DateTime? ParseGeneralizedTime(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string[] formats =
        {
            "yyyyMMddHHmmss.0Z",
            "yyyyMMddHHmmss.fZ",
            "yyyyMMddHHmmss.ffZ",
            "yyyyMMddHHmmss.fffZ",
            "yyyyMMddHHmmssZ"
        };

        if (DateTime.TryParseExact(
                raw, formats, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out DateTime value))
        {
            return value;
        }

        return null;
    }

    /// <summary>从 LDAP 读取到的域策略原始值，null 表示"读不到"而非"0"。</summary>
    private sealed class PolicyReading
    {
        public int? MinLength { get; set; }
        public bool? ComplexityEnabled { get; set; }
        public bool? StoreCleartext { get; set; }
        public int? HistoryLength { get; set; }
        public bool PasswordNeverExpires { get; set; }

        /// <summary>maxPwdAge 是否可读。null 值要区分"读不到"和"未设置"。</summary>
        public bool MaxAgeReadable { get; set; }

        public long? MaxAgeDays { get; set; }

        /// <summary>minPwdAge 是否可读。</summary>
        public bool MinAgeReadable { get; set; }

        public long? MinAgeDays { get; set; }
        public int? LockoutThreshold { get; set; }
        public int? LockoutMinutes { get; set; }

        /// <summary>锁定观察窗口（分钟）。与阈值配合才能真正评估在线爆破风险。</summary>
        public int? LockoutObservationMinutes { get; set; }

        /// <summary>lockoutDuration 是否可读，null 值要区分"读不到"和"直到管理员解锁"。</summary>
        public bool LockoutDurationReadable { get; set; }

        public bool LockoutUntilAdmin { get; set; }
    }

    private sealed class UserRecord
    {
        public string SamAccountName { get; set; } = string.Empty;
        public string DistinguishedName { get; set; } = string.Empty;
        public string UserPrincipalName { get; set; } = string.Empty;
        public int UserAccountControl { get; set; }
        public int? PrimaryGroupId { get; set; }
        public long? PasswordLastSet { get; set; }
        public long? LastLogonTimestamp { get; set; }
        public DateTime? WhenCreated { get; set; }
        public List<string> ServicePrincipalNames { get; set; } = new();
        public List<string> MemberOf { get; set; } = new();
        public List<string> AllowedToDelegateTo { get; set; } = new();
        public int AdminCount { get; set; }

        public bool IsDisabled => (UserAccountControl & UacAccountDisabled) != 0;

        /// <summary>
        /// 信任账户（域间/工作站/服务器信任）并非普通用户。
        /// 计算机对象已被查询过滤 objectCategory=person 排除，这里处理的是其余信任账户。
        /// </summary>
        public bool IsTrustAccount =>
            (UserAccountControl & UacWorkstationTrustAccount) != 0
            || (UserAccountControl & UacServerTrustAccount) != 0
            || (UserAccountControl & UacInterdomainTrustAccount) != 0;
        public bool PasswordNeverExpires => (UserAccountControl & UacDontExpirePasswd) != 0;
        public bool PasswordNotRequired => (UserAccountControl & UacPasswdNotRequired) != 0;
        public bool EncryptedTextPasswordAllowed => (UserAccountControl & UacEncryptedTextPasswordAllowed) != 0;
        public bool SmartCardRequired => (UserAccountControl & UacSmartCardRequired) != 0;
        public bool TrustedForDelegation => (UserAccountControl & UacTrustedForDelegation) != 0;
        public bool UseDesKeyOnly => (UserAccountControl & UacUseDesKeyOnly) != 0;
        public bool DontRequirePreauth => (UserAccountControl & UacDontRequirePreauth) != 0;
        public bool TrustedToAuthForDelegation => (UserAccountControl & UacTrustedToAuthForDelegation) != 0;
    }

    private sealed class ComputerRecord
    {
        public string SamAccountName { get; set; } = string.Empty;
        public int UserAccountControl { get; set; }
        public List<string> AllowedToDelegateTo { get; set; } = new();
        public bool HasResourceBasedDelegation { get; set; }

        public bool IsDisabled => (UserAccountControl & UacAccountDisabled) != 0;
        public bool IsDomainController => (UserAccountControl & UacServerTrustAccount) != 0;
        public bool TrustedForDelegation => (UserAccountControl & UacTrustedForDelegation) != 0;
        public bool TrustedToAuthForDelegation => (UserAccountControl & UacTrustedToAuthForDelegation) != 0;
    }

}
