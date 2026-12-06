using System;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Linq;
using System.Net;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// AD 口令合规评估服务（许可式）。
///
/// 安全设计：
/// 1. 只读评估：读取域密码策略与账号属性，不做任何口令尝试。
/// 2. 许可式验证：只对单个指定账号执行一次绑定，失败即停，绝不循环。
/// 3. 精确匹配：账号查询必须命中唯一一条记录，否则拒绝验证。
/// 4. 会话级去重：同一账号在本进程内失败后不再重复尝试。
/// </summary>
public sealed class AdPasswordAuditService
{
    private const int LdapInvalidCredentials = 49;

    // UAC 位
    private const int UacAccountDisabled = 0x0002;
    private const int UacPasswordNotRequired = 0x0020;
    private const int UacPasswordNeverExpires = 0x10000;
    private const int UacSmartCardRequired = 0x40000;
    private const int UacDontRequirePreauth = 0x400000;

    /// <summary>AD 用该值表示"永不过期"。</summary>
    private static readonly long NeverExpiresFileTime = 0x7FFFFFFFFFFFFFFF;

    private readonly AuditLoginOptions _options;

    /// <summary>
    /// 已尝试过验证的账号（进程级）。
    ///
    /// 必须是静态的：本服务在每次读策略/读账号/验证时都会 new 一个实例，
    /// 集合若挂在实例上，每次操作都是空的，"失败后不再重复尝试"的保护形同虚设，
    /// 用户连续点几次就能把 badPwdCount 推到锁定阈值。
    /// </summary>
    private static readonly HashSet<string> AttemptedAccounts = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>清空已尝试记录。仅供测试与"重启程序后重新验证"的显式场景使用。</summary>
    public static void ResetAttemptedAccounts() => AttemptedAccounts.Clear();

    public AdPasswordAuditService(AuditLoginOptions options)
    {
        _options = options;
    }

    /// <summary>读取域默认密码策略与细粒度策略（只读）。</summary>
    public AdPolicyReadResult ReadPolicies(CancellationToken cancellationToken)
    {
        using LdapConnection connection = CreateConnection();
        string baseDn = ReadDefaultNamingContext(connection);
        cancellationToken.ThrowIfCancellationRequested();

        AdPolicyReadResult result = new()
        {
            Default = ReadDefaultPolicy(connection, baseDn, cancellationToken)
        };

        try
        {
            result.FineGrained.AddRange(ReadFineGrainedPolicies(connection, baseDn, cancellationToken));
        }
        catch (LdapException exception)
        {
            result.FineGrainedAccessDenied = true;
            result.FineGrainedNote = "读取细粒度密码策略失败（通常为权限不足）：" + exception.Message
                + "。此时不能断言域内没有 PSO。";
        }

        return result;
    }

    /// <summary>读取账号合规信息（只读），不做任何口令尝试。</summary>
    public List<AdAccountCompliance> ReadAccounts(AdPasswordPolicy defaultPolicy, int maxAccounts, CancellationToken cancellationToken)
    {
        using LdapConnection connection = CreateConnection();
        string baseDn = ReadDefaultNamingContext(connection);
        cancellationToken.ThrowIfCancellationRequested();

        List<AdAccountCompliance> accounts = new();
        PageResultRequestControl page = new(500);
        SearchRequest request = new(
            baseDn,
            "(&(objectCategory=person)(objectClass=user))",
            SearchScope.Subtree,
            "sAMAccountName", "userAccountControl", "pwdLastSet", "badPwdCount",
            "lockoutTime", "msDS-UserPasswordExpiryTimeComputed", "msDS-ResultantPSO");

        // 必须把分页控件挂到请求上，否则服务端只返回第一页，
        // 账号上限调到 1000 以上时会静默截断（域越大丢得越多）。
        request.Controls.Add(page);

        while (accounts.Count < maxAccounts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            SearchResponse response = (SearchResponse)connection.SendRequest(request);

            foreach (SearchResultEntry entry in response.Entries)
            {
                accounts.Add(ReadAccount(entry, defaultPolicy));
                if (accounts.Count >= maxAccounts)
                {
                    break;
                }
            }

            PageResultResponseControl? pageResponse = response.Controls
                .OfType<PageResultResponseControl>()
                .FirstOrDefault();
            if (pageResponse is null || pageResponse.Cookie.Length == 0)
            {
                break;
            }

            page.Cookie = pageResponse.Cookie;
        }

        return accounts
            .OrderBy(item => item.Risks.Count == 0 ? 1 : 0)
            .ThenBy(item => item.LockedOut ? 0 : 1)
            .ThenBy(item => item.Account)
            .ToList();
    }

    /// <summary>
    /// 许可式单账号验证。
    ///
    /// 拒绝执行的场景：账号不存在 / 存在多条同名记录 / 已禁用 / 已锁定 /
    /// 本会话已尝试过 / 失败计数距阈值不足 2 次。
    /// </summary>
    public PasswordVerifyResult VerifySingleAccount(
        string account,
        string candidatePassword,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(account))
        {
            return new PasswordVerifyResult { Blocked = true, Message = "请填写要验证的账号。" };
        }

        if (string.IsNullOrEmpty(candidatePassword))
        {
            return new PasswordVerifyResult { Blocked = true, Message = "请填写候选口令。" };
        }

        string normalizedAccount = account.Trim();
        if (AttemptedAccounts.Contains(normalizedAccount))
        {
            return new PasswordVerifyResult
            {
                Blocked = true,
                Message = $"本次会话已对账号“{normalizedAccount}”尝试过验证，已拒绝重复尝试。",
                Advice = "如需再次验证，请重启程序并确认账号未被锁定。"
            };
        }

        using LdapConnection adminConnection = CreateConnection();
        string baseDn = ReadDefaultNamingContext(adminConnection);
        cancellationToken.ThrowIfCancellationRequested();

        AdPasswordPolicy policy = ReadDefaultPolicy(adminConnection, baseDn, cancellationToken);
        (AccountState? state, int matchCount) = ReadAccountState(
            adminConnection, baseDn, normalizedAccount, policy, cancellationToken);

        if (matchCount == 0 || state is null)
        {
            return new PasswordVerifyResult { Blocked = true, Message = $"未找到账号：{normalizedAccount}" };
        }

        if (matchCount > 1)
        {
            return new PasswordVerifyResult
            {
                Blocked = true,
                Message = $"账号名匹配到 {matchCount} 条记录，为避免验证错对象已拒绝执行。",
                Advice = "请使用完整的 userPrincipalName 或更精确的账号名。"
            };
        }

        if (!state.Enabled)
        {
            return new PasswordVerifyResult { Blocked = true, Message = "账号已禁用，验证无意义，已跳过。" };
        }

        if (state.LockedOut)
        {
            return new PasswordVerifyResult
            {
                Blocked = true,
                Message = "账号当前处于锁定状态，已拒绝执行验证。",
                Advice = "请先由管理员解锁后再验证。",
                BadPasswordBefore = state.BadPasswordCount,
                LockoutThreshold = policy.LockoutThreshold
            };
        }

        if (policy.LockoutThreshold > 0)
        {
            int remaining = policy.LockoutThreshold - state.BadPasswordCount;
            if (remaining <= 1)
            {
                return new PasswordVerifyResult
                {
                    Blocked = true,
                    Message = $"距锁定阈值仅剩 {Math.Max(remaining, 0)} 次，已拒绝执行验证。",
                    Advice = "请先由管理员重置失败计数或等待观察窗口过期。注意本计数值来自当前 DC，"
                        + "其他 DC 的计数不随复制同步，实际风险可能更高。",
                    BadPasswordBefore = state.BadPasswordCount,
                    LockoutThreshold = policy.LockoutThreshold
                };
            }
        }

        (PasswordStrength strength, List<string> reasons) =
            OfflineAuditService.EvaluateAgainstPolicy(
                candidatePassword,
                normalizedAccount,
                policy.MinLength,
                policy.ComplexityEnabled);
        string strengthText = StrengthTextOf(strength);

        AttemptedAccounts.Add(normalizedAccount);

        try
        {
            using LdapConnection userConnection = new(
                new LdapDirectoryIdentifier(_options.Server, _options.Port <= 0 ? 389 : _options.Port))
            {
                AuthType = AuthType.Basic,
                Timeout = TimeSpan.FromSeconds(15)
            };

            string domain = ResolveDomain(baseDn);
            userConnection.Credential = new NetworkCredential(normalizedAccount, candidatePassword, domain);
            userConnection.Bind();

            return new PasswordVerifyResult
            {
                Succeeded = true,
                Attempted = true,
                Message = "验证成功：当前口令有效。",
                Advice = strength == PasswordStrength.Strong
                    ? "口令强度达标。"
                    : $"注意：口令有效但强度为「{strengthText}」，建议改强。原因：{string.Join("；", reasons)}",
                BadPasswordBefore = state.BadPasswordCount,
                LockoutThreshold = policy.LockoutThreshold,
                StrengthText = strengthText
            };
        }
        catch (LdapException exception) when (exception.ErrorCode == LdapInvalidCredentials)
        {
            return new PasswordVerifyResult
            {
                Succeeded = false,
                Attempted = true,
                Message = "验证失败：当前口令不正确（LDAP 49）。已停止，不会重试。",
                Advice = "如需继续排查，请确认账号状态后重启程序再验证，避免连续失败触发锁定。",
                BadPasswordBefore = state.BadPasswordCount,
                LockoutThreshold = policy.LockoutThreshold,
                StrengthText = strengthText
            };
        }
        catch (LdapException exception)
        {
            return new PasswordVerifyResult
            {
                Attempted = true,
                Message = "LDAP 绑定异常：" + exception.Message,
                BadPasswordBefore = state.BadPasswordCount,
                LockoutThreshold = policy.LockoutThreshold
            };
        }
    }

    private static string StrengthTextOf(PasswordStrength strength) => strength switch
    {
        PasswordStrength.Critical => "极弱",
        PasswordStrength.Weak => "弱",
        PasswordStrength.Medium => "中",
        PasswordStrength.Strong => "强",
        _ => "未知"
    };

    private LdapConnection CreateConnection()
    {
        LdapConnection connection = new(
            new LdapDirectoryIdentifier(_options.Server, _options.Port <= 0 ? 389 : _options.Port))
        {
            AuthType = AuthType.Negotiate,
            Timeout = TimeSpan.FromSeconds(15)
        };

        if (_options.UseCurrentWindowsAccount)
        {
            connection.Bind();
            return connection;
        }

        if (string.IsNullOrWhiteSpace(_options.UserName))
        {
            throw new InvalidOperationException("请填写查询账号，或勾选“使用当前 Windows 账号”。");
        }

        if (string.IsNullOrEmpty(_options.Password))
        {
            throw new InvalidOperationException("请填写查询账号密码。密码只用于本次绑定。");
        }

        // 显式账号用 Basic 绑定：凭据以 base64 明文过网，必须靠 TLS 保护。
        // 未勾选 LDAPS 时不阻断（内网场景常见），但调用方必须给出明显警告。
        //
        // 注意：这里曾漏掉 SecureSocketLayer 设置，导致界面勾选「加密传输」后
        // 实际仍走明文连接——用户以为已加密，凭据却在网上裸奔。
        // 与 AdAuditService.CreateConnection 保持同一行为。
        connection.AuthType = AuthType.Basic;
        if (_options.UseSsl)
        {
            connection.SessionOptions.SecureSocketLayer = true;
        }

        // AD 的 simple bind 只认「账号字符串」，NetworkCredential 的 Domain
        // 参数在 AuthType.Basic 下不会被拼进去。原先这里传的是
        // ResolveDomain(string.Empty)：绑定前拿不到 baseDn，只能回落本机域，
        // 于是「用户没填域、目标又是别的域」时会拿本机域去绑定，
        // 得到一个看不出原因的 LDAP 49（密码明明是对的）。
        //
        // 现在改成显式拼出可绑定的账号形式，域名只用用户填的那个：
        //   - 账号本身已带 \ 或 @ → 原样使用，不再拼
        //   - 用户填了域         → user@corp.local（UPN，跨域最可靠）
        //   - 都没给             → 原样使用，让服务器自己判断
        string bindName = BuildBindUserName(_options.UserName, _options.Domain);

        connection.Credential = new NetworkCredential(bindName, _options.Password);
        try
        {
            connection.Bind();
        }
        catch (LdapException exception) when (exception.ErrorCode == LdapInvalidCredentials)
        {
            throw new InvalidOperationException(
                "查询账号绑定失败（LDAP 49），请检查账号或密码。为避免锁定，程序不会重试。"
                + "（若目标域与本机不同，请在「域」里填写目标域名，"
                + "或把账号写成 域\\账号 / 账号@域名 的形式）");
        }

        return connection;
    }

    /// <summary>
    /// 拼出可用于 Basic 绑定的账号字符串。
    ///
    /// 三种情况必须分开处理，不能一把梭全都拼上域：
    /// - <c>CORP\audit</c> 或 <c>audit@corp.local</c> 已经指明域，再拼就变成
    ///   <c>CORP\audit@corp.local</c>，服务器会当成一个不存在的账号；
    /// - 用户填了域 → 用 UPN 形式 <c>audit@corp.local</c>，跨域/跨林最可靠；
    /// - 都没给 → 原样使用。此时若目标域与本机不同，绑定会失败，
    ///   错误信息里会提示补填域，而不是静默用本机域顶替。
    /// </summary>
    internal static string BuildBindUserName(string? userName, string? domain)
    {
        string name = userName?.Trim() ?? string.Empty;
        if (name.Length == 0)
        {
            return string.Empty;
        }

        // 账号里已经带了域标识，原样使用。
        if (name.Contains('\\', StringComparison.Ordinal) || name.Contains('@', StringComparison.Ordinal))
        {
            return name;
        }

        string domainName = domain?.Trim() ?? string.Empty;
        if (domainName.Length == 0)
        {
            return name;
        }

        // 用户可能把域填成 CORP\ 或 @corp.local 这种带符号的形式，先剥掉。
        domainName = domainName.Trim('\\', '@', ' ');
        if (domainName.Length == 0)
        {
            return name;
        }

        return $"{name}@{domainName}";
    }

    private string ResolveDomain(string baseDn)
    {
        if (!string.IsNullOrWhiteSpace(_options.Domain))
        {
            return _options.Domain.Trim();
        }

        if (!string.IsNullOrEmpty(baseDn))
        {
            string derived = string.Join(".", baseDn
                .Split(',')
                .Select(part => part.Trim())
                .Where(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
                .Select(part => part.Substring(3)));
            if (!string.IsNullOrEmpty(derived))
            {
                return derived;
            }
        }

        return Environment.UserDomainName;
    }

    private static string ReadDefaultNamingContext(LdapConnection connection)
    {
        SearchRequest request = new(string.Empty, "(objectClass=*)", SearchScope.Base, "defaultNamingContext");
        SearchResponse response = (SearchResponse)connection.SendRequest(request);
        if (response.Entries.Count == 0)
        {
            throw new InvalidOperationException("无法读取根 DSE，确认目标是否为域控。");
        }

        string baseDn = GetString(response.Entries[0], "defaultNamingContext");
        if (string.IsNullOrEmpty(baseDn))
        {
            throw new InvalidOperationException("目标未返回 defaultNamingContext。");
        }

        return baseDn;
    }

    private static AdPasswordPolicy ReadDefaultPolicy(
        LdapConnection connection, string baseDn, CancellationToken cancellationToken)
    {
        SearchRequest request = new(
            baseDn,
            "(objectClass=domainDNS)",
            SearchScope.Base,
            "minPwdLength", "pwdProperties", "pwdHistoryLength",
            "maxPwdAge", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow");

        SearchResponse response = (SearchResponse)connection.SendRequest(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (response.Entries.Count == 0)
        {
            return new AdPasswordPolicy();
        }

        SearchResultEntry entry = response.Entries[0];
        int properties = GetInt(entry, "pwdProperties") ?? 0;
        long? lockoutDuration = GetLong(entry, "lockoutDuration");
        return new AdPasswordPolicy
        {
            Name = "默认域策略",
            DistinguishedName = baseDn,
            MinLength = GetInt(entry, "minPwdLength") ?? 0,
            ComplexityEnabled = (properties & 1) == 1,
            HistoryLength = GetInt(entry, "pwdHistoryLength") ?? 0,
            MaxAgeDays = (int)(FileTimeToDays(GetLong(entry, "maxPwdAge")) ?? 0),
            LockoutThreshold = GetInt(entry, "lockoutThreshold") ?? 0,
            LockoutDurationMinutes = (int)(FileTimeToMinutes(lockoutDuration) ?? 0),
            LockoutDurationReadable = lockoutDuration.HasValue,
            LockoutObservationMinutes = (int)(FileTimeToMinutes(GetLong(entry, "lockOutObservationWindow")) ?? 0)
        };
    }

    private static List<AdPasswordPolicy> ReadFineGrainedPolicies(
        LdapConnection connection, string baseDn, CancellationToken cancellationToken)
    {
        List<AdPasswordPolicy> policies = new();
        SearchRequest request = new(
            $"CN=Password Settings Container,CN=System,{baseDn}",
            "(objectClass=msDS-PasswordSettings)",
            SearchScope.OneLevel,
            "cn", "distinguishedName", "msDS-MinimumPasswordLength", "msDS-PasswordComplexityEnabled",
            "msDS-PasswordHistoryLength", "msDS-MaximumPasswordAge", "msDS-LockoutThreshold",
            "msDS-LockoutDuration", "msDS-LockoutObservationWindow", "msDS-PasswordSettingsPrecedence");

        SearchResponse response = (SearchResponse)connection.SendRequest(request);
        cancellationToken.ThrowIfCancellationRequested();
        foreach (SearchResultEntry entry in response.Entries)
        {
            long? lockoutDuration = GetLong(entry, "msDS-LockoutDuration");
            policies.Add(new AdPasswordPolicy
            {
                Name = GetString(entry, "cn"),
                DistinguishedName = GetString(entry, "distinguishedName"),
                IsFineGrained = true,
                MinLength = GetInt(entry, "msDS-MinimumPasswordLength") ?? 0,
                ComplexityEnabled = (GetInt(entry, "msDS-PasswordComplexityEnabled") ?? 0) == 1,
                HistoryLength = GetInt(entry, "msDS-PasswordHistoryLength") ?? 0,
                MaxAgeDays = (int)(FileTimeToDays(GetLong(entry, "msDS-MaximumPasswordAge")) ?? 0),
                LockoutThreshold = GetInt(entry, "msDS-LockoutThreshold") ?? 0,
                LockoutDurationMinutes = (int)(FileTimeToMinutes(lockoutDuration) ?? 0),
                LockoutDurationReadable = lockoutDuration.HasValue,
                LockoutObservationMinutes = (int)(FileTimeToMinutes(GetLong(entry, "msDS-LockoutObservationWindow")) ?? 0)
            });
        }

        return policies;
    }

    private static AdAccountCompliance ReadAccount(SearchResultEntry entry, AdPasswordPolicy policy)
    {
        string account = GetString(entry, "sAMAccountName");
        int uac = GetInt(entry, "userAccountControl") ?? 0;
        long? pwdLastSet = GetLong(entry, "pwdLastSet");
        long? expiry = GetLong(entry, "msDS-UserPasswordExpiryTimeComputed");
        long lockoutTime = GetLong(entry, "lockoutTime") ?? 0;

        AdAccountCompliance result = new()
        {
            Account = account,
            Enabled = (uac & UacAccountDisabled) == 0,
            PasswordNeverExpires = (uac & UacPasswordNeverExpires) != 0,
            PasswordNotRequired = (uac & UacPasswordNotRequired) != 0,
            SmartCardRequired = (uac & UacSmartCardRequired) != 0,
            RequiresPreauth = (uac & UacDontRequirePreauth) == 0,
            BadPasswordCount = GetInt(entry, "badPwdCount") ?? 0,
            EffectivePolicy = GetString(entry, "msDS-ResultantPSO")
        };

        if (string.IsNullOrEmpty(result.EffectivePolicy))
        {
            result.EffectivePolicy = "默认域策略";
        }
        else
        {
            // msDS-ResultantPSO 是 DN，取 CN 作为显示名
            result.EffectivePolicy = ExtractCn(result.EffectivePolicy);
        }

        // pwdLastSet = 0：从未设置 或 下次登录必须更改。用计算出的到期时间区分。
        // null 表示属性读不到（权限不足），不能当成 0 处理，
        // 否则会误报「下次登录须更改密码」。读不到时交给到期时间去判断。
        if (pwdLastSet == 0)
        {
            result.MustChangePassword = expiry is null or 0;
            result.PasswordAgeDays = 0;
        }
        else if (pwdLastSet is null)
        {
            // 读不到 pwdLastSet：只有当到期时间明确为 0 时才判定为「必须更改」。
            result.MustChangePassword = expiry == 0;
        }
        else
        {
            DateTime? last = FileTimeToDateTime(pwdLastSet);
            if (last.HasValue)
            {
                result.PasswordAgeDays = Math.Max(0, (int)(DateTime.UtcNow - last.Value).TotalDays);
            }
        }

        // 到期时间由 DC 计算，是唯一权威来源。
        if (expiry.HasValue)
        {
            if (expiry.Value == NeverExpiresFileTime)
            {
                result.PasswordNeverExpires = true;
            }
            else if (expiry.Value == 0)
            {
                result.MustChangePassword = true;
            }
            else
            {
                DateTime? expiryTime = FileTimeToDateTime(expiry);
                if (expiryTime.HasValue && expiryTime.Value < DateTime.UtcNow)
                {
                    result.PasswordExpired = true;
                }
            }
        }

        // 锁定判定：lockoutTime + 锁定时长 > now。lockoutTime 不会自动清零。
        if (lockoutTime > 0)
        {
            DateTime? lockedAt = FileTimeToDateTime(lockoutTime);
            if (lockedAt.HasValue)
            {
                result.LockedOut = IsStillLocked(lockedAt.Value, policy);
            }
        }

        if (!result.Enabled)
        {
            return result;
        }

        if (result.PasswordNotRequired)
        {
            result.Risks.Add("密码非必需（PASSWD_NOTREQD）");
        }

        // 智能卡账号密码由系统生成，设计上不过期，不报"永不过期"。
        if (result.PasswordNeverExpires && !result.SmartCardRequired)
        {
            result.Risks.Add("密码永不过期");
        }

        if (result.MustChangePassword)
        {
            result.Risks.Add("下次登录须更改密码（或从未设置）");
        }
        else if (result.PasswordExpired && !result.SmartCardRequired)
        {
            result.Risks.Add($"密码已过期（{result.PasswordAgeDays} 天）");
        }

        if (!result.RequiresPreauth)
        {
            result.Risks.Add("未要求 Kerberos 预认证");
        }

        if (result.LockedOut)
        {
            result.Risks.Add("当前锁定中");
        }

        return result;
    }

    private static bool IsStillLocked(DateTime lockedAtUtc, AdPasswordPolicy policy)
    {
        // 锁定时长读不到时无法判断是否已自动解锁，退而用失败计数观察窗口作为上界。
        // 直接当成"永久锁定"会误报账号仍在锁定中。
        int durationMinutes = policy.LockoutDurationReadable
            ? policy.LockoutDurationMinutes
            : policy.LockoutObservationMinutes;

        // 锁定时长 0 表示"锁定直到管理员手工解锁"。
        if (durationMinutes <= 0)
        {
            return true;
        }

        return DateTime.UtcNow - lockedAtUtc < TimeSpan.FromMinutes(durationMinutes);
    }

    private static (AccountState? State, int MatchCount) ReadAccountState(
        LdapConnection connection, string baseDn, string account, AdPasswordPolicy policy,
        CancellationToken cancellationToken)
    {
        string escaped = EscapeFilter(account);
        SearchRequest request = new(
            baseDn,
            $"(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={escaped})(userPrincipalName={escaped})))",
            SearchScope.Subtree,
            "sAMAccountName", "userAccountControl", "badPwdCount", "lockoutTime");

        SearchResponse response = (SearchResponse)connection.SendRequest(request);
        cancellationToken.ThrowIfCancellationRequested();

        int count = response.Entries.Count;
        if (count == 0)
        {
            return (null, 0);
        }

        // 精确匹配：必须恰好命中一条，且 sAMAccountName 或 UPN 与输入一致。
        SearchResultEntry entry = response.Entries[0];
        string sam = GetString(entry, "sAMAccountName");
        if (!string.Equals(sam, account, StringComparison.OrdinalIgnoreCase)
            && !account.Contains('@', StringComparison.Ordinal))
        {
            return (null, count);
        }

        int uac = GetInt(entry, "userAccountControl") ?? 0;
        long lockoutTime = GetLong(entry, "lockoutTime") ?? 0;
        DateTime? lockedAt = lockoutTime > 0 ? FileTimeToDateTime(lockoutTime) : null;

        return (new AccountState
        {
            Found = true,
            Enabled = (uac & UacAccountDisabled) == 0,
            BadPasswordCount = GetInt(entry, "badPwdCount") ?? 0,
            LockedOut = lockedAt.HasValue && IsStillLocked(lockedAt.Value, policy)
        }, count);
    }

    private static string ExtractCn(string distinguishedName)
    {
        string first = distinguishedName.Split(',')[0].Trim();
        return first.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? first.Substring(3) : first;
    }

    private static string EscapeFilter(string value) =>
        value.Replace("\\", "\\5c")
            .Replace("*", "\\2a")
            .Replace("(", "\\28")
            .Replace(")", "\\29")
            .Replace("\0", "\\00");

    private static string GetString(SearchResultEntry entry, string attribute)
    {
        if (!entry.Attributes.Contains(attribute))
        {
            return string.Empty;
        }

        object? value = entry.Attributes[attribute][0];
        return value as string ?? Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty;
    }

    private static int? GetInt(SearchResultEntry entry, string attribute)
    {
        if (!entry.Attributes.Contains(attribute))
        {
            return null;
        }

        object? value = entry.Attributes[attribute][0];
        return value is null ? null : Convert.ToInt32(value, CultureInfo.InvariantCulture);
    }

    private static long? GetLong(SearchResultEntry entry, string attribute)
    {
        if (!entry.Attributes.Contains(attribute))
        {
            return null;
        }

        object? value = entry.Attributes[attribute][0];
        if (value is null)
        {
            return null;
        }

        try
        {
            return Convert.ToInt64(value, CultureInfo.InvariantCulture);
        }
        catch (Exception exception) when (exception is FormatException or InvalidCastException)
        {
            return null;
        }
    }

    /// <summary>AD 的 maxPwdAge 等属性为 100 纳秒间隔的负数，0 表示永不过期。</summary>
    private static long? FileTimeToDays(long? value)
    {
        if (!value.HasValue || value.Value == 0)
        {
            return null;
        }

        return Math.Abs(value.Value) / TimeSpan.TicksPerDay;
    }

    private static long? FileTimeToMinutes(long? value)
    {
        if (!value.HasValue || value.Value == 0)
        {
            return null;
        }

        return Math.Abs(value.Value) / TimeSpan.TicksPerMinute;
    }

    private static DateTime? FileTimeToDateTime(long? value)
    {
        if (!value.HasValue || value.Value <= 0 || value.Value == NeverExpiresFileTime)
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

    private sealed class AccountState
    {
        public bool Found { get; set; }
        public bool Enabled { get; set; } = true;
        public int BadPasswordCount { get; set; }
        public bool LockedOut { get; set; }
    }
}