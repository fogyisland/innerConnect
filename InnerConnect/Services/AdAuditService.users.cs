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
/// AdAuditService 分片 —— 用户与特权账户采集、风险分析、样本格式化。
/// </summary>
public sealed partial class AdAuditService
{
    private static void CollectUsers(
        LdapConnection connection,
        string baseDn,
        PolicyReading policy,
        AdAuditResult result,
        CancellationToken cancellationToken)
    {
        string[] attributes =
        {
            "sAMAccountName", "userAccountControl", "pwdLastSet", "lastLogonTimestamp",
            "servicePrincipalName", "adminCount", "distinguishedName", "memberOf",
            "msDS-AllowedToDelegateTo", "userPrincipalName", "whenCreated"
        };

        List<UserRecord> users = new();
        try
        {
            PageResultRequestControl pageControl = new(500);
            SearchRequest request = new(
                baseDn,
                "(&(objectCategory=person)(objectClass=user))",
                SearchScope.Subtree,
                attributes);
            request.Controls.Add(pageControl);

            for (int page = 0; page < MaxPages; page++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                SearchResponse response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    users.Add(ReadUser(entry));
                }

                PageResultResponseControl? pageResponse = response.Controls
                    .OfType<PageResultResponseControl>()
                    .FirstOrDefault();

                if (pageResponse is null || pageResponse.Cookie.Length == 0)
                {
                    break;
                }

                pageControl.Cookie = pageResponse.Cookie;
            }
        }
        catch (LdapException exception)
        {
            result.Findings.Add(UnknownFinding(
                "账号", "无法枚举域用户", exception.Message,
                "确认查询账号具备读取用户对象的权限。"));
            return;
        }

        result.UserCount = users.Count;
        AnalyzeUsers(users, policy, result.Findings, cancellationToken);
    }

    private static UserRecord ReadUser(SearchResultEntry entry)
    {
        return new UserRecord
        {
            SamAccountName = GetString(entry, "sAMAccountName") ?? string.Empty,
            UserAccountControl = GetInt(entry, "userAccountControl") ?? 0,
            PasswordLastSet = GetLong(entry, "pwdLastSet"),
            LastLogonTimestamp = GetLong(entry, "lastLogonTimestamp"),
            ServicePrincipalNames = GetStrings(entry, "servicePrincipalName"),
            AdminCount = GetInt(entry, "adminCount") ?? 0,
            DistinguishedName = GetString(entry, "distinguishedName") ?? string.Empty,
            MemberOf = GetStrings(entry, "memberOf"),
            AllowedToDelegateTo = GetStrings(entry, "msDS-AllowedToDelegateTo"),
            UserPrincipalName = GetString(entry, "userPrincipalName") ?? string.Empty,
            WhenCreated = GetGeneralizedTime(entry, "whenCreated")
        };
    }

    private static void AnalyzeUsers(
        List<UserRecord> users,
        PolicyReading policy,
        List<AdFinding> findings,
        CancellationToken cancellationToken)
    {
        List<UserRecord> activeUsers = users
            .Where(user => !user.IsDisabled && !user.IsTrustAccount && !string.IsNullOrEmpty(user.SamAccountName))
            .ToList();

        int neverExpires = 0;
        int passwordNotRequired = 0;
        int noPreauth = 0;
        int unconstrainedDelegation = 0;
        int constrainedDelegation = 0;
        int spnUsers = 0;
        int staleUsers = 0;
        int neverLoggedOn = 0;
        int pwdNeverSet = 0;
        int privilegedLike = 0;

        List<UserRecord> passwordNotRequiredUsers = new();
        List<UserRecord> noPreauthUsers = new();
        List<UserRecord> unconstrainedUsers = new();
        List<UserRecord> staleList = new();
        List<UserRecord> neverLogonList = new();
        List<UserRecord> pwdNotSetList = new();
        List<UserRecord> privilegedList = new();

        // 同一账号可能既读不到 pwdLastSet 又读不到 lastLogonTimestamp，
        // 未知账号数按账号去重，避免一条 finding 里重复计数。
        HashSet<string> unknownAccounts = new(StringComparer.OrdinalIgnoreCase);

        DateTime nowUtc = DateTime.UtcNow;

        foreach (UserRecord user in activeUsers)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // 密码永不过期：域级 maxPwdAge=0，或账号 UAC 位；智能卡账号不计入。
            if (!user.SmartCardRequired && (policy.PasswordNeverExpires || user.PasswordNeverExpires))
            {
                neverExpires++;
            }

            // PASSWD_NOTREQD：账号可不设密码，空口令即可登录。智能卡账号不计入。
            if (user.PasswordNotRequired && !user.SmartCardRequired)
            {
                passwordNotRequired++;
                if (passwordNotRequiredUsers.Count < 30)
                {
                    passwordNotRequiredUsers.Add(user);
                }
            }

            if (user.DontRequirePreauth)
            {
                noPreauth++;
                if (noPreauthUsers.Count < 30)
                {
                    noPreauthUsers.Add(user);
                }
            }

            // P0：非约束委派的标志是 TRUSTED_FOR_DELEGATION (0x80000)。
            if (user.TrustedForDelegation)
            {
                unconstrainedDelegation++;
                if (unconstrainedUsers.Count < 30)
                {
                    unconstrainedUsers.Add(user);
                }
            }

            // 约束委派：msDS-AllowedToDelegateTo 有值（仅作信息，不作为风险）。
            if (user.AllowedToDelegateTo.Count > 0)
            {
                constrainedDelegation++;
            }

            if (user.ServicePrincipalNames.Count > 0)
            {
                spnUsers++;
            }

            // adminCount 或 memberOf 中含已知特权组。
            if (user.AdminCount > 0 || IsPrivileged(user))
            {
                privilegedLike++;
                if (privilegedList.Count < 30)
                {
                    privilegedList.Add(user);
                }
            }

            // pwdLastSet=0：从未设置密码或下次登录必须更改。新账号宽限。
            if (user.PasswordLastSet is null or 0)
            {
                if (!user.WhenCreated.HasValue)
                {
                    // 无法判断是否为新账号，记为未知而不是直接报高风险。
                    unknownAccounts.Add(user.SamAccountName);
                }
                else if ((nowUtc - user.WhenCreated.Value).TotalDays > NewAccountGraceDays)
                {
                    pwdNeverSet++;
                    if (pwdNotSetList.Count < 30)
                    {
                        pwdNotSetList.Add(user);
                    }
                }
            }

            // lastLogonTimestamp=0/null：从未登录。用 whenCreated 区分新建账号。
            DateTime? lastLogon = FileTimeToDateTime(user.LastLogonTimestamp);
            if (!lastLogon.HasValue)
            {
                if (!user.WhenCreated.HasValue)
                {
                    unknownAccounts.Add(user.SamAccountName);
                }
                else if ((nowUtc - user.WhenCreated.Value).TotalDays > 180)
                {
                    neverLoggedOn++;
                    if (neverLogonList.Count < 30)
                    {
                        neverLogonList.Add(user);
                    }
                }
            }
            else if ((nowUtc - lastLogon.Value).TotalDays > 180)
            {
                staleUsers++;
                if (staleList.Count < 30)
                {
                    staleList.Add(user);
                }
            }
        }

        if (neverExpires > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "密码策略",
                Title = $"{neverExpires} 个启用账号的密码永不过期",
                Severity = neverExpires > 10 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = "域策略允许永不过期，或账号单独设置了“密码永不过期”。历史泄露的口令可长期有效。"
                    + (policy.PasswordNeverExpires ? "（域级 maxPwdAge=0）" : string.Empty),
                Recommendation = "普通账号启用有效期；服务账号改用 gMSA 或托管凭据。智能卡账号已排除。"
            });
        }

        if (passwordNotRequired > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "账号",
                Title = $"{passwordNotRequired} 个启用账号标记“密码非必需”",
                Severity = FindingSeverity.High,
                Detail = "userAccountControl 含 PASSWD_NOTREQD (0x20)，这些账号可设置空口令。"
                    + FormatSamples(passwordNotRequiredUsers, passwordNotRequired),
                Recommendation = "取消该标志并强制设置强口令；服务账号改用 gMSA。智能卡账号已排除。"
            });
        }

        if (noPreauth > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "Kerberos",
                Title = $"{noPreauth} 个启用账号未要求 Kerberos 预认证（AS-REP Roastable）",
                Severity = FindingSeverity.Critical,
                Detail = "关闭预认证的账号可被离线请求 AS-REP 并爆破，无需任何凭据。"
                    + FormatSamples(noPreauthUsers, noPreauth),
                Recommendation = "为这些账号重新勾选“该账户要求 Kerberos 预认证”，除非有明确兼容性原因。"
            });
        }

        if (unconstrainedDelegation > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "委派",
                Title = $"{unconstrainedDelegation} 个启用账号配置了非约束委派",
                Severity = FindingSeverity.Critical,
                Detail = "userAccountControl 包含 TRUSTED_FOR_DELEGATION (0x80000)。"
                    + "此类账号可缓存任意服务的 TGT，一旦被攻破将危及整个域。"
                    + FormatSamples(unconstrainedUsers, unconstrainedDelegation),
                Recommendation = "改用约束委派（msDS-AllowedToDelegateTo）或基于资源的约束委派，并清理该标志位。"
            });
        }

        if (constrainedDelegation > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "委派",
                Title = $"{constrainedDelegation} 个账号配置了约束委派目标",
                Severity = FindingSeverity.Info,
                Detail = "msDS-AllowedToDelegateTo 有值。约束委派本身是相对安全的做法，此处仅作资产信息记录。",
                Recommendation = "确认目标服务范围最小化，并优先使用“仅 Kerberos”协议。"
            });
        }

        if (spnUsers > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "Kerberos",
                Title = $"{spnUsers} 个账号配置了 SPN（Kerberoastable）",
                Severity = spnUsers > 5 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = "配置 SPN 的账号其服务票据可被离线破解，弱口令风险显著放大。"
                    + (noPreauth > 0 ? $" 另有 {noPreauth} 个账号未要求预认证。" : string.Empty),
                Recommendation = "服务账号使用 25 位以上随机口令或 gMSA，并定期核查 SPN 归属。"
            });
        }

        if (privilegedLike > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "权限",
                Title = $"{privilegedLike} 个账号带有特权组特征（adminCount 或 memberOf）",
                Severity = FindingSeverity.Medium,
                Detail = "adminCount=1 表示曾被加入特权组；memberOf 中含已知特权组表示当前成员资格。"
                    + "仅检查直接成员，嵌套组需人工复核。"
                    + FormatSamples(privilegedList, privilegedLike),
                Recommendation = "核对是否仍有特权需求；对已移除的账号清理 adminCount 并梳理 ACL。"
            });
        }

        if (pwdNeverSet > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "账号",
                Title = $"{pwdNeverSet} 个账号的密码从未设置或要求下次登录更改",
                Severity = FindingSeverity.High,
                Detail = "pwdLastSet=0 且账号创建已超过 7 天。"
                    + FormatSamples(pwdNotSetList, pwdNeverSet),
                Recommendation = "确认账号是否仍在使用；要求使用者尽快设置强口令，或由管理员重置。"
            });
        }

        if (neverLoggedOn > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "账号",
                Title = $"{neverLoggedOn} 个账号自创建以来从未登录",
                Severity = FindingSeverity.Medium,
                Detail = "lastLogonTimestamp 为空且账号创建已超过 180 天。"
                    + FormatSamples(neverLogonList, neverLoggedOn),
                Recommendation = "按流程停用或删除，纳入定期账号回收。"
            });
        }

        if (staleUsers > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "账号",
                Title = $"{staleUsers} 个启用账号超过 180 天未登录",
                Severity = FindingSeverity.Medium,
                Detail = "lastLogonTimestamp 是复制属性，可能有 9~14 天更新延迟，结果仅供筛选。"
                    + FormatSamples(staleList, staleUsers),
                Recommendation = "按流程停用或删除，并纳入定期账号回收。"
            });
        }

        if (unknownAccounts.Count > 0)
        {
            findings.Add(UnknownFinding(
                "账号", $"{unknownAccounts.Count} 个账号无法判断登录历史",
                "pwdLastSet 或 lastLogonTimestamp 为空，且 whenCreated 未返回或格式无法识别。",
                "确认查询账号具备读取这些属性的权限，或人工核查这些账号。"));
        }
    }

    private static bool IsPrivileged(UserRecord user)
    {
        foreach (string group in user.MemberOf)
        {
            foreach (string name in PrivilegedGroupNames)
            {
                if (group.Contains("CN=" + name + ",", StringComparison.OrdinalIgnoreCase)
                    || group.EndsWith("CN=" + name, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static void CollectDomainInfo(
        LdapConnection connection,
        string baseDn,
        AdAuditResult result,
        CancellationToken cancellationToken)
    {
        // P1：组与计算机统计分开处理，避免一项失败拖累另一项。
        try
        {
            SearchRequest groupRequest = new(baseDn, "(objectCategory=group)", SearchScope.Subtree, "cn");
            groupRequest.Controls.Add(new PageResultRequestControl(1000));
            result.GroupCount = CountEntries(connection, groupRequest, cancellationToken);
        }
        catch (LdapException exception)
        {
            result.Findings.Add(UnknownFinding("域信息", "无法统计组数量", exception.Message,
                "确认查询账号权限，或忽略此项。"));
        }

        try
        {
            SearchRequest computerRequest = new(baseDn, "(objectCategory=computer)", SearchScope.Subtree, "cn");
            computerRequest.Controls.Add(new PageResultRequestControl(1000));
            result.ComputerCount = CountEntries(connection, computerRequest, cancellationToken);
        }
        catch (LdapException exception)
        {
            result.Findings.Add(UnknownFinding("域信息", "无法统计计算机数量", exception.Message,
                "确认查询账号权限，或忽略此项。"));
        }
    }

    /// <summary>
    /// 采样展示：users 是最多 30 条的样本，totalCount 才是实际命中数。
    /// 早期版本用 users.Count - 8 当"另有 N 个"，把样本数误报成总数。
    /// </summary>
    private static string FormatSamples(List<UserRecord> users, int totalCount)
    {
        if (users.Count == 0)
        {
            return string.Empty;
        }

        IEnumerable<string> names = users.Take(8).Select(user => user.SamAccountName);
        int remaining = totalCount - 8;
        string suffix = remaining > 0 ? $"，另有 {remaining} 个" : string.Empty;
        return $" 示例：{string.Join("、", names)}{suffix}。";
    }

}
