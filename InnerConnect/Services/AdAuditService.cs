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
public sealed class AdAuditService
{
    private const int DefaultPort = 389;
    private const int LdapErrorInvalidCredentials = 49;

    // 分页上限：异常情况下 Cookie 不为空时防止无限循环。
    private const int MaxPages = 1000;

    // UAC 标志位
    private const int UacAccountDisabled = 0x0002;
    private const int UacPasswdNotRequired = 0x0020;
    private const int UacInterdomainTrustAccount = 0x0800;
    private const int UacWorkstationTrustAccount = 0x1000;
    private const int UacServerTrustAccount = 0x2000;
    private const int UacDontExpirePasswd = 0x10000;
    private const int UacSmartCardRequired = 0x40000;
    private const int UacTrustedForDelegation = 0x80000;
    private const int UacDontRequirePreauth = 0x400000;

    /// <summary>域与账号创建时间的新账号宽限期（天）。</summary>
    private const int NewAccountGraceDays = 7;

    /// <summary>被视为特权组的名称（匹配 memberOf 中的 CN）。</summary>
    private static readonly string[] PrivilegedGroupNames =
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
        "Account Operators", "Server Operators", "Backup Operators"
    };

    private readonly AuditLoginOptions _options;

    public AdAuditService(AuditLoginOptions options)
    {
        _options = options;
    }

    public AdAuditResult Run(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(_options.Server))
        {
            throw new InvalidOperationException("请填写域控地址。");
        }

        using LdapConnection connection = CreateConnection();
        string baseDn = ReadDefaultNamingContext(connection);
        cancellationToken.ThrowIfCancellationRequested();

        AdAuditResult result = new()
        {
            DomainController = _options.Server,
            BaseDn = baseDn,
            DomainName = DifferentialNameToDns(baseDn)
        };

        cancellationToken.ThrowIfCancellationRequested();
        PolicyReading policy = CollectPasswordPolicy(connection, baseDn, result, cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        CollectUsers(connection, baseDn, policy, result, cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        CollectDomainInfo(connection, baseDn, result, cancellationToken);

        result.Findings = result.Findings
            .OrderByDescending(item => item.Severity)
            .ThenBy(item => item.IsUnknown ? 1 : 0)
            .ThenBy(item => item.Category)
            .ToList();

        return result;
    }

    private LdapConnection CreateConnection()
    {
        LdapConnection connection = new(
            new LdapDirectoryIdentifier(_options.Server, _options.Port <= 0 ? DefaultPort : _options.Port))
        {
            AuthType = AuthType.Negotiate,
            Timeout = TimeSpan.FromSeconds(15)
        };

        if (_options.UseCurrentWindowsAccount)
        {
            connection.SessionOptions.Sealing = false;
            connection.Bind();
            return connection;
        }

        if (string.IsNullOrWhiteSpace(_options.UserName))
        {
            throw new InvalidOperationException("请填写用于只读查询的账号，或勾选“使用当前 Windows 账号”。");
        }

        if (string.IsNullOrEmpty(_options.Password))
        {
            throw new InvalidOperationException("请填写密码。密码只用于本次绑定，不会保存。");
        }

        connection.AuthType = AuthType.Basic;
        connection.Credential = new NetworkCredential(_options.UserName, _options.Password, _options.Domain);
        try
        {
            connection.Bind();
        }
        catch (LdapException exception) when (exception.ErrorCode == LdapErrorInvalidCredentials)
        {
            throw new InvalidOperationException("绑定失败：账号或密码不正确（LDAP 49）。为避免触发账户锁定，程序不会重试。");
        }

        return connection;
    }

    private static string ReadDefaultNamingContext(LdapConnection connection)
    {
        SearchRequest request = new(
            string.Empty,
            "(objectClass=*)",
            SearchScope.Base,
            "defaultNamingContext", "rootDomainNamingContext");

        SearchResponse response = (SearchResponse)connection.SendRequest(request);
        if (response.Entries.Count == 0)
        {
            throw new InvalidOperationException("无法读取根 DSE，确认目标是否为域控且 LDAP 端口可达。");
        }

        string baseDn = GetString(response.Entries[0], "defaultNamingContext") ?? string.Empty;
        if (string.IsNullOrEmpty(baseDn))
        {
            throw new InvalidOperationException("目标未返回 defaultNamingContext，可能不是域控制器。");
        }

        return baseDn;
    }

    private static PolicyReading CollectPasswordPolicy(
        LdapConnection connection,
        string baseDn,
        AdAuditResult result,
        CancellationToken cancellationToken)
    {
        PolicyReading reading = new();
        try
        {
            SearchRequest request = new(
                baseDn,
                "(objectClass=domainDNS)",
                SearchScope.Base,
                "minPwdLength", "pwdProperties", "pwdHistoryLength",
                "maxPwdAge", "minPwdAge", "lockoutThreshold", "lockoutDuration",
                "lockOutObservationWindow");

            SearchResponse response = (SearchResponse)connection.SendRequest(request);
            cancellationToken.ThrowIfCancellationRequested();
            if (response.Entries.Count == 0)
            {
                result.Findings.Add(UnknownFinding(
                    "密码策略", "无法读取域对象", "域根查询未返回结果。",
                    "确认查询账号具备读取域对象属性的权限。"));
                return reading;
            }

            SearchResultEntry entry = response.Entries[0];

            // 严格区分"读不到"与"值为 0"。
            reading.MinLength = GetInt(entry, "minPwdLength");
            int? properties = GetInt(entry, "pwdProperties");
            reading.ComplexityEnabled = properties.HasValue ? (properties.Value & 1) == 1 : null;
            reading.HistoryLength = GetInt(entry, "pwdHistoryLength");
            reading.LockoutThreshold = GetInt(entry, "lockoutThreshold");

            long? maxPwdAge = GetLong(entry, "maxPwdAge");
            if (maxPwdAge.HasValue)
            {
                if (maxPwdAge.Value == 0)
                {
                    reading.PasswordNeverExpires = true;
                }
                else
                {
                    int days = (int)FileTimeToDays(maxPwdAge.Value);
                    reading.MaxAgeDays = days > 0 ? days : null;
                }
            }

            long? lockoutDuration = GetLong(entry, "lockoutDuration");
            if (lockoutDuration.HasValue)
            {
                if (lockoutDuration.Value == 0)
                {
                    reading.LockoutUntilAdmin = true;
                }
                else
                {
                    int minutes = (int)FileTimeToMinutes(lockoutDuration.Value);
                    reading.LockoutMinutes = minutes > 0 ? minutes : null;
                }
            }

            AddPasswordPolicyFindings(result.Findings, reading);
            CollectFineGrainedPolicies(connection, baseDn, result, cancellationToken);
        }
        catch (LdapException exception)
        {
            result.Findings.Add(UnknownFinding(
                "密码策略", "无法读取域密码策略", exception.Message,
                "确认查询账号具备读取域对象属性的权限。"));
        }

        return reading;
    }

    private static void CollectFineGrainedPolicies(
        LdapConnection connection,
        string baseDn,
        AdAuditResult result,
        CancellationToken cancellationToken)
    {
        try
        {
            SearchRequest psoRequest = new(
                $"CN=Password Settings Container,CN=System,{baseDn}",
                "(objectClass=msDS-PasswordSettings)",
                SearchScope.OneLevel,
                "cn", "msDS-MinimumPasswordLength", "msDS-PasswordComplexityEnabled",
                "msDS-PasswordHistoryLength", "msDS-LockoutThreshold",
                "msDS-PasswordSettingsPrecedence");

            SearchResponse psoResponse = (SearchResponse)connection.SendRequest(psoRequest);
            cancellationToken.ThrowIfCancellationRequested();
            if (psoResponse.Entries.Count > 0)
            {
                result.Findings.Add(new AdFinding
                {
                    Category = "密码策略",
                    Title = $"存在 {psoResponse.Entries.Count} 条细粒度密码策略（PSO）",
                    Severity = FindingSeverity.Info,
                    Detail = "细粒度密码策略会覆盖域默认策略，实际强度需逐条核对。",
                    Recommendation = "确认每个 PSO 的适用范围，避免对特权账号套用弱策略。"
                });
            }
        }
        catch (LdapException exception)
        {
            // P0：读取失败不能静默当作"没有 PSO"。
            result.Findings.Add(UnknownFinding(
                "密码策略", "无法读取细粒度密码策略（PSO）",
                exception.Message + "。此时不能断言域内没有 PSO。",
                "确认查询账号对 CN=Password Settings Container 具有读取权限。"));
        }
    }

    private static void AddPasswordPolicyFindings(List<AdFinding> findings, PolicyReading reading)
    {
        if (!reading.MinLength.HasValue)
        {
            findings.Add(UnknownFinding("密码策略", "无法读取最小密码长度", "属性 minPwdLength 未返回。",
                "确认查询账号具备读取域对象属性的权限。"));
        }
        else if (reading.MinLength.Value < 8)
        {
            findings.Add(new AdFinding
            {
                Category = "密码策略",
                Title = $"最小密码长度仅为 {reading.MinLength.Value} 位",
                Severity = reading.MinLength.Value <= 6 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = "过短的密码容易被离线破解，尤其是 NTLM 哈希泄露后。",
                Recommendation = "将最小长度提升到 12~14 位以上，优先推行长口令而非频繁更换。"
            });
        }

        if (!reading.ComplexityEnabled.HasValue)
        {
            findings.Add(UnknownFinding("密码策略", "无法读取密码复杂性设置", "属性 pwdProperties 未返回。",
                "确认查询账号具备读取域对象属性的权限。"));
        }
        else if (!reading.ComplexityEnabled.Value)
        {
            findings.Add(new AdFinding
            {
                Category = "密码策略",
                Title = "未启用密码复杂性要求",
                Severity = FindingSeverity.Medium,
                Detail = "关闭复杂性会允许纯字母或纯数字口令。",
                Recommendation = "启用复杂性要求，或改用更长的最小长度配合禁用弱口令清单。"
            });
        }

        if (!reading.HistoryLength.HasValue)
        {
            findings.Add(UnknownFinding("密码策略", "无法读取密码历史长度", "属性 pwdHistoryLength 未返回。",
                "确认查询账号具备读取域对象属性的权限。"));
        }
        else if (reading.HistoryLength.Value < 10)
        {
            findings.Add(new AdFinding
            {
                Category = "密码策略",
                Title = $"密码历史仅记录 {reading.HistoryLength.Value} 次",
                Severity = FindingSeverity.Low,
                Detail = "历史记录过少时用户容易在少数几个口令间循环。",
                Recommendation = "建议不少于 24 次。"
            });
        }

        // P0：maxPwdAge = 0 表示永不过期，必须告警。
        if (reading.PasswordNeverExpires)
        {
            findings.Add(new AdFinding
            {
                Category = "密码策略",
                Title = "域策略配置密码永不过期",
                Severity = FindingSeverity.High,
                Detail = "maxPwdAge=0 表示域内密码没有最长使用期限制，历史泄露口令可长期有效。",
                Recommendation = "设置合理的最长使用期，或改用离线泄露检测 + 长口令组合。"
            });
        }
        else if (reading.MaxAgeDays.HasValue && reading.MaxAgeDays.Value <= 30)
        {
            findings.Add(new AdFinding
            {
                Category = "密码策略",
                Title = $"密码最长使用期仅 {reading.MaxAgeDays.Value} 天",
                Severity = FindingSeverity.Low,
                Detail = "过短的更换周期会导致口令模式化（如 2026Spring1 → 2026Summer1）。",
                Recommendation = "若非合规硬性要求，建议取消定期更换，改为依赖长度与泄露检测。"
            });
        }

        if (!reading.LockoutThreshold.HasValue)
        {
            findings.Add(UnknownFinding("锁定策略", "无法读取账户锁定阈值", "属性 lockoutThreshold 未返回。",
                "确认查询账号具备读取域对象属性的权限。"));
        }
        else if (reading.LockoutThreshold.Value == 0)
        {
            findings.Add(new AdFinding
            {
                Category = "锁定策略",
                Title = "未设置账户锁定阈值",
                Severity = FindingSeverity.High,
                Detail = "无锁定策略意味着可以无限次尝试口令，在线喷洒不会被阻断。",
                Recommendation = "设置合理的锁定阈值（如 5~10 次）与观察窗口，并同步调整帮助台流程。"
            });
        }
        else if (reading.LockoutThreshold.Value > 20)
        {
            findings.Add(new AdFinding
            {
                Category = "锁定策略",
                Title = $"账户锁定阈值偏高（{reading.LockoutThreshold.Value} 次）",
                Severity = FindingSeverity.Medium,
                Detail = "阈值过高给在线猜测留出较大空间。",
                Recommendation = "结合业务容忍度收紧到 10 次以内。"
            });
        }

        if (reading.LockoutUntilAdmin)
        {
            findings.Add(new AdFinding
            {
                Category = "锁定策略",
                Title = "锁定时长为“直到管理员解锁”",
                Severity = FindingSeverity.Info,
                Detail = "lockoutDuration=0，锁定不会自动解除。该配置强度高，但会增加帮助台工作量。",
                Recommendation = "确认有明确的解锁流程与责任人。"
            });
        }
        else if (reading.LockoutMinutes.HasValue && reading.LockoutMinutes.Value >= 30)
        {
            findings.Add(new AdFinding
            {
                Category = "锁定策略",
                Title = $"账户锁定时长为 {reading.LockoutMinutes.Value} 分钟",
                Severity = FindingSeverity.Info,
                Detail = "较长锁定时间会放大误锁定造成的业务影响。",
                Recommendation = "常与低阈值配合；确认帮助台有解锁流程。"
            });
        }
    }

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
            WhenCreated = FileTimeToDateTime(GetLong(entry, "whenCreated"))
        };
    }

    private static void AnalyzeUsers(
        List<UserRecord> users,
        PolicyReading policy,
        List<AdFinding> findings,
        CancellationToken cancellationToken)
    {
        List<UserRecord> activeUsers = users
            .Where(user => !user.IsDisabled && !user.IsComputer && !string.IsNullOrEmpty(user.SamAccountName))
            .ToList();

        int neverExpires = 0;
        int noPreauth = 0;
        int unconstrainedDelegation = 0;
        int constrainedDelegation = 0;
        int spnUsers = 0;
        int staleUsers = 0;
        int neverLoggedOn = 0;
        int pwdNeverSet = 0;
        int privilegedLike = 0;
        int unknownLogon = 0;

        List<UserRecord> noPreauthUsers = new();
        List<UserRecord> unconstrainedUsers = new();
        List<UserRecord> staleList = new();
        List<UserRecord> neverLogonList = new();
        List<UserRecord> pwdNotSetList = new();
        List<UserRecord> privilegedList = new();

        DateTime nowUtc = DateTime.UtcNow;

        foreach (UserRecord user in activeUsers)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // 密码永不过期：域级 maxPwdAge=0，或账号 UAC 位；智能卡账号不计入。
            if (!user.SmartCardRequired && (policy.PasswordNeverExpires || user.PasswordNeverExpires))
            {
                neverExpires++;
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
                    unknownLogon++;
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
                    unknownLogon++;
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

        if (noPreauth > 0)
        {
            findings.Add(new AdFinding
            {
                Category = "Kerberos",
                Title = $"{noPreauth} 个启用账号未要求 Kerberos 预认证（AS-REP Roastable）",
                Severity = FindingSeverity.Critical,
                Detail = "关闭预认证的账号可被离线请求 AS-REP 并爆破，无需任何凭据。"
                    + FormatSamples(noPreauthUsers),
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
                    + FormatSamples(unconstrainedUsers),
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
                    + FormatSamples(privilegedList),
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
                    + FormatSamples(pwdNotSetList),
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
                    + FormatSamples(neverLogonList),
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
                    + FormatSamples(staleList),
                Recommendation = "按流程停用或删除，并纳入定期账号回收。"
            });
        }

        if (unknownLogon > 0)
        {
            findings.Add(UnknownFinding(
                "账号", $"{unknownLogon} 个账号无法判断登录历史",
                "pwdLastSet 或 lastLogonTimestamp 为空，且 whenCreated 未返回。",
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

    private static string FormatSamples(List<UserRecord> users)
    {
        if (users.Count == 0)
        {
            return string.Empty;
        }

        IEnumerable<string> names = users.Take(8).Select(user => user.SamAccountName);
        string suffix = users.Count > 8 ? $"，另有 {users.Count - 8} 个" : string.Empty;
        return $" 示例：{string.Join("、", names)}{suffix}。";
    }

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

/// <summary>AD 体检的连接参数。密码只存在于本次调用期间。</summary>
public sealed class AuditLoginOptions
{
    public string Server { get; set; } = string.Empty;

    public int Port { get; set; } = 389;

    public bool UseCurrentWindowsAccount { get; set; } = true;

    public string UserName { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;

    public string Domain { get; set; } = string.Empty;
}