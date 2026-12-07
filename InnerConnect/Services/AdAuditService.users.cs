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
        int staleDays,
        int krbtgtDays,
        int graceDays,
        CancellationToken cancellationToken)
    {
        string[] attributes =
        {
            "sAMAccountName", "userAccountControl", "primaryGroupID", "pwdLastSet", "lastLogonTimestamp",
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
                Models.AdFindingKeys.CannotEnumerateDomainUsers,
                "账号", "无法枚举域用户", exception.Message,
                "确认查询账号具备读取用户对象的权限。"));
            return;
        }

        result.UserCount = users.Count;
        AnalyzeUsers(users, policy, result.Findings, staleDays, krbtgtDays, graceDays, cancellationToken);
    }

    private static UserRecord ReadUser(SearchResultEntry entry)
    {
        return new UserRecord
        {
            SamAccountName = GetString(entry, "sAMAccountName") ?? string.Empty,
            UserAccountControl = GetInt(entry, "userAccountControl") ?? 0,
            PrimaryGroupId = GetInt(entry, "primaryGroupID"),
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
        CancellationToken cancellationToken) =>
        AnalyzeUsers(users, policy, findings, DefaultStaleDays, KrbtgtRotationDays, NewAccountGraceDays, cancellationToken);

    private static void AnalyzeUsers(
        List<UserRecord> users,
        PolicyReading policy,
        List<AdFinding> findings,
        int staleDays,
        int krbtgtDays,
        int graceDays,
        CancellationToken cancellationToken)
    {
        DateTime nowUtc = DateTime.UtcNow;

        // krbtgt 默认处于禁用状态，因此必须在过滤禁用账号前单独检查其密码轮换周期。
        AnalyzeKrbtgtAccounts(users, nowUtc, krbtgtDays, findings);

        List<UserRecord> activeUsers = users
            .Where(user => !user.IsDisabled && !user.IsTrustAccount && !string.IsNullOrEmpty(user.SamAccountName))
            .ToList();

        int neverExpires = 0;
        int passwordNotRequired = 0;
        int cleartextPassword = 0;
        int desOnly = 0;
        int noPreauth = 0;
        int unconstrainedDelegation = 0;
        int protocolTransitionDelegation = 0;
        int constrainedDelegation = 0;
        int spnUsers = 0;
        int staleUsers = 0;
        int neverLoggedOn = 0;
        int pwdNeverSet = 0;
        int privilegedMembers = 0;
        int unprotectedPrivileged = 0;
        int orphanedAdminCount = 0;
        bool guestEnabled = false;

        List<UserRecord> neverExpiresUsers = new();
        List<UserRecord> passwordNotRequiredUsers = new();
        List<UserRecord> cleartextUsers = new();
        List<UserRecord> desOnlyUsers = new();
        List<UserRecord> noPreauthUsers = new();
        List<UserRecord> unconstrainedUsers = new();
        List<UserRecord> protocolTransitionUsers = new();
        List<UserRecord> constrainedUsers = new();
        List<UserRecord> spnList = new();
        List<UserRecord> staleList = new();
        List<UserRecord> neverLogonList = new();
        List<UserRecord> pwdNotSetList = new();
        List<UserRecord> privilegedList = new();
        List<UserRecord> unprotectedPrivilegedList = new();
        List<UserRecord> orphanedAdminList = new();

        // 同一账号可能既读不到 pwdLastSet 又读不到 lastLogonTimestamp，
        // 未知账号数按账号去重，避免一条 finding 里重复计数。
        HashSet<string> unknownAccounts = new(StringComparer.OrdinalIgnoreCase);

        foreach (UserRecord user in activeUsers)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (string.Equals(user.SamAccountName, "Guest", StringComparison.OrdinalIgnoreCase))
            {
                guestEnabled = true;
            }

            // 密码永不过期：域级 maxPwdAge=0/long.MinValue，或账号 UAC 位；智能卡账号不计入。
            if (!user.SmartCardRequired && (policy.PasswordNeverExpires || user.PasswordNeverExpires))
            {
                neverExpires++;
                AddSample(neverExpiresUsers, user);
            }

            // PASSWD_NOTREQD：账号可不设密码，空口令即可登录。智能卡账号不计入。
            if (user.PasswordNotRequired && !user.SmartCardRequired)
            {
                passwordNotRequired++;
                AddSample(passwordNotRequiredUsers, user);
            }

            // ENCRYPTED_TEXT_PASSWORD_ALLOWED：可逆加密存储密码，等价明文。
            if (user.EncryptedTextPasswordAllowed)
            {
                cleartextPassword++;
                AddSample(cleartextUsers, user);
            }

            // USE_DES_KEY_ONLY：仅使用极弱的 DES 加密 Kerberos 票据。
            if (user.UseDesKeyOnly)
            {
                desOnly++;
                AddSample(desOnlyUsers, user);
            }

            if (user.DontRequirePreauth)
            {
                noPreauth++;
                AddSample(noPreauthUsers, user);
            }

            // P0：非约束委派的标志是 TRUSTED_FOR_DELEGATION (0x80000)。
            if (user.TrustedForDelegation)
            {
                unconstrainedDelegation++;
                AddSample(unconstrainedUsers, user);
            }

            // 约束委派：区分高危的协议转换 (TRUSTED_TO_AUTH_FOR_DELEGATION) 与普通仅 Kerberos 约束委派。
            if (user.AllowedToDelegateTo.Count > 0)
            {
                if (user.TrustedToAuthForDelegation)
                {
                    protocolTransitionDelegation++;
                    AddSample(protocolTransitionUsers, user);
                }
                else
                {
                    constrainedDelegation++;
                    AddSample(constrainedUsers, user);
                }
            }
            else if (user.TrustedToAuthForDelegation)
            {
                protocolTransitionDelegation++;
                AddSample(protocolTransitionUsers, user);
            }

            if (user.ServicePrincipalNames.Count > 0 && !IsKrbtgt(user.SamAccountName))
            {
                spnUsers++;
                AddSample(spnList, user);
            }

            // 区分「当前特权组成员」与「已不在特权组中但残留 adminCount=1 的账号」。
            // 原实现把两者混为一谈，导致任何带内置 Administrator 的正常域都会被 POL-09 判不符合。
            bool isPrivileged = IsPrivileged(user);
            if (isPrivileged)
            {
                privilegedMembers++;
                AddSample(privilegedList, user);

                if (!IsInProtectedUsers(user))
                {
                    unprotectedPrivileged++;
                    AddSample(unprotectedPrivilegedList, user);
                }
            }
            else if (user.AdminCount > 0 && !IsKrbtgt(user.SamAccountName))
            {
                orphanedAdminCount++;
                AddSample(orphanedAdminList, user);
            }

            // 严格区分 pwdLastSet 读不到 (null) 与值为 0：
            // 权限不足读不到 pwdLastSet 时不能当成 0，否则所有老账号都会被误报高危「密码从未设置」。
            if (!user.PasswordLastSet.HasValue)
            {
                unknownAccounts.Add(user.SamAccountName);
            }
            else if (user.PasswordLastSet.Value == 0)
            {
                if (!user.WhenCreated.HasValue)
                {
                    // 无法判断是否为新账号，记为未知而不是直接报高风险。
                    unknownAccounts.Add(user.SamAccountName);
                }
                else if ((nowUtc - user.WhenCreated.Value).TotalDays > graceDays)
                {
                    pwdNeverSet++;
                    AddSample(pwdNotSetList, user);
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
                else if ((nowUtc - user.WhenCreated.Value).TotalDays > staleDays)
                {
                    neverLoggedOn++;
                    AddSample(neverLogonList, user);
                }
            }
            else if ((nowUtc - lastLogon.Value).TotalDays > staleDays)
            {
                staleUsers++;
                AddSample(staleList, user);
            }
        }

        if (guestEnabled)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.BuiltInGuestEnabled,
                Category = "账号",
                Title = "内置 Guest 账号处于启用状态",
                Severity = FindingSeverity.High,
                Detail = "域内置 Guest 账号已启用，可能允许未授权匿名或来宾访问域内共享与资源。",
                Recommendation = "立即禁用域内置 Guest 账号。",
                AffectedItems = new List<string> { "Guest" }
            });
        }

        if (neverExpires > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsPasswordNeverExpires,
                Category = "密码策略",
                Title = $"{neverExpires} 个启用账号的密码永不过期",
                Severity = neverExpires > 10 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = "域策略允许永不过期，或账号单独设置了“密码永不过期”。历史泄露的口令可长期有效。"
                    + (policy.PasswordNeverExpires ? "（域级 maxPwdAge 未设上限）" : string.Empty)
                    + FormatSamples(neverExpiresUsers, neverExpires),
                Recommendation = "普通账号启用有效期；服务账号改用 gMSA 或托管凭据。智能卡账号已排除。",
                AffectedItems = ExtractNames(neverExpiresUsers)
            });
        }

        if (passwordNotRequired > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsPasswordNotRequired,
                Category = "账号",
                Title = $"{passwordNotRequired} 个启用账号标记“密码非必需”",
                Severity = FindingSeverity.High,
                Detail = "userAccountControl 含 PASSWD_NOTREQD (0x20)，这些账号可设置空口令。"
                    + FormatSamples(passwordNotRequiredUsers, passwordNotRequired),
                Recommendation = "取消该标志并强制设置强口令；服务账号改用 gMSA。智能卡账号已排除。",
                AffectedItems = ExtractNames(passwordNotRequiredUsers)
            });
        }

        if (cleartextPassword > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsReversibleEncryption,
                Category = "密码策略",
                Title = $"{cleartextPassword} 个启用账号启用了可逆加密保存密码",
                Severity = FindingSeverity.Critical,
                Detail = "userAccountControl 含 ENCRYPTED_TEXT_PASSWORD_ALLOWED (0x80)，口令存储安全性等价于明文。"
                    + FormatSamples(cleartextUsers, cleartextPassword),
                Recommendation = "取消该账号的“使用可逆的加密来储存密码”选项，并立即强制重置其口令。",
                AffectedItems = ExtractNames(cleartextUsers)
            });
        }

        if (desOnly > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsDesOnly,
                Category = "Kerberos",
                Title = $"{desOnly} 个启用账号仅使用弱加密算法 DES",
                Severity = FindingSeverity.High,
                Detail = "userAccountControl 含 USE_DES_KEY_ONLY (0x200000)，DES 密钥极易被离线暴力破解。"
                    + FormatSamples(desOnlyUsers, desOnly),
                Recommendation = "关闭“对此账户使用 Kerberos DES 加密类型”，切换为 AES-128/AES-256。",
                AffectedItems = ExtractNames(desOnlyUsers)
            });
        }

        if (noPreauth > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsWithoutPreauth,
                Category = "Kerberos",
                Title = $"{noPreauth} 个启用账号未要求 Kerberos 预认证（AS-REP Roastable）",
                Severity = FindingSeverity.Critical,
                Detail = "关闭预认证的账号可被离线请求 AS-REP 并爆破，无需任何凭据。"
                    + FormatSamples(noPreauthUsers, noPreauth),
                Recommendation = "为这些账号重新勾选“该账户要求 Kerberos 预认证”，除非有明确兼容性原因。",
                AffectedItems = ExtractNames(noPreauthUsers)
            });
        }

        if (unconstrainedDelegation > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsUnconstrainedDelegation,
                Category = "委派",
                Title = $"{unconstrainedDelegation} 个启用账号配置了非约束委派",
                Severity = FindingSeverity.Critical,
                Detail = "userAccountControl 包含 TRUSTED_FOR_DELEGATION (0x80000)。"
                    + "此类账号可缓存任意服务的 TGT，一旦被攻破将危及整个域。"
                    + FormatSamples(unconstrainedUsers, unconstrainedDelegation),
                Recommendation = "改用约束委派（msDS-AllowedToDelegateTo）或基于资源的约束委派，并清理该标志位。",
                AffectedItems = ExtractNames(unconstrainedUsers)
            });
        }

        if (protocolTransitionDelegation > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsProtocolTransitionDelegation,
                Category = "委派",
                Title = $"{protocolTransitionDelegation} 个启用账号配置了协议转换委派（S4U2Self）",
                Severity = FindingSeverity.High,
                Detail = "userAccountControl 包含 TRUSTED_TO_AUTH_FOR_DELEGATION (0x1000000)，允许模拟任意未受保护用户访问目标 SPN。"
                    + FormatSamples(protocolTransitionUsers, protocolTransitionDelegation),
                Recommendation = "如无跨协议认证需求，改为“仅使用 Kerberos”约束委派，并确保特权账号加入 Protected Users 或标记为敏感不可委派。",
                AffectedItems = ExtractNames(protocolTransitionUsers)
            });
        }

        if (constrainedDelegation > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsConstrainedDelegation,
                Category = "委派",
                Title = $"{constrainedDelegation} 个账号配置了约束委派目标",
                Severity = FindingSeverity.Info,
                Detail = "msDS-AllowedToDelegateTo 有值（仅 Kerberos）。约束委派本身是相对安全的做法，此处仅作资产信息记录。"
                    + FormatSamples(constrainedUsers, constrainedDelegation),
                Recommendation = "确认目标服务范围最小化，避免指向域控高危服务（如 LDAP/CIFS）。",
                AffectedItems = ExtractNames(constrainedUsers)
            });
        }

        if (spnUsers > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.SpnKerberoastable,
                Category = "Kerberos",
                Title = $"{spnUsers} 个账号配置了 SPN（Kerberoastable）",
                Severity = spnUsers > 5 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = "配置 SPN 的账号其服务票据可被离线破解，弱口令风险显著放大。"
                    + (noPreauth > 0 ? $" 另有 {noPreauth} 个账号未要求预认证。" : string.Empty)
                    + FormatSamples(spnList, spnUsers),
                Recommendation = "服务账号使用 25 位以上随机口令或 gMSA，并定期核查 SPN 归属。",
                AffectedItems = ExtractNames(spnList)
            });
        }

        if (orphanedAdminCount > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.OrphanedAdminCount,
                Category = "权限",
                Title = $"{orphanedAdminCount} 个账号残留 adminCount=1 标记（疑似历史特权遗留）",
                Severity = FindingSeverity.Medium,
                Detail = "这些账号带有 adminCount=1 但当前未直接属于常见特权组，其 ACL 仍受 AdminSDHolder 保护且可能残留历史权限（嵌套组成员需人工复核）。"
                    + FormatSamples(orphanedAdminList, orphanedAdminCount),
                Recommendation = "核对是否仍通过嵌套组持有特权；对已降权的账号清除 adminCount 并恢复默认 ACL 继承。",
                AffectedItems = ExtractNames(orphanedAdminList)
            });
        }

        if (privilegedMembers > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.PrivilegedMembers,
                Category = "权限",
                Title = $"发现 {privilegedMembers} 个当前特权组成员账号",
                Severity = FindingSeverity.Info,
                Detail = "memberOf 或 primaryGroupID 直接指向已知特权组（含 Domain/Enterprise/Schema Admins、Administrators、DnsAdmins 等）。嵌套组需人工复核。"
                    + FormatSamples(privilegedList, privilegedMembers),
                Recommendation = "坚持最小特权原则定期审计成员名单，建议将高权限账号加入 Protected Users 组。",
                AffectedItems = ExtractNames(privilegedList)
            });

            if (unprotectedPrivileged > 0)
            {
                findings.Add(new AdFinding
                {
                    Key = Models.AdFindingKeys.PrivilegedNotInProtectedUsers,
                    Category = "权限",
                    Title = $"{unprotectedPrivileged} 个特权账号未加入 Protected Users 组",
                    Severity = FindingSeverity.Medium,
                    Detail = "未加入 Protected Users 的特权账号允许使用 NTLM、弱加密算法及凭据缓存，容易遭遇哈希传递（PtH）与委派窃取。"
                        + FormatSamples(unprotectedPrivilegedList, unprotectedPrivileged),
                    Recommendation = "在确认业务兼容的前提下，将日常管理员账号加入内置 Protected Users 安全组（注意：内置 Administrator 与服务账号需谨慎评估）。",
                    AffectedItems = ExtractNames(unprotectedPrivilegedList)
                });
            }
        }

        if (pwdNeverSet > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsPasswordNeverSet,
                Category = "账号",
                Title = $"{pwdNeverSet} 个账号的密码从未设置或要求下次登录更改",
                Severity = FindingSeverity.High,
                Detail = $"pwdLastSet=0 且账号创建已超过 {graceDays} 天。"
                    + FormatSamples(pwdNotSetList, pwdNeverSet),
                Recommendation = "确认账号是否仍在使用；要求使用者尽快设置强口令，或由管理员重置。",
                AffectedItems = ExtractNames(pwdNotSetList)
            });
        }

        if (neverLoggedOn > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsNeverLoggedOn,
                Category = "账号",
                Title = $"{neverLoggedOn} 个账号自创建以来从未登录",
                Severity = FindingSeverity.Medium,
                Detail = $"lastLogonTimestamp 为空且账号创建已超过 {staleDays} 天。"
                    + FormatSamples(neverLogonList, neverLoggedOn),
                Recommendation = "按流程停用或删除，纳入定期账号回收。",
                AffectedItems = ExtractNames(neverLogonList)
            });
        }

        if (staleUsers > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.StaleAccounts,
                Category = "账号",
                Title = $"{staleUsers} 个启用账号超过 {staleDays} 天未登录",
                Severity = FindingSeverity.Medium,
                Detail = "lastLogonTimestamp 是复制属性，可能有 9~14 天更新延迟，结果仅供筛选。"
                    + FormatSamples(staleList, staleUsers),
                Recommendation = "按流程停用或删除，并纳入定期账号回收。",
                AffectedItems = ExtractNames(staleList)
            });
        }

        if (unknownAccounts.Count > 0)
        {
            findings.Add(UnknownFinding(
                Models.AdFindingKeys.AccountsWithUnknownPasswordOrLogon,
                "账号", $"{unknownAccounts.Count} 个账号无法判断密码或登录历史",
                "pwdLastSet 不可读，或 pwdLastSet/lastLogonTimestamp 为空且 whenCreated 未返回或格式无法识别。",
                "确认查询账号具备读取这些属性的权限，或人工核查这些账号。"));
        }
    }

    private static void AnalyzeKrbtgtAccounts(
        List<UserRecord> users,
        DateTime nowUtc,
        int rotationDays,
        List<AdFinding> findings)
    {
        foreach (UserRecord user in users)
        {
            if (!IsKrbtgt(user.SamAccountName))
            {
                continue;
            }

            DateTime? pwdSetAt = FileTimeToDateTime(user.PasswordLastSet);
            if (!pwdSetAt.HasValue)
            {
                continue;
            }

            int ageDays = (int)(nowUtc - pwdSetAt.Value).TotalDays;
            if (ageDays > rotationDays)
            {
                findings.Add(new AdFinding
                {
                    Key = Models.AdFindingKeys.KrbtgtPasswordNotRotated,
                    Category = "Kerberos",
                    Title = $"内置账号 {user.SamAccountName} 密码已 {ageDays} 天未轮换",
                    Severity = FindingSeverity.High,
                    Detail = $"krbtgt 是域内 Kerberos TGT 签名根密钥（上次修改：{pwdSetAt.Value:yyyy-MM-dd}，当前阈值：{rotationDays} 天）。长期不轮换会显著放大黄金票据（Golden Ticket）持久化风险。",
                    Recommendation = $"按微软官方规范分两次间隔至少 10 小时轮换 krbtgt 密码，并建议每 {rotationDays} 天定期轮换。",
                    AffectedItems = new List<string> { user.SamAccountName }
                });
            }
        }
    }

    private static void AnalyzeComputers(
        List<ComputerRecord> computers,
        List<AdFinding> findings)
    {
        int unconstrained = 0;
        int protocolTransition = 0;
        int rbcd = 0;

        List<string> unconstrainedNames = new();
        List<string> protocolTransitionNames = new();
        List<string> rbcdNames = new();

        foreach (ComputerRecord computer in computers)
        {
            if (computer.IsDisabled || string.IsNullOrEmpty(computer.SamAccountName))
            {
                continue;
            }

            // 域控（SERVER_TRUST_ACCOUNT）默认带有 TRUSTED_FOR_DELEGATION，属于正常系统配置。
            if (!computer.IsDomainController && computer.TrustedForDelegation)
            {
                unconstrained++;
                if (unconstrainedNames.Count < 500)
                {
                    unconstrainedNames.Add(computer.SamAccountName);
                }
            }

            if (!computer.IsDomainController && computer.TrustedToAuthForDelegation)
            {
                protocolTransition++;
                if (protocolTransitionNames.Count < 500)
                {
                    protocolTransitionNames.Add(computer.SamAccountName);
                }
            }

            if (computer.HasResourceBasedDelegation)
            {
                rbcd++;
                if (rbcdNames.Count < 500)
                {
                    rbcdNames.Add(computer.SamAccountName);
                }
            }
        }

        if (unconstrained > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.ComputersUnconstrainedDelegation,
                Category = "委派",
                Title = $"{unconstrained} 台非域控计算机配置了非约束委派",
                Severity = FindingSeverity.Critical,
                Detail = "成员服务器设置了 TRUSTED_FOR_DELEGATION (0x80000)，攻击者控制该主机后可通过强制认证窃取域管 TGT。"
                    + FormatNameSamples(unconstrainedNames, unconstrained),
                Recommendation = "移除成员服务器的非约束委派，改用约束委派（仅 Kerberos）或基于资源的约束委派。",
                AffectedItems = unconstrainedNames
            });
        }

        if (protocolTransition > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.ComputersProtocolTransitionDelegation,
                Category = "委派",
                Title = $"{protocolTransition} 台非域控计算机配置了协议转换委派（S4U2Self）",
                Severity = FindingSeverity.High,
                Detail = "成员服务器包含 TRUSTED_TO_AUTH_FOR_DELEGATION (0x1000000)，被攻陷后可冒充任意未受保护用户访问授权的 SPN。"
                    + FormatNameSamples(protocolTransitionNames, protocolTransition),
                Recommendation = "核查是否必须开启协议转换，优先改为“仅使用 Kerberos”并收紧目标 SPN。",
                AffectedItems = protocolTransitionNames
            });
        }

        if (rbcd > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.ComputersResourceBasedConstrainedDelegation,
                Category = "委派",
                Title = $"{rbcd} 台计算机配置了基于资源的约束委派（RBCD）",
                Severity = FindingSeverity.Medium,
                Detail = "msDS-AllowedToActOnBehalfOfOtherIdentity 非空。该属性常被滥用于横向移动与提权，需确认是否为合法业务配置。"
                    + FormatNameSamples(rbcdNames, rbcd),
                Recommendation = "逐台核对允许委派的源安全主体是否符合预期，及时清理异常授权。",
                AffectedItems = rbcdNames
            });
        }
    }

    private static bool IsKrbtgt(string samAccountName) =>
        string.Equals(samAccountName, "krbtgt", StringComparison.OrdinalIgnoreCase)
        || samAccountName.StartsWith("krbtgt_", StringComparison.OrdinalIgnoreCase);

    private static void AddSample(List<UserRecord> samples, UserRecord user)
    {
        if (samples.Count < 500)
        {
            samples.Add(user);
        }
    }

    private static List<string> ExtractNames(List<UserRecord> users) =>
        users.Select(u => u.SamAccountName).Where(n => !string.IsNullOrWhiteSpace(n)).ToList();

    private static bool IsInProtectedUsers(UserRecord user) =>
        user.MemberOf.Any(group =>
            group.Contains("CN=Protected Users,", StringComparison.OrdinalIgnoreCase)
            || group.EndsWith("CN=Protected Users", StringComparison.OrdinalIgnoreCase));

    private static bool IsPrivileged(UserRecord user)
    {
        if (user.PrimaryGroupId.HasValue && PrivilegedPrimaryGroupIds.Contains(user.PrimaryGroupId.Value))
        {
            return true;
        }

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
            result.Findings.Add(UnknownFinding(Models.AdFindingKeys.CannotCountGroups,
                "域信息", "无法统计组数量", exception.Message,
                "确认查询账号权限，或忽略此项。"));
        }

        try
        {
            PageResultRequestControl pageControl = new(500);
            SearchRequest computerRequest = new(
                baseDn,
                "(objectCategory=computer)",
                SearchScope.Subtree,
                "sAMAccountName", "userAccountControl", "msDS-AllowedToDelegateTo",
                "msDS-AllowedToActOnBehalfOfOtherIdentity");
            computerRequest.Controls.Add(pageControl);

            List<ComputerRecord> computers = new();
            for (int page = 0; page < MaxPages; page++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                SearchResponse response = (SearchResponse)connection.SendRequest(computerRequest);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    computers.Add(new ComputerRecord
                    {
                        SamAccountName = GetString(entry, "sAMAccountName") ?? string.Empty,
                        UserAccountControl = GetInt(entry, "userAccountControl") ?? 0,
                        AllowedToDelegateTo = GetStrings(entry, "msDS-AllowedToDelegateTo"),
                        HasResourceBasedDelegation = entry.Attributes.Contains("msDS-AllowedToActOnBehalfOfOtherIdentity")
                            && entry.Attributes["msDS-AllowedToActOnBehalfOfOtherIdentity"]?.Count > 0
                    });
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

            result.ComputerCount = computers.Count;
            AnalyzeComputers(computers, result.Findings);
        }
        catch (LdapException exception)
        {
            result.Findings.Add(UnknownFinding(Models.AdFindingKeys.CannotCountComputers,
                "域信息", "无法统计计算机数量", exception.Message,
                "确认查询账号权限，或忽略此项。"));
        }
    }

    /// <summary>
    /// 采样展示：users 是最多 30 条的样本，totalCount 才是实际命中数。
    /// 早期版本用 users.Count - 8 当"另有 N 个"，把样本数误报成总数。
    /// </summary>
    private static string FormatSamples(List<UserRecord> users, int totalCount) =>
        FormatNameSamples(users.Select(user => user.SamAccountName), totalCount);

    private static string FormatNameSamples(IEnumerable<string> names, int totalCount)
    {
        List<string> head = names.Where(name => !string.IsNullOrWhiteSpace(name)).Take(8).ToList();
        if (head.Count == 0)
        {
            return string.Empty;
        }

        int remaining = totalCount - 8;
        string suffix = remaining > 0
            ? Core.LocalizationService.Format("L.AdSample.More", remaining)
            : string.Empty;

        return Core.LocalizationService.Get("L.AdSample.Prefix")
            + string.Join("、", head)
            + suffix
            + Core.LocalizationService.Get("L.AdSample.Suffix");
    }

}
