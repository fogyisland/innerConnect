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
                "账号",
                Core.LocalizationService.Get("L.AdFinding.CannotEnumerateDomainUsers.Title"),
                exception.Message,
                Core.LocalizationService.Get(
                    "L.AdFinding.CannotEnumerateDomainUsers.Recommendation")));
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

        string disableOrDelete = Core.LocalizationService.Get("L.AdFinding.Common.RecDisableOrDelete");

        if (guestEnabled)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.BuiltInGuestEnabled,
                Category = "账号",
                Title = Core.LocalizationService.Get("L.AdFinding.BuiltInGuestEnabled.Title"),
                Severity = FindingSeverity.High,
                Detail = Core.LocalizationService.Get("L.AdFinding.BuiltInGuestEnabled.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.BuiltInGuestEnabled.Recommendation"),
                AffectedItems = new List<string> { "Guest" }
            });
        }

        if (neverExpires > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsPasswordNeverExpires,
                Category = "密码策略",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.AccountsPasswordNeverExpires.Title", neverExpires),
                Severity = neverExpires > 10 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get(
                        "L.AdFinding.AccountsPasswordNeverExpires.Detail")
                    + (policy.PasswordNeverExpires
                        ? Core.LocalizationService.Get(
                            "L.AdFinding.AccountsPasswordNeverExpires.DetailDomainUnbounded")
                        : string.Empty)
                    + FormatSamples(neverExpiresUsers, neverExpires),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.AccountsPasswordNeverExpires.Recommendation"),
                AffectedItems = ExtractNames(neverExpiresUsers)
            });
        }

        if (passwordNotRequired > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsPasswordNotRequired,
                Category = "账号",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.AccountsPasswordNotRequired.Title", passwordNotRequired),
                Severity = FindingSeverity.High,
                Detail = Core.LocalizationService.Get(
                        "L.AdFinding.AccountsPasswordNotRequired.Detail")
                    + FormatSamples(passwordNotRequiredUsers, passwordNotRequired),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.AccountsPasswordNotRequired.Recommendation"),
                AffectedItems = ExtractNames(passwordNotRequiredUsers)
            });
        }

        if (cleartextPassword > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsReversibleEncryption,
                Category = "密码策略",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.AccountsReversibleEncryption.Title", cleartextPassword),
                Severity = FindingSeverity.Critical,
                Detail = Core.LocalizationService.Get(
                        "L.AdFinding.AccountsReversibleEncryption.Detail")
                    + FormatSamples(cleartextUsers, cleartextPassword),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.AccountsReversibleEncryption.Recommendation"),
                AffectedItems = ExtractNames(cleartextUsers)
            });
        }

        if (desOnly > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsDesOnly,
                Category = "Kerberos",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.AccountsDesOnly.Title", desOnly),
                Severity = FindingSeverity.High,
                Detail = Core.LocalizationService.Get("L.AdFinding.AccountsDesOnly.Detail")
                    + FormatSamples(desOnlyUsers, desOnly),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.AccountsDesOnly.Recommendation"),
                AffectedItems = ExtractNames(desOnlyUsers)
            });
        }

        if (noPreauth > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsWithoutPreauth,
                Category = "Kerberos",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.AccountsWithoutPreauth.Title", noPreauth),
                Severity = FindingSeverity.Critical,
                Detail = Core.LocalizationService.Get("L.AdFinding.AccountsWithoutPreauth.Detail")
                    + FormatSamples(noPreauthUsers, noPreauth),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.AccountsWithoutPreauth.Recommendation"),
                AffectedItems = ExtractNames(noPreauthUsers)
            });
        }

        if (unconstrainedDelegation > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsUnconstrainedDelegation,
                Category = "委派",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.AccountsUnconstrainedDelegation.Title", unconstrainedDelegation),
                Severity = FindingSeverity.Critical,
                Detail = Core.LocalizationService.Get(
                        "L.AdFinding.AccountsUnconstrainedDelegation.Detail")
                    + FormatSamples(unconstrainedUsers, unconstrainedDelegation),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.AccountsUnconstrainedDelegation.Recommendation"),
                AffectedItems = ExtractNames(unconstrainedUsers)
            });
        }

        if (protocolTransitionDelegation > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsProtocolTransitionDelegation,
                Category = "委派",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.AccountsProtocolTransitionDelegation.Title",
                    protocolTransitionDelegation),
                Severity = FindingSeverity.High,
                Detail = Core.LocalizationService.Get(
                        "L.AdFinding.AccountsProtocolTransitionDelegation.Detail")
                    + FormatSamples(protocolTransitionUsers, protocolTransitionDelegation),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.AccountsProtocolTransitionDelegation.Recommendation"),
                AffectedItems = ExtractNames(protocolTransitionUsers)
            });
        }

        if (constrainedDelegation > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsConstrainedDelegation,
                Category = "委派",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.AccountsConstrainedDelegation.Title", constrainedDelegation),
                Severity = FindingSeverity.Info,
                Detail = Core.LocalizationService.Get(
                        "L.AdFinding.AccountsConstrainedDelegation.Detail")
                    + FormatSamples(constrainedUsers, constrainedDelegation),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.AccountsConstrainedDelegation.Recommendation"),
                AffectedItems = ExtractNames(constrainedUsers)
            });
        }

        if (spnUsers > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.SpnKerberoastable,
                Category = "Kerberos",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.SpnKerberoastable.Title", spnUsers),
                Severity = spnUsers > 5 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get("L.AdFinding.SpnKerberoastable.Detail")
                    + (noPreauth > 0
                        ? Core.LocalizationService.Format(
                            "L.AdFinding.SpnKerberoastable.DetailNoPreauth", noPreauth)
                        : string.Empty)
                    + FormatSamples(spnList, spnUsers),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.SpnKerberoastable.Recommendation"),
                AffectedItems = ExtractNames(spnList)
            });
        }

        if (orphanedAdminCount > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.OrphanedAdminCount,
                Category = "权限",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.OrphanedAdminCount.Title", orphanedAdminCount),
                Severity = FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get("L.AdFinding.OrphanedAdminCount.Detail")
                    + FormatSamples(orphanedAdminList, orphanedAdminCount),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.OrphanedAdminCount.Recommendation"),
                AffectedItems = ExtractNames(orphanedAdminList)
            });
        }

        if (privilegedMembers > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.PrivilegedMembers,
                Category = "权限",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.PrivilegedMembers.Title", privilegedMembers),
                Severity = FindingSeverity.Info,
                Detail = Core.LocalizationService.Get("L.AdFinding.PrivilegedMembers.Detail")
                    + FormatSamples(privilegedList, privilegedMembers),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.PrivilegedMembers.Recommendation"),
                AffectedItems = ExtractNames(privilegedList)
            });

            if (unprotectedPrivileged > 0)
            {
                findings.Add(new AdFinding
                {
                    Key = Models.AdFindingKeys.PrivilegedNotInProtectedUsers,
                    Category = "权限",
                    Title = Core.LocalizationService.Format(
                        "L.AdFinding.PrivilegedNotInProtectedUsers.Title", unprotectedPrivileged),
                    Severity = FindingSeverity.Medium,
                    Detail = Core.LocalizationService.Get(
                            "L.AdFinding.PrivilegedNotInProtectedUsers.Detail")
                        + FormatSamples(unprotectedPrivilegedList, unprotectedPrivileged),
                    Recommendation = Core.LocalizationService.Get(
                        "L.AdFinding.PrivilegedNotInProtectedUsers.Recommendation"),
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
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.AccountsPasswordNeverSet.Title", pwdNeverSet),
                Severity = FindingSeverity.High,
                Detail = Core.LocalizationService.Format(
                        "L.AdFinding.AccountsPasswordNeverSet.Detail", graceDays)
                    + FormatSamples(pwdNotSetList, pwdNeverSet),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.AccountsPasswordNeverSet.Recommendation"),
                AffectedItems = ExtractNames(pwdNotSetList)
            });
        }

        if (neverLoggedOn > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.AccountsNeverLoggedOn,
                Category = "账号",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.AccountsNeverLoggedOn.Title", neverLoggedOn),
                Severity = FindingSeverity.Medium,
                Detail = Core.LocalizationService.Format(
                        "L.AdFinding.AccountsNeverLoggedOn.Detail", staleDays)
                    + FormatSamples(neverLogonList, neverLoggedOn),
                Recommendation = disableOrDelete,
                AffectedItems = ExtractNames(neverLogonList)
            });
        }

        if (staleUsers > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.StaleAccounts,
                Category = "账号",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.StaleAccounts.Title", staleUsers, staleDays),
                Severity = FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get("L.AdFinding.StaleAccounts.Detail")
                    + FormatSamples(staleList, staleUsers),
                Recommendation = disableOrDelete,
                AffectedItems = ExtractNames(staleList)
            });
        }

        if (unknownAccounts.Count > 0)
        {
            findings.Add(UnknownFinding(
                Models.AdFindingKeys.AccountsWithUnknownPasswordOrLogon,
                "账号",
                Core.LocalizationService.Format(
                    "L.AdFinding.AccountsWithUnknownPasswordOrLogon.Title", unknownAccounts.Count),
                Core.LocalizationService.Get(
                    "L.AdFinding.AccountsWithUnknownPasswordOrLogon.Detail"),
                Core.LocalizationService.Get(
                    "L.AdFinding.AccountsWithUnknownPasswordOrLogon.Recommendation")));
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
                    Title = Core.LocalizationService.Format(
                        "L.AdFinding.KrbtgtPasswordNotRotated.Title",
                        user.SamAccountName, ageDays),
                    Severity = FindingSeverity.High,
                    Detail = Core.LocalizationService.Format(
                        "L.AdFinding.KrbtgtPasswordNotRotated.Detail",
                        pwdSetAt.Value.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
                        rotationDays),
                    Recommendation = Core.LocalizationService.Format(
                        "L.AdFinding.KrbtgtPasswordNotRotated.Recommendation", rotationDays),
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
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.ComputersUnconstrainedDelegation.Title", unconstrained),
                Severity = FindingSeverity.Critical,
                Detail = Core.LocalizationService.Get(
                        "L.AdFinding.ComputersUnconstrainedDelegation.Detail")
                    + FormatNameSamples(unconstrainedNames, unconstrained),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.ComputersUnconstrainedDelegation.Recommendation"),
                AffectedItems = unconstrainedNames
            });
        }

        if (protocolTransition > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.ComputersProtocolTransitionDelegation,
                Category = "委派",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.ComputersProtocolTransitionDelegation.Title", protocolTransition),
                Severity = FindingSeverity.High,
                Detail = Core.LocalizationService.Get(
                        "L.AdFinding.ComputersProtocolTransitionDelegation.Detail")
                    + FormatNameSamples(protocolTransitionNames, protocolTransition),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.ComputersProtocolTransitionDelegation.Recommendation"),
                AffectedItems = protocolTransitionNames
            });
        }

        if (rbcd > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.ComputersResourceBasedConstrainedDelegation,
                Category = "委派",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.ComputersResourceBasedConstrainedDelegation.Title", rbcd),
                Severity = FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get(
                        "L.AdFinding.ComputersResourceBasedConstrainedDelegation.Detail")
                    + FormatNameSamples(rbcdNames, rbcd),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.ComputersResourceBasedConstrainedDelegation.Recommendation"),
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
                "域信息",
                Core.LocalizationService.Get("L.AdFinding.CannotCountGroups.Title"),
                exception.Message,
                Core.LocalizationService.Get("L.AdFinding.Common.RecCountOrIgnore")));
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
                "域信息",
                Core.LocalizationService.Get("L.AdFinding.CannotCountComputers.Title"),
                exception.Message,
                Core.LocalizationService.Get("L.AdFinding.Common.RecCountOrIgnore")));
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
