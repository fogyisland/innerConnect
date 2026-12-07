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
/// AdAuditService 分片 —— 域密码策略与细粒度密码策略采集、风险判定。
/// </summary>
public sealed partial class AdAuditService
{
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
                    Models.AdFindingKeys.CannotReadDomainObject,
                    "密码策略", "无法读取域对象", "域根查询未返回结果。",
                    "确认查询账号具备读取域对象属性的权限。"));
                return reading;
            }

            SearchResultEntry entry = response.Entries[0];

            // 严格区分"读不到"与"值为 0"。
            reading.MinLength = GetInt(entry, "minPwdLength");
            int? properties = GetInt(entry, "pwdProperties");
            reading.ComplexityEnabled = properties.HasValue ? (properties.Value & PwdPropComplexity) == PwdPropComplexity : null;
            reading.StoreCleartext = properties.HasValue ? (properties.Value & PwdPropStoreCleartext) == PwdPropStoreCleartext : null;
            reading.HistoryLength = GetInt(entry, "pwdHistoryLength");
            reading.LockoutThreshold = GetInt(entry, "lockoutThreshold");

            long? maxPwdAge = GetLong(entry, "maxPwdAge");
            if (maxPwdAge.HasValue)
            {
                reading.MaxAgeReadable = true;
                if (IsInfiniteInterval(maxPwdAge.Value))
                {
                    reading.PasswordNeverExpires = true;
                }
                else
                {
                    long days = FileTimeToDays(maxPwdAge.Value);
                    reading.MaxAgeDays = days > 0 ? days : null;
                }
            }

            long? minPwdAge = GetLong(entry, "minPwdAge");
            if (minPwdAge.HasValue)
            {
                reading.MinAgeReadable = true;
                reading.MinAgeDays = IsInfiniteInterval(minPwdAge.Value) ? 0 : FileTimeToDays(minPwdAge.Value);
            }

            long? lockoutDuration = GetLong(entry, "lockoutDuration");
            if (lockoutDuration.HasValue)
            {
                reading.LockoutDurationReadable = true;
                if (IsInfiniteInterval(lockoutDuration.Value))
                {
                    reading.LockoutUntilAdmin = true;
                }
                else
                {
                    reading.LockoutMinutes = SafeToPositiveInt(FileTimeToMinutes(lockoutDuration.Value));
                }
            }

            long? observationWindow = GetLong(entry, "lockOutObservationWindow");
            if (observationWindow.HasValue && !IsInfiniteInterval(observationWindow.Value))
            {
                reading.LockoutObservationMinutes = SafeToPositiveInt(FileTimeToMinutes(observationWindow.Value));
            }

            AddPasswordPolicyFindings(result.Findings, reading);
            CollectFineGrainedPolicies(connection, baseDn, result, cancellationToken);
        }
        catch (LdapException exception)
        {
            result.Findings.Add(UnknownFinding(
                Models.AdFindingKeys.CannotReadDomainPasswordPolicy,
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
                    Key = Models.AdFindingKeys.FineGrainedPoliciesPresent,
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
                Models.AdFindingKeys.CannotReadFineGrainedPolicies,
                "密码策略", "无法读取细粒度密码策略（PSO）",
                exception.Message + "。此时不能断言域内没有 PSO。",
                "确认查询账号对 CN=Password Settings Container 具有读取权限。"));
        }
    }

    private static void AddPasswordPolicyFindings(List<AdFinding> findings, PolicyReading reading)
    {
        if (!reading.MinLength.HasValue)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadMinPasswordLength,
                "密码策略", "无法读取最小密码长度", "属性 minPwdLength 未返回。",
                "确认查询账号具备读取域对象属性的权限。"));
        }
        else if (reading.MinLength.Value < 8)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.MinPasswordLengthTooShort,
                Category = "密码策略",
                Title = $"最小密码长度仅为 {reading.MinLength.Value} 位",
                Severity = reading.MinLength.Value <= 6 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = "过短的密码容易被离线破解，尤其是 NTLM 哈希泄露后。",
                Recommendation = "将最小长度提升到 12~14 位以上，优先推行长口令而非频繁更换。"
            });
        }

        if (!reading.ComplexityEnabled.HasValue)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadPasswordComplexity,
                "密码策略", "无法读取密码复杂性设置", "属性 pwdProperties 未返回。",
                "确认查询账号具备读取域对象属性的权限。"));
        }
        else if (!reading.ComplexityEnabled.Value)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.PasswordComplexityDisabled,
                Category = "密码策略",
                Title = "未启用密码复杂性要求",
                Severity = FindingSeverity.Medium,
                Detail = "关闭复杂性会允许纯字母或纯数字口令。",
                Recommendation = "启用复杂性要求，或改用更长的最小长度配合禁用弱口令清单。"
            });
        }

        if (reading.StoreCleartext == true)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.ReversibleEncryptionEnabled,
                Category = "密码策略",
                Title = "域策略启用了可逆加密保存密码",
                Severity = FindingSeverity.Critical,
                Detail = "pwdProperties 包含 DOMAIN_PASSWORD_STORE_CLEARTEXT (0x10)，新设口令将以可逆加密保存，安全性等价于明文存储。",
                Recommendation = "立即在默认域策略中关闭“使用可逆的加密来储存密码”，并要求受影响账号重置口令。"
            });
        }

        if (!reading.HistoryLength.HasValue)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadPasswordHistory,
                "密码策略", "无法读取密码历史长度", "属性 pwdHistoryLength 未返回。",
                "确认查询账号具备读取域对象属性的权限。"));
        }
        else if (reading.HistoryLength.Value < 10)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.PasswordHistoryTooShort,
                Category = "密码策略",
                Title = $"密码历史仅记录 {reading.HistoryLength.Value} 次",
                Severity = FindingSeverity.Low,
                Detail = "历史记录过少时用户容易在少数几个口令间循环。",
                Recommendation = "建议不少于 24 次。"
            });
        }

        if (reading.MinAgeReadable && reading.MinAgeDays == 0 && reading.HistoryLength is > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.MinPasswordAgeZero,
                Category = "密码策略",
                Title = "密码最短使用期为 0 天",
                Severity = FindingSeverity.Low,
                Detail = "minPwdAge=0 允许用户连续多次改密，从而瞬间绕过密码历史限制改回旧口令。",
                Recommendation = "建议将密码最短使用期设为至少 1 天（CIS 1.1.3）。"
            });
        }

        // 读不到不能当成"没配置"。权限不足时静默通过会给出虚假的安全结论。
        if (!reading.MaxAgeReadable)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadMaxPasswordAge,
                "密码策略", "无法读取密码最长使用期",
                "属性 maxPwdAge 未返回，无法判断是否永不过期。",
                "确认查询账号具备读取域对象属性的权限。"));
        }
        // P0：maxPwdAge = 0 表示永不过期，必须告警。
        else if (reading.PasswordNeverExpires)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.DomainPasswordNeverExpires,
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
                Key = Models.AdFindingKeys.MaxPasswordAgeTooShort,
                Category = "密码策略",
                Title = $"密码最长使用期仅 {reading.MaxAgeDays.Value} 天",
                Severity = FindingSeverity.Low,
                Detail = "过短的更换周期会导致口令模式化（如 2026Spring1 → 2026Summer1）。",
                Recommendation = "若非合规硬性要求，建议取消定期更换，改为依赖长度与泄露检测。"
            });
        }

        if (!reading.LockoutThreshold.HasValue)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadLockoutThreshold,
                "锁定策略", "无法读取账户锁定阈值", "属性 lockoutThreshold 未返回。",
                "确认查询账号具备读取域对象属性的权限。"));
        }
        else if (reading.LockoutThreshold.Value == 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.LockoutThresholdNotSet,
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
                Key = Models.AdFindingKeys.LockoutThresholdTooHigh,
                Category = "锁定策略",
                Title = $"账户锁定阈值偏高（{reading.LockoutThreshold.Value} 次）",
                Severity = FindingSeverity.Medium,
                Detail = "阈值过高给在线猜测留出较大空间。",
                Recommendation = "结合业务容忍度收紧到 10 次以内。"
            });
        }

        // 阈值必须与观察窗口一起看：5 次/10 分钟与 5 次/1440 分钟的风险完全不同。
        if (reading.LockoutThreshold is > 0)
        {
            if (!reading.LockoutObservationMinutes.HasValue)
            {
                findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadLockoutObservationWindow,
                    "锁定策略", "无法读取锁定观察窗口",
                    "属性 lockOutObservationWindow 未返回或为 0，无法判断锁定阈值的实际防护强度。",
                    "确认查询账号具备读取域对象属性的权限。"));
            }
            else if (reading.LockoutObservationMinutes.Value > 1440)
            {
                findings.Add(new AdFinding
                {
                    Key = Models.AdFindingKeys.LockoutObservationWindowTooLong,
                    Category = "锁定策略",
                    Title = $"锁定观察窗口长达 {reading.LockoutObservationMinutes.Value} 分钟",
                    Severity = FindingSeverity.Medium,
                    Detail = "窗口超过 1 天时，攻击者可在窗口内从容低速喷洒，锁定阈值形同虚设。",
                    Recommendation = "将观察窗口收紧到 15~60 分钟，与锁定阈值配合评估。"
                });
            }
        }

        if (!reading.LockoutDurationReadable)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadLockoutDuration,
                "锁定策略", "无法读取锁定时长",
                "属性 lockoutDuration 未返回，无法判断是否会自动解锁。",
                "确认查询账号具备读取域对象属性的权限。"));
        }
        else if (reading.LockoutUntilAdmin)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.LockoutUntilAdminUnlock,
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
                Key = Models.AdFindingKeys.LockoutDurationValue,
                Category = "锁定策略",
                Title = $"账户锁定时长为 {reading.LockoutMinutes.Value} 分钟",
                Severity = FindingSeverity.Info,
                Detail = "较长锁定时间会放大误锁定造成的业务影响。",
                Recommendation = "常与低阈值配合；确认帮助台有解锁流程。"
            });
        }
    }

}
