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
                    "密码策略",
                    Core.LocalizationService.Get("L.AdFinding.CannotReadDomainObject.Title"),
                    Core.LocalizationService.Get("L.AdFinding.CannotReadDomainObject.Detail"),
                    Core.LocalizationService.Get("L.AdFinding.Common.RecReadDomainObject")));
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
                "密码策略",
                Core.LocalizationService.Get("L.AdFinding.CannotReadDomainPasswordPolicy.Title"),
                exception.Message,
                Core.LocalizationService.Get("L.AdFinding.Common.RecReadDomainObject")));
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
                    Title = Core.LocalizationService.Format(
                        "L.AdFinding.FineGrainedPoliciesPresent.Title", psoResponse.Entries.Count),
                    Severity = FindingSeverity.Info,
                    Detail = Core.LocalizationService.Get(
                        "L.AdFinding.FineGrainedPoliciesPresent.Detail"),
                    Recommendation = Core.LocalizationService.Get(
                        "L.AdFinding.FineGrainedPoliciesPresent.Recommendation")
                });
            }
        }
        catch (LdapException exception)
        {
            // P0：读取失败不能静默当作"没有 PSO"。
            result.Findings.Add(UnknownFinding(
                Models.AdFindingKeys.CannotReadFineGrainedPolicies,
                "密码策略",
                Core.LocalizationService.Get("L.AdFinding.CannotReadFineGrainedPolicies.Title"),
                exception.Message + Core.LocalizationService.Get(
                    "L.AdFinding.CannotReadFineGrainedPolicies.DetailSuffix"),
                Core.LocalizationService.Get(
                    "L.AdFinding.CannotReadFineGrainedPolicies.Recommendation")));
        }
    }

    private static void AddPasswordPolicyFindings(List<AdFinding> findings, PolicyReading reading)
    {
        string readDomainObjectAdvice =
            Core.LocalizationService.Get("L.AdFinding.Common.RecReadDomainObject");

        if (!reading.MinLength.HasValue)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadMinPasswordLength,
                "密码策略",
                Core.LocalizationService.Get("L.AdFinding.CannotReadMinPasswordLength.Title"),
                Core.LocalizationService.Get("L.AdFinding.CannotReadMinPasswordLength.Detail"),
                readDomainObjectAdvice));
        }
        else if (reading.MinLength.Value < 8)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.MinPasswordLengthTooShort,
                Category = "密码策略",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.MinPasswordLengthTooShort.Title", reading.MinLength.Value),
                Severity = reading.MinLength.Value <= 6 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get(
                    "L.AdFinding.MinPasswordLengthTooShort.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.MinPasswordLengthTooShort.Recommendation")
            });
        }

        if (!reading.ComplexityEnabled.HasValue)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadPasswordComplexity,
                "密码策略",
                Core.LocalizationService.Get("L.AdFinding.CannotReadPasswordComplexity.Title"),
                Core.LocalizationService.Get("L.AdFinding.CannotReadPasswordComplexity.Detail"),
                readDomainObjectAdvice));
        }
        else if (!reading.ComplexityEnabled.Value)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.PasswordComplexityDisabled,
                Category = "密码策略",
                Title = Core.LocalizationService.Get("L.AdFinding.PasswordComplexityDisabled.Title"),
                Severity = FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get("L.AdFinding.PasswordComplexityDisabled.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.PasswordComplexityDisabled.Recommendation")
            });
        }

        if (reading.StoreCleartext == true)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.ReversibleEncryptionEnabled,
                Category = "密码策略",
                Title = Core.LocalizationService.Get("L.AdFinding.ReversibleEncryptionEnabled.Title"),
                Severity = FindingSeverity.Critical,
                Detail = Core.LocalizationService.Get("L.AdFinding.ReversibleEncryptionEnabled.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.ReversibleEncryptionEnabled.Recommendation")
            });
        }

        if (!reading.HistoryLength.HasValue)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadPasswordHistory,
                "密码策略",
                Core.LocalizationService.Get("L.AdFinding.CannotReadPasswordHistory.Title"),
                Core.LocalizationService.Get("L.AdFinding.CannotReadPasswordHistory.Detail"),
                readDomainObjectAdvice));
        }
        else if (reading.HistoryLength.Value < 10)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.PasswordHistoryTooShort,
                Category = "密码策略",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.PasswordHistoryTooShort.Title", reading.HistoryLength.Value),
                Severity = FindingSeverity.Low,
                Detail = Core.LocalizationService.Get("L.AdFinding.PasswordHistoryTooShort.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.PasswordHistoryTooShort.Recommendation")
            });
        }

        if (reading.MinAgeReadable && reading.MinAgeDays == 0 && reading.HistoryLength is > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.MinPasswordAgeZero,
                Category = "密码策略",
                Title = Core.LocalizationService.Get("L.AdFinding.MinPasswordAgeZero.Title"),
                Severity = FindingSeverity.Low,
                Detail = Core.LocalizationService.Get("L.AdFinding.MinPasswordAgeZero.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.MinPasswordAgeZero.Recommendation")
            });
        }

        // 读不到不能当成"没配置"。权限不足时静默通过会给出虚假的安全结论。
        if (!reading.MaxAgeReadable)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadMaxPasswordAge,
                "密码策略",
                Core.LocalizationService.Get("L.AdFinding.CannotReadMaxPasswordAge.Title"),
                Core.LocalizationService.Get("L.AdFinding.CannotReadMaxPasswordAge.Detail"),
                readDomainObjectAdvice));
        }
        // P0：maxPwdAge = 0 表示永不过期，必须告警。
        else if (reading.PasswordNeverExpires)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.DomainPasswordNeverExpires,
                Category = "密码策略",
                Title = Core.LocalizationService.Get("L.AdFinding.DomainPasswordNeverExpires.Title"),
                Severity = FindingSeverity.High,
                Detail = Core.LocalizationService.Get("L.AdFinding.DomainPasswordNeverExpires.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.DomainPasswordNeverExpires.Recommendation")
            });
        }
        else if (reading.MaxAgeDays.HasValue && reading.MaxAgeDays.Value <= 30)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.MaxPasswordAgeTooShort,
                Category = "密码策略",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.MaxPasswordAgeTooShort.Title", reading.MaxAgeDays.Value),
                Severity = FindingSeverity.Low,
                Detail = Core.LocalizationService.Get("L.AdFinding.MaxPasswordAgeTooShort.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.MaxPasswordAgeTooShort.Recommendation")
            });
        }

        if (!reading.LockoutThreshold.HasValue)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadLockoutThreshold,
                "锁定策略",
                Core.LocalizationService.Get("L.AdFinding.CannotReadLockoutThreshold.Title"),
                Core.LocalizationService.Get("L.AdFinding.CannotReadLockoutThreshold.Detail"),
                readDomainObjectAdvice));
        }
        else if (reading.LockoutThreshold.Value == 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.LockoutThresholdNotSet,
                Category = "锁定策略",
                Title = Core.LocalizationService.Get("L.AdFinding.LockoutThresholdNotSet.Title"),
                Severity = FindingSeverity.High,
                Detail = Core.LocalizationService.Get("L.AdFinding.LockoutThresholdNotSet.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.LockoutThresholdNotSet.Recommendation")
            });
        }
        else if (reading.LockoutThreshold.Value > 20)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.LockoutThresholdTooHigh,
                Category = "锁定策略",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.LockoutThresholdTooHigh.Title", reading.LockoutThreshold.Value),
                Severity = FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get("L.AdFinding.LockoutThresholdTooHigh.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.LockoutThresholdTooHigh.Recommendation")
            });
        }

        // 阈值必须与观察窗口一起看：5 次/10 分钟与 5 次/1440 分钟的风险完全不同。
        if (reading.LockoutThreshold is > 0)
        {
            if (!reading.LockoutObservationMinutes.HasValue)
            {
                findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadLockoutObservationWindow,
                    "锁定策略",
                    Core.LocalizationService.Get(
                        "L.AdFinding.CannotReadLockoutObservationWindow.Title"),
                    Core.LocalizationService.Get(
                        "L.AdFinding.CannotReadLockoutObservationWindow.Detail"),
                    readDomainObjectAdvice));
            }
            else if (reading.LockoutObservationMinutes.Value > 1440)
            {
                findings.Add(new AdFinding
                {
                    Key = Models.AdFindingKeys.LockoutObservationWindowTooLong,
                    Category = "锁定策略",
                    Title = Core.LocalizationService.Format(
                        "L.AdFinding.LockoutObservationWindowTooLong.Title",
                        reading.LockoutObservationMinutes.Value),
                    Severity = FindingSeverity.Medium,
                    Detail = Core.LocalizationService.Get(
                        "L.AdFinding.LockoutObservationWindowTooLong.Detail"),
                    Recommendation = Core.LocalizationService.Get(
                        "L.AdFinding.LockoutObservationWindowTooLong.Recommendation")
                });
            }
        }

        if (!reading.LockoutDurationReadable)
        {
            findings.Add(UnknownFinding(Models.AdFindingKeys.CannotReadLockoutDuration,
                "锁定策略",
                Core.LocalizationService.Get("L.AdFinding.CannotReadLockoutDuration.Title"),
                Core.LocalizationService.Get("L.AdFinding.CannotReadLockoutDuration.Detail"),
                readDomainObjectAdvice));
        }
        else if (reading.LockoutUntilAdmin)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.LockoutUntilAdminUnlock,
                Category = "锁定策略",
                Title = Core.LocalizationService.Get("L.AdFinding.LockoutUntilAdminUnlock.Title"),
                Severity = FindingSeverity.Info,
                Detail = Core.LocalizationService.Get("L.AdFinding.LockoutUntilAdminUnlock.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.LockoutUntilAdminUnlock.Recommendation")
            });
        }
        else if (reading.LockoutMinutes.HasValue && reading.LockoutMinutes.Value >= 30)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.LockoutDurationValue,
                Category = "锁定策略",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.LockoutDurationValue.Title", reading.LockoutMinutes.Value),
                Severity = FindingSeverity.Info,
                Detail = Core.LocalizationService.Get("L.AdFinding.LockoutDurationValue.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.LockoutDurationValue.Recommendation")
            });
        }
    }

}
