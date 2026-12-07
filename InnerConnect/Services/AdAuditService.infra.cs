using System;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.Linq;
using System.Threading;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// AdAuditService 分片 —— 域基础设施审计：
/// 域/林功能级别、域控 OS 版本、MachineAccountQuota、AD 回收站、域信任与 SID 过滤、AD CS 证书模板（ESC1 只读特征）。
/// </summary>
public sealed partial class AdAuditService
{
    private const int UacPartialSecretsAccount = 0x04000000; // RODC

    // Trust 属性位（MS-ADTS 6.1.6.7.9）
    private const int TrustAttrQuarantinedDomain = 0x00000004;
    private const int TrustAttrWithinForest = 0x00000020;
    private const int TrustAttrTreatAsExternal = 0x00000040;

    // AD CS 证书模板标志位
    private const int CtFlagEnrolleeSuppliesSubject = 0x00000001;
    private const int CtFlagPendAllRequests = 0x00000002;

    private static readonly HashSet<string> ClientAuthEkuOids = new(StringComparer.OrdinalIgnoreCase)
    {
        "1.3.6.1.5.5.7.3.2",       // Client Authentication
        "1.3.6.1.5.2.3.4",         // PKINIT Client Authentication
        "1.3.6.1.4.1.311.20.2.2",  // Smart Card Logon
        "2.5.29.37.0"              // Any Purpose
    };

    private static void CollectInfrastructureSecurity(
        LdapConnection connection,
        RootDseInfo rootDse,
        AdAuditResult result,
        bool checkInfrastructure,
        bool checkAdcs,
        CancellationToken cancellationToken)
    {
        if (checkInfrastructure)
        {
            EvaluateFunctionalLevels(rootDse.DomainFunctionality, rootDse.ForestFunctionality, result.Findings);

            cancellationToken.ThrowIfCancellationRequested();
            CollectMachineAccountQuota(connection, rootDse.DefaultNamingContext, result, cancellationToken);

            cancellationToken.ThrowIfCancellationRequested();
            CollectDomainControllers(connection, rootDse.DefaultNamingContext, result, cancellationToken);

            cancellationToken.ThrowIfCancellationRequested();
            CollectTrusts(connection, rootDse.DefaultNamingContext, result, cancellationToken);

            if (!string.IsNullOrEmpty(rootDse.ConfigurationNamingContext))
            {
                cancellationToken.ThrowIfCancellationRequested();
                CollectRecycleBinStatus(connection, rootDse.ConfigurationNamingContext, result, cancellationToken);
            }
        }

        if (checkAdcs && !string.IsNullOrEmpty(rootDse.ConfigurationNamingContext))
        {
            cancellationToken.ThrowIfCancellationRequested();
            CollectAdcsTemplates(connection, rootDse.ConfigurationNamingContext, result, cancellationToken);
        }
    }

    internal static string FormatFunctionalLevel(int? level) => level switch
    {
        0 => "Windows 2000",
        2 => "Windows Server 2003",
        3 => "Windows Server 2008",
        4 => "Windows Server 2008 R2",
        5 => "Windows Server 2012",
        6 => "Windows Server 2012 R2",
        7 => "Windows Server 2016",
        10 => "Windows Server 2025",
        null => Core.LocalizationService.Get("L.AdFinding.FunctionalLevel.Unknown"),
        _ => Core.LocalizationService.Format("L.AdFinding.FunctionalLevel.Value", level.Value)
    };

    private static void EvaluateFunctionalLevels(
        int? domainLevel, int? forestLevel, List<AdFinding> findings)
    {
        if (domainLevel.HasValue && domainLevel.Value < 7)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.DomainFunctionalLevelOld,
                Category = "域基础设施",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.DomainFunctionalLevelOld.Title", FormatFunctionalLevel(domainLevel)),
                Severity = domainLevel.Value <= 3 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get("L.AdFinding.DomainFunctionalLevelOld.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.DomainFunctionalLevelOld.Recommendation")
            });
        }

        if (forestLevel.HasValue && forestLevel.Value < 7 && forestLevel != domainLevel)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.ForestFunctionalLevelOld,
                Category = "域基础设施",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.ForestFunctionalLevelOld.Title", FormatFunctionalLevel(forestLevel)),
                Severity = forestLevel.Value <= 3 ? FindingSeverity.High : FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get("L.AdFinding.ForestFunctionalLevelOld.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.ForestFunctionalLevelOld.Recommendation")
            });
        }
    }

    private static void CollectMachineAccountQuota(
        LdapConnection connection,
        string baseDn,
        AdAuditResult result,
        CancellationToken cancellationToken)
    {
        try
        {
            SearchRequest request = new(
                baseDn,
                "(objectClass=domainDNS)",
                SearchScope.Base,
                "ms-DS-MachineAccountQuota");

            SearchResponse response = (SearchResponse)connection.SendRequest(request);
            cancellationToken.ThrowIfCancellationRequested();
            if (response.Entries.Count == 0)
            {
                return;
            }

            int? quota = GetInt(response.Entries[0], "ms-DS-MachineAccountQuota");
            result.MachineAccountQuota = quota;
            EvaluateMachineAccountQuota(quota, result.Findings);
        }
        catch (LdapException exception)
        {
            result.Findings.Add(UnknownFinding(
                Models.AdFindingKeys.CannotReadMachineAccountQuota,
                "域基础设施",
                Core.LocalizationService.Get("L.AdFinding.CannotReadMachineAccountQuota.Title"),
                exception.Message,
                Core.LocalizationService.Get(
                    "L.AdFinding.CannotReadMachineAccountQuota.Recommendation")));
        }
    }

    private static void EvaluateMachineAccountQuota(int? quota, List<AdFinding> findings)
    {
        if (!quota.HasValue)
        {
            findings.Add(UnknownFinding(
                Models.AdFindingKeys.CannotReadMachineAccountQuota,
                "域基础设施",
                Core.LocalizationService.Get("L.AdFinding.CannotReadMachineAccountQuota.Title"),
                Core.LocalizationService.Get("L.AdFinding.CannotReadMachineAccountQuota.Detail"),
                Core.LocalizationService.Get(
                    "L.AdFinding.CannotReadMachineAccountQuota.Recommendation")));
            return;
        }

        if (quota.Value > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.MachineAccountQuotaHigh,
                Category = "域基础设施",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.MachineAccountQuotaHigh.Title", quota.Value),
                Severity = FindingSeverity.Medium,
                Detail = Core.LocalizationService.Get("L.AdFinding.MachineAccountQuotaHigh.Detail"),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.MachineAccountQuotaHigh.Recommendation")
            });
        }
    }

    private static void CollectDomainControllers(
        LdapConnection connection,
        string baseDn,
        AdAuditResult result,
        CancellationToken cancellationToken)
    {
        try
        {
            SearchRequest request = new(
                baseDn,
                "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
                SearchScope.Subtree,
                "sAMAccountName", "dNSHostName", "operatingSystem", "operatingSystemVersion", "userAccountControl");
            request.Controls.Add(new PageResultRequestControl(500));

            List<AdDomainControllerInfo> dcs = new();
            PageResultRequestControl pageControl = request.Controls.OfType<PageResultRequestControl>().First();
            for (int page = 0; page < MaxPages; page++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                SearchResponse response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    int uac = GetInt(entry, "userAccountControl") ?? 0;
                    dcs.Add(new AdDomainControllerInfo
                    {
                        Name = (GetString(entry, "sAMAccountName") ?? string.Empty).TrimEnd('$'),
                        DnsHostName = GetString(entry, "dNSHostName") ?? string.Empty,
                        OperatingSystem = GetString(entry, "operatingSystem") ?? string.Empty,
                        OperatingSystemVersion = GetString(entry, "operatingSystemVersion") ?? string.Empty,
                        IsReadOnly = (uac & UacPartialSecretsAccount) != 0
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

            result.DomainControllers = dcs;
            EvaluateDomainControllers(dcs, result.Findings);
        }
        catch (LdapException exception)
        {
            result.Findings.Add(UnknownFinding(
                Models.AdFindingKeys.CannotReadDomainControllers,
                "域基础设施",
                Core.LocalizationService.Get("L.AdFinding.CannotReadDomainControllers.Title"),
                exception.Message,
                Core.LocalizationService.Get(
                    "L.AdFinding.CannotReadDomainControllers.Recommendation")));
        }
    }

    private static void EvaluateDomainControllers(
        List<AdDomainControllerInfo> dcs, List<AdFinding> findings)
    {
        List<string> eolDcs = new();
        foreach (AdDomainControllerInfo dc in dcs)
        {
            if (IsUnsupportedServerOs(dc.OperatingSystem))
            {
                string label = string.IsNullOrWhiteSpace(dc.DnsHostName) ? dc.Name : dc.DnsHostName;
                eolDcs.Add($"{label}（{dc.OperatingSystem}）");
            }
        }

        if (eolDcs.Count > 0)
        {
            findings.Add(new AdFinding
            {
                Key = Models.AdFindingKeys.DomainControllersEndOfLife,
                Category = "域基础设施",
                Title = Core.LocalizationService.Format(
                    "L.AdFinding.DomainControllersEndOfLife.Title", eolDcs.Count),
                Severity = FindingSeverity.Critical,
                Detail = Core.LocalizationService.Get("L.AdFinding.DomainControllersEndOfLife.Detail")
                    + FormatNameSamples(eolDcs, eolDcs.Count),
                Recommendation = Core.LocalizationService.Get(
                    "L.AdFinding.DomainControllersEndOfLife.Recommendation"),
                AffectedItems = eolDcs.Take(500).ToList()
            });
        }
    }

    internal static bool IsUnsupportedServerOs(string? operatingSystem)
    {
        if (string.IsNullOrWhiteSpace(operatingSystem))
        {
            return false;
        }

        return operatingSystem.Contains("2000", StringComparison.OrdinalIgnoreCase)
            || operatingSystem.Contains("2003", StringComparison.OrdinalIgnoreCase)
            || operatingSystem.Contains("2008", StringComparison.OrdinalIgnoreCase)
            || operatingSystem.Contains("2012", StringComparison.OrdinalIgnoreCase);
    }

    private static void CollectTrusts(
        LdapConnection connection,
        string baseDn,
        AdAuditResult result,
        CancellationToken cancellationToken)
    {
        try
        {
            SearchRequest request = new(
                $"CN=System,{baseDn}",
                "(objectClass=trustedDomain)",
                SearchScope.OneLevel,
                "cn", "trustPartner", "trustDirection", "trustAttributes");

            SearchResponse response = (SearchResponse)connection.SendRequest(request);
            cancellationToken.ThrowIfCancellationRequested();

            List<AdTrustInfo> trusts = new();
            List<string> noSidFilterPartners = new();

            foreach (SearchResultEntry entry in response.Entries)
            {
                string partner = GetString(entry, "trustPartner") ?? GetString(entry, "cn") ?? string.Empty;
                int direction = GetInt(entry, "trustDirection") ?? 0;
                int attributes = GetInt(entry, "trustAttributes") ?? 0;

                bool withinForest = (attributes & TrustAttrWithinForest) != 0;
                bool sidFiltered = (attributes & TrustAttrQuarantinedDomain) != 0
                    || (attributes & TrustAttrTreatAsExternal) != 0;

                trusts.Add(new AdTrustInfo
                {
                    Partner = partner,
                    DirectionText = FormatTrustDirection(direction),
                    IsWithinForest = withinForest,
                    SidFilteringEnabled = sidFiltered
                });

                // 外部/跨林信任且允许入站认证（1=入站，3=双向），若未开启 SID 过滤，存在跨域 SID History 提权风险。
                if (!withinForest && (direction == 1 || direction == 3) && !sidFiltered)
                {
                    noSidFilterPartners.Add(partner);
                }
            }

            result.Trusts = trusts;

            if (noSidFilterPartners.Count > 0)
            {
                result.Findings.Add(new AdFinding
                {
                    Key = Models.AdFindingKeys.TrustWithoutSidFiltering,
                    Category = "域基础设施",
                    Title = Core.LocalizationService.Format(
                        "L.AdFinding.TrustWithoutSidFiltering.Title", noSidFilterPartners.Count),
                    Severity = FindingSeverity.High,
                    Detail = Core.LocalizationService.Get(
                            "L.AdFinding.TrustWithoutSidFiltering.Detail")
                        + FormatNameSamples(noSidFilterPartners, noSidFilterPartners.Count),
                    Recommendation = Core.LocalizationService.Get(
                        "L.AdFinding.TrustWithoutSidFiltering.Recommendation"),
                    AffectedItems = noSidFilterPartners.Take(500).ToList()
                });
            }
            else if (trusts.Count > 0)
            {
                List<string> partners = trusts.Select(t => $"{t.Partner}（{t.TypeText}/{t.DirectionText}）").ToList();
                result.Findings.Add(new AdFinding
                {
                    Key = Models.AdFindingKeys.TrustsPresent,
                    Category = "域基础设施",
                    Title = Core.LocalizationService.Format(
                        "L.AdFinding.TrustsPresent.Title", trusts.Count),
                    Severity = FindingSeverity.Info,
                    Detail = Core.LocalizationService.Get("L.AdFinding.TrustsPresent.Detail")
                        + FormatNameSamples(partners, partners.Count),
                    Recommendation = Core.LocalizationService.Get(
                        "L.AdFinding.TrustsPresent.Recommendation"),
                    AffectedItems = partners.Take(500).ToList()
                });
            }
        }
        catch (LdapException exception)
        {
            result.Findings.Add(UnknownFinding(
                Models.AdFindingKeys.CannotReadTrusts,
                "域基础设施",
                Core.LocalizationService.Get("L.AdFinding.CannotReadTrusts.Title"),
                exception.Message,
                Core.LocalizationService.Get("L.AdFinding.CannotReadTrusts.Recommendation")));
        }
    }

    /// <summary>
    /// 信任方向的显示文本。
    ///
    /// 走资源字典：这个值只用于展示（报告的信任表与发现的受影响对象预览），
    /// 不参与任何匹配或分组，可以安全地随语言变化。
    /// </summary>
    private static string FormatTrustDirection(int direction) => direction switch
    {
        1 => Core.LocalizationService.Get("L.Common.Trust.Inbound"),
        2 => Core.LocalizationService.Get("L.Common.Trust.Outbound"),
        3 => Core.LocalizationService.Get("L.Common.Trust.Bidirectional"),
        _ => Core.LocalizationService.Get("L.Common.Trust.DirectionUnknown")
    };

    private static void CollectRecycleBinStatus(
        LdapConnection connection,
        string configDn,
        AdAuditResult result,
        CancellationToken cancellationToken)
    {
        try
        {
            SearchRequest request = new(
                $"CN=Partitions,{configDn}",
                "(objectClass=crossRefContainer)",
                SearchScope.Base,
                "msDS-EnabledFeature");

            SearchResponse response = (SearchResponse)connection.SendRequest(request);
            cancellationToken.ThrowIfCancellationRequested();
            if (response.Entries.Count == 0)
            {
                return;
            }

            List<string> features = GetStrings(response.Entries[0], "msDS-EnabledFeature");
            bool enabled = features.Any(item =>
                item.Contains("Recycle Bin Feature", StringComparison.OrdinalIgnoreCase));
            result.RecycleBinEnabled = enabled;

            if (!enabled)
            {
                result.Findings.Add(new AdFinding
                {
                    Key = Models.AdFindingKeys.RecycleBinDisabled,
                    Category = "域基础设施",
                    Title = Core.LocalizationService.Get("L.AdFinding.RecycleBinDisabled.Title"),
                    Severity = FindingSeverity.Low,
                    Detail = Core.LocalizationService.Get("L.AdFinding.RecycleBinDisabled.Detail"),
                    Recommendation = Core.LocalizationService.Get(
                        "L.AdFinding.RecycleBinDisabled.Recommendation")
                });
            }
        }
        catch (LdapException)
        {
            // 回收站状态属于辅助信息，无权限时静默跳过，不污染风险项。
        }
    }

    private static void CollectAdcsTemplates(
        LdapConnection connection,
        string configDn,
        AdAuditResult result,
        CancellationToken cancellationToken)
    {
        try
        {
            // 1. 先查已发布的企业 CA 与其启用的证书模板集合
            SearchRequest caRequest = new(
                $"CN=Enrollment Services,CN=Public Key Services,CN=Services,{configDn}",
                "(objectClass=pKIEnrollmentService)",
                SearchScope.OneLevel,
                "cn", "certificateTemplates");

            SearchResponse caResponse = (SearchResponse)connection.SendRequest(caRequest);
            cancellationToken.ThrowIfCancellationRequested();
            if (caResponse.Entries.Count == 0)
            {
                return;
            }

            HashSet<string> publishedTemplates = new(StringComparer.OrdinalIgnoreCase);
            foreach (SearchResultEntry ca in caResponse.Entries)
            {
                foreach (string templateName in GetStrings(ca, "certificateTemplates"))
                {
                    publishedTemplates.Add(templateName);
                }
            }

            if (publishedTemplates.Count == 0)
            {
                return;
            }

            // 2. 查询所有证书模板，筛查已发布且符合 ESC1 静态特征的模板
            SearchRequest tplRequest = new(
                $"CN=Certificate Templates,CN=Public Key Services,CN=Services,{configDn}",
                "(objectClass=pKICertificateTemplate)",
                SearchScope.OneLevel,
                "cn", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
                "msPKI-RA-Signature", "pKIExtendedKeyUsage");

            SearchResponse tplResponse = (SearchResponse)connection.SendRequest(tplRequest);
            cancellationToken.ThrowIfCancellationRequested();

            List<string> esc1Candidates = new();
            foreach (SearchResultEntry tpl in tplResponse.Entries)
            {
                string name = GetString(tpl, "cn") ?? string.Empty;
                if (string.IsNullOrEmpty(name) || !publishedTemplates.Contains(name))
                {
                    continue;
                }

                int nameFlag = GetInt(tpl, "msPKI-Certificate-Name-Flag") ?? 0;
                int enrollFlag = GetInt(tpl, "msPKI-Enrollment-Flag") ?? 0;
                int raSignatures = GetInt(tpl, "msPKI-RA-Signature") ?? 0;
                List<string> ekus = GetStrings(tpl, "pKIExtendedKeyUsage");

                if (IsEsc1CandidateTemplate(nameFlag, enrollFlag, raSignatures, ekus))
                {
                    esc1Candidates.Add(name);
                }
            }

            if (esc1Candidates.Count > 0)
            {
                result.Findings.Add(new AdFinding
                {
                    Key = Models.AdFindingKeys.AdcsEsc1Templates,
                    Category = "AD CS 证书服务",
                    Title = Core.LocalizationService.Format(
                        "L.AdFinding.AdcsEsc1Templates.Title", esc1Candidates.Count),
                    Severity = FindingSeverity.High,
                    Detail = Core.LocalizationService.Get("L.AdFinding.AdcsEsc1Templates.Detail")
                        + FormatNameSamples(esc1Candidates, esc1Candidates.Count),
                    Recommendation = Core.LocalizationService.Get(
                        "L.AdFinding.AdcsEsc1Templates.Recommendation"),
                    AffectedItems = esc1Candidates.Take(500).ToList()
                });
            }
        }
        catch (LdapException exception) when (exception.ErrorCode == 32) // NoSuchObject：域内未部署 AD CS
        {
            // 未部署 AD CS 属于正常情况。
        }
        catch (LdapException exception)
        {
            result.Findings.Add(UnknownFinding(
                Models.AdFindingKeys.CannotReadCertificateTemplates,
                "AD CS 证书服务",
                Core.LocalizationService.Get("L.AdFinding.CannotReadCertificateTemplates.Title"),
                exception.Message,
                Core.LocalizationService.Get(
                    "L.AdFinding.CannotReadCertificateTemplates.Recommendation")));
        }
    }

    internal static bool IsEsc1CandidateTemplate(
        int nameFlag, int enrollmentFlag, int raSignatures, IReadOnlyList<string> ekus)
    {
        bool suppliesSubject = (nameFlag & CtFlagEnrolleeSuppliesSubject) != 0;
        bool requiresApproval = (enrollmentFlag & CtFlagPendAllRequests) != 0;
        bool requiresAuthorizedSignature = raSignatures > 0;
        bool allowsClientAuth = ekus.Count == 0 || ekus.Any(oid => ClientAuthEkuOids.Contains(oid));

        return suppliesSubject && !requiresApproval && !requiresAuthorizedSignature && allowsClientAuth;
    }
}
