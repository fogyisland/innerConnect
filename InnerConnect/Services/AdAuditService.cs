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
/// AdAuditService 分片 —— 常量、字段、构造函数、LDAP 连接与默认命名上下文读取。
/// </summary>
public sealed partial class AdAuditService
{
    private const int DefaultPort = 389;

    private const int LdapErrorInvalidCredentials = 49;

    // 分页上限：异常情况下 Cookie 不为空时防止无限循环。
    private const int MaxPages = 1000;

    // UAC 标志位
    private const int UacAccountDisabled = 0x0002;

    private const int UacPasswdNotRequired = 0x0020;

    private const int UacEncryptedTextPasswordAllowed = 0x0080;

    private const int UacInterdomainTrustAccount = 0x0800;

    private const int UacWorkstationTrustAccount = 0x1000;

    private const int UacServerTrustAccount = 0x2000;

    private const int UacDontExpirePasswd = 0x10000;

    private const int UacSmartCardRequired = 0x40000;

    private const int UacTrustedForDelegation = 0x80000;

    private const int UacUseDesKeyOnly = 0x200000;

    private const int UacDontRequirePreauth = 0x400000;

    private const int UacTrustedToAuthForDelegation = 0x1000000;

    // pwdProperties 标志位
    private const int PwdPropComplexity = 0x01;

    private const int PwdPropStoreCleartext = 0x10;

    /// <summary>域与账号创建时间的新账号宽限期（天）。</summary>
    private const int NewAccountGraceDays = 7;

    /// <summary>krbtgt 密码建议轮换周期（天）。</summary>
    private const int KrbtgtRotationDays = 180;

    /// <summary>被视为特权组的名称（匹配 memberOf 中的 CN）。</summary>
    private static readonly string[] PrivilegedGroupNames =
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
        "Account Operators", "Server Operators", "Backup Operators",
        "DnsAdmins", "Print Operators", "Group Policy Creator Owners",
        "Domain Controllers", "Read-only Domain Controllers"
    };

    /// <summary>高危特权组对应的主组 RID（防止把特权组设为 primaryGroupID 绕过 memberOf）。</summary>
    private static readonly int[] PrivilegedPrimaryGroupIds =
    {
        512, // Domain Admins
        516, // Domain Controllers
        518, // Schema Admins
        519, // Enterprise Admins
        544  // Administrators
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
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.AdAudit.Error.NeedServer"));
        }

        using LdapConnection connection = CreateConnection();
        RootDseInfo rootDse = ReadRootDse(connection);
        string baseDn = rootDse.DefaultNamingContext;
        cancellationToken.ThrowIfCancellationRequested();

        int staleDays = NormalizeRange(_options.StaleDays, 7, 3650, DefaultStaleDays);
        int krbtgtDays = NormalizeRange(_options.KrbtgtRotationDays, 30, 3650, KrbtgtRotationDays);
        int graceDays = NormalizeRange(_options.NewAccountGraceDays, 1, 365, NewAccountGraceDays);

        AdAuditResult result = new()
        {
            DomainController = _options.Server,
            BaseDn = baseDn,
            DomainName = DistinguishedNameToDns(baseDn),
            DomainFunctionalLevel = FormatFunctionalLevel(rootDse.DomainFunctionality),
            ForestFunctionalLevel = FormatFunctionalLevel(rootDse.ForestFunctionality),
            StaleDaysThreshold = staleDays,
            KrbtgtRotationDaysThreshold = krbtgtDays
        };

        RecordScope(result, _options.CheckPasswordPolicy, ScopePasswordPolicy);
        RecordScope(result, _options.CheckUsers, ScopeUsers);
        RecordScope(result, _options.CheckComputers, ScopeComputers);
        RecordScope(result, _options.CheckInfrastructure, ScopeInfrastructure);
        RecordScope(result, _options.CheckAdcs, ScopeAdcs);

        PolicyReading policy = new();
        if (_options.CheckPasswordPolicy)
        {
            cancellationToken.ThrowIfCancellationRequested();
            policy = CollectPasswordPolicy(connection, baseDn, result, cancellationToken);
        }

        if (_options.CheckUsers)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CollectUsers(connection, baseDn, policy, result, staleDays, krbtgtDays, graceDays, cancellationToken);
        }

        if (_options.CheckComputers)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CollectDomainInfo(connection, baseDn, result, cancellationToken);
        }

        if (_options.CheckInfrastructure || _options.CheckAdcs)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CollectInfrastructureSecurity(
                connection, rootDse, result, _options.CheckInfrastructure, _options.CheckAdcs, cancellationToken);
        }

        result.Findings = result.Findings
            .OrderByDescending(item => item.Severity)
            .ThenBy(item => item.IsUnknown ? 1 : 0)
            .ThenBy(item => item.Category)
            .ToList();

        return result;
    }

    internal const string ScopePasswordPolicy = "密码与锁定策略";
    internal const string ScopeUsers = "用户账号与特权/Kerberos";
    internal const string ScopeComputers = "计算机与成员服务器委派";
    internal const string ScopeInfrastructure = "域基础设施与信任";
    internal const string ScopeAdcs = "AD CS 证书模板";

    private const int DefaultStaleDays = 180;

    private static void RecordScope(AdAuditResult result, bool enabled, string name)
    {
        if (enabled)
        {
            result.EnabledScopes.Add(name);
        }
        else
        {
            result.SkippedScopes.Add(name);
        }
    }

    private static int NormalizeRange(int value, int min, int max, int fallback) =>
        value < min || value > max ? fallback : value;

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
            if (_options.UseSsl)
            {
                // LDAPS 已由 TLS 加密；Windows S.DS.P 在启用 SSL 时不得同时开启 Negotiate Signing/Sealing。
                connection.SessionOptions.SecureSocketLayer = true;
                connection.SessionOptions.Signing = false;
                connection.SessionOptions.Sealing = false;
            }

            connection.Bind();
            return connection;
        }

        if (string.IsNullOrWhiteSpace(_options.UserName))
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.AdAudit.Error.NeedUserName"));
        }

        if (string.IsNullOrEmpty(_options.Password))
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.AdAudit.Error.NeedPassword"));
        }

        // 显式账号用 Basic 绑定：凭据以 base64 明文过网，必须靠 TLS 保护。
        // 未勾选 LDAPS 时不阻断（内网场景常见），但要求调用方给出明显警告。
        connection.AuthType = AuthType.Basic;
        if (_options.UseSsl)
        {
            connection.SessionOptions.SecureSocketLayer = true;
        }

        // AD 的 simple bind 只认账号字符串，NetworkCredential 的 domain 参数
        // 在 AuthType.Basic 下不会被拼进去——只填账号、填了域，域名实际被丢掉，
        // 跨域绑定必然 LDAP 49。这里显式拼成 UPN。
        // 与 AdPasswordAuditService 保持同一行为。
        string bindName = AdPasswordAuditService.BuildBindUserName(_options.UserName, _options.Domain);
        connection.Credential = new NetworkCredential(bindName, _options.Password);
        try
        {
            connection.Bind();
        }
        catch (LdapException exception) when (exception.ErrorCode == LdapErrorInvalidCredentials)
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.AdAudit.Error.BindFailed"));
        }

        return connection;
    }

    private static RootDseInfo ReadRootDse(LdapConnection connection)
    {
        SearchRequest request = new(
            string.Empty,
            "(objectClass=*)",
            SearchScope.Base,
            "defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext",
            "domainFunctionality", "forestFunctionality");

        SearchResponse response = (SearchResponse)connection.SendRequest(request);
        if (response.Entries.Count == 0)
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.AdAudit.Error.NoRootDse"));
        }

        SearchResultEntry entry = response.Entries[0];
        string baseDn = GetString(entry, "defaultNamingContext") ?? string.Empty;
        if (string.IsNullOrEmpty(baseDn))
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.AdAudit.Error.NoNamingContext"));
        }

        return new RootDseInfo
        {
            DefaultNamingContext = baseDn,
            ConfigurationNamingContext = GetString(entry, "configurationNamingContext") ?? string.Empty,
            DomainFunctionality = GetInt(entry, "domainFunctionality"),
            ForestFunctionality = GetInt(entry, "forestFunctionality")
        };
    }

    private sealed class RootDseInfo
    {
        public string DefaultNamingContext { get; set; } = string.Empty;
        public string ConfigurationNamingContext { get; set; } = string.Empty;
        public int? DomainFunctionality { get; set; }
        public int? ForestFunctionality { get; set; }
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

    /// <summary>
    /// 是否走 LDAPS（LDAPS 默认 636 端口）。显式账号使用 Basic 绑定时，
    /// 关闭它意味着凭据明文传输，仅建议在内网可信链路使用。
    /// </summary>
    public bool UseSsl { get; set; }

    /// <summary>是否检查域默认密码策略、锁定策略与细粒度策略（PSO）。</summary>
    public bool CheckPasswordPolicy { get; set; } = true;

    /// <summary>是否检查域用户账号状态、Kerberos（AS-REP/SPN/DES/krbtgt）、特权与委派。</summary>
    public bool CheckUsers { get; set; } = true;

    /// <summary>是否统计组与计算机并检查非域控成员服务器委派/RBCD。</summary>
    public bool CheckComputers { get; set; } = true;

    /// <summary>是否检查域/林功能级别、域控 OS 版本、MachineAccountQuota、域信任与 AD 回收站。</summary>
    public bool CheckInfrastructure { get; set; } = true;

    /// <summary>是否只读筛查 AD CS 已发布证书模板（ESC1 静态特征）。</summary>
    public bool CheckAdcs { get; set; } = true;

    /// <summary>长期未登录账号判定阈值（天），默认 180 天。</summary>
    public int StaleDays { get; set; } = 180;

    /// <summary>krbtgt 账号密码建议轮换周期（天），默认 180 天。</summary>
    public int KrbtgtRotationDays { get; set; } = 180;

    /// <summary>新建账号宽限期（天），默认 7 天。</summary>
    public int NewAccountGraceDays { get; set; } = 7;
}