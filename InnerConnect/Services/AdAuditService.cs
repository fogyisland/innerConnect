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
            DomainName = DistinguishedNameToDns(baseDn)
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
}