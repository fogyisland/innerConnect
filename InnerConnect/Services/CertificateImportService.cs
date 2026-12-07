using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;

namespace InnerConnect.Services;

/// <summary>
/// 证书导入结果。
/// </summary>
public sealed class CertificateImportOutcome
{
    public bool Succeeded { get; init; }

    public string Message { get; init; } = string.Empty;

    /// <summary>证书主体（导入成功后回显，让用户确认导入了什么）。</summary>
    public string Subject { get; init; } = string.Empty;

    /// <summary>颁发者。</summary>
    public string Issuer { get; init; } = string.Empty;
}

/// <summary>证书信息（导入前给用户确认用）。</summary>
public sealed class CertificateInfo
{
    public string Subject { get; init; } = string.Empty;

    public string Issuer { get; init; } = string.Empty;

    public string Thumbprint { get; init; } = string.Empty;

    public DateTime NotBefore { get; init; }

    public DateTime NotAfter { get; init; }

    public bool HasPrivateKey { get; init; }

    /// <summary>是否已在受信任的根存储里。</summary>
    public bool AlreadyTrusted { get; init; }

    public bool IsExpired => NotAfter < DateTime.Now;

    public bool IsNotYetValid => NotBefore > DateTime.Now;
}

/// <summary>
/// 证书导入：把网关或目标机的证书加入 Windows 证书存储。
///
/// ## 为什么需要
///
/// 远程桌面网关通常用自签或内部 CA 签发的证书。未受信任时连接会直接失败，
/// 且错误信息含糊（只提示"证书错误"）。
///
/// ## 安全边界（极其重要）
///
/// 信任一个证书等于信任**该证书或其 CA 签发的所有证书**。
/// 因此：
/// - **只导入到「当前用户」存储**，不碰「本地计算机」——后者需要管理员权限，
///   且会影响这台机器上的所有用户；
/// - **导入前必须让用户看到证书主体与颁发者并明确确认**，不允许静默导入；
/// - 自签证书要额外提示风险。
///
/// ## 为什么不用 Interop 接口
///
/// <c>IMsRdpClientNonScriptable*</c> 上没有证书导入方法。
/// 证书信任是操作系统层面的配置，只能走 Windows 证书存储（X509Store）。
/// </summary>
public sealed class CertificateImportService
{
    /// <summary>
    /// 读取证书文件信息，供用户确认。不做任何导入动作。
    /// </summary>
    /// <param name="path">.cer / .crt / .pfx 文件路径。</param>
    /// <param name="password">PFX 密码，CER 留空。</param>
    public CertificateInfo? Read(string path, string? password)
    {
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            X509Certificate2 certificate = LoadCertificate(path, password);
            return Describe(certificate);
        }
        catch (Exception exception) when (exception is IOException
                                              or UnauthorizedAccessException
                                              or System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    /// <summary>
    /// 把证书导入「当前用户 → 受信任的根证书颁发机构」。
    ///
    /// 该存储用于让系统信任自签或内部 CA 证书。
    /// </summary>
    public CertificateImportOutcome ImportToTrustedRoot(string path, string? password)
    {
        return Import(path, password, StoreName.Root,
            Core.LocalizationService.Get("L.CertImport.Store.TrustedRoot"));
    }

    /// <summary>把证书导入「当前用户 → 个人」（用于客户端证书）。</summary>
    public CertificateImportOutcome ImportToPersonal(string path, string? password)
    {
        return Import(path, password, StoreName.My,
            Core.LocalizationService.Get("L.CertImport.Store.My"));
    }

    private static CertificateImportOutcome Import(
        string path, string? password, StoreName storeName, string storeDisplay)
    {
        try
        {
            if (!File.Exists(path))
            {
                return Fail(Core.LocalizationService.Format("L.CertImport.FileNotFound", path));
            }

            X509Certificate2 certificate = LoadCertificate(path, password);

            if (certificate.NotAfter < DateTime.Now)
            {
                return Fail(Core.LocalizationService.Format(
                    "L.CertImport.Service.Expired", certificate.NotAfter));
            }

            // 显式指定 CurrentUser：绝不能因为「程序以管理员运行」就落到 LocalMachine。
            using X509Store store = new(storeName, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);

            // 已存在就不重复添加（重复添加不会报错，但会留下多份副本）。
            bool exists = store.Certificates
                .Any(item => item.Thumbprint == certificate.Thumbprint);

            if (!exists)
            {
                store.Add(certificate);
            }

            return new CertificateImportOutcome
            {
                Succeeded = true,
                Subject = certificate.Subject,
                Issuer = certificate.Issuer,
                Message = exists
                    ? Core.LocalizationService.Format("L.CertImport.AlreadyExists", storeDisplay)
                    : Core.LocalizationService.Format("L.CertImport.Imported", storeDisplay)
            };
        }
        catch (System.Security.Cryptography.CryptographicException exception)
        {
            return Fail(Core.LocalizationService.Format(
                "L.CertImport.Service.ReadFailed", exception.Message));
        }
        catch (UnauthorizedAccessException exception)
        {
            return Fail(Core.LocalizationService.Format(
                "L.CertImport.NoStorePermission", exception.Message));
        }
        catch (IOException exception)
        {
            return Fail(Core.LocalizationService.Format(
                "L.CertImport.ReadFailedShort", exception.Message));
        }
    }

    private static X509Certificate2 LoadCertificate(string path, string? password)
    {
        string extension = Path.GetExtension(path).ToLowerInvariant();

        // PFX 需要密码与可导出标记；CER/CRT 是纯证书，不读私钥。
        if (extension is ".pfx" or ".p12")
        {
            return new X509Certificate2(
                path,
                password ?? string.Empty,
                X509KeyStorageFlags.DefaultKeySet);
        }

        return new X509Certificate2(path);
    }

    private static CertificateInfo Describe(X509Certificate2 certificate)
    {
        bool trusted = false;

        try
        {
            using X509Store store = new(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            trusted = store.Certificates
                .Any(item => item.Thumbprint == certificate.Thumbprint);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            // 读不到就当作未信任，不影响后续导入。
        }

        return new CertificateInfo
        {
            Subject = certificate.Subject,
            Issuer = certificate.Issuer,
            Thumbprint = certificate.Thumbprint,
            NotBefore = certificate.NotBefore,
            NotAfter = certificate.NotAfter,
            HasPrivateKey = certificate.HasPrivateKey,
            AlreadyTrusted = trusted
        };
    }

    private static CertificateImportOutcome Fail(string message) =>
        new() { Succeeded = false, Message = message };

    /// <summary>
    /// 判断证书是否自签（主体等于颁发者）。
    ///
    /// 自签证书导入根存储意味着「无条件信任这一张」，
    /// 界面上要额外提示，让用户意识到风险。
    /// </summary>
    public static bool IsSelfSigned(CertificateInfo info) =>
        string.Equals(info.Subject, info.Issuer, StringComparison.OrdinalIgnoreCase);
}