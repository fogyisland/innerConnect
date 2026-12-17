using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;

namespace InnerConnect.Services;

/// <summary>
/// 归一化后的软件标识：可直接拿去查漏洞库的 (厂商, 产品, 版本)。
/// </summary>
public sealed class SoftwareIdentity
{
    /// <summary>CPE 的 vendor 段（小写）。</summary>
    public string Vendor { get; init; } = string.Empty;

    /// <summary>CPE 的 product 段（小写）。</summary>
    public string Product { get; init; } = string.Empty;

    /// <summary>版本号，保持 banner 里的原始写法（比较时由版本比较器处理）。</summary>
    public string Version { get; init; } = string.Empty;

    /// <summary>原始 banner 文本，报告里用于说明"依据是什么"。</summary>
    public string Evidence { get; init; } = string.Empty;

    /// <summary>
    /// 版本是否可靠。
    ///
    /// 拿不到精确版本（例如只有「SMB 3.1.1」这种协议版本）时为 false，
    /// 此时不应参与版本区间比对——按"全部版本"处理会产生大量误报。
    /// </summary>
    public bool HasReliableVersion { get; init; } = true;

    public override string ToString() =>
        string.IsNullOrEmpty(Version) ? $"{Vendor}/{Product}" : $"{Vendor}/{Product} {Version}";
}

/// <summary>
/// 把扫描指纹归一化成漏洞库里的 (vendor, product, version)。
///
/// ## 为什么需要映射表
///
/// banner 里的名字与 CPE 里的名字经常对不上：
/// - banner `nginx/1.24.0` → CPE product 是 `nginx_open_source`（vendor=f5），**没有纯 `nginx`**；
/// - banner `Apache/2.4.52` → CPE product 是 `http_server`（vendor=apache）；
/// - banner `Microsoft-IIS/10.0` → CPE product 是 `internet_information_services`。
///
/// 直接拿 banner 里的名字去查库，要么查不到，要么查到同名但不同厂商的条目
/// （`http_server` 在库里有 oracle / apache / ibm 三个厂商，必须带 vendor 区分）。
///
/// ## 准确性边界（重要，报告里必须如实说明）
///
/// - **只做名字映射，不判断补丁状态**。发行版会 backport 安全补丁而版本号不变
///   （Ubuntu 的 `8.9p1-3ubuntu0.1` 可能已修补但版本号仍是 8.9p1）。
/// - **Windows 的 build 修订号拿不到**。NVD 用的是完整版本（如 `10.0.17763.9376`），
///   WMI 只能给出 `10.0.17763`，因此无法区分「已打补丁」与「未打补丁」。
/// - 映射表只覆盖内网常见软件；认不出的 banner 直接放弃，不猜。
/// </summary>
public static class VersionNormalizer
{
    /// <summary>SSH banner 里的软件名 → (vendor, product)。</summary>
    private static readonly Dictionary<string, (string Vendor, string Product)> SshProducts =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["openssh"] = ("openbsd", "openssh"),
            ["dropbear"] = ("dropbear_ssh_project", "dropbear"),
            ["libssh"] = ("libssh", "libssh"),
            ["libssh2"] = ("libssh2", "libssh2"),
            ["wolfssh"] = ("wolfssh", "wolfssh"),
            ["asyncssh"] = ("asyncssh", "asyncssh"),
            ["russh"] = ("russh", "russh"),
            ["bitvise"] = ("bitvise", "winsshd")
        };

    /// <summary>HTTP Server 头里的产品名 → (vendor, product)。</summary>
    private static readonly Dictionary<string, (string Vendor, string Product)> HttpProducts =
        new(StringComparer.OrdinalIgnoreCase)
        {
            // nginx 的 CPE product 不是 "nginx"，库里有 nginx_open_source / nginx_plus / nginx_ui 等。
            ["nginx"] = ("f5", "nginx_open_source"),
            ["apache"] = ("apache", "http_server"),
            ["httpd"] = ("apache", "http_server"),
            ["microsoft-iis"] = ("microsoft", "internet_information_services"),
            ["iis"] = ("microsoft", "internet_information_services"),
            ["tomcat"] = ("apache", "tomcat"),
            ["apache-coyote"] = ("apache", "tomcat"),
            ["jetty"] = ("eclipse", "jetty"),
            ["weblogic"] = ("oracle", "weblogic_server"),
            ["jboss"] = ("redhat", "jboss_enterprise_application_platform"),
            ["wildfly"] = ("redhat", "wildfly"),
            ["gunicorn"] = ("gunicorn", "gunicorn"),
            ["werkzeug"] = ("palletsprojects", "werkzeug"),
            ["uwsgi"] = ("unbit", "uwsgi"),
            ["openresty"] = ("openresty", "openresty"),
            ["caddy"] = ("caddyserver", "caddy"),
            ["lighttpd"] = ("lighttpd", "lighttpd"),
            ["haproxy"] = ("haproxy", "haproxy"),
            ["squid"] = ("squid-cache", "squid"),
            ["varnish"] = ("varnish-cache", "varnish_cache"),
            ["envoy"] = ("envoyproxy", "envoy"),
            ["traefik"] = ("traefik", "traefik"),
            ["kong"] = ("konghq", "kong_gateway"),
            ["elasticsearch"] = ("elastic", "elasticsearch"),
            ["kibana"] = ("elastic", "kibana"),
            ["grafana"] = ("grafana", "grafana"),
            ["jenkins"] = ("jenkins", "jenkins"),
            ["gitlab"] = ("gitlab", "gitlab"),
            ["zabbix"] = ("zabbix", "zabbix"),
            ["nacos"] = ("alibaba", "nacos"),
            ["spring"] = ("vmware", "spring_framework"),
            ["php"] = ("php", "php"),
            ["express"] = ("openjsf", "express"),
            ["next.js"] = ("vercel", "next.js"),
            ["gitea"] = ("gitea", "gitea"),
            ["gogs"] = ("gogs", "gogs"),
            ["nexus"] = ("sonatype", "nexus_repository_manager"),
            ["harbor"] = ("linuxfoundation", "harbor"),
            ["rabbitmq"] = ("rabbitmq", "rabbitmq_server"),
            ["redis"] = ("redis", "redis"),
            ["memcached"] = ("memcached", "memcached"),
            ["mongodb"] = ("mongodb", "mongodb"),
            ["mysql"] = ("oracle", "mysql"),
            ["mariadb"] = ("mariadb", "mariadb"),
            ["postgresql"] = ("postgresql", "postgresql"),
            ["oracle"] = ("oracle", "database_server"),
            ["sqlserver"] = ("microsoft", "sql_server"),
            ["esxi"] = ("vmware", "esxi"),
            ["vcenter"] = ("vmware", "vcenter_server"),
            ["synology"] = ("synology", "diskstation_manager"),
            ["routeros"] = ("mikrotik", "routeros"),
            ["openwrt"] = ("openwrt", "openwrt"),
            ["fortigate"] = ("fortinet", "fortigate"),
            ["pan-os"] = ("paloaltonetworks", "pan-os")
        };

    /// <summary>Windows Caption 里的版本名 → CPE product。</summary>
    private static readonly (string Keyword, string Product)[] WindowsProducts =
    {
        // 顺序有意义：先匹配更具体的（"server 2022" 里的 "2022" 不能被 "server" 抢先）。
        ("server 2025", "windows_server_2025"),
        ("server 2022", "windows_server_2022"),
        ("server 2019", "windows_server_2019"),
        ("server 2016", "windows_server_2016"),
        ("server 2012 r2", "windows_server_2012_r2"),
        ("server 2012", "windows_server_2012"),
        ("server 2008 r2", "windows_server_2008_r2"),
        ("server 2008", "windows_server_2008"),
        ("windows 11", "windows_11"),
        ("windows 10", "windows_10"),
        ("windows 8.1", "windows_8.1"),
        ("windows 8", "windows_8"),
        ("windows 7", "windows_7")
    };

    /// <summary>
    /// 从 SSH banner 提取软件标识。
    ///
    /// banner 形如 `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1`，
    /// 软件名与版本用下划线连接（`OpenSSH_8.9p1`），也可能是空格（`dropbear 2020.81`）。
    /// </summary>
    public static SoftwareIdentity? FromSshBanner(string banner)
    {
        if (string.IsNullOrWhiteSpace(banner))
        {
            return null;
        }

        Match match = Regex.Match(
            banner.Trim(),
            @"^SSH-[\d.]+-(?<software>[A-Za-z0-9._\-]+)(?:\s|$)",
            RegexOptions.IgnoreCase);

        if (!match.Success)
        {
            return null;
        }

        string software = match.Groups["software"].Value;
        return FromSoftwareToken(software, SshProducts, banner);
    }

    /// <summary>
    /// 从 SSH 摘要文本提取软件标识。
    ///
    /// 摘要格式与原始 banner 不同：banner 是 `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1`，
    /// 而落库的摘要是 `SSH 2.0 / OpenSSH 8.9p1 / Ubuntu`（协议 / 产品 / 发行版）。
    /// 从数据库读回的主机只有摘要，**不能拿它去套 banner 的正则**——
    /// 那样会一个标识都提取不出来（实测为 0）。
    /// </summary>
    public static SoftwareIdentity? FromSshSummary(string summary)
    {
        if (string.IsNullOrWhiteSpace(summary))
        {
            return null;
        }

        string[] segments = summary.Split(" / ", StringSplitOptions.RemoveEmptyEntries);

        // 形如 ["SSH 2.0", "OpenSSH 8.9p1", "Ubuntu"]，产品名在第二段。
        string productSegment = segments.Length >= 2 ? segments[1].Trim() : string.Empty;
        if (productSegment.Length == 0)
        {
            return null;
        }

        // 产品段是「名字 版本」用空格分隔（也可能只有名字）。
        int space = productSegment.IndexOf(' ');
        string name = space > 0 ? productSegment[..space] : productSegment;
        string version = space > 0 && space + 1 < productSegment.Length
            ? productSegment[(space + 1)..].Trim()
            : string.Empty;

        if (!SshProducts.TryGetValue(name, out (string Vendor, string Product) mapped))
        {
            return null;
        }

        string cleaned = CleanVersion(version);

        return new SoftwareIdentity
        {
            Vendor = mapped.Vendor,
            Product = mapped.Product,
            Version = cleaned,
            Evidence = summary.Length > 160 ? summary[..160] : summary,
            HasReliableVersion = cleaned.Length > 0
        };
    }

    /// <summary>
    /// 从 HTTP `Server` 响应头提取软件标识。
    ///
    /// 头形如 `nginx/1.24.0`、`Apache/2.4.52 (Ubuntu)`、`Microsoft-IIS/10.0`。
    /// 可能带多个产品（`Apache/2.4.52 (Ubuntu) PHP/8.1.2`），只取第一个。
    /// </summary>
    public static SoftwareIdentity? FromHttpServerHeader(string serverHeader)
    {
        if (string.IsNullOrWhiteSpace(serverHeader))
        {
            return null;
        }

        // 只取第一个 token（空白前的部分），忽略括号里的补充说明。
        string token = serverHeader.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries)[0];
        return FromSoftwareToken(token, HttpProducts, serverHeader);
    }

    /// <summary>
    /// 从落库的 HTTP 指纹摘要提取软件标识。
    ///
    /// 摘要是 <see cref="ServiceFingerprintService"/> 用 <c>" / "</c> 拼接的，
    /// 形如 <c>Nginx / HTTP / nginx/1.24.0 / 标题「...」</c>。
    /// 直接拿整串喂 <see cref="FromHttpServerHeader"/> 只会取到首段品类名（没有版本），
    /// 版本区间比对就永远命中不了；这里逐段尝试并优先取带版本号的那一段。
    /// </summary>
    public static SoftwareIdentity? FromHttpSummary(string summary)
    {
        if (string.IsNullOrWhiteSpace(summary))
        {
            return null;
        }

        SoftwareIdentity? fallback = null;
        foreach (string segment in summary.Split(" / ", StringSplitOptions.RemoveEmptyEntries))
        {
            // 摘要形如「Nginx / HTTP / nginx/1.24.0 / 标题「...」」：
            // 逐段尝试，优先选带版本号的那段；都无版本时保留首个可识别的。
            string trimmed = segment.Trim();
            if (trimmed.StartsWith("标题", StringComparison.Ordinal)
                || trimmed.Equals("HTTP 服务", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            SoftwareIdentity? identity = FromHttpServerHeader(trimmed);
            if (identity is null)
            {
                continue;
            }

            if (identity.HasReliableVersion && identity.Version.Length > 0)
            {
                return identity;
            }

            fallback ??= identity;
        }

        return fallback;
    }

    /// <summary>
    /// 解析形如 `名字/版本` 或 `名字_版本` 的软件 token。
    /// </summary>
    private static SoftwareIdentity? FromSoftwareToken(
        string token,
        Dictionary<string, (string Vendor, string Product)> map,
        string evidence)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        // 分隔符可能是 / 或 _（SSH 用下划线，HTTP 用斜杠）。
        int separator = token.IndexOfAny(new[] { '/', '_' });
        string name = separator > 0 ? token[..separator] : token;
        string rest = separator > 0 && separator + 1 < token.Length
            ? token[(separator + 1)..]
            : string.Empty;

        if (!map.TryGetValue(name, out (string Vendor, string Product) mapped))
        {
            // 认不出就放弃：猜一个产品名会把漏洞误报给完全无关的软件。
            return null;
        }

        string version = ExtractVersion(rest);

        return new SoftwareIdentity
        {
            Vendor = mapped.Vendor,
            Product = mapped.Product,
            Version = version,
            Evidence = evidence.Length > 160 ? evidence[..160] : evidence,
            HasReliableVersion = version.Length > 0
        };
    }

    /// <summary>
    /// 从分隔符之后的剩余部分里取版本号。
    ///
    /// **不能直接取整段**：软件名之后可能夹着构建标记，
    /// 例如 Windows 的 OpenSSH 写成 `OpenSSH_for-Windows_SERVER_9.5`，
    /// 版本是最后的 `9.5`，不是 `for-Windows_SERVER_9.5`。
    ///
    /// 规则：按 `_` / `-` 切开，取**最后一个以数字开头**的段。
    /// `8.9p1` → `8.9p1`；`for-Windows_SERVER_9.5` → `9.5`；`8.9p1_Ubuntu` → `8.9p1`。
    /// </summary>
    private static string ExtractVersion(string rest)
    {
        if (string.IsNullOrWhiteSpace(rest))
        {
            return string.Empty;
        }

        string[] segments = rest.Split('_', '-');

        for (int index = segments.Length - 1; index >= 0; index--)
        {
            string segment = segments[index].Trim();
            if (segment.Length > 0 && char.IsDigit(segment[0]))
            {
                return CleanVersion(segment);
            }
        }

        return string.Empty;
    }

    /// <summary>
    /// 从 WMI 的 Windows 信息提取软件标识。
    ///
    /// `Caption` 给出产品名（`Microsoft Windows Server 2019 Datacenter`），
    /// `Version` 给出 `10.0.17763` —— **只有 build 号，没有修订号**。
    /// NVD 的区间用的是完整版本（如 `10.0.17763.9376`），
    /// 因此这里会把修订号缺失当作"版本不完整"，报告里必须说明这一点。
    /// </summary>
    public static SoftwareIdentity? FromWindows(string? caption, string? version)
    {
        if (string.IsNullOrWhiteSpace(caption))
        {
            return null;
        }

        string lowered = caption.ToLowerInvariant();

        foreach ((string keyword, string product) in WindowsProducts)
        {
            if (!lowered.Contains(keyword, StringComparison.Ordinal))
            {
                continue;
            }

            // 版本优先用 WMI 的 Version；缺失时从 Caption 里找 build 号。
            string resolvedVersion = CleanVersion(version ?? string.Empty);
            if (resolvedVersion.Length == 0)
            {
                Match build = Regex.Match(caption, @"\b(\d{5})\b");
                if (build.Success)
                {
                    resolvedVersion = $"10.0.{build.Groups[1].Value}";
                }
            }

            return new SoftwareIdentity
            {
                Vendor = "microsoft",
                Product = product,
                Version = resolvedVersion,
                Evidence = $"{caption.Trim()} / {version ?? Core.LocalizationService.Get("L.Fingerprint.System.Unknown")}",
                HasReliableVersion = resolvedVersion.Length > 0
            };
        }

        return null;
    }

    /// <summary>
    /// 清理版本串：去掉前缀 `v`、括号补充说明与首尾空白。
    ///
    /// 不做"标准化改写"（例如把 `8.9p1` 改成 `8.9.1`）——
    /// 改写会丢失补丁号信息，导致区间判断出错。
    /// </summary>
    internal static string CleanVersion(string version)
    {
        if (string.IsNullOrWhiteSpace(version))
        {
            return string.Empty;
        }

        string result = version.Trim();

        // 去掉 v / V 前缀（`v1.2.3`）。
        if (result.Length > 1 && (result[0] == 'v' || result[0] == 'V') && char.IsDigit(result[1]))
        {
            result = result[1..];
        }

        // 去掉括号里的补充说明（`1.2.3 (Ubuntu)`）。
        int parenthesis = result.IndexOf('(');
        if (parenthesis > 0)
        {
            result = result[..parenthesis].Trim();
        }

        // 去掉发行版后缀：Ubuntu 的 `8.9p1-3ubuntu0.1` 保留到 `-` 之前。
        // 但 Windows 的 `10.0.17763.9376` 不含 `-`，不受影响。
        int dash = result.IndexOf('-');
        if (dash > 0)
        {
            // 保留 pre-release 标记（alpha/beta/rc）用于比较，其余视为发行版后缀。
            string suffix = result[(dash + 1)..];
            bool isPreRelease = suffix.StartsWith("alpha", StringComparison.OrdinalIgnoreCase)
                || suffix.StartsWith("beta", StringComparison.OrdinalIgnoreCase)
                || suffix.StartsWith("rc", StringComparison.OrdinalIgnoreCase)
                || suffix.StartsWith("pre", StringComparison.OrdinalIgnoreCase);

            if (!isPreRelease)
            {
                result = result[..dash];
            }
        }

        return result.Trim();
    }
}
