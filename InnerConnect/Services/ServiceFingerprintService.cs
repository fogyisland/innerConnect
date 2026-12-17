using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 服务指纹：扫描时抓取开放端口的协议 banner，推断系统与软件版本。
///
/// 设计原则：
/// 1. **只读**：SSH 只等服务器主动发 greeting，HTTP 只发一次 HEAD/GET，不投递任何写操作。
/// 2. **轻量**：每端口读最多 512 字节、超时复用端口扫描的超时，不额外拖慢扫描。
/// 3. **不猜**：抓不到特征就返回空，宁可不标也不编造。
///    端口开着但协议不明（如只开了 3389 却是非 RDP）会如实标为"未识别"。
///
/// 支持的指纹来源：
/// - SSH（22）：greeting 形如 `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1`
///   → 软件版本 + 发行版（Ubuntu / Debian / CentOS 等）
/// - HTTP（80/8080/443/8000/8443 等）：响应头 `Server:` 与 `<title>`
///   → Web 服务器类型 + 页面标题（能看出是 iLO / ESXi / 群晖 / Tomcat 等管理页）
/// - RDP（3389）：发送 TPKT/X.224 连接请求，读协商响应
///   → 判定确实是 RDP；结合证书主题可判断是否 Windows
/// - SMB（445）：读 SMB2 协商响应确认 Windows 文件服务
///
/// ## 本服务产生的文案**不本地化**
///
/// <c>Product</c> / <c>Detail</c> / <c>RawBanner</c> 会拼成
/// <c>HostInfo.Fingerprint</c> 摘要并落库，而 <c>VulnMatcher.ExtractIdentities</c>
/// 要**解析这个摘要**来提取可与漏洞库比对的软件标识
/// （<c>FromSshSummary</c> / <c>FromHttpServerHeader</c>）。
///
/// 翻译摘要会让解析失效——英文界面下扫描的主机「一个漏洞都匹配不上」，
/// 而且不报错。所以这里的设备名（"海康设备"）、服务名（"远程桌面服务"）
/// 一律保持原样，与「模块名」「审计发现标题」同一套约定。
/// </summary>
public sealed class ServiceFingerprintService
{
    /// <summary>单次读取的最大字节数，够覆盖各协议的首包。</summary>
    private const int MaxBannerBytes = 512;

    private static readonly Regex SshBannerRegex = new(
        @"^SSH-(?<proto>[\d.]+)-(?<software>\S+)(?:\s+(?<comments>.+))?$",
        RegexOptions.Compiled);

    /// <summary>
    /// 探测单个端口的服务指纹。
    /// 返回 null 表示没有取到任何可识别特征（端口可能开了但不是该协议）。
    /// </summary>
    public async Task<ServiceFingerprint?> ProbeAsync(
        string host, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        try
        {
            return port switch
            {
                22 => await ProbeSshAsync(host, port, timeoutMs, cancellationToken).ConfigureAwait(false),
                3389 => await ProbeRdpAsync(host, port, timeoutMs, cancellationToken).ConfigureAwait(false),
                445 => await ProbeSmbAsync(host, port, timeoutMs, cancellationToken).ConfigureAwait(false),
                23 => await ProbeTelnetAsync(host, port, timeoutMs, cancellationToken).ConfigureAwait(false),
                80 or 8080 or 8000 or 8888 =>
                    await ProbeHttpAsync(host, port, timeoutMs, false, cancellationToken).ConfigureAwait(false),
                443 or 8443 =>
                    await ProbeHttpAsync(host, port, timeoutMs, true, cancellationToken).ConfigureAwait(false),
                _ => null
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // 用户主动取消：向上抛，由调用方处理。
            throw;
        }
        catch (Exception exception) when (exception is SocketException
                                              or OperationCanceledException
                                              or System.IO.IOException)
        {
            // 超时或连接被拒：说明该端口此刻不可用，不产生指纹。
            return null;
        }
        catch (Exception exception)
        {
            // 指纹只是"锦上添花"，任何解析上的意外都不应该让整台主机被丢弃，
            // 更不能冒出去中断整个扫描（曾因 SMB 响应偏移越界把整轮扫描搞崩）。
            // 这里兜底并留下痕迹：静默吞掉会让同类 bug 永远发现不了。
            System.Diagnostics.Debug.WriteLine(
                $"指纹探测异常 {host}:{port} —— {exception.GetType().Name}: {exception.Message}");
            return null;
        }
    }

    // ===== SSH =====

    /// <summary>
    /// SSH 指纹：服务器在 TCP 建立后**主动**发送 greeting，无需客户端先说话。
    /// 这是最可靠的系统识别来源之一，能直接看到发行版与 OpenSSH 版本。
    /// </summary>
    private static async Task<ServiceFingerprint?> ProbeSshAsync(
        string host, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        string? banner = await ReadServerGreetingAsync(host, port, timeoutMs, cancellationToken)
            .ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(banner))
        {
            return null;
        }

        (string systemType, string product, string detail)? parsed = ParseSshBanner(banner);
        if (parsed is null)
        {
            return null;
        }

        return new ServiceFingerprint
        {
            Port = port,
            Protocol = "SSH",
            SystemType = parsed.Value.systemType,
            Product = parsed.Value.product,
            Version = string.Empty,
            Detail = parsed.Value.detail,
            RawBanner = Truncate(banner.Trim(), 200)
        };
    }

    /// <summary>
    /// 解析 SSH greeting，得到系统类型与展示文案。
    ///
    /// 抽成 internal 纯函数是为了能被单测直接驱动：
    /// 真实 banner 无法在测试里稳定复现（需要一台真的 SSH 服务器），
    /// 而这几个分支的判定方向一旦写反不会抛异常，只会把 Linux 标成 Windows。
    /// </summary>
    internal static (string SystemType, string Product, string Detail)? ParseSshBanner(string banner)
    {
        if (string.IsNullOrWhiteSpace(banner))
        {
            return null;
        }

        Match match = SshBannerRegex.Match(banner.Trim());
        if (!match.Success)
        {
            return null;
        }

        string software = match.Groups["software"].Value;
        string proto = match.Groups["proto"].Value;

        // SSH 注释段（banner 第一行 `SSH-2.0-软件名 注释` 里的注释）常常携带
        // 发行版与构建信息，例如 `Ubuntu-3ubuntu0.1` 或 `for Windows`。
        // 只看软件名会漏掉这些，导致发行版识别不出来、Windows 被判成 Linux。
        string comments = match.Groups["comments"].Value;
        string haystack = string.IsNullOrWhiteSpace(comments)
            ? software
            : $"{software} {comments}";

        string product = ExtractSshProduct(software);
        string distro = DetectDistro(haystack);
        string systemType = ClassifySshSystemType(haystack);

        string detail = string.IsNullOrEmpty(distro)
            ? $"SSH {proto} / {product}"
            : $"SSH {proto} / {product} / {distro}";

        return (systemType, product, detail);
    }

    /// <summary>
    /// 判断 SSH 服务背后的系统类型。
    ///
    /// 顺序不能颠倒：
    /// 1. Windows 的 OpenSSH Server（banner 带 for-Windows）→ Windows；
    /// 2. dropbear 等嵌入式实现 → 网络设备（路由器 / NAS / 摄像头最常见），
    ///    **不能**因为"是 SSH"就归为 Linux——那会把一台路由器显示成 Linux 服务器；
    /// 3. 其余（OpenSSH 等）→ Linux。
    /// </summary>
    internal static string ClassifySshSystemType(string haystack)
    {
        if (IsWindowsSsh(haystack))
        {
            return SystemTypes.Windows;
        }

        // dropbear 是嵌入式 SSH 的事实标准，OpenWrt / 群晖 / 海康等都在用。
        if (haystack.Contains("dropbear", StringComparison.OrdinalIgnoreCase))
        {
            return SystemTypes.NetworkDevice;
        }

        return SystemTypes.Linux;
    }

    /// <summary>
    /// 判断 SSH 是否来自 Windows 的 OpenSSH Server。
    /// 官方构建的 banner 形如 `SSH-2.0-OpenSSH_for-Windows_SERVER_9.5`，
    /// 也有第三方构建写成 `OpenSSH_8.6p1 for Windows`，两种都要识别。
    /// </summary>
    private static bool IsWindowsSsh(string software) =>
        software.Contains("for-windows", StringComparison.OrdinalIgnoreCase)
        || software.Contains("for windows", StringComparison.OrdinalIgnoreCase)
        || software.Contains("_windows", StringComparison.OrdinalIgnoreCase);

    /// <summary>从 SSH software 串里取出产品名（OpenSSH_8.9p1 → OpenSSH 8.9p1）。</summary>
    internal static string ExtractSshProduct(string software)
    {
        // 取第一个下划线前的内容作为产品名，其余作为版本
        int underscore = software.IndexOf('_');
        if (underscore <= 0)
        {
            return software;
        }

        string name = software[..underscore];
        string version = software[(underscore + 1)..];

        // 版本里可能带 p1 补丁号，保留原样。
        return $"{name} {version}";
    }

    /// <summary>从 SSH software 串里识别 Linux 发行版（取不到返回空串）。</summary>
    internal static string DetectDistro(string software)
    {
        // 常见发行版标识（Ubuntu 会带 Ubuntu-3ubuntu0.1 这种后缀）
        (string Keyword, string Name)[] distros =
        {
            ("ubuntu", "Ubuntu"),
            ("debian", "Debian"),
            ("el7", "CentOS 7"),
            ("el8", "RHEL/CentOS 8"),
            ("el9", "RHEL/CentOS 9"),
            ("centos", "CentOS"),
            ("rhel", "RHEL"),
            ("fedora", "Fedora"),
            ("suse", "SUSE"),
            ("alpine", "Alpine"),
            ("freebsd", "FreeBSD"),
            ("openbsd", "OpenBSD"),
            ("synology", "Synology DSM"),
            ("hikvision", "海康设备"),
            ("dahua", "大华设备"),
            ("dropbear", "嵌入式（Dropbear）")
        };

        string lower = software.ToLowerInvariant();
        foreach ((string keyword, string name) in distros)
        {
            if (lower.Contains(keyword, StringComparison.Ordinal))
            {
                return name;
            }
        }

        return string.Empty;
    }

    // ===== HTTP =====

    /// <summary>
    /// HTTP 指纹：发一次 HEAD，读 Server 头与页面标题。
    /// HEAD 比 GET 更轻，且大多数管理界面会返回 Server 头。
    /// TLS 端口用明文探测拿不到内容，这里只尝试明文；
    /// 需要证书信息时由 CertificateScanner 负责（它做真正的 TLS 握手）。
    /// </summary>
    private static async Task<ServiceFingerprint?> ProbeHttpAsync(
        string host, int port, int timeoutMs, bool isTls, CancellationToken cancellationToken)
    {
        // TLS 端口不做 banner 探测：需要完整握手，交给证书扫描模块，
        // 这里返回 null 表示"该端口类型不由本模块识别"，避免误判。
        if (isTls)
        {
            return null;
        }

        string request = $"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: InnerConnect-Fingerprint\r\n\r\n";
        string? response = await SendAndReceiveAsync(
            host, port, Encoding.ASCII.GetBytes(request), timeoutMs, cancellationToken).ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(response))
        {
            return null;
        }

        return BuildHttpFingerprint(port, response);
    }

    /// <summary>
    /// 把一次 HTTP 响应解析成服务指纹。
    ///
    /// Product 必须优先保留原始 Server 头（如 <c>nginx/1.24.0</c>）：
    /// <see cref="VulnMatcher.ExtractIdentities"/> 会用 <c>FromHttpServerHeader(Product)</c>
    /// 提取厂商/产品/版本用于漏洞比对。如果这里写成品类名（如 <c>Nginx</c>），
    /// 版本号会丢失，HTTP 类漏洞的版本区间永远匹配不上。
    /// 品类名放在 Detail 里供界面展示。
    /// </summary>
    internal static ServiceFingerprint? BuildHttpFingerprint(int port, string response)
    {
        // 必须是 HTTP 响应才认定
        if (!response.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string server = ExtractHeader(response, "Server");
        string poweredBy = ExtractHeader(response, "X-Powered-By");
        string title = ExtractTitle(response);

        // 识别常见管理界面 / 中间件
        string product = IdentifyWebProduct(server, poweredBy, title, response);

        List<string> parts = new();
        if (server.Length > 0)
        {
            parts.Add(server);
        }

        if (poweredBy.Length > 0)
        {
            parts.Add(poweredBy);
        }

        if (title.Length > 0)
        {
            parts.Add($"标题「{title}」");
        }

        string detail = parts.Count == 0 ? "HTTP 服务" : "HTTP / " + string.Join(" / ", parts);
        if (product.Length > 0)
        {
            detail = $"{product} / " + detail;
        }

        return new ServiceFingerprint
        {
            Port = port,
            Protocol = "HTTP",
            // 系统类型列只允许四个固定取值（未知 / Windows / Linux / 网络设备 / 其他），
            // 否则分组页的「系统」筛选会多出一堆只出现一次的选项。
            // Web 服务本身判断不出操作系统，统一归到「其他」，具体产品写进 Detail。
            SystemType = SystemTypes.Other,
            // 保留原始 Server 头（含版本号），漏洞比对的 FromHttpServerHeader 依赖它；
            // Server 为空时才退回品类名（没有版本，只用于展示）。
            Product = server.Length > 0 ? server : product,
            Version = string.Empty,
            Detail = detail,
            RawBanner = Truncate(response.Replace("\r\n", " | "), 200)
        };
    }

    /// <summary>
    /// 从 HTTP 响应里识别具体产品（管理界面 / 中间件 / 设备）。
    /// 命中就返回产品名，让「系统类型」列直接显示设备种类。
    /// </summary>
    internal static string IdentifyWebProduct(string server, string poweredBy, string title, string response)
    {
        string haystack = $"{server} {poweredBy} {title} {response}".ToLowerInvariant();

        (string Keyword, string Name)[] products =
        {
            // 虚拟化 / 存储管理界面
            ("esxi", "VMware ESXi"),
            ("vmware", "VMware"),
            ("proxmox", "Proxmox VE"),
            ("synology", "Synology DSM"),
            ("diskstation", "Synology DSM"),
            ("qnap", "QNAP"),
            ("truenas", "TrueNAS"),
            ("freenas", "FreeNAS"),
            ("unraid", "Unraid"),

            // 服务器 / 带外管理
            ("ilo", "HP iLO"),
            ("idrac", "Dell iDRAC"),
            ("imm", "Lenovo IMM"),
            ("ipmi", "IPMI/BMC"),
            ("supermicro", "Supermicro IPMI"),

            // 网络设备 / 安全设备
            ("routeros", "MikroTik RouterOS"),
            ("mikrotik", "MikroTik"),
            ("huawei", "华为设备"),
            ("h3c", "H3C 设备"),
            ("fortinet", "Fortinet"),
            ("fortigate", "FortiGate"),
            ("sangfor", "深信服设备"),
            ("cisco", "Cisco 设备"),
            ("tp-link", "TP-Link"),
            ("openwrt", "OpenWrt"),
            ("padavan", "Padavan 路由"),

            // 中间件
            ("tomcat", "Tomcat"),
            ("jetty", "Jetty"),
            ("weblogic", "WebLogic"),
            ("jboss", "JBoss"),
            ("wildfly", "WildFly"),
            ("apache", "Apache httpd"),
            ("nginx", "Nginx"),
            ("iis", "IIS"),
            ("microsoft-iis", "IIS"),
            ("express", "Node.js Express"),
            ("gunicorn", "Gunicorn"),
            ("werkzeug", "Flask/Werkzeug"),
            ("php", "PHP"),
            ("jenkins", "Jenkins"),
            ("gitlab", "GitLab"),
            ("grafana", "Grafana"),
            ("zabbix", "Zabbix"),
            ("nacos", "Nacos"),
            ("spring", "Spring Boot"),

            // 打印机
            ("hp laserjet", "HP 打印机"),
            ("epson", "Epson 打印机"),
            ("canon", "Canon 打印机"),
            ("brother", "Brother 打印机"),
            ("kyocera", "Kyocera 打印机")
        };

        foreach ((string keyword, string name) in products)
        {
            if (haystack.Contains(keyword, StringComparison.Ordinal))
            {
                return name;
            }
        }

        return string.Empty;
    }

    internal static string ExtractHeader(string response, string name)
    {
        string[] lines = response.Split('\n');
        foreach (string line in lines)
        {
            int colon = line.IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            if (line[..colon].Trim().Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return line[(colon + 1)..].Trim();
            }
        }

        return string.Empty;
    }

    internal static string ExtractTitle(string response)
    {
        Match match = Regex.Match(response, @"<title[^>]*>(?<t>[^<]{0,80})</title>",
            RegexOptions.IgnoreCase);
        return match.Success ? match.Groups["t"].Value.Trim() : string.Empty;
    }

    // ===== RDP =====

    /// <summary>
    /// RDP 指纹：发送 TPKT + X.224 Connection Request（带 RDP 协商请求）。
    /// 服务器返回 X.224 Connection Confirm 即确认为 RDP；
    /// 再根据协商响应里是否选了 TLS/ CredSSP 判断安全层。
    ///
    /// 只做协商，不进行认证，因此不会触发登录失败计数。
    /// </summary>
    private static async Task<ServiceFingerprint?> ProbeRdpAsync(
        string host, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        byte[] request = BuildRdpNegotiationRequest();
        byte[]? response = await SendAndReceiveBytesAsync(
            host, port, request, timeoutMs, cancellationToken).ConfigureAwait(false);

        if (response is null || response.Length < 11)
        {
            return null;
        }

        // TPKT 头：03 00 <len_hi> <len_lo>，X.224：长度 + 0xD0（Connection Confirm）
        if (response[0] != 0x03 || response[5] != 0xD0)
        {
            return null;
        }

        // 协商响应在 X.224 之后（偏移 11 起）：type(1) + flags(1) + length(2) + selectedProtocol(4)
        string security = "标准 RDP 安全层";
        if (response.Length >= 19 && response[11] == 0x02)
        {
            uint selectedProtocol = (uint)(response[15] | (response[16] << 8) | (response[17] << 16) | (response[18] << 24));
            security = selectedProtocol switch
            {
                0 => "RDP 标准安全层",
                1 => "TLS",
                2 => "CredSSP/NLA",
                4 => "RDSTLS",
                8 => "CredSSP 混合",
                _ => $"协议 0x{selectedProtocol:X}"
            };
        }

        return new ServiceFingerprint
        {
            Port = port,
            Protocol = "RDP",
            // RDP 服务几乎可以确定是 Windows（少数 Linux xrdp 也支持，但会带不同 banner）
            SystemType = SystemTypes.Windows,
            Product = "远程桌面服务",
            Version = security,
            Detail = $"RDP / {security}",
            RawBanner = $"TPKT {response[0]:X2} {response[1]:X2} {response[2]:X2} {response[3]:X2} / X.224 {response[5]:X2}"
        };
    }

    /// <summary>
    /// 构造最小 RDP 连接请求：
    /// TPKT(4) + X.224 CR(7) + RDP Negotiation Request(8)，请求 TLS | CredSSP。
    /// </summary>
    private static byte[] BuildRdpNegotiationRequest() =>
        new byte[]
        {
            // TPKT
            0x03, 0x00, 0x00, 0x13,
            // X.224 Connection Request
            0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00,
            // RDP Negotiation Request
            0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00
        };

    // ===== SMB =====

    /// <summary>
    /// SMB 指纹：发 SMB2 NEGOTIATE，确认 445 确实是 SMB 文件服务。
    /// 只做协商，不建立会话、不认证，因此不会产生登录失败。
    /// </summary>
    private static async Task<ServiceFingerprint?> ProbeSmbAsync(
        string host, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        // 报文构造与响应校验都复用 ExposureScanner 里已验证的实现。
        // 自己再写一份必然漂移：这里的初版就漏了 SMB2 头 StructureSize、
        // 且在越界偏移写方言，直接把 445 探测变成抛异常。
        byte[] request = ExposureScanner.BuildSmb2Negotiate();
        byte[]? response = await SendAndReceiveBytesAsync(
            host, port, request, timeoutMs, cancellationToken).ConfigureAwait(false);

        if (response is null || !ExposureScanner.IsSmb2NegotiateResponse(response))
        {
            return null;
        }

        string dialectText = DescribeSmbDialect(response);

        return new ServiceFingerprint
        {
            Port = port,
            Protocol = "SMB",
            SystemType = SystemTypes.Windows,
            Product = "SMB 文件共享",
            Version = dialectText,
            Detail = $"SMB 协商成功 / {dialectText}",
            RawBanner = $"SMB2 协商响应 {response.Length} 字节"
        };
    }

    /// <summary>
    /// 把 SMB2 协商响应里的 DialectRevision 翻译成可读文本。
    ///
    /// 抽成纯函数是为了能被单测驱动：真实响应需要一台开了 445 的主机，
    /// 而这里的偏移一旦写错（把 SecurityMode 当成 Dialect）不会抛异常，
    /// 只会让「系统类型」列显示成 SMB 0x0001 这类无意义的值。
    /// </summary>
    internal static string DescribeSmbDialect(byte[] response)
    {
        // 协商体按 MS-SMB2 2.2.4：+0 StructureSize(2) +2 SecurityMode(2) +4 DialectRevision(2)
        // dialect 在 BodyOffset+4/+5，+2/+3 是 SecurityMode。
        const int BodyOffset = 4 + 64;
        int dialect = response[BodyOffset + 4] | (response[BodyOffset + 5] << 8);

        return dialect switch
        {
            0x0202 => "SMB 2.0.2",
            0x0210 => "SMB 2.1",
            0x0300 => "SMB 3.0",
            0x0302 => "SMB 3.0.2",
            0x0311 => "SMB 3.1.1",
            _ => $"SMB 0x{dialect:X4}"
        };
    }

    // ===== Telnet =====

    /// <summary>
    /// Telnet 指纹：服务端连上后会先发 IAC（0xFF）选项协商字节。
    /// 收到以 0xFF 开头的响应即确认为 Telnet 服务。
    ///
    /// 注意：很多设备把 23 端口当成管理 CLI 入口（交换机 / 路由器 / 防火墙），
    /// 这类设备通常是嵌入式系统，因此系统类型归到「网络设备」而不是猜 Windows/Linux。
    /// </summary>
    private static async Task<ServiceFingerprint?> ProbeTelnetAsync(
        string host, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        byte[]? greeting = await ReadServerGreetingBytesAsync(host, port, timeoutMs, cancellationToken)
            .ConfigureAwait(false);

        if (greeting is null || greeting.Length == 0)
        {
            return null;
        }

        // Telnet 选项协商固定以 IAC(0xFF) 开头；纯文本提示（如 "login:"）不算。
        if (greeting[0] != 0xFF)
        {
            return null;
        }

        // 从协商字节里粗判后续是否有文本提示（部分设备在协商后直接发 banner）。
        string ascii = new(greeting
            .Where(b => b is >= 0x20 and < 0x7F || b is (byte)'\r' or (byte)'\n')
            .Select(b => (char)b)
            .ToArray());
        string hint = ascii.Replace("\r", " ").Replace("\n", " ").Trim();
        hint = Regex.Replace(hint, @"\s{2,}", " ");

        return new ServiceFingerprint
        {
            Port = port,
            Protocol = "Telnet",
            SystemType = SystemTypes.NetworkDevice,
            Product = "Telnet 服务",
            Version = string.Empty,
            Detail = hint.Length > 0 ? $"Telnet / 提示「{Truncate(hint, 60)}」" : "Telnet（明文协议）",
            RawBanner = $"IAC 协商 {greeting.Length} 字节"
        };
    }

    // ===== 底层收发 =====

    /// <summary>只读服务器主动发来的 greeting（用于 SSH，不需客户端先说话）。</summary>
    private static async Task<string?> ReadServerGreetingAsync(
        string host, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        byte[]? bytes = await ReadServerGreetingBytesAsync(host, port, timeoutMs, cancellationToken)
            .ConfigureAwait(false);
        return bytes is null ? null : Encoding.ASCII.GetString(bytes);
    }

    /// <summary>
    /// 只读服务器主动发来的首包字节（用于 SSH / Telnet，客户端不需先说话）。
    ///
    /// 等待必须带上限：Telnet 服务在协商后往往不主动发文本，
    /// 若一直等会白占一个并发槽位直到超时。
    /// </summary>
    private static async Task<byte[]?> ReadServerGreetingBytesAsync(
        string host, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        // 给一半预算即可：首包要么立刻来，要么就是没有。
        timeout.CancelAfter(Math.Max(300, timeoutMs / 2));

        using TcpClient client = new();
        await client.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        using NetworkStream stream = client.GetStream();

        byte[] buffer = new byte[MaxBannerBytes];
        int read = await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false);
        return read <= 0 ? null : buffer.Take(read).ToArray();
    }

    private static async Task<string?> SendAndReceiveAsync(
        string host, int port, byte[] payload, int timeoutMs, CancellationToken cancellationToken)
    {
        byte[]? bytes = await SendAndReceiveBytesAsync(host, port, payload, timeoutMs, cancellationToken)
            .ConfigureAwait(false);
        return bytes is null ? null : Encoding.UTF8.GetString(bytes);
    }

    /// <summary>发送 payload 并读取一次响应（最多 512 字节）。</summary>
    private static async Task<byte[]?> SendAndReceiveBytesAsync(
        string host, int port, byte[] payload, int timeoutMs, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(timeoutMs);

        using TcpClient client = new();
        await client.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);

        using NetworkStream stream = client.GetStream();
        await stream.WriteAsync(payload, timeout.Token).ConfigureAwait(false);
        await stream.FlushAsync(timeout.Token).ConfigureAwait(false);

        byte[] buffer = new byte[MaxBannerBytes];
        int read = await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false);
        if (read <= 0)
        {
            return null;
        }

        return buffer.Take(read).ToArray();
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max] + "…";
}

/// <summary>单个端口的服务指纹结果。</summary>
public sealed class ServiceFingerprint
{
    public int Port { get; init; }

    /// <summary>协议名：SSH / HTTP / RDP / SMB。</summary>
    public string Protocol { get; init; } = string.Empty;

    /// <summary>推断出的系统或设备类型，直接写入「系统类型」列。</summary>
    public string SystemType { get; init; } = string.Empty;

    /// <summary>产品名，如 OpenSSH / nginx / SMB 文件共享。</summary>
    public string Product { get; init; } = string.Empty;

    /// <summary>版本或安全层，如 2.0、TLS、CredSSP/NLA。</summary>
    public string Version { get; init; } = string.Empty;

    /// <summary>供界面展示的一行摘要。</summary>
    public string Detail { get; init; } = string.Empty;

    /// <summary>原始 banner 片段，便于排查误判。</summary>
    public string RawBanner { get; init; } = string.Empty;
}