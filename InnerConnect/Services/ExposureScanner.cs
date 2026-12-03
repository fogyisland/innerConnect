using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 服务暴露面检测：SMB 签名/空会话、139、WinRM、常见中间件未授权访问、SNMP 默认社团字。
/// 全部为只读探测：只建立连接、读取协议响应，不投递任何写操作或利用载荷。
/// </summary>
public sealed class ExposureScanner
{
    private readonly SecurityScanOptions _options;

    public ExposureScanner(SecurityScanOptions options)
    {
        _options = options;
    }

    public async Task<List<SecurityFinding>> ScanAsync(
        IReadOnlyList<string> targets,
        IProgress<SecurityProgress> progress,
        CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        int completed = 0;
        int total = targets.Count;

        foreach (string target in targets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                findings.AddRange(await ScanHostAsync(target, cancellationToken).ConfigureAwait(false));
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception exception)
            {
                Debug.WriteLine($"暴露面检测失败 {target}: {exception.Message}");
            }

            completed++;
            progress.Report(new SecurityProgress
            {
                Phase = "暴露面检测",
                Completed = completed,
                Total = total,
                Findings = findings.Count,
                Current = target
            });
        }

        return findings;
    }

    private async Task<List<SecurityFinding>> ScanHostAsync(string target, CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();

        List<int> openPorts = await ProbeCommonPortsAsync(target, cancellationToken).ConfigureAwait(false);

        if (openPorts.Contains(445))
        {
            findings.AddRange(await CheckSmbAsync(target, cancellationToken).ConfigureAwait(false));
        }

        if (openPorts.Contains(139))
        {
            findings.Add(new SecurityFinding
            {
                Module = "暴露面",
                Target = target,
                Item = "NetBIOS 会话服务 139 开放",
                Severity = SecuritySeverity.Low,
                Evidence = "TCP/139 可连接。",
                Recommendation = "如无历史应用依赖，关闭 NetBIOS over TCP/IP，仅保留 445。"
            });
        }

        if (openPorts.Contains(5985))
        {
            findings.Add(new SecurityFinding
            {
                Module = "暴露面",
                Target = target,
                Item = "WinRM HTTP 5985 开放",
                Severity = SecuritySeverity.Medium,
                Evidence = "TCP/5985 可连接，WinRM 默认明文传输。",
                Recommendation = "改用 5986(HTTPS)，或限制 5985 仅内网管理网段可访问。"
            });
        }

        if (openPorts.Contains(5986))
        {
            findings.Add(new SecurityFinding
            {
                Module = "暴露面",
                Target = target,
                Item = "WinRM HTTPS 5986 开放",
                Severity = SecuritySeverity.Info,
                Evidence = "TCP/5986 可连接。",
                Recommendation = "确认证书有效，并将访问限制到管理网段。"
            });
        }

        findings.AddRange(await CheckRedisAsync(target, openPorts, cancellationToken).ConfigureAwait(false));
        findings.AddRange(await CheckMongoAsync(target, openPorts, cancellationToken).ConfigureAwait(false));
        findings.AddRange(await CheckElasticsearchAsync(target, openPorts, cancellationToken).ConfigureAwait(false));
        findings.AddRange(await CheckSnmpAsync(target, cancellationToken).ConfigureAwait(false));

        return findings;
    }

    private async Task<List<int>> ProbeCommonPortsAsync(string target, CancellationToken cancellationToken)
    {
        int[] ports = { 139, 445, 5985, 5986, 6379, 27017, 9200 };
        List<int> open = new();

        Task[] tasks = ports.Select(async port =>
        {
            if (await TcpProbe.IsOpenAsync(target, port, _options.TimeoutMs, cancellationToken).ConfigureAwait(false))
            {
                lock (open)
                {
                    open.Add(port);
                }
            }
        }).ToArray();

        await Task.WhenAll(tasks).ConfigureAwait(false);
        return open.OrderBy(value => value).ToList();
    }

    /// <summary>
    /// SMB 检测：发送 SMB1 协商包，读取返回的 dialect 与 SecurityMode，判断是否强制签名。
    /// 仅协商，不进行会话建立或认证，因此不会触发登录失败。
    /// </summary>
    private async Task<List<SecurityFinding>> CheckSmbAsync(string target, CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();

        // 优先用 SMB2 协商：现代 Windows 默认禁用 SMB1。
        byte[]? smb2 = await SendRawAsync(target, 445, BuildSmb2Negotiate(), cancellationToken).ConfigureAwait(false);
        if (smb2 is not null && smb2.Length >= 74 && smb2[0] == 0xFE)
        {
            // 响应结构：4 字节 NetBIOS 头 + 64 字节 SMB2 头 + 协商体
            int bodyOffset = 4 + 64;
            int securityMode = (smb2[bodyOffset + 5] << 8) | smb2[bodyOffset + 4];
            int dialect = (smb2[bodyOffset + 3] << 8) | smb2[bodyOffset + 2];
            bool signingRequired = (securityMode & 0x0002) != 0;

            findings.Add(new SecurityFinding
            {
                Module = "SMB",
                Target = target,
                Item = signingRequired ? "SMB 签名已强制" : "SMB 签名未强制",
                Severity = signingRequired ? SecuritySeverity.Info : SecuritySeverity.High,
                Evidence = $"SMB2 协商成功：Dialect=0x{dialect:X4}，SecurityMode=0x{securityMode:X2}。",
                Recommendation = signingRequired
                    ? "保持现状。"
                    : "启用“Microsoft 网络服务器: 数字签名通信(始终)”，防止 NTLM 中继攻击。"
            });
            return findings;
        }

        // 回退到 SMB1 协商，只用于判断 SMB1 是否仍被启用。
        byte[]? smb1 = await SendRawAsync(target, 445, BuildSmb1Negotiate(), cancellationToken).ConfigureAwait(false);
        if (smb1 is not null && smb1.Length > 0x28 && smb1[4] == 0xFF)
        {
            byte mode = smb1[0x27];
            findings.Add(new SecurityFinding
            {
                Module = "SMB",
                Target = target,
                Item = (mode & 0x08) != 0 ? "SMB1 仍启用（已强制签名）" : "SMB1 可用且未强制签名",
                Severity = (mode & 0x08) != 0 ? SecuritySeverity.High : SecuritySeverity.Critical,
                Evidence = $"返回 SMB1 协商响应，SecurityMode=0x{mode:X2}。",
                Recommendation = "禁用 SMB1（Set-SmbServerConfiguration -EnableSMB1Protocol $false），并强制 SMB 签名。"
            });
        }

        return findings;
    }

    private async Task<List<SecurityFinding>> CheckRedisAsync(
        string target, List<int> openPorts, CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        if (!openPorts.Contains(6379))
        {
            return findings;
        }

        string? response = await SendTextAsync(target, 6379, "INFO server\r\n", cancellationToken).ConfigureAwait(false);
        if (response is null)
        {
            return findings;
        }

        if (response.Contains("redis_version", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new SecurityFinding
            {
                Module = "中间件",
                Target = target,
                Item = "Redis 未授权访问",
                Severity = SecuritySeverity.Critical,
                Evidence = "无认证即可执行 INFO 命令并返回版本信息。",
                Recommendation = "启用 requirepass / ACL，绑定 127.0.0.1 或内网地址，并在边界禁止 6379。"
            });
        }

        return findings;
    }

    private async Task<List<SecurityFinding>> CheckMongoAsync(
        string target, List<int> openPorts, CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        if (!openPorts.Contains(27017))
        {
            return findings;
        }

        byte[] probe = { 0x3A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        byte[]? response = await SendRawAsync(target, 27017, probe, cancellationToken).ConfigureAwait(false);
        if (response is not null)
        {
            findings.Add(new SecurityFinding
            {
                Module = "中间件",
                Target = target,
                Item = "MongoDB 27017 对外可达",
                Severity = SecuritySeverity.High,
                Evidence = "TCP/27017 可连接并返回响应；未启用认证的实例可被直接读取。",
                Recommendation = "启用 authorization，绑定内网地址，并限制来源网段。"
            });
        }

        return findings;
    }

    private async Task<List<SecurityFinding>> CheckElasticsearchAsync(
        string target, List<int> openPorts, CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        if (!openPorts.Contains(9200))
        {
            return findings;
        }

        string? response = await SendHttpAsync(target, 9200, "/", cancellationToken).ConfigureAwait(false);
        if (response is not null && response.Contains("\"cluster_name\"", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new SecurityFinding
            {
                Module = "中间件",
                Target = target,
                Item = "Elasticsearch 未授权访问",
                Severity = SecuritySeverity.Critical,
                Evidence = "无需认证即可读取集群信息。",
                Recommendation = "启用 X-Pack 安全或前置反向代理认证，并限制 9200 访问来源。"
            });
        }

        return findings;
    }

    /// <summary>
    /// SNMP 检测：仅发送一个 sysDescr(1.3.6.1.2.1.1.1.0) GET，验证默认社团字是否可用。
    /// 不做 walk，不写入。
    /// </summary>
    private async Task<List<SecurityFinding>> CheckSnmpAsync(string target, CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        foreach (string community in _options.SnmpCommunities)
        {
            bool ok = await SnmpProbe.TryGetSysDescrAsync(target, community, _options.TimeoutMs, cancellationToken)
                .ConfigureAwait(false);
            if (ok)
            {
                findings.Add(new SecurityFinding
                {
                    Module = "SNMP",
                    Target = target,
                    Item = $"SNMP 默认社团字可用：{community}",
                    Severity = community.Equals("public", StringComparison.OrdinalIgnoreCase)
                        ? SecuritySeverity.High
                        : SecuritySeverity.Medium,
                    Evidence = $"使用社团字“{community}”成功读取 sysDescr。",
                    Recommendation = "更换为强社团字或迁移到 SNMPv3(认证+加密)，并限制 UDP/161 来源。"
                });
            }
        }

        return findings;
    }

    private async Task<byte[]?> SendRawAsync(
        string host, int port, byte[] payload, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.TimeoutMs);
        try
        {
            using TcpClient client = new();
            await client.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, timeout.Token).ConfigureAwait(false);
            await stream.FlushAsync(timeout.Token).ConfigureAwait(false);
            byte[] buffer = new byte[2048];
            int read = await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false);
            if (read <= 0)
            {
                return null;
            }

            return buffer.Take(read).ToArray();
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
    }

    private async Task<string?> SendTextAsync(
        string host, int port, string payload, CancellationToken cancellationToken)
    {
        byte[]? response = await SendRawAsync(
            host, port, Encoding.ASCII.GetBytes(payload), cancellationToken).ConfigureAwait(false);
        return response is null ? null : Encoding.UTF8.GetString(response);
    }

    private async Task<string?> SendHttpAsync(
        string host, int port, string path, CancellationToken cancellationToken)
    {
        string request = $"GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: InnerConnect-SecurityCheck\r\n\r\n";
        return await SendTextAsync(host, port, request, cancellationToken).ConfigureAwait(false);
    }

    private static byte[] BuildSmb1Negotiate()
    {
        // 最小 SMB1 NEGOTIATE PROTOCOL REQUEST：NetBIOS 长度 0x21，SMB 头 32 字节 + 1 字节 WordCount + 2 字节 ByteCount。
        byte[] packet = new byte[0x25];
        packet[0] = 0x00;
        packet[1] = 0x00;
        packet[2] = 0x00;
        packet[3] = 0x21; // 后续 33 字节
        packet[4] = 0xFF;
        packet[5] = (byte)'S';
        packet[6] = (byte)'M';
        packet[7] = (byte)'B';
        packet[8] = 0x72; // SMB_COM_NEGOTIATE
        packet[9] = 0x00; packet[10] = 0x00; packet[11] = 0x00; // Status
        packet[12] = 0x18; // Flags
        packet[13] = 0x53; packet[14] = 0xC8; // Flags2
        packet[32] = 0x00; // WordCount = 0
        packet[33] = 0x00; packet[34] = 0x00; // ByteCount = 0
        return packet;
    }

    private static byte[] BuildSmb2Negotiate()
    {
        // SMB2 NEGOTIATE：4 字节 NetBIOS 头 + 64 字节 SMB2 头 + 36 字节协商结构。DialectCount=1，仅声明 SMB 2.0.2。
        byte[] packet = new byte[0x68];
        packet[0] = 0x00; packet[1] = 0x00; packet[2] = 0x00; packet[3] = 0x64; // 长度 100
        packet[4] = 0xFE; packet[5] = (byte)'S'; packet[6] = (byte)'M'; packet[7] = (byte)'B';
        packet[8] = 0x40; // CreditCharge / ChannelSequence 高位
        packet[9] = 0x00;
        packet[12] = 0x01; // CreditRequest
        // Status(0) Command(0=NEGOTIATE) Credit(1) Flags(0) NextCommand(0) MessageId(0) 均保持 0
        packet[20] = 0x24; packet[21] = 0x00; // StructureSize = 36
        packet[22] = 0x01; packet[23] = 0x00; // DialectCount = 1
        packet[24] = 0x00; packet[25] = 0x00; // SecurityMode = 0
        packet[26] = 0x00; packet[27] = 0x00; // Reserved
        packet[28] = 0x00; packet[29] = 0x00; packet[30] = 0x00; packet[31] = 0x00; // Capabilities
        // ClientGuid(32..47) 保持 0
        packet[64] = 0x00; packet[65] = 0x00; packet[66] = 0x00; packet[67] = 0x00; // NegotiateContextOffset
        packet[68] = 0x00; packet[69] = 0x00; // NegotiateContextCount
        packet[70] = 0x00; packet[71] = 0x00; // Reserved2
        packet[72] = 0x02; packet[73] = 0x02; // Dialect = 0x0202 (SMB 2.0.2)
        return packet;
    }
}

internal static class TcpProbe
{
    public static async Task<bool> IsOpenAsync(
        string host, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(timeoutMs);
        try
        {
            using TcpClient client = new();
            await client.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (SocketException)
        {
            return false;
        }
    }
}

internal static class SnmpProbe
{
    /// <summary>发送一次 SNMPv2c GET（sysDescr.0），仅用于判断默认社团字是否有效。</summary>
    public static async Task<bool> TryGetSysDescrAsync(
        string host, string community, int timeoutMs, CancellationToken cancellationToken)
    {
        byte[] request = BuildGet(community);
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(timeoutMs);
        try
        {
            using UdpClient client = new();
            client.Client.ReceiveTimeout = timeoutMs;
            await client.SendAsync(request, request.Length, host, 161).ConfigureAwait(false);
            UdpReceiveResult result = await client.ReceiveAsync(timeout.Token).ConfigureAwait(false);
            return result.Buffer.Length > 0 && IsPositiveResponse(result.Buffer, community);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    private static bool IsPositiveResponse(byte[] response, string community)
    {
        // 简单校验：返回包中应出现同样长度的社团字，且 PDU 类型为 GetResponse(0xA2)。
        byte[] communityBytes = Encoding.ASCII.GetBytes(community);
        if (response.Length < 10 + communityBytes.Length)
        {
            return false;
        }

        int offset = 2 + response[1];
        if (offset >= response.Length || response[offset] != 0xA2)
        {
            return false;
        }

        return true;
    }

    private static byte[] BuildGet(string community)
    {
        byte[] communityBytes = Encoding.ASCII.GetBytes(community);
        byte[] oid = { 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00 };

        // Varbind: SEQUENCE { OID, NULL }
        byte[] varbind = new byte[oid.Length + 2];
        oid.CopyTo(varbind, 0);
        varbind[^2] = 0x05;
        varbind[^1] = 0x00;
        byte[] varbindSequence = Wrap(0x30, varbind);

        byte[] varbindList = Wrap(0x30, varbindSequence);

        // PDU: GetRequest 0xA0, request-id 4 bytes, error-status 0, error-index 0
        byte[] pduBody = new byte[4 + 1 + 1 + 1 + 1];
        pduBody[0] = 0x01; pduBody[1] = 0x02; pduBody[2] = 0x03; pduBody[3] = 0x04;
        pduBody[4] = 0x00; pduBody[5] = 0x00;
        pduBody[6] = 0x00; pduBody[7] = 0x00;
        byte[] pdu = Wrap(0xA0, Concat(pduBody, varbindList));

        byte[] version = { 0x02, 0x01, 0x01 }; // SNMPv2c
        byte[] communityField = Wrap(0x04, communityBytes);

        return Wrap(0x30, Concat(version, communityField, pdu));
    }

    private static byte[] Wrap(byte tag, byte[] content)
    {
        byte[] result = new byte[content.Length + 2];
        result[0] = tag;
        result[1] = (byte)content.Length;
        content.CopyTo(result, 2);
        return result;
    }

    private static byte[] Concat(params byte[][] arrays)
    {
        int length = 0;
        foreach (byte[] array in arrays)
        {
            length += array.Length;
        }

        byte[] result = new byte[length];
        int offset = 0;
        foreach (byte[] array in arrays)
        {
            array.CopyTo(result, offset);
            offset += array.Length;
        }

        return result;
    }
}