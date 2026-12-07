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
                Phase = Core.LocalizationService.Get("L.ScanPhase.Exposure"),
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
                Item = Core.LocalizationService.Get("L.Exposure.Netbios.Item"),
                Severity = SecuritySeverity.Low,
                Evidence = Core.LocalizationService.Get("L.Exposure.Netbios.Evidence"),
                Recommendation = Core.LocalizationService.Get("L.Exposure.Netbios.Recommendation"),
                IsUncertain = false
            });
        }

        if (openPorts.Contains(5985))
        {
            findings.Add(new SecurityFinding
            {
                Module = "暴露面",
                Target = target,
                Item = Core.LocalizationService.Get("L.Exposure.WinRmHttp.Item"),
                Severity = SecuritySeverity.Medium,
                Evidence = Core.LocalizationService.Get("L.Exposure.WinRmHttp.Evidence"),
                Recommendation = Core.LocalizationService.Get("L.Exposure.WinRmHttp.Recommendation"),
                IsUncertain = false
            });
        }

        if (openPorts.Contains(5986))
        {
            findings.Add(new SecurityFinding
            {
                Module = "暴露面",
                Target = target,
                Item = Core.LocalizationService.Get("L.Exposure.WinRmHttps.Item"),
                Severity = SecuritySeverity.Info,
                Evidence = Core.LocalizationService.Get("L.Exposure.WinRmHttps.Evidence"),
                Recommendation = Core.LocalizationService.Get("L.Exposure.WinRmHttps.Recommendation"),
                IsUncertain = false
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
        if (smb2 is not null && IsSmb2NegotiateResponse(smb2))
        {
            // 响应结构：4 字节 NetBIOS 头 + 64 字节 SMB2 头 + 协商体
            // 协商体按 MS-SMB2 2.2.4：
            //   +0 StructureSize(2)  +2 SecurityMode(2)  +4 DialectRevision(2)
            int bodyOffset = 4 + 64;
            int securityMode = smb2[bodyOffset + 2] | (smb2[bodyOffset + 3] << 8);
            int dialect = smb2[bodyOffset + 4] | (smb2[bodyOffset + 5] << 8);
            bool signingRequired = (securityMode & 0x0002) != 0;

            findings.Add(new SecurityFinding
            {
                Module = "SMB",
                Target = target,
                Item = Core.LocalizationService.Get(signingRequired
                    ? "L.Exposure.SmbSigningRequired.Item"
                    : "L.Exposure.SmbSigningNotRequired.Item"),
                Severity = signingRequired ? SecuritySeverity.Info : SecuritySeverity.High,
                Evidence = Core.LocalizationService.Format(
                    "L.Exposure.SmbSigning.Evidence", dialect, securityMode),
                Recommendation = Core.LocalizationService.Get(signingRequired
                    ? "L.Exposure.SmbSigning.RecKeep"
                    : "L.Exposure.SmbSigning.RecEnable"),
                IsUncertain = false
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
                Item = Core.LocalizationService.Get((mode & 0x08) != 0
                    ? "L.Exposure.Smb1Signed.Item"
                    : "L.Exposure.Smb1Unsigned.Item"),
                Severity = (mode & 0x08) != 0 ? SecuritySeverity.High : SecuritySeverity.Critical,
                Evidence = Core.LocalizationService.Format("L.Exposure.Smb1.Evidence", mode),
                Recommendation = Core.LocalizationService.Get("L.Exposure.Smb1.Recommendation"),
                IsUncertain = false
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
                Item = Core.LocalizationService.Get("L.Exposure.RedisOpen.Item"),
                Severity = SecuritySeverity.Critical,
                Evidence = Core.LocalizationService.Get("L.Exposure.RedisOpen.Evidence"),
                Recommendation = Core.LocalizationService.Get("L.Exposure.RedisOpen.Recommendation"),
                IsUncertain = false
            });
        }
        else if (response.Contains("NOAUTH", StringComparison.OrdinalIgnoreCase))
        {
            // 已启用认证，属于正常状态，不产生发现。
        }
        else
        {
            // 既不是 INFO 输出、也不是 NOAUTH：可能是别的服务占用了 6379，
            // 或者响应被截断。不能当作"没问题"，要让用户知道这项没查清。
            findings.Add(new SecurityFinding
            {
                Module = "中间件",
                Target = target,
                Item = Core.LocalizationService.Get("L.Exposure.RedisUnknown.Item"),
                Severity = SecuritySeverity.Info,
                Evidence = Core.LocalizationService.Format(
                    "L.Exposure.RedisUnknown.Evidence", response.Length),
                Recommendation = Core.LocalizationService.Get(
                    "L.Exposure.RedisUnknown.Recommendation"),
                IsUncertain = false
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
        if (response is not null && response.Length > 0)
        {
            findings.Add(new SecurityFinding
            {
                Module = "中间件",
                Target = target,
                Item = Core.LocalizationService.Get("L.Exposure.MongoReachable.Item"),
                Severity = SecuritySeverity.Medium,
                Evidence = Core.LocalizationService.Format(
                    "L.Exposure.MongoReachable.Evidence", response.Length),
                Recommendation = Core.LocalizationService.Get(
                    "L.Exposure.MongoReachable.Recommendation"),
                IsUncertain = false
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
        if (response is null)
        {
            return findings;
        }

        if (response.Contains("\"cluster_name\"", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new SecurityFinding
            {
                Module = "中间件",
                Target = target,
                Item = Core.LocalizationService.Get("L.Exposure.EsOpen.Item"),
                Severity = SecuritySeverity.Critical,
                Evidence = Core.LocalizationService.Get("L.Exposure.EsOpen.Evidence"),
                Recommendation = Core.LocalizationService.Get("L.Exposure.EsOpen.Recommendation"),
                IsUncertain = false
            });
        }
        else if (response.Contains(" 401 ", StringComparison.Ordinal)
            || response.Contains(" 403 ", StringComparison.Ordinal))
        {
            // 已启用认证，属于正常状态。
        }
        else
        {
            // 返回了 HTTP 但内容对不上（可能是别的前端 / 代理），
            // 不要当成"已加固"，明确标出未得出结论。
            findings.Add(new SecurityFinding
            {
                Module = "中间件",
                Target = target,
                Item = Core.LocalizationService.Get("L.Exposure.EsUnknown.Item"),
                Severity = SecuritySeverity.Info,
                Evidence = Core.LocalizationService.Get("L.Exposure.EsUnknown.Evidence"),
                Recommendation = Core.LocalizationService.Get("L.Exposure.EsUnknown.Recommendation"),
                IsUncertain = false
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
                    Item = Core.LocalizationService.Format(
                        "L.Exposure.SnmpDefault.Item", community),
                    Severity = community.Equals("public", StringComparison.OrdinalIgnoreCase)
                        ? SecuritySeverity.High
                        : SecuritySeverity.Medium,
                    Evidence = Core.LocalizationService.Format(
                        "L.Exposure.SnmpDefault.Evidence", community),
                    Recommendation = Core.LocalizationService.Get(
                        "L.Exposure.SnmpDefault.Recommendation"),
                    IsUncertain = false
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

            // 单次 ReadAsync 只保证"读到了若干字节"，不保证读完。
            // SMB2 协商响应 453 字节、SMB1 响应也常超过 200 字节，
            // 一次读取往往只能拿到前几百字节的开头，报文会被截断。
            // 这里持续读取直到：读满缓冲区 / 对端关闭 / 超时。
            byte[] buffer = new byte[8192];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total), timeout.Token).ConfigureAwait(false);
                if (read <= 0)
                {
                    break;
                }

                total += read;

                // 已足够判断协议结构（SMB2 头 + 协商体 / SMB1 头 + 基础参数）
                if (total >= 4 + 64 + 8)
                {
                    break;
                }
            }

            if (total <= 0)
            {
                return null;
            }

            return buffer.Take(total).ToArray();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
        catch (System.IO.IOException)
        {
            // 对端在读完响应后直接关闭是常态，不应视为失败。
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

    /// <summary>
    /// 构造 SMB2 NEGOTIATE 请求。
    ///
    /// 布局（MS-SMB2 2.2.3）：4 字节 NetBIOS 头 + 64 字节 SMB2 头 + 36 字节协商体（含 1 个方言）。
    /// 协商体的 StructureSize / DialectCount / SecurityMode 都从**绝对偏移 68** 起算，
    /// 不是从 SMB2 头内部某处起算。原实现把 StructureSize 写在偏移 20（那是头的 Flags 区），
    /// 服务器返回 STATUS_INVALID_PARAMETER(0xC000000D)，响应仅 76 字节。
    /// </summary>
    public static byte[] BuildSmb2Negotiate()
    {
        const int HeaderOffset = 4;      // SMB2 头起点
        const int BodyOffset = 4 + 64;   // 协商体起点 = 68
        byte[] packet = new byte[BodyOffset + 38];

        // NetBIOS 会话服务头：类型 0 + 3 字节长度（后续字节数）
        int payloadLength = packet.Length - 4;
        packet[0] = 0x00;
        packet[1] = (byte)(payloadLength >> 16);
        packet[2] = (byte)(payloadLength >> 8);
        packet[3] = (byte)payloadLength;

        // SMB2 头
        packet[HeaderOffset + 0] = 0xFE;
        packet[HeaderOffset + 1] = (byte)'S';
        packet[HeaderOffset + 2] = (byte)'M';
        packet[HeaderOffset + 3] = (byte)'B';
        packet[HeaderOffset + 4] = 0x40;  // StructureSize = 64
        packet[HeaderOffset + 5] = 0x00;
        packet[HeaderOffset + 6] = 0x01;  // CreditCharge = 1
        packet[HeaderOffset + 7] = 0x00;
        // Status(8..11) / Command(12..13, 0=NEGOTIATE) / Credit(14..15) 保持 0
        packet[HeaderOffset + 14] = 0x01; // Credit = 1
        // Flags / NextCommand / MessageId / Reserved / TreeId / SessionId / Signature 保持 0

        // 协商体
        packet[BodyOffset + 0] = 0x24;    // StructureSize = 36
        packet[BodyOffset + 1] = 0x00;
        packet[BodyOffset + 2] = 0x01;    // DialectCount = 1
        packet[BodyOffset + 3] = 0x00;
        packet[BodyOffset + 4] = 0x00;    // SecurityMode = 0
        packet[BodyOffset + 5] = 0x00;
        // Reserved / Capabilities / ClientGuid / NegotiateContextOffset / Count 保持 0

        // Dialects[0] = 0x0202 (SMB 2.0.2)
        packet[BodyOffset + 36] = 0x02;
        packet[BodyOffset + 37] = 0x02;
        return packet;
    }

    /// <summary>
    /// 判断是否是有效的 SMB2 NEGOTIATE 响应。
    ///
    /// **签名在偏移 4，不是偏移 0**：报文前 4 字节是 NetBIOS 会话服务头
    /// （类型 0x00 + 3 字节长度），SMB2 的 0xFE 'S' 'M' 'B' 从偏移 4 开始。
    /// 原实现判断 `response[0] == 0xFE`，对任何真实响应都为假，
    /// 因此 SMB2 分支从未执行过，SMB 签名检查静默失效。
    ///
    /// 还必须校验协商体的 StructureSize = 65。服务器拒绝请求时返回的是
    /// SMB2 ERROR Response（MS-SMB2 2.2.2，StructureSize 固定为 9），
    /// 长度 76 字节，仅靠长度无法与正常响应区分。
    /// </summary>
    public static bool IsSmb2NegotiateResponse(byte[] response)
    {
        if (response.Length < 4 + 64 + 6)
        {
            return false;
        }

        // SMB2 签名位于 NetBIOS 头之后
        if (response[4] != 0xFE
            || response[5] != (byte)'S'
            || response[6] != (byte)'M'
            || response[7] != (byte)'B')
        {
            return false;
        }

        int netBiosLength = (response[1] << 16) | (response[2] << 8) | response[3];
        if (netBiosLength + 4 > response.Length)
        {
            return false;
        }

        // Command 必须为 NEGOTIATE(0)，Status 必须为成功
        int command = response[4 + 12] | (response[4 + 13] << 8);
        if (command != 0)
        {
            return false;
        }

        int status = response[4 + 8]
            | (response[4 + 9] << 8)
            | (response[4 + 10] << 16)
            | (response[4 + 11] << 24);
        if (status != 0)
        {
            return false;
        }

        int structureSize = response[4 + 64] | (response[4 + 65] << 8);
        return structureSize == 65;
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

/// <summary>
/// SNMP 探测：只发送一次 SNMPv2c GET（sysDescr.0），仅用于判断社团字是否有效。
///
/// 公开类型是为了让协议解析逻辑可被单元测试直接验证 —— 拒绝连接 / 无响应等
/// 异常路径靠真实设备无法稳定构造，而这里的 BER 解析出错只会造成静默漏报。
/// </summary>
public static class SnmpProbe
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

    /// <summary>
    /// 判定是否为有效的 SNMP GetResponse（PDU 类型 0xA2）。
    ///
    /// 原实现用 `offset = 2 + response[1]` 定位 PDU：`response[1]` 是外层 SEQUENCE 的
    /// **总长度**，`2 + 总长度` 必然指向报文末尾或越界，因此**这条判定恒为 false** ——
    /// 「SNMP 默认社团字可用」的发现永远不可能产生，是彻底的漏报。
    ///
    /// 正确做法是按 BER 逐层跳过：SEQUENCE → version(INTEGER) → community(OCTET STRING) → PDU。
    /// </summary>
    public static bool IsPositiveResponse(byte[] response, string community)
    {
        if (response.Length < 2 || response[0] != 0x30)
        {
            return false;
        }

        int offset = 1;
        if (!TryReadLength(response, ref offset, out _))
        {
            return false;
        }

        // version：INTEGER
        if (offset >= response.Length || response[offset] != 0x02)
        {
            return false;
        }

        offset++;
        if (!TryReadLength(response, ref offset, out int versionLength))
        {
            return false;
        }

        offset += versionLength;

        // community：OCTET STRING，内容应与请求中的社团字一致
        if (offset >= response.Length || response[offset] != 0x04)
        {
            return false;
        }

        offset++;
        if (!TryReadLength(response, ref offset, out int communityLength))
        {
            return false;
        }

        if (offset + communityLength > response.Length)
        {
            return false;
        }

        byte[] expected = Encoding.ASCII.GetBytes(community);
        if (communityLength != expected.Length)
        {
            return false;
        }

        for (int i = 0; i < expected.Length; i++)
        {
            if (response[offset + i] != expected[i])
            {
                return false;
            }
        }

        offset += communityLength;

        // PDU 类型：GetResponse = 0xA2
        return offset < response.Length && response[offset] == 0xA2;
    }

    /// <summary>读取 BER 长度字段（支持短格式与长格式），返回 false 表示数据不完整。</summary>
    private static bool TryReadLength(byte[] data, ref int offset, out int length)
    {
        length = 0;
        if (offset >= data.Length)
        {
            return false;
        }

        byte first = data[offset++];
        if ((first & 0x80) == 0)
        {
            length = first;
            return true;
        }

        int byteCount = first & 0x7F;
        if (byteCount == 0 || byteCount > 2 || offset + byteCount > data.Length)
        {
            return false;
        }

        for (int i = 0; i < byteCount; i++)
        {
            length = (length << 8) | data[offset++];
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

    /// <summary>
    /// 包装一个 BER TLV。长度 ≥ 128 时用长格式，否则写单字节长度。
    ///
    /// 原实现只写 `(byte)content.Length`：内容超过 127 字节时，
    /// 高位置 1 会被解析方当成"长格式"标志，报文直接损坏。
    /// </summary>
    private static byte[] Wrap(byte tag, byte[] content)
    {
        byte[] header;
        if (content.Length < 0x80)
        {
            header = new[] { tag, (byte)content.Length };
        }
        else if (content.Length <= 0xFF)
        {
            header = new[] { tag, (byte)0x81, (byte)content.Length };
        }
        else
        {
            header = new[] { tag, (byte)0x82, (byte)(content.Length >> 8), (byte)content.Length };
        }

        byte[] result = new byte[header.Length + content.Length];
        header.CopyTo(result, 0);
        content.CopyTo(result, header.Length);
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