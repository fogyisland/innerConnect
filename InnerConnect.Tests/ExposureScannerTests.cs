using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 暴露面检测的协议解析规则。
///
/// 这些错误不会抛异常，只会让报告给出反向结论：
/// 把强制签名的服务器报成高危，或让"未授权访问"永远检测不出来。
/// </summary>
public sealed class ExposureScannerTests
{
    // ── SMB2 请求构造 ────────────────────────────────────────────

    [Fact]
    public void SMB2请求的StructureSize在协商体内而非头部()
    {
        byte[] packet = ExposureScanner.BuildSmb2Negotiate();

        // 原实现把 StructureSize 写在绝对偏移 20，那是 SMB2 头的 Flags 区，
        // 服务器返回 STATUS_INVALID_PARAMETER(0xC000000D)。
        // 正确位置：4(NetBIOS) + 64(头部) = 68
        const int body = 4 + 64;
        int structureSize = packet[body] | (packet[body + 1] << 8);
        Assert.Equal(36, structureSize);

        int dialectCount = packet[body + 2] | (packet[body + 3] << 8);
        Assert.Equal(1, dialectCount);

        int dialect = packet[body + 36] | (packet[body + 37] << 8);
        Assert.Equal(0x0202, dialect);
    }

    [Fact]
    public void SMB2请求的NetBIOS长度与实际长度一致()
    {
        byte[] packet = ExposureScanner.BuildSmb2Negotiate();
        int declared = (packet[1] << 16) | (packet[2] << 8) | packet[3];
        Assert.Equal(packet.Length - 4, declared);
    }

    [Fact]
    public void SMB2请求头部结构正确()
    {
        byte[] packet = ExposureScanner.BuildSmb2Negotiate();
        Assert.Equal(0x00, packet[0]);
        Assert.Equal(0xFE, packet[4]);
        Assert.Equal((byte)'S', packet[5]);
        Assert.Equal((byte)'M', packet[6]);
        Assert.Equal((byte)'B', packet[7]);

        int headerStructureSize = packet[8] | (packet[9] << 8);
        Assert.Equal(64, headerStructureSize);

        int command = packet[16] | (packet[17] << 8);
        Assert.Equal(0, command); // NEGOTIATE
    }

    // ── SMB2 响应识别 ────────────────────────────────────────────

    /// <summary>构造一个 SMB2 NEGOTIATE 响应（StructureSize=65）。</summary>
    private static byte[] BuildNegotiateResponse(int securityMode, int dialect)
    {
        const int body = 4 + 64;
        // 与真实 ERROR 响应同为 76 字节，确保"仅靠长度无法区分"这点被覆盖。
        byte[] resp = new byte[76];
        int payload = resp.Length - 4;
        resp[0] = 0x00;                 // NetBIOS 类型
        resp[1] = (byte)(payload >> 16);
        resp[2] = (byte)(payload >> 8);
        resp[3] = (byte)payload;
        resp[4] = 0xFE;                 // SMB2 签名从偏移 4 开始
        resp[5] = (byte)'S';
        resp[6] = (byte)'M';
        resp[7] = (byte)'B';
        // Status = 0, Command = 0 (NEGOTIATE)
        resp[body + 0] = 65;            // StructureSize
        resp[body + 1] = 0x00;
        resp[body + 2] = (byte)securityMode;
        resp[body + 3] = (byte)(securityMode >> 8);
        resp[body + 4] = (byte)dialect;
        resp[body + 5] = (byte)(dialect >> 8);
        return resp;
    }

    /// <summary>构造一个 SMB2 ERROR 响应（StructureSize=9，共 76 字节）。</summary>
    private static byte[] BuildErrorResponse()
    {
        byte[] resp = new byte[76];
        int payload = resp.Length - 4;
        resp[0] = 0x00;
        resp[1] = (byte)(payload >> 16);
        resp[2] = (byte)(payload >> 8);
        resp[3] = (byte)payload;
        resp[4] = 0xFE;
        resp[5] = (byte)'S';
        resp[6] = (byte)'M';
        resp[7] = (byte)'B';
        // Status = 0xC000000D (INVALID_PARAMETER)
        resp[12] = 0x0D;
        resp[13] = 0x00;
        resp[14] = 0x00;
        resp[15] = 0xC0;
        // Command = 0
        resp[68] = 9;   // StructureSize = 9 → ERROR Response
        resp[69] = 0x00;
        return resp;
    }

    [Fact]
    public void 正常协商响应被识别()
    {
        byte[] resp = BuildNegotiateResponse(0x03, 0x0202);
        Assert.True(ExposureScanner.IsSmb2NegotiateResponse(resp));
    }

    [Fact]
    public void 错误响应不被当成协商响应()
    {
        // ERROR Response 长度 76 字节、SMB2 签名齐全，仅靠长度和签名无法区分。
        // 若当成协商响应解析，SecurityMode 读到全 0 → 判定"签名未强制"。
        byte[] resp = BuildErrorResponse();
        Assert.True(resp.Length >= 74);
        Assert.Equal(0xFE, resp[4]);
        Assert.False(ExposureScanner.IsSmb2NegotiateResponse(resp));
    }

    [Fact]
    public void SMB2签名位于偏移4而不是0()
    {
        // 原实现判断 response[0] == 0xFE，但偏移 0 是 NetBIOS 类型字节（0x00），
        // 该条件对任何真实响应都为假 —— SMB2 分支从未执行，SMB 签名检查静默失效。
        byte[] resp = BuildNegotiateResponse(0x03, 0x0202);
        Assert.Equal(0x00, resp[0]);
        Assert.Equal(0xFE, resp[4]);
        Assert.True(ExposureScanner.IsSmb2NegotiateResponse(resp));
    }

    [Fact]
    public void 过短响应不被识别()
    {
        Assert.False(ExposureScanner.IsSmb2NegotiateResponse(Array.Empty<byte>()));
        Assert.False(ExposureScanner.IsSmb2NegotiateResponse(new byte[] { 0xFE }));
        Assert.False(ExposureScanner.IsSmb2NegotiateResponse(new byte[73]));
    }

    [Fact]
    public void 非SMB2协议不被识别()
    {
        byte[] resp = BuildNegotiateResponse(0x03, 0x0202);
        resp[4] = 0xFF; // SMB1
        Assert.False(ExposureScanner.IsSmb2NegotiateResponse(resp));

        byte[] resp2 = BuildNegotiateResponse(0x03, 0x0202);
        resp2[5] = (byte)'X'; // 协议标识损坏
        Assert.False(ExposureScanner.IsSmb2NegotiateResponse(resp2));
    }

    [Fact]
    public void Command非NEGOTIATE不被识别()
    {
        byte[] resp = BuildNegotiateResponse(0x03, 0x0202);
        resp[16] = 0x04; // SESSION_SETUP，不该走协商分支
        Assert.False(ExposureScanner.IsSmb2NegotiateResponse(resp));
    }

    [Fact]
    public void NetBIOS声明长度超出实际报文不被识别()
    {
        byte[] resp = BuildNegotiateResponse(0x03, 0x0202);
        resp[1] = 0xFF; // 声明远大于实际
        Assert.False(ExposureScanner.IsSmb2NegotiateResponse(resp));
    }

    [Theory]
    [InlineData(0x03, true)]   // SecurityMode bit1=1，签名强制
    [InlineData(0x01, false)]  // bit1=0，签名未强制
    [InlineData(0x00, false)]
    [InlineData(0x02, true)]
    public void SecurityMode的签名位判定(int securityMode, bool expectedSigningRequired)
    {
        byte[] resp = BuildNegotiateResponse(securityMode, 0x0202);
        Assert.True(ExposureScanner.IsSmb2NegotiateResponse(resp));

        const int body = 4 + 64;
        int parsed = resp[body + 2] | (resp[body + 3] << 8);
        Assert.Equal(securityMode, parsed);
        Assert.Equal(expectedSigningRequired, (parsed & 0x0002) != 0);
    }

    [Fact]
    public void DialectRevision从正确偏移读取()
    {
        byte[] resp = BuildNegotiateResponse(0x03, 0x0210);
        const int body = 4 + 64;
        int dialect = resp[body + 4] | (resp[body + 5] << 8);
        Assert.Equal(0x0210, dialect);

        // 原实现读 +2/+3，那是 SecurityMode 的位置
        int wrongDialect = resp[body + 2] | (resp[body + 3] << 8);
        Assert.NotEqual(dialect, wrongDialect);
    }

    // ── SNMP 响应解析 ────────────────────────────────────────────

    private static byte[] Concat(params byte[][] arrays)
    {
        int length = arrays.Sum(a => a.Length);
        byte[] result = new byte[length];
        int offset = 0;
        foreach (byte[] array in arrays)
        {
            array.CopyTo(result, offset);
            offset += array.Length;
        }

        return result;
    }

    private static byte[] Tlv(byte tag, byte[] content)
    {
        if (content.Length < 0x80)
        {
            return Concat(new[] { tag, (byte)content.Length }, content);
        }

        return Concat(new[] { tag, (byte)0x81, (byte)content.Length }, content);
    }

    /// <summary>构造一个真实的 SNMPv2c GetResponse 报文。</summary>
    private static byte[] BuildSnmpResponse(string community, int sysDescrLength, byte pduType = 0xA2)
    {
        byte[] comm = Encoding.ASCII.GetBytes(community);
        byte[] value = Encoding.ASCII.GetBytes(new string('X', sysDescrLength));
        byte[] oid = { 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00 };

        byte[] varbind = Tlv(0x30, Concat(oid, Tlv(0x04, value)));
        byte[] varbindList = Tlv(0x30, varbind);
        byte[] pduBody = Concat(
            new byte[] { 0x01, 0x02, 0x03, 0x04 },
            new byte[] { 0x02, 0x01, 0x00 },
            new byte[] { 0x02, 0x01, 0x00 },
            varbindList);
        byte[] pdu = Tlv(pduType, pduBody);
        byte[] version = { 0x02, 0x01, 0x01 };
        return Tlv(0x30, Concat(version, Tlv(0x04, comm), pdu));
    }

    [Theory]
    [InlineData(20)]
    [InlineData(100)]
    [InlineData(200)]
    public void 有效的SNMP响应被识别(int sysDescrLength)
    {
        // 原实现 offset = 2 + response[1]，而 response[1] 是外层 SEQUENCE 的总长度，
        // 2 + 长度必然指向报文末尾 → 判定恒为 false → "SNMP 默认社团字可用" 永久漏报。
        byte[] response = BuildSnmpResponse("public", sysDescrLength);
        Assert.True(SnmpProbe.IsPositiveResponse(response, "public"));
    }

    [Fact]
    public void 社团字不匹配时不识别()
    {
        byte[] response = BuildSnmpResponse("public", 50);
        Assert.False(SnmpProbe.IsPositiveResponse(response, "private"));
    }

    [Fact]
    public void GetRequest不算有效响应()
    {
        // PDU 类型 0xA0 是 GetRequest，不是 GetResponse
        byte[] response = BuildSnmpResponse("public", 50, pduType: 0xA0);
        Assert.False(SnmpProbe.IsPositiveResponse(response, "public"));
    }

    [Fact]
    public void 空报文或垃圾数据不识别()
    {
        Assert.False(SnmpProbe.IsPositiveResponse(Array.Empty<byte>(), "public"));
        Assert.False(SnmpProbe.IsPositiveResponse(new byte[] { 0xFF }, "public"));
        Assert.False(SnmpProbe.IsPositiveResponse(new byte[] { 0x30 }, "public"));
        Assert.False(SnmpProbe.IsPositiveResponse(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK"), "public"));
    }

    [Fact]
    public void 被截断到社团字之前时不识别()
    {
        // 截掉 PDU 部分（只剩 SEQUENCE 头 + version + community 头），
        // 此时 PDU 类型字节不存在，必须判定为 false。
        byte[] response = BuildSnmpResponse("public", 100);
        int pduStart = response.Length - 1;
        // 找到 PDU 标签位置：从前往后跳过 SEQUENCE/version/community
        int i = 1;
        i += response[i] < 0x80 ? 1 : 2;
        i += 2 + response[i + 1];
        i += 2 + response[i + 1];
        pduStart = i;
        Assert.Equal(0xA2, response[pduStart]);

        byte[] truncated = response.Take(pduStart).ToArray();
        Assert.False(SnmpProbe.IsPositiveResponse(truncated, "public"));
    }

    // ── 编排器：单模块失败不中断整轮 ─────────────────────────────

    [Fact]
    public async Task 所有模块关闭时不产生发现()
    {
        // 开关默认全为 true，必须显式关掉，否则会真的去扫 127.0.0.1。
        SecurityScanOptions options = new()
        {
            TimeoutMs = 200,
            CheckExposure = false,
            CheckCertificates = false,
            CheckBaseline = false,
            CheckLogonAudit = false,
            CheckFingerprint = false
        };
        SecurityScanRunner runner = new();
        List<SecurityFinding> findings = await runner.RunAsync(
            options, new[] { "127.0.0.1" }, new Progress<SecurityProgress>(), CancellationToken.None);
        Assert.Empty(findings);
    }

    [Fact]
    public async Task 用户取消会向上传播而不是被当成模块失败()
    {
        SecurityScanOptions options = new() { TimeoutMs = 200, CheckExposure = true };
        SecurityScanRunner runner = new();
        using CancellationTokenSource cts = new();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => runner.RunAsync(options, new[] { "127.0.0.1" }, new Progress<SecurityProgress>(), cts.Token));
    }

    // ── TcpProbe 三态 ────────────────────────────────────────────

    [Fact]
    public async Task TcpProbe连接已关闭端口返回false()
    {
        // 本机上一个大概率没人监听的端口
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        bool open = await TcpProbe.IsOpenAsync("127.0.0.1", port, 500, CancellationToken.None);
        Assert.False(open);
    }

    [Fact]
    public async Task TcpProbe连接监听端口返回true()
    {
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            bool open = await TcpProbe.IsOpenAsync("127.0.0.1", port, 1000, CancellationToken.None);
            Assert.True(open);
        }
        finally
        {
            listener.Stop();
        }
    }
}