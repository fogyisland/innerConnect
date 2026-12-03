using System.IO;
using System.Text;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 主机清单导入导出的往返陷阱。
///
/// 这里的缺陷都属于「一次导出+导入就悄悄丢数据」型：
/// <list type="number">
/// <item>备注里带换行 → 导出的是多行字段，但导入按行切，第二行变成一条 IP 为
///       「第二行」的垃圾主机，真正的备注被截断；</item>
/// <item>自己导出的 JSON 带 BOM → <c>ReadAllText(path, Encoding.UTF8)</c> 会把 BOM
///       当正文，System.Text.Json 直接抛错，自己的文件导不回来；</item>
/// <item>Excel 把日期改成 <c>20260305</c> → 静默变成「无过期日期」，过期提醒失效。</item>
/// </list>
/// </summary>
public class HostTransferServiceTests
{
    private const string Header = "IP,主机名,别名,系统类型,分组,RDP端口,SSH端口,过期日期,备注";

    [Fact]
    public void Csv_备注含换行时不能拆成两台主机()
    {
        // 这正是 ExportCsv 对备注 "第一行\n第二行,含逗号" 的输出形态：
        // Escape() 用引号包住整个字段，换行留在引号内。
        string[] lines =
        {
            Header,
            "\"10.0.0.1\",\"web01\",\"\",\"Windows\",\"生产\",3389,22,\"\",\"第一行",
            "第二行,含逗号\""
        };

        List<HostInfo> hosts = HostTransferService.ParseCsvLines(lines);

        // 关键断言：只有一台主机，且备注完整保留。
        HostInfo host = Assert.Single(hosts);
        Assert.Equal("10.0.0.1", host.IpAddress);
        Assert.Equal("web01", host.Hostname);
        Assert.Contains("第一行", host.Note);
        Assert.Contains("第二行", host.Note);
        Assert.Contains("含逗号", host.Note);
    }

    [Fact]
    public void Csv_多行备注后仍能正常解析后续主机()
    {
        string[] lines =
        {
            Header,
            "\"10.0.0.1\",\"web01\",\"\",\"Windows\",\"\",3389,22,\"\",\"line1",
            "line2\"",
            "\"10.0.0.2\",\"db01\",\"\",\"Linux\",\"\",3389,2222,\"\",\"普通备注\""
        };

        List<HostInfo> hosts = HostTransferService.ParseCsvLines(lines);

        Assert.Equal(2, hosts.Count);
        Assert.Equal("10.0.0.1", hosts[0].IpAddress);
        Assert.Contains("line2", hosts[0].Note);
        Assert.Equal("10.0.0.2", hosts[1].IpAddress);
        Assert.Equal(2222, hosts[1].SshPort);
        Assert.Equal("普通备注", hosts[1].Note);
    }

    [Fact]
    public void Csv_引号内的双引号按转义处理()
    {
        string[] lines =
        {
            Header,
            "\"10.0.0.1\",\"web01\",\"\",\"Windows\",\"\",3389,22,\"\",\"别名是 \"\"网关\"\" 那台\""
        };

        List<HostInfo> hosts = HostTransferService.ParseCsvLines(lines);

        HostInfo host = Assert.Single(hosts);
        Assert.Equal("别名是 \"网关\" 那台", host.Note);
    }

    [Fact]
    public void Csv_引号未闭合的残缺文件不丢整份数据()
    {
        // 文件被截断：最后一条引号没闭合。不能因此把前面已解析出的主机全丢掉。
        string[] lines =
        {
            Header,
            "\"10.0.0.1\",\"web01\",\"\",\"Windows\",\"\",3389,22,\"\",\"完整\"",
            "\"10.0.0.2\",\"db01\",\"\",\"Linux\",\"\",3389,22,\"\",\"截断了"
        };

        List<HostInfo> hosts = HostTransferService.ParseCsvLines(lines);

        Assert.Equal(2, hosts.Count);
        Assert.Equal("10.0.0.1", hosts[0].IpAddress);
        Assert.Equal("10.0.0.2", hosts[1].IpAddress);
    }

    [Theory]
    [InlineData("2026-03-05", "2026-03-05")]
    [InlineData("2026/3/5", "2026-03-05")]
    [InlineData("2026.3.5", "2026-03-05")]
    [InlineData("2026年3月5日", "2026-03-05")]
    [InlineData("20260305", "2026-03-05")]          // Excel 常见紧凑写法
    [InlineData("2026-03-05 14:30:00", "2026-03-05")]
    public void Csv_日期格式兼容(string input, string expected)
    {
        string[] lines = { Header, $"10.0.0.1,web01,,,,3389,22,{input}," };

        List<HostInfo> hosts = HostTransferService.ParseCsvLines(lines);

        Assert.Equal(DateTime.Parse(expected), Assert.Single(hosts).ExpiryDate);
    }

    [Fact]
    public void Csv_非法日期不猜成别的日期()
    {
        // 2026-13-01 不是合法日期，必须判空而不是"尽力修复"成一个错日期。
        string[] lines = { Header, "10.0.0.1,web01,,,,3389,22,2026-13-01," };

        List<HostInfo> hosts = HostTransferService.ParseCsvLines(lines);

        Assert.Null(Assert.Single(hosts).ExpiryDate);
    }

    [Theory]
    [InlineData("0", 3389)]
    [InlineData("65536", 3389)]
    [InlineData("-1", 3389)]
    [InlineData("abc", 3389)]
    [InlineData("", 3389)]
    [InlineData("13389", 13389)]
    public void Csv_端口越界或非法时回落默认值(string input, int expected)
    {
        string[] lines = { Header, $"10.0.0.1,web01,,,,{input},22,," };

        List<HostInfo> hosts = HostTransferService.ParseCsvLines(lines);

        Assert.Equal(expected, Assert.Single(hosts).RdpPort);
    }

    [Fact]
    public void Csv_缺表头时按列名容错_没有IP就跳过()
    {
        // 表头顺序变了也要能按名字取值，不能依赖列位置。
        string[] lines =
        {
            "主机名,IP,备注",
            "web01,10.0.0.1,生产机",
            "无IP的条目,,应被跳过"
        };

        List<HostInfo> hosts = HostTransferService.ParseCsvLines(lines);

        HostInfo host = Assert.Single(hosts);
        Assert.Equal("10.0.0.1", host.IpAddress);
        Assert.Equal("web01", host.Hostname);
        Assert.Equal("生产机", host.Note);
    }

    [Fact]
    public void Csv_系统类型留空时回落为未知()
    {
        string[] lines = { Header, "10.0.0.1,web01,,,," };

        List<HostInfo> hosts = HostTransferService.ParseCsvLines(lines);

        // 空字符串会让界面显示空白而不是「未知」，交给 SystemTypes.Unknown 统一表达。
        Assert.Equal(SystemTypes.Unknown, Assert.Single(hosts).SystemType);
    }

    /// <summary>
    /// 测试临时目录。刻意不用 <c>Path.GetTempPath()</c>：某些机器的系统临时目录会堆积
    /// 数万文件，每次新建都触发杀软实时扫描，能把测试从毫秒拖到分钟。
    /// 构建产出目录天然干净。
    /// </summary>
    private static string TempPath(string tag)
    {
        string folder = Path.Combine(AppContext.BaseDirectory, "tmp-hosttransfer");
        Directory.CreateDirectory(folder);
        return Path.Combine(folder, $"ic-{tag}-{Guid.NewGuid():N}.json");
    }

    [Fact]
    public void Json_带BOM的自有导出文件必须能导回来()
    {
        // ExportJson 用 new UTF8Encoding(true) 写文件（带 BOM）。
        // 这条测试守的是「自己导出的文件自己导得回来」这个往返能力：
        // StreamReader 会按 BOM 判别编码并跳过 BOM，喂给 System.Text.Json 的
        // 字符串首字符必须是 '[' 而不是 U+FEFF。
        string path = TempPath("bom");
        try
        {
            File.WriteAllText(path, """[{"IpAddress":"10.0.0.1","Hostname":"web01"}]""", new UTF8Encoding(true));

            // 前置断言：文件确实带 BOM，否则这条测试就失去意义了。
            byte[] raw = File.ReadAllBytes(path);
            Assert.Equal(new byte[] { 0xEF, 0xBB, 0xBF }, raw[..3]);

            // 通过反射调用私有 static ParseJson，避免为了测解析去构造真实数据库。
            var method = typeof(HostTransferService).GetMethod(
                "ParseJson", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;

            var hosts = (List<HostInfo>)method.Invoke(null, new object[] { path })!;

            Assert.Single(hosts);
            Assert.Equal("10.0.0.1", hosts[0].IpAddress);
            Assert.Equal("web01", hosts[0].Hostname);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Json_格式错误时给人话而不是抛原始位置信息()
    {
        string path = TempPath("bad-json");
        try
        {
            File.WriteAllText(path, "{ this is not json", new UTF8Encoding(false));

            var method = typeof(HostTransferService).GetMethod(
                "ParseJson", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;

            var exception = Assert.Throws<System.Reflection.TargetInvocationException>(
                () => method.Invoke(null, new object[] { path }));

            // 原始异常是 JsonException，消息里全是 LineNumber / BytePositionInLine，
            // 而调用方把这个 message 直接弹进 MessageBox。
            Assert.IsType<InvalidOperationException>(exception.InnerException);
            Assert.Contains("JSON 解析失败", exception.InnerException!.Message);
            Assert.DoesNotContain("LineNumber", exception.InnerException.Message);
            Assert.DoesNotContain("BytePositionInLine", exception.InnerException.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
