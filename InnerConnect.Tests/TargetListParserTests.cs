using System.IO;
using System.Text;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 目标清单 CSV 的编码兼容与解析测试。
///
/// AGENTS.md 明确约定：导入统一走 TargetListParser.ReadAllLines()，
/// 自动判别 UTF-8 / BOM / UTF-16 / GBK（Excel 中文默认）。
/// </summary>
public class TargetListParserTests
{
    [Fact]
    public void ReadAllLines_UTF8无BOM()
    {
        string path = WriteTemp(new UTF8Encoding(false).GetBytes("10.0.0.1\r\n10.0.0.2\n"));
        try
        {
            string[] lines = TargetListParser.ReadAllLines(path);
            Assert.Equal(new[] { "10.0.0.1", "10.0.0.2" }, lines);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ReadAllLines_UTF8带BOM()
    {
        string path = WriteTemp(new UTF8Encoding(true).GetBytes("10.0.0.1\r\n10.0.0.2"));
        try
        {
            string[] lines = TargetListParser.ReadAllLines(path);
            Assert.Equal(new[] { "10.0.0.1", "10.0.0.2" }, lines);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ReadAllLines_UTF16LE带BOM()
    {
        byte[] content = Encoding.Unicode.GetPreamble()
            .Concat(Encoding.Unicode.GetBytes("10.0.0.1\r\n10.0.0.2"))
            .ToArray();
        string path = WriteTemp(content);
        try
        {
            string[] lines = TargetListParser.ReadAllLines(path);
            Assert.Equal(new[] { "10.0.0.1", "10.0.0.2" }, lines);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ReadAllLines_GBK中文表头()
    {
        // Excel 在中文系统默认另存为 GBK。用 GBK 写入中文表头，
        // 若按 UTF-8 读会乱码导致表头识别失败。
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        Encoding gbk = Encoding.GetEncoding(936);
        string path = WriteTemp(gbk.GetBytes("主机,地址\r\nWeb01,10.0.0.1"));
        try
        {
            string[] lines = TargetListParser.ReadAllLines(path);
            Assert.Equal("主机,地址", lines[0]);
            Assert.Equal("Web01,10.0.0.1", lines[1]);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ReadAllLines_去除尾部空行()
    {
        string path = WriteTemp(new UTF8Encoding(false).GetBytes("10.0.0.1\n\n\n"));
        try
        {
            string[] lines = TargetListParser.ReadAllLines(path);
            Assert.Single(lines);
            Assert.Equal("10.0.0.1", lines[0]);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ReadAllLines_空文件返回空数组()
    {
        string path = WriteTemp(Array.Empty<byte>());
        try
        {
            Assert.Empty(TargetListParser.ReadAllLines(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ParseFile_识别中文表头并去重()
    {
        string[] lines = { "主机,地址", "Web01,10.0.0.1", "Web02,10.0.0.1", "Web03,10.0.0.2" };

        (List<string> targets, string description) = TargetListParser.ParseFile(lines);

        Assert.Equal(new[] { "10.0.0.1", "10.0.0.2" }, targets);
        Assert.Contains("地址", description);
    }

    [Fact]
    public void ParseFile_无表头取第一列()
    {
        string[] lines = { "10.0.0.1", "10.0.0.2" };

        (List<string> targets, string description) = TargetListParser.ParseFile(lines);

        Assert.Equal(new[] { "10.0.0.1", "10.0.0.2" }, targets);
        Assert.Equal("无表头，取第一列", description);
    }

    /// <summary>
    /// 临时文件放在测试项目自己的目录，而不是 Path.GetTempPath()。
    /// 实测某些机器的系统临时目录会堆积数万文件，每次新建文件都要被杀软实时扫描，
    /// 会让这组用例从毫秒级退化到分钟级。测试目录由构建产出，天然干净。
    /// </summary>
    private static string WriteTemp(byte[] content)
    {
        string directory = Path.Combine(AppContext.BaseDirectory, "test-temp");
        Directory.CreateDirectory(directory);

        string path = Path.Combine(directory, $"ic-test-{Guid.NewGuid():N}.csv");
        File.WriteAllBytes(path, content);
        return path;
    }
}
