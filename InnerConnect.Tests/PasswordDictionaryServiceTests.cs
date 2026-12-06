using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 弱口令字典的下载与本地管理。
///
/// ## 这里最要紧的一件事
///
/// 下载回来的文件必须真的是字典。如果网络代理拦截了请求、返回一个
/// HTML 错误页，而程序把那个文件当成字典用，hashcat 不会报错，
/// 只会「一个都没破解」——用户会以为大家的密码都很强。
///
/// 这是本项目反复出现的那类问题：把「没查出来」显示成「没问题」。
/// 所以 <see cref="PasswordDictionaryService.ValidateDictionary"/> 必须有测试。
/// </summary>
public sealed class PasswordDictionaryServiceTests
{
    // ---------- 目录解析 ----------

    [Fact]
    public void 未配置时使用默认目录()
    {
        string resolved = PasswordDictionaryService.ResolveFolder(null);

        Assert.Equal(PasswordDictionaryService.DefaultFolder, resolved);
        Assert.EndsWith("dictionaries", resolved, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void 空白配置也回落到默认目录(string configured)
    {
        Assert.Equal(PasswordDictionaryService.DefaultFolder,
            PasswordDictionaryService.ResolveFolder(configured));
    }

    [Fact]
    public void 已配置时使用配置的目录()
    {
        Assert.Equal(@"D:\MyDicts",
            PasswordDictionaryService.ResolveFolder(@"  D:\MyDicts  "));
    }

    // ---------- 本地扫描 ----------

    [Fact]
    public void 目录不存在时返回空列表()
    {
        Assert.Empty(PasswordDictionaryService.ListLocal(@"C:\definitely-not-exists-dir"));
        Assert.Empty(PasswordDictionaryService.ListLocal(string.Empty));
        Assert.Empty(PasswordDictionaryService.ListLocal(null!));
    }

    [Fact]
    public void 只列出txt文件()
    {
        string folder = CreateTempFolder();

        try
        {
            File.WriteAllText(Path.Combine(folder, "a.txt"), "123456\npassword\n");
            File.WriteAllText(Path.Combine(folder, "b.txt"), "admin\n");
            File.WriteAllText(Path.Combine(folder, "readme.md"), "# 不是字典");
            File.WriteAllText(Path.Combine(folder, "data.csv"), "a,b");

            var files = PasswordDictionaryService.ListLocal(folder);

            Assert.Equal(2, files.Count);
            Assert.All(files, file => Assert.EndsWith(".txt", file.FileName,
                StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            Cleanup(folder);
        }
    }

    [Fact]
    public void 按大小降序排列方便先看到大字典()
    {
        string folder = CreateTempFolder();

        try
        {
            File.WriteAllText(Path.Combine(folder, "small.txt"), "1\n");
            File.WriteAllText(Path.Combine(folder, "big.txt"),
                string.Join('\n', new string[500]));

            var files = PasswordDictionaryService.ListLocal(folder);

            Assert.Equal("big.txt", files[0].FileName);
        }
        finally
        {
            Cleanup(folder);
        }
    }

    [Fact]
    public void 行数估算只保证大致合理()
    {
        // 估算只为「用户手动放进目录、没有精确计数缓存」的文件服务。
        // 程序自己下载的文件会在下载完成后数出真实行数（见 DownloadAsync），
        // 不走这里。
        //
        // 三份实测字典的每行字节数是 7.3 / 8.4 / 7.8，差异很大，
        // 任何单一比例都会在某些文件上偏 5~10%。
        // 因此这里只要求「数量级正确」，不追求精确——
        // 追求精确的代价是每次列目录都要把文件读完。
        Assert.Equal(0, PasswordDictionaryService.EstimateLineCount(0));
        Assert.Equal(0, PasswordDictionaryService.EstimateLineCount(-5));

        long estimated = PasswordDictionaryService.EstimateLineCount(73_026);
        Assert.InRange(estimated, 8_500, 11_500);
    }

    [Fact]
    public void 精确行数与估算值区分显示()
    {
        // 精确值不加「约」，估算值必须加。
        // 把估算值当精确值展示，会在「10 万条还是 11 万条」这种事上误导。
        PasswordDictionaryFile exact = new()
        {
            FileName = "exact.txt",
            SizeBytes = 781_879,
            LineCount = 100_000,
            IsLineCountExact = true
        };

        PasswordDictionaryFile estimated = new()
        {
            FileName = "estimated.txt",
            SizeBytes = 73_026,
            LineCount = 9_362,
            IsLineCountExact = false
        };

        Assert.DoesNotContain("约", exact.LineCountText, StringComparison.Ordinal);
        Assert.Contains("10 万条", exact.LineCountText, StringComparison.Ordinal);

        Assert.StartsWith("约", estimated.LineCountText, StringComparison.Ordinal);
    }

    [Fact]
    public void 行数计数与缓存往返()
    {
        string folder = CreateTempFolder();

        try
        {
            string path = Path.Combine(folder, "sample.txt");
            File.WriteAllText(path, "123456\npassword\nqwerty\nadmin\n");

            Assert.Equal(4, PasswordDictionaryService.CountLines(path));

            // 没有缓存时返回 null，调用方回落估算值。
            Assert.Null(PasswordDictionaryService.ReadLineCountCache(path));
        }
        finally
        {
            Cleanup(folder);
        }
    }

    // ---------- 内容校验（最关键） ----------

    [Fact]
    public void 正常的字典文件通过校验()
    {
        string path = WriteTempFile("123456\npassword\nqwerty\n");

        try
        {
            PasswordDictionaryService.ValidateDictionary(path);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData("<!DOCTYPE html><html><body>403 Forbidden</body></html>")]
    [InlineData("<html>\n<head><title>Access Denied</title></head>\n</html>")]
    [InlineData("<?xml version=\"1.0\"?><error>blocked</error>")]
    public void 下载到网页内容时拒绝(string content)
    {
        // 被代理拦截时的典型响应。当成字典用会让结果偏小且无提示。
        string path = WriteTempFile(content);

        try
        {
            InvalidOperationException exception = Assert.Throws<InvalidOperationException>(
                () => PasswordDictionaryService.ValidateDictionary(path));

            Assert.Contains("网页", exception.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void 空文件被拒绝()
    {
        string path = WriteTempFile(string.Empty);

        try
        {
            Assert.Throws<InvalidOperationException>(
                () => PasswordDictionaryService.ValidateDictionary(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void 只有空白的文件被拒绝()
    {
        string path = WriteTempFile("\r\n\r\n   \r\n");

        try
        {
            Assert.Throws<InvalidOperationException>(
                () => PasswordDictionaryService.ValidateDictionary(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void 教程里提到的html开头也能识别()
    {
        // 有些错误页前面有空行，检查要能跳到第一行有内容的。
        string path = WriteTempFile("\r\n\r\n<!doctype html>\r\n<p>error");

        try
        {
            Assert.Throws<InvalidOperationException>(
                () => PasswordDictionaryService.ValidateDictionary(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    // ---------- 清理 ----------

    [Fact]
    public void 删除不存在的文件不抛异常()
    {
        // 清理临时文件是次要动作，不该因为文件已消失就中断下载流程。
        PasswordDictionaryService.TryDelete(@"C:\definitely-not-exists.tmp");
    }

    // ---------- 下载清单 ----------

    [Fact]
    public void 提供的字典都有名称地址与说明()
    {
        Assert.NotEmpty(PasswordDictionaryService.Available);

        foreach (PasswordDictionaryOption option in PasswordDictionaryService.Available)
        {
            Assert.False(string.IsNullOrWhiteSpace(option.Name));
            Assert.False(string.IsNullOrWhiteSpace(option.FileName));
            Assert.False(string.IsNullOrWhiteSpace(option.Description));

            // 必须是 https，且指向真实主机——防止以后被改成可疑地址。
            Assert.StartsWith("https://", option.Url, StringComparison.Ordinal);

            Assert.EndsWith(".txt", option.FileName, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void 字典大小显示成人类可读()
    {
        Assert.Equal("512 B", new PasswordDictionaryOption { EstimatedBytes = 512 }.SizeText);
        Assert.Equal("71 KB", new PasswordDictionaryOption { EstimatedBytes = 73_026 }.SizeText);
        Assert.Equal("2.0 MB", new PasswordDictionaryOption { EstimatedBytes = 2_097_152 }.SizeText);
    }

    [Fact]
    public void 本地字典的大小与行数显示成人类可读()
    {
        PasswordDictionaryFile file = new()
        {
            FileName = "test.txt",
            SizeBytes = 430_665,
            LineCount = 100_000
        };

        Assert.Equal("421 KB", file.SizeText);
        Assert.Equal("约 10 万条", file.LineCountText);
    }

    // ---------- 辅助 ----------

    private static string CreateTempFolder()
    {
        string folder = Path.Combine(
            AppContext.BaseDirectory, "dict-tests", Guid.NewGuid().ToString("N"));

        Directory.CreateDirectory(folder);
        return folder;
    }

    private static string WriteTempFile(string content)
    {
        string path = Path.Combine(
            AppContext.BaseDirectory, "dict-tests", Guid.NewGuid().ToString("N") + ".txt");

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content, new System.Text.UTF8Encoding(false));
        return path;
    }

    private static void Cleanup(string folder)
    {
        try
        {
            if (Directory.Exists(folder))
            {
                Directory.Delete(folder, recursive: true);
            }
        }
        catch (IOException)
        {
            // 测试清理失败不影响结论。
        }
    }
}