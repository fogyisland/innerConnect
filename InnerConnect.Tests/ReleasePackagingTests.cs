using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 发布产物的「不得含当前数据」约定。
///
/// ## 为什么需要这些守卫
///
/// 程序运行后会在程序目录留下资产库数据库、审计日志、正式 PDF 报告、
/// 口令字典与浏览器用户数据。直接打包 bin 目录，等于把内网资产清单
/// 和安全评估报告一起发出去——本机实测单个数据库就有 260 MB 量级。
///
/// 这些规则一旦放松不会立刻出事：包能打出来、能发出去，只是**里面多了不该有的东西**。
/// 所以只能用测试钉住：
/// - 忽略规则不许被删（否则数据会被提交到 GitHub）
/// - 工程文件不许把运行数据拷进发布产物
/// - 发布脚本的禁止项清单不许被删
/// </summary>
public sealed class ReleasePackagingTests
{
    /// <summary>仓库里除构建产物外不应存在的运行数据文件。</summary>
    private static readonly string[] RuntimeDataExtensions =
    {
        ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3"
    };

    [Fact]
    public void 忽略规则必须挡住运行数据()
    {
        string gitignore = ReadRepoFile(".gitignore");

        // 数据库本体与 WAL/SHM 都要挡——只挡 *.db 的话，WAL 文件仍可能被提交。
        foreach (string rule in new[] { "*.db", "*.db-shm", "*.db-wal" })
        {
            Assert.Contains(rule, gitignore, StringComparison.Ordinal);
        }

        // 程序输出目录下的 data\（资产库）必须被忽略。
        Assert.Contains("**/bin/**/data/", gitignore, StringComparison.Ordinal);

        // 发布产物不进仓库。
        Assert.Contains("artifacts/", gitignore, StringComparison.Ordinal);
    }

    /// <summary>
    /// 仓库里不能残留运行数据文件。
    ///
    /// 数据只在运行时产生、在 bin 目录下；但如果有人把 db 拷到仓库根或源码目录，
    /// 就会绕过「bin/ 已被忽略」这层保护。
    /// </summary>
    [Fact]
    public void 仓库里不得残留运行数据文件()
    {
        List<string> offenders = new();

        foreach (string file in EnumerateRepoFiles())
        {
            string extension = Path.GetExtension(file);

            if (RuntimeDataExtensions.Contains(extension, StringComparer.OrdinalIgnoreCase))
            {
                offenders.Add(file);
            }
        }

        Assert.True(
            offenders.Count == 0,
            "仓库里出现了运行数据文件，必须删除并确认 .gitignore 规则：\n"
            + string.Join("\n", offenders));
    }

    /// <summary>
    /// 工程文件不得把运行数据目录或数据库拷进发布产物。
    ///
    /// Content / None 项带 CopyToPublishDirectory 时，`dotnet publish` 会把它们
    /// 打进包里——那正是「把数据发出去」的最后一条路。
    /// </summary>
    [Fact]
    public void 工程文件不得把运行数据拷进发布产物()
    {
        string csproj = ReadRepoFile(Path.Combine("InnerConnect", "InnerConnect.csproj"));

        foreach (string forbidden in new[] { "data\\**", "data/**", "*.db", "reports\\**", "reports/**" })
        {
            Assert.DoesNotContain(forbidden, csproj, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>
    /// 发布脚本必须存在，且禁止项清单不能被删。
    ///
    /// 清单一旦被删，脚本照样能跑、照样能打包——只是包里会多出不该有的东西。
    /// </summary>
    [Fact]
    public void 发布脚本必须保留禁止项清单()
    {
        string script = ReadRepoFile("publish-release.ps1");

        // 必须出现的禁止项（目录与文件通配符各若干）。
        foreach (string forbidden in new[]
                 {
                     "'data'",
                     "'reports'",
                     "'help'",
                     "'dictionaries'",
                     "'*.db'",
                     "'*.db-wal'",
                     "'*.db-shm'",
                     "'*.pdf'",
                     "'*.csv'",
                     "'*.log'",
                     "*.WebView2*"
                 })
        {
            Assert.Contains(forbidden, script, StringComparison.Ordinal);
        }

        // 关键行为：发现禁止项必须中止（而不是打个警告继续）。
        Assert.Contains("Fail", script, StringComparison.Ordinal);
    }

    /// <summary>
    /// 漏洞库种子是**程序内容**，明确放行；但放行范围必须只有一个文件。
    ///
    /// 放行清单一旦被放宽，运行数据就会跟着进包——
    /// 所以这里把「只允许一个文件」钉死。
    /// </summary>
    [Fact]
    public void 放行清单只允许漏洞库种子一个文件()
    {
        string script = ReadRepoFile("publish-release.ps1");

        Assert.Contains("$allowedFiles", script, StringComparison.Ordinal);
        Assert.Contains("Assets\\seeds\\vuln-seed.sqlite.gz", script, StringComparison.Ordinal);

        // 放行清单里只能有这一个条目：多一个就多一份风险。
        int start = script.IndexOf("$allowedFiles", StringComparison.Ordinal);
        Assert.True(start > 0, "发布脚本里找不到放行清单");

        int end = script.IndexOf(']', start);
        Assert.True(end > start, "放行清单没有正常结束");

        string section = script[start..end];

        int entries = section
            .Split('\n')
            .Count(line => line.Contains("Assets\\seeds\\", StringComparison.Ordinal));

        Assert.Equal(1, entries);
    }

    /// <summary>
    /// 种子必须在包里：缺了它用户就得自己下 2 GB 的库，
    /// 漏洞扫描这一半功能等于没有。
    /// </summary>
    [Fact]
    public void 发布包必须带上漏洞库种子()
    {
        string script = ReadRepoFile("publish-release.ps1");

        Assert.Contains("vuln-seed.sqlite.gz", script, StringComparison.Ordinal);
    }

    /// <summary>
    /// 发布脚本必须是 UTF-8 带 BOM。
    ///
    /// Windows PowerShell 5.1 读无 BOM 的 .ps1 时按 ANSI 解码，
    /// 中文注释里的字节会被当成语法，脚本直接解析失败——
    /// 报错还指向莫名其妙的位置（一个孤零零的 `)`），极难定位。
    /// </summary>
    [Fact]
    public void 发布脚本必须带UTF8BOM()
    {
        byte[] bytes = File.ReadAllBytes(FindRepoFile("publish-release.ps1"));

        Assert.True(
            bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF,
            "publish-release.ps1 缺少 UTF-8 BOM，PowerShell 5.1 会把中文注释当语法解析。");
    }

    private static IEnumerable<string> EnumerateRepoFiles()
    {
        string root = FindRepoFile("InnerConnect.csproj");
        string repoRoot = Directory.GetParent(Path.GetDirectoryName(root)!)!.FullName;

        foreach (string path in Directory.EnumerateFiles(repoRoot, "*", SearchOption.AllDirectories))
        {
            string relative = path.Substring(repoRoot.Length).Replace('/', '\\');

            // 构建产物、发布产物与工具目录不在检查范围内。
            if (relative.StartsWith("bin\\", StringComparison.OrdinalIgnoreCase)
                || relative.StartsWith("obj\\", StringComparison.OrdinalIgnoreCase)
                || relative.Contains("\\bin\\", StringComparison.OrdinalIgnoreCase)
                || relative.Contains("\\obj\\", StringComparison.OrdinalIgnoreCase)
                || relative.StartsWith("artifacts\\", StringComparison.OrdinalIgnoreCase)
                || relative.StartsWith(".git\\", StringComparison.OrdinalIgnoreCase)
                || relative.StartsWith(".workbuddy-ai\\", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            yield return relative;
        }
    }

    private static string ReadRepoFile(string relativePath) =>
        File.ReadAllText(FindRepoFile(relativePath));

    private static string FindRepoFile(string relativePath)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, "InnerConnect", relativePath);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到仓库文件：{relativePath}");
    }
}
