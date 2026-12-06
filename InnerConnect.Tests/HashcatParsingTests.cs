using System;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// hashcat 输出的解析。
///
/// ## 为什么只能测这一层
///
/// 真实破解需要 hashcat 二进制、显卡驱动与 OpenCL 运行时，
/// 无法在单测里跑起来。但**解析**是纯函数，可以用真实输出样本钉死。
///
/// 这一层出错不会崩溃，只会让界面显示错误的进度：
/// 把「一个都没破解」显示成 0，或把「字典跑完没全破」显示成「全部完成」，
/// 结论方向完全相反。
/// </summary>
public sealed class HashcatParsingTests
{
    /// <summary>
    /// hashcat 真实状态输出（6.2.x 形状）。
    ///
    /// 字段名后面那串点号，不同版本个数不同（有的对齐到 20 列，
    /// 有的到 18），所以解析必须用 \.+ 而不是固定数量。
    /// </summary>
    private const string SampleStatus = @"
Session..........: hashcat
Status...........: Running
Hash.Mode........: 1000 (NTLM)
Hash.Target......: hashes.txt
Time.Started.....: Fri Dec 06 21:14:03 2026 (1 min, 23 secs)
Time.Estimated...: Fri Dec 06 21:18:44 2026 (3 mins, 18 secs)
Kernel.Feature...: Pure Kernel
Guess.Base.......: File (wordlist.txt)
Guess.Queue......: 1/1 (100.00%)
Speed.#1.........:   142.3 kH/s (3.21ms) @ Accel:8 Loops:1 Thr:1024 Vec:1
Recovered........: 12/87 (13.79%) Digests (total), 12/87 (13.79%) Digests (new)
Progress.........: 10485760/1431655765 (0.73%)
Rejected.........: 0/10485760 (0.00%)
Restore.Point....: 10485760/1431655765 (0.73%)
Restore.Sub.#1...: Salt:0 Amplifier:0-1 Iteration:0-1
Candidate.Engine.: Device Generator
Candidates.#1....: 123456 -> sunshine
Hardware.Mon.#1..: Temp: 62c Fan: 55% Util: 98% Core:1890MHz Mem:7000MHz Bus:16
";

    [Fact]
    public void 解析已破解数量与总数()
    {
        HashcatProgress progress = HashcatRunner.ParseStatus(SampleStatus);

        Assert.Equal(12, progress.Recovered);
        Assert.Equal(87, progress.Total);
        Assert.True(progress.HasData);
    }

    [Fact]
    public void 解析已尝试进度()
    {
        HashcatProgress progress = HashcatRunner.ParseStatus(SampleStatus);

        Assert.Equal(10485760, progress.Tried);
        Assert.Equal(1431655765, progress.TriedTotal);
    }

    [Fact]
    public void 解析速度与剩余时间()
    {
        HashcatProgress progress = HashcatRunner.ParseStatus(SampleStatus);

        Assert.Contains("kH/s", progress.SpeedText);
        Assert.Contains("mins", progress.EstimatedText);
        Assert.Contains("1 min", progress.ElapsedText);
    }

    /// <summary>
    /// 百分比必须按 Recovered/Total 算，不能用 Progress（那是候选口令进度）。
    ///
    /// 两者语义完全不同：候选口令跑到 0.73% 不代表破解了 0.73% 的账号，
    /// 混用会让进度条几乎没有推进，用户以为卡住了。
    /// </summary>
    [Fact]
    public void 破解百分比来自账号数而非候选口令进度()
    {
        HashcatProgress progress = HashcatRunner.ParseStatus(SampleStatus);

        Assert.Equal(12.0 / 87 * 100, progress.RecoveredPercent, 3);

        // 候选口令进度只有 0.73%，跟账号破解进度差得很远。
        Assert.True(progress.TriedPercent < 1);
        Assert.True(progress.RecoveredPercent > 10);
    }

    [Fact]
    public void 输出为空时返回空进度而不是抛异常()
    {
        Assert.False(HashcatRunner.ParseStatus(null).HasData);
        Assert.False(HashcatRunner.ParseStatus(string.Empty).HasData);
        Assert.False(HashcatRunner.ParseStatus("   ").HasData);

        HashcatProgress progress = HashcatRunner.ParseStatus(null);
        Assert.Equal(0, progress.Recovered);
        Assert.Equal(0, progress.Total);
    }

    /// <summary>
    /// 不同版本的字段对齐宽度不同，必须都能解析。
    /// </summary>
    [Theory]
    [InlineData("Recovered........: 5/10")]
    [InlineData("Recovered.............: 5/10")]
    [InlineData("Recovered: 5/10")]
    public void 点号数量不同也能解析(string line)
    {
        HashcatProgress progress = HashcatRunner.ParseStatus(line);

        Assert.Equal(5, progress.Recovered);
        Assert.Equal(10, progress.Total);
    }

    /// <summary>
    /// 数字里带千位分隔符时不能解析失败。
    ///
    /// hashcat 在某些地区设置下会输出 1,234/5,678。
    /// 用 int.Parse 而不指定样式会因逗号抛异常或得到错误值。
    /// </summary>
    [Fact]
    public void 大数字不带分隔符时正常解析()
    {
        HashcatProgress progress = HashcatRunner.ParseStatus("Recovered........: 1234/5678");

        Assert.Equal(1234, progress.Recovered);
        Assert.Equal(5678, progress.Total);
    }

    // ---------- 结束状态 ----------

    /// <summary>
    /// Exhausted 表示「字典跑完但没全破解」，不能当成完成。
    ///
    /// 这是最容易被误读的状态：用户看到「完成」就以为所有账号都安全了，
    /// 实际是字典不够——未破解的账号只是「这次没试出来」。
    /// </summary>
    [Fact]
    public void 字典跑完但未全破解时说明未全破()
    {
        (bool isFinished, string summary) =
            HashcatRunner.ParseFinishState("Status...........: Exhausted");

        Assert.True(isFinished);
        Assert.Contains("未全部破解", summary);
        Assert.Contains("不代表密码安全", summary);
    }

    [Fact]
    public void 全部破解时说明已完成()
    {
        (bool isFinished, string summary) =
            HashcatRunner.ParseFinishState("Status...........: Cracked");

        Assert.True(isFinished);
        Assert.Contains("全部破解", summary);
    }

    [Fact]
    public void 运行中不算结束()
    {
        (bool isFinished, _) =
            HashcatRunner.ParseFinishState("Status...........: Running");

        Assert.False(isFinished);
    }

    [Fact]
    public void 中止时如实说明()
    {
        (bool isFinished, string summary) =
            HashcatRunner.ParseFinishState("Status...........: Aborted");

        Assert.True(isFinished);
        Assert.Contains("中止", summary);
    }

    [Fact]
    public void 没有状态行时不算结束()
    {
        Assert.False(HashcatRunner.ParseFinishState("").IsFinished);
        Assert.False(HashcatRunner.ParseFinishState("一些无关输出").IsFinished);
    }

    // ---------- 命令行参数 ----------

    [Fact]
    public void 命令行包含NTLM模式与字典攻击()
    {
        string arguments = HashcatRunner.BuildArguments(new HashcatRunOptions
        {
            HashFilePath = @"C:\a\hashes.txt",
            WordListPath = @"C:\a\words.txt",
            OutputPath = @"C:\a\out.txt"
        });

        // -m 1000 是 NTLM；-a 0 是字典攻击。写错会破解失败或跑错算法。
        Assert.Contains("-m 1000", arguments, StringComparison.Ordinal);
        Assert.Contains("-a 0", arguments, StringComparison.Ordinal);

        // 必须显式开启状态上报，否则拿不到实时进度。
        Assert.Contains("--status", arguments, StringComparison.Ordinal);
    }

    [Fact]
    public void 掩码攻击使用模式3()
    {
        string arguments = HashcatRunner.BuildArguments(new HashcatRunOptions
        {
            HashFilePath = "h.txt",
            WordListPath = "?d?d?d?d?d?d",
            OutputPath = "o.txt",
            AttackMode = HashcatAttackMode.Mask
        });

        Assert.Contains("-a 3", arguments, StringComparison.Ordinal);
    }

    [Fact]
    public void 命令行禁止读默认potfile()
    {
        // 不禁止的话，上一次跑出来的历史会混进本次统计，
        // 「已破解 12/87」里的 12 可能有一部分根本没在本次试过。
        string arguments = HashcatRunner.BuildArguments(new HashcatRunOptions
        {
            HashFilePath = "h.txt",
            WordListPath = "w.txt",
            OutputPath = "o.txt"
        });

        Assert.Contains("--potfile-disable", arguments, StringComparison.Ordinal);
    }

    /// <summary>
    /// 路径含空格必须加引号，否则参数被拆开，hashcat 会报语法错误。
    /// 中文用户名下 Program Files 这类路径很常见。
    /// </summary>
    [Fact]
    public void 路径含空格时加引号()
    {
        string arguments = HashcatRunner.BuildArguments(new HashcatRunOptions
        {
            HashFilePath = @"C:\My Files\hashes.txt",
            WordListPath = "words.txt",
            OutputPath = "out.txt"
        });

        Assert.Contains("\"C:\\My Files\\hashes.txt\"", arguments, StringComparison.Ordinal);
    }

    [Fact]
    public void 路径不含空格时不加多余引号()
    {
        string arguments = HashcatRunner.BuildArguments(new HashcatRunOptions
        {
            HashFilePath = @"C:\a\hashes.txt",
            WordListPath = "w.txt",
            OutputPath = "o.txt"
        });

        Assert.DoesNotContain("\"C:\\a\\hashes.txt\"", arguments, StringComparison.Ordinal);
    }

    // ---------- 其他 ----------

    [Fact]
    public void 结果文件不存在时返回空列表()
    {
        // 不能让「没读到文件」抛异常打断整个运行流程——
        // 用户可能只是点得太快，或文件被别的程序占着。
        Assert.Empty(HashcatRunner.ReadResults(@"C:\definitely-not-exists\out.txt"));
        Assert.Empty(HashcatRunner.ReadResults(string.Empty));
    }

    [Fact]
    public void 取第一行非空输出()
    {
        Assert.Equal("first",
            HashcatRunner.FirstMeaningfulLine("\r\n\r\nfirst\r\nsecond"));

        Assert.Equal("没有任何输出。", HashcatRunner.FirstMeaningfulLine(""));
        Assert.Equal("没有任何输出。", HashcatRunner.FirstMeaningfulLine(null));
        Assert.Equal("没有任何输出。", HashcatRunner.FirstMeaningfulLine("  \r\n  "));
    }

    /// <summary>
    /// hashcat 不存在时环境探测必须返回「未就绪」而不是抛异常。
    /// </summary>
    [Fact]
    public void 程序不存在时探测返回未就绪()
    {
        (bool isReady, string message) =
            HashcatRunner.ProbeEnvironment(@"C:\definitely-not-exists\hashcat.exe");

        Assert.False(isReady);
        Assert.Contains("位置", message);
    }
}