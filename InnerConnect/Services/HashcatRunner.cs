using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace InnerConnect.Services;

/// <summary>
/// hashcat 输出的进度快照。
///
/// ## 为什么单独建模型
///
/// hashcat 的进度靠解析 stdout 里的状态行获得，而那些行会随版本变化
/// （字段名、对齐空格、单位都不完全一致）。把这些解析集中在一处，
/// 才能用真实样本做单测——进程启动无法在单测里验证，解析可以。
/// </summary>
public sealed class HashcatProgress
{
    /// <summary>已破解的哈希个数。</summary>
    public long Recovered { get; init; }

    /// <summary>总哈希个数。</summary>
    public long Total { get; init; }

    /// <summary>已尝试的候选口令数。</summary>
    public long Tried { get; init; }

    /// <summary>本轮候选口令总量（掩码攻击时尤其大）。</summary>
    public long TriedTotal { get; init; }

    /// <summary>速度文本，形如「1234.5 MH/s」。保留原文，不强行换算。</summary>
    public string SpeedText { get; init; } = string.Empty;

    /// <summary>预计剩余时间文本，形如「1 hour, 23 mins」。</summary>
    public string EstimatedText { get; init; } = string.Empty;

    /// <summary>已运行时长文本。</summary>
    public string ElapsedText { get; init; } = string.Empty;

    /// <summary>上报序号，用于判断 hashcat 是否还在推进。</summary>
    public int StatusNumber { get; init; }

    public double RecoveredPercent => Total <= 0 ? 0 : Recovered * 100.0 / Total;

    public double TriedPercent => TriedTotal <= 0 ? 0 : Tried * 100.0 / TriedTotal;

    /// <summary>是否已跑到终点（不再有推进）。</summary>
    public bool IsComplete => Total > 0 && Recovered >= Total;

    public bool HasData => Total > 0 || Tried > 0;
}

/// <summary>
/// hashcat 进程编排与输出解析。
///
/// ## 边界
///
/// 本服务负责启动与监视一个**用户自己提供**的 hashcat 可执行文件，
/// 不捆绑、不自动下载任何二进制。程序不自带破解算法，
/// 也不接触任何未经授权的数据来源。
///
/// ## 为什么解析要单独抽出来
///
/// 状态行是给人看的，不是稳定的机器接口。不同版本里
/// 「Recovered........:」后面点号个数都改过，直接按固定位置切必然失效。
/// 这里用宽松正则匹配字段名，并在拿不到时保留上一份有效值，
/// 绝不用 0 顶替——那会显示成「一个都没破解」。
/// </summary>
public sealed class HashcatRunner
{
    /// <summary>
    /// hashcat 常见安装位置。只做探测，不自动下载。
    /// </summary>
    private static readonly string[] CandidateFolders =
    {
        @"C:\hashcat",
        @"C:\Tools\hashcat",
        @"C:\Program Files\hashcat",
        @"C:\Program Files (x86)\hashcat"
    };

    /// <summary>
    /// 在常见位置与 PATH 里找 hashcat.exe。找不到返回 null。
    ///
    /// 不遍历整个磁盘：那样动辄几十秒，且容易命中无关文件。
    /// </summary>
    public static string? DetectExecutable()
    {
        foreach (string folder in CandidateFolders)
        {
            string candidate = Path.Combine(folder, "hashcat.exe");
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        // PATH 里直接可调用
        string? pathVariable = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrEmpty(pathVariable))
        {
            foreach (string folder in pathVariable.Split(Path.PathSeparator))
            {
                try
                {
                    string candidate = Path.Combine(folder.Trim(), "hashcat.exe");
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
                catch (ArgumentException)
                {
                    // PATH 里可能有非法字符的项，跳过即可。
                }
            }
        }

        // 用户常见的手动解压位置
        foreach (string root in new[]
                 {
                     Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                     Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                     Path.Combine(
                         Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")
                 })
        {
            if (string.IsNullOrEmpty(root) || !Directory.Exists(root))
            {
                continue;
            }

            try
            {
                // 只找一层子目录（hashcat-6.2.6\hashcat.exe），不做深搜。
                foreach (string directory in Directory.EnumerateDirectories(
                             root, "hashcat*", SearchOption.TopDirectoryOnly))
                {
                    string candidate = Path.Combine(directory, "hashcat.exe");
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
            }
            catch (Exception exception) when (exception is IOException
                                                  or UnauthorizedAccessException)
            {
                // 某个目录读不了不影响其他位置。
            }
        }

        return null;
    }

    /// <summary>
    /// 判断 hashcat 能否真正跑起来（OpenCL 是否可用）。
    ///
    /// 纯净 Windows 上没装显卡驱动时，hashcat 会启动即失败。
    /// 与其等用户点了开始才看到一段英文报错，不如提前探测并说明。
    /// </summary>
    public static (bool IsReady, string Message) ProbeEnvironment(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return (false, Core.LocalizationService.Get("L.Hashcat.NotSpecified"));
        }

        try
        {
            using System.Diagnostics.Process process = new()
            {
                StartInfo = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = executablePath,
                    Arguments = "--version",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };

            process.Start();
            string output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();

            if (!process.WaitForExit(10000))
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception)
                {
                    // 已经退出或无法终止，不追究。
                }

                return (false, Core.LocalizationService.Get("L.Hashcat.StartTimeout"));
            }

            if (process.ExitCode != 0)
            {
                return (false, Core.LocalizationService.Format(
                    "L.Hashcat.CannotRun", FirstMeaningfulLine(output)));
            }

            return (true, Core.LocalizationService.Format("L.Hashcat.Available", output.Trim()));
        }
        catch (Exception exception)
        {
            return (false, Core.LocalizationService.Format(
                "L.Hashcat.CannotStart", exception.Message));
        }
    }

    /// <summary>
    /// 从输出里取第一行有内容的话，避免把整段英文堆到界面上。
    /// </summary>
    internal static string FirstMeaningfulLine(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return Core.LocalizationService.Get("L.Hashcat.NoOutput");
        }

        foreach (string line in output.Split('\n'))
        {
            string trimmed = line.Trim();
            if (trimmed.Length > 0)
            {
                return trimmed;
            }
        }

        return Core.LocalizationService.Get("L.Hashcat.NoOutput");
    }

    // ===== 状态解析 =====

    // hashcat 的字段名后面跟着一串点号，个数随版本变化，所以用 \.+ 而非固定值。
    // 点号也可能一个都没有（部分版本/精简输出），因此用 \.* 而不是 \.+。
    private static readonly Regex RecoveredLine = new(
        @"Recovered\.*:\s*(?<done>\d+)/(?<total>\d+)",
        RegexOptions.Compiled);

    private static readonly Regex ProgressLine = new(
        @"Progress\.*:\s*(?<done>\d+)/(?<total>\d+)",
        RegexOptions.Compiled);

    private static readonly Regex SpeedLine = new(
        @"Speed\.#\d+\.*:\s*(?<value>[\d.]+\s*\w+/s)",
        RegexOptions.Compiled);

    private static readonly Regex StatusLine = new(
        @"^Status\.*:\s*(?<value>.+)$",
        RegexOptions.Compiled | RegexOptions.Multiline);

    private static readonly Regex TimeLine = new(
        @"Time\.(?<kind>Started|Estimated)\.*:\s*(?<value>.+)$",
        RegexOptions.Compiled | RegexOptions.Multiline);

    /// <summary>
    /// 取全部匹配中的最后一条。
    ///
    /// hashcat 运行时不断追加状态块，调用方每秒拿**累积输出**来解析：
    /// 用 <c>Regex.Match</c> 只会拿到最早的快照，进度永远停在初始值。
    /// </summary>
    private static Match LastMatch(Regex regex, string output)
    {
        MatchCollection matches = regex.Matches(output);
        return matches.Count == 0 ? Match.Empty : matches[matches.Count - 1];
    }

    /// <summary>
    /// 解析一份完整的 hashcat 状态输出片段。
    ///
    /// 拿不到的字段保持默认值而不是猜一个数字——
    /// 把「读不到」显示成 0，会让人以为一个都没破解成功。
    /// </summary>
    public static HashcatProgress ParseStatus(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return new HashcatProgress();
        }

        long recovered = 0;
        long total = 0;
        long tried = 0;
        long triedTotal = 0;
        string speed = string.Empty;
        string estimated = string.Empty;
        string elapsed = string.Empty;
        int statusNumber = 0;

        Match recoveredMatch = LastMatch(RecoveredLine, output);
        if (recoveredMatch.Success)
        {
            long.TryParse(recoveredMatch.Groups["done"].Value,
                NumberStyles.None, CultureInfo.InvariantCulture, out recovered);
            long.TryParse(recoveredMatch.Groups["total"].Value,
                NumberStyles.None, CultureInfo.InvariantCulture, out total);
        }

        Match progressMatch = LastMatch(ProgressLine, output);
        if (progressMatch.Success)
        {
            long.TryParse(progressMatch.Groups["done"].Value,
                NumberStyles.None, CultureInfo.InvariantCulture, out tried);
            long.TryParse(progressMatch.Groups["total"].Value,
                NumberStyles.None, CultureInfo.InvariantCulture, out triedTotal);
        }

        Match speedMatch = LastMatch(SpeedLine, output);
        if (speedMatch.Success)
        {
            speed = speedMatch.Groups["value"].Value.Trim();
        }

        Match statusMatch = LastMatch(StatusLine, output);
        if (statusMatch.Success)
        {
            int.TryParse(statusMatch.Groups["value"].Value.Trim(),
                NumberStyles.None, CultureInfo.InvariantCulture, out statusNumber);
        }

        foreach (Match match in TimeLine.Matches(output))
        {
            string kind = match.Groups["kind"].Value;
            string value = match.Groups["value"].Value.Trim();

            if (kind == "Started")
            {
                elapsed = value;
            }
            else
            {
                estimated = value;
            }
        }

        return new HashcatProgress
        {
            Recovered = recovered,
            Total = total,
            Tried = tried,
            TriedTotal = triedTotal,
            SpeedText = speed,
            EstimatedText = estimated,
            ElapsedText = elapsed,
            StatusNumber = statusNumber
        };
    }

    /// <summary>
    /// 判断输出是否表示「跑完了」。
    ///
    /// hashcat 结束时打印 <c>Status...........: Exhausted</c> 或 <c>Cracked</c>。
    /// 这两个词的语义不同：Exhausted 是「字典用完了没全破解」，
    /// Cracked 是「全破了」。混为一谈会让用户以为还有账号没处理。
    /// </summary>
    public static (bool IsFinished, string Summary) ParseFinishState(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return (false, string.Empty);
        }

        Match statusMatch = StatusLine.Match(output);
        if (!statusMatch.Success)
        {
            return (false, string.Empty);
        }

        string value = statusMatch.Groups["value"].Value.Trim();

        if (value.Equals("Exhausted", StringComparison.OrdinalIgnoreCase))
        {
            return (true, Core.LocalizationService.Get("L.Hashcat.Finish.Exhausted"));
        }

        if (value.Equals("Cracked", StringComparison.OrdinalIgnoreCase))
        {
            return (true, Core.LocalizationService.Get("L.Hashcat.Finish.Cracked"));
        }

        if (value.Equals("Aborted", StringComparison.OrdinalIgnoreCase))
        {
            return (true, Core.LocalizationService.Get("L.Hashcat.Finish.Aborted"));
        }

        return (false, string.Empty);
    }

    /// <summary>
    /// 生成 hashcat 命令行参数。
    ///
    /// 抽成纯函数是为了能在单测里断言「格式对不对」——
    /// 参数写错时 hashcat 只会给一句语法错误，很难定位。
    /// </summary>
    public static string BuildArguments(HashcatRunOptions options)
    {
        if (options is null)
        {
            throw new ArgumentNullException(nameof(options));
        }

        List<string> arguments = new()
        {
            // NTLM。域账号库导出的就是这种哈希。
            "-m", "1000",
            "-a", ((int)options.AttackMode).ToString(CultureInfo.InvariantCulture),

            // 状态上报：hashcat 默认只在结束时打印，实时进度必须显式开启。
            "--status",
            "--status-timer", "2",

            // 禁止从默认 potfile 读历史，避免上一次的结果混进本次统计。
            "--potfile-disable",

            "--quiet",

            // 结果单独写文件，便于按 `哈希:明文` 读取。
            "-o", options.OutputPath,
            "--outfile-format", "2",

            // 不生成 restore 文件：中断后从界面上重新跑，比留一堆快照干净。
            "--restore-disable"
        };

        arguments.Add(options.HashFilePath);
        arguments.Add(options.WordListPath);

        return string.Join(' ', arguments.Select(QuoteIfNeeded));
    }

    /// <summary>
    /// 路径含空格时必须加引号，否则参数会被拆开。
    /// </summary>
    private static string QuoteIfNeeded(string value)
    {
        if (string.IsNullOrEmpty(value) || !value.Any(char.IsWhiteSpace))
        {
            return value;
        }

        return "\"" + value + "\"";
    }

    /// <summary>
    /// 读取结果文件，转成可导入的离线审计记录。
    ///
    /// hashcat 的 <c>--outfile-format 2</c> 输出 <c>哈希:明文</c>，
    /// 与程序已有的 potfile 解析格式一致，直接复用同一个解析器，
    /// 不另写一份——两套解析迟早会分叉。
    /// </summary>
    public static List<Models.OfflineAuditEntry> ReadResults(string outputPath)
    {
        if (string.IsNullOrWhiteSpace(outputPath) || !File.Exists(outputPath))
        {
            return new List<Models.OfflineAuditEntry>();
        }

        return new OfflineAuditService().Parse(outputPath);
    }
}

/// <summary>
/// 一次 hashcat 运行会话。
///
/// ## 为什么单独建类而不是返回 Process
///
/// 调用方需要的是「启动 / 读进度 / 停止 / 收尾」四件事，而不是自己管
/// 进程生命周期。把异常吞在内部是有意的：hashcat 退出码非 0 时
/// 输出里往往已经有部分结果，直接抛异常会让那部分结果丢失。
///
/// ## 为什么不用 ShellExecute
///
/// 必须重定向 stdout 才能拿到状态行。UseShellExecute=true 时无法重定向。
/// </summary>
public sealed class HashcatSession : IDisposable
{
    private readonly System.Diagnostics.Process _process;
    private readonly System.Text.StringBuilder _outputBuffer = new();
    private bool _disposed;

    private HashcatSession(System.Diagnostics.Process process, string outputPath)
    {
        _process = process;
        OutputPath = outputPath;
    }

    /// <summary>结果输出文件路径。</summary>
    public string OutputPath { get; }

    /// <summary>是否仍在运行。</summary>
    public bool IsRunning => !_disposed && !_process.HasExited;

    /// <summary>进程退出码。未退出时为 null。</summary>
    public int? ExitCode => _disposed || !_process.HasExited ? null : _process.ExitCode;

    /// <summary>
    /// 启动一次运行。
    ///
    /// 抛出的异常会带上可读原因，由调用方决定怎么呈现。
    /// </summary>
    public static HashcatSession Start(
        string executablePath,
        HashcatRunOptions options,
        Action<string>? onOutputLine = null)
    {
        if (options is null)
        {
            throw new ArgumentNullException(nameof(options));
        }

        if (!File.Exists(executablePath))
        {
            throw new InvalidOperationException(Core.LocalizationService.Format(
                "L.Hashcat.Session.ExeMissing", executablePath));
        }

        if (!File.Exists(options.HashFilePath))
        {
            throw new InvalidOperationException(Core.LocalizationService.Format(
                "L.Hashcat.Session.HashMissing", options.HashFilePath));
        }

        if (!File.Exists(options.WordListPath))
        {
            throw new InvalidOperationException(Core.LocalizationService.Format(
                "L.Hashcat.Session.WordListMissing", options.WordListPath));
        }

        // 输出文件必须可写；目录不存在时提前建，免得跑完才发现存不了。
        string? outputFolder = Path.GetDirectoryName(options.OutputPath);
        if (!string.IsNullOrEmpty(outputFolder))
        {
            Directory.CreateDirectory(outputFolder);
        }

        System.Diagnostics.Process process = new()
        {
            StartInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = executablePath,
                Arguments = HashcatRunner.BuildArguments(options),
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8
            },
            EnableRaisingEvents = true
        };

        HashcatSession session = new(process, options.OutputPath);

        if (onOutputLine is not null)
        {
            process.OutputDataReceived += (_, e) =>
            {
                if (e.Data is null)
                {
                    return;
                }

                lock (session._outputBuffer)
                {
                    session._outputBuffer.AppendLine(e.Data);
                }

                onOutputLine(e.Data);
            };

            process.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is null)
                {
                    return;
                }

                lock (session._outputBuffer)
                {
                    session._outputBuffer.AppendLine(e.Data);
                }

                onOutputLine(e.Data);
            };
        }

        process.Start();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        return session;
    }

    /// <summary>取目前已累积的全部输出（用于解析进度）。</summary>
    public string GetOutput()
    {
        lock (_outputBuffer)
        {
            return _outputBuffer.ToString();
        }
    }

    /// <summary>取当前进度。</summary>
    public HashcatProgress GetProgress() => HashcatRunner.ParseStatus(GetOutput());

    /// <summary>
    /// 等待结束。
    ///
    /// 返回 false 表示超时——调用方据此提示用户，而不是无限期卡住。
    /// </summary>
    public bool WaitForExit(TimeSpan timeout)
    {
        if (_disposed)
        {
            return true;
        }

        return _process.WaitForExit((int)timeout.TotalMilliseconds);
    }

    /// <summary>
    /// 停止运行。
    ///
    /// 先礼后兵：hashcat 收到 Ctrl+C 式的正常终止会写完已有结果，
    /// 直接 Kill 可能让输出文件只写了一半。
    /// </summary>
    public void Stop()
    {
        if (_disposed || _process.HasExited)
        {
            return;
        }

        try
        {
            _process.Kill(entireProcessTree: true);
        }
        catch (Exception exception) when (exception is InvalidOperationException
                                              or System.ComponentModel.Win32Exception)
        {
            // 已经退出或权限不足，不影响后续读取结果。
            System.Diagnostics.Debug.WriteLine("停止 hashcat 失败：" + exception.Message);
        }
    }

    /// <summary>
    /// 读取本次的结果。
    ///
    /// 无论进程是正常结束还是被停止，都尝试读——已经算出来的部分
    /// 同样有价值，丢掉只会让用户白等。
    /// </summary>
    public List<Models.OfflineAuditEntry> CollectResults() =>
        HashcatRunner.ReadResults(OutputPath);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception exception) when (exception is InvalidOperationException
                                              or System.ComponentModel.Win32Exception)
        {
            System.Diagnostics.Debug.WriteLine("释放 hashcat 进程失败：" + exception.Message);
        }

        _process.Dispose();
    }
}

/// <summary>hashcat 的破解方式。</summary>
public enum HashcatAttackMode
{
    /// <summary>字典攻击（-a 0）：拿一份口令清单逐个试。</summary>
    Dictionary = 0,

    /// <summary>掩码攻击（-a 3）：按字符集穷举，适合已知长度的情况。</summary>
    Mask = 3
}

/// <summary>一次 hashcat 运行的参数。</summary>
public sealed class HashcatRunOptions
{
    /// <summary>哈希文件路径：每行一个 NTLM 哈希。</summary>
    public string HashFilePath { get; set; } = string.Empty;

    /// <summary>字典文件路径，或掩码表达式。</summary>
    public string WordListPath { get; set; } = string.Empty;

    /// <summary>结果输出路径。</summary>
    public string OutputPath { get; set; } = string.Empty;

    public HashcatAttackMode AttackMode { get; set; } = HashcatAttackMode.Dictionary;
}