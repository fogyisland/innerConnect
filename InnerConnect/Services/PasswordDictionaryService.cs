using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace InnerConnect.Services;

/// <summary>
/// 弱口令字典的下载与本地管理。
///
/// ## 为什么由程序直接下载
///
/// 字典是**纯文本数据**，不包含任何可执行代码，下载后只会被当作
/// hashcat 的输入读一遍。风险面与「下载一个 exe 并运行」完全不同，
/// 因此可以直接下载。
///
/// （hashcat 本体是另一回事：它是要执行的二进制，所以仍然只做引导，
/// 不自动下载——自动下载并执行可执行文件是恶意软件的行为模式，
/// 而且无法验证完整性。）
///
/// ## 下载源
///
/// 全部来自 SecLists（安全行业通用的公开口令清单集合）的 GitHub 原始文件。
/// 这些是公开数据，不含任何人的真实密码，只是「常见弱口令排行榜」。
/// </summary>
public sealed class PasswordDictionaryService
{
    /// <summary>可下载的字典清单。</summary>
    public static IReadOnlyList<PasswordDictionaryOption> Available { get; } = new List<PasswordDictionaryOption>
    {
        new()
        {
            NameKey = "L.Dictionary.Top10k.Name",
            FileName = "10k-most-common.txt",
            Url = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
                + "Passwords/Common-Credentials/10k-most-common.txt",
            // 实测值（磁盘上的实际大小，非压缩传输大小）。
            EstimatedBytes = 73_026,
            DescriptionKey = "L.Dictionary.Top10k.Description"
        },
        new()
        {
            NameKey = "L.Dictionary.Top100k.Name",
            FileName = "100k-most-used-passwords-NCSC.txt",
            Url = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
                + "Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt",
            EstimatedBytes = 835_538,
            DescriptionKey = "L.Dictionary.Top100k.Description"
        },
        new()
        {
            NameKey = "L.Dictionary.Xato.Name",
            FileName = "xato-net-10-million-passwords-100000.txt",
            Url = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
                + "Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt",
            EstimatedBytes = 781_879,
            DescriptionKey = "L.Dictionary.Xato.Description"
        }
    };

    private readonly HttpClient _http;

    public PasswordDictionaryService()
    {
        _http = new HttpClient
        {
            Timeout = TimeSpan.FromMinutes(5)
        };

        // 有些网络会按 UA 拦截空 UA 的请求。
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("InnerConnect/1.0");
    }

    /// <summary>默认的本地字典目录：程序目录\dictionaries。</summary>
    public static string DefaultFolder =>
        Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "dictionaries");

    /// <summary>
    /// 解析字典目录。设置里留空时回落到默认目录。
    /// </summary>
    public static string ResolveFolder(string? configured)
    {
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return configured.Trim();
        }

        return DefaultFolder;
    }

    /// <summary>
    /// 扫描目录下已有的字典文件。
    ///
    /// 每次现扫而不是维护清单：用户往目录里丢个自己的字典就能直接看到，
    /// 不用再「登记」一遍。只认 .txt，避免把无关文件列进去。
    /// </summary>
    public static List<PasswordDictionaryFile> ListLocal(string folder)
    {
        List<PasswordDictionaryFile> files = new();

        if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder))
        {
            return files;
        }

        try
        {
            foreach (string path in Directory.EnumerateFiles(folder, "*.txt",
                         SearchOption.TopDirectoryOnly))
            {
                FileInfo info = new(path);

                // 有缓存就用真实行数，没有才估算（用户手动放进来的一般没缓存）。
                int? cached = ReadLineCountCache(path);

                files.Add(new PasswordDictionaryFile
                {
                    FilePath = path,
                    FileName = info.Name,
                    SizeBytes = info.Length,
                    LineCount = cached ?? EstimateLineCount(info.Length),
                    // 有缓存说明是精确值，界面据此决定是否加「约」。
                    IsLineCountExact = cached.HasValue
                });
            }
        }
        catch (Exception exception) when (exception is IOException
                                              or UnauthorizedAccessException)
        {
            // 目录读不了就返回空列表，由调用方提示「目录不可读」。
            System.Diagnostics.Debug.WriteLine("扫描字典目录失败：" + exception.Message);
        }

        return files.OrderByDescending(item => item.SizeBytes).ToList();
    }

    /// <summary>
    /// 粗略估算行数。
    ///
    /// 实测三份字典的每行字节数差别很大：7.3 / 8.4 / 7.8。
    /// 任何固定比例都会在某些文件上偏 10% 以上
    /// （10k 字典按 8 估会显示成 9128 条）。
    ///
    /// 所以：程序自己下载的文件会在下载完成后数出真实行数（见 DownloadAsync），
    /// 只有用户手动放进目录的文件才用这个估算值，并在界面上标「约」。
    /// </summary>
    internal static long EstimateLineCount(long sizeBytes) =>
        sizeBytes <= 0 ? 0 : (long)Math.Round(sizeBytes / 7.8);

    /// <summary>
    /// 下载一份字典到指定目录。返回保存路径。
    ///
    /// ## 必须校验内容
    ///
    /// 下载回来的是纯文本，但网络错误时可能拿到一个 HTML 错误页
    /// （比如代理返回 403 页面）。那种文件被当成字典用，hashcat 不会报错，
    /// 只会「一个都没破解」——用户会以为密码很强。
    ///
    /// 所以这里检查：状态码、是否为 HTML、内容是否可解析为多行文本。
    /// </summary>
    public async Task<string> DownloadAsync(
        PasswordDictionaryOption option,
        string folder,
        IProgress<(long Received, long Total)>? progress,
        CancellationToken cancellationToken)
    {
        if (option is null)
        {
            throw new ArgumentNullException(nameof(option));
        }

        Directory.CreateDirectory(folder);

        string targetPath = Path.Combine(folder, option.FileName);

        using HttpResponseMessage response = await _http.GetAsync(
            option.Url, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Format(
                    "L.Dictionary.Download.HttpFailed",
                    (int)response.StatusCode, response.ReasonPhrase));
        }

        long total = response.Content.Headers.ContentLength ?? option.EstimatedBytes;

        // 先写临时文件再改名：下载中断时不会留下一个半截的字典文件，
        // 否则用户下次看到一个「存在但内容不全」的字典，结果会悄无声息地偏小。
        string tempPath = targetPath + ".download";

        long received = 0;

        try
        {
            await using (Stream source = await response.Content
                             .ReadAsStreamAsync(cancellationToken).ConfigureAwait(false))
            await using (FileStream destination = new(
                             tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                byte[] buffer = new byte[81920];
                int read;

                while ((read = await source.ReadAsync(buffer, cancellationToken)
                           .ConfigureAwait(false)) > 0)
                {
                    await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken)
                        .ConfigureAwait(false);

                    received += read;
                    progress?.Report((received, total));
                }
            }

            ValidateDictionary(tempPath);

            // 目标已存在时直接覆盖：用户重新下载通常就是想刷新。
            if (File.Exists(targetPath))
            {
                File.Delete(targetPath);
            }

            File.Move(tempPath, targetPath);

            // 下载完成后数一遍真实行数并缓存。
            // 每行字节数在三份字典间差 15%（7.3 vs 8.4），
            // 用固定比例估算会让「10 万条」显示成「11 万条」。
            int lineCount = CountLines(targetPath);
            WriteLineCountCache(targetPath, lineCount);
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }

        return targetPath;
    }

    /// <summary>
    /// 校验下载到的文件确实是一份字典。
    ///
    /// 只查前若干行：整份读完对大字典太慢，而错误页往往开头就能看出来。
    /// </summary>
    internal static void ValidateDictionary(string path)
    {
        FileInfo info = new(path);

        if (info.Length == 0)
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.Dictionary.Validate.Empty"));
        }

        using StreamReader reader = new(path, System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true);

        int checkedLines = 0;
        bool isHtml = false;

        for (int index = 0; index < 20; index++)
        {
            string? line = reader.ReadLine();
            if (line is null)
            {
                break;
            }

            string trimmed = line.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            checkedLines++;

            // 典型的错误页开头。
            if (trimmed.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase)
                || trimmed.StartsWith("<html", StringComparison.OrdinalIgnoreCase)
                || trimmed.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase))
            {
                isHtml = true;
                break;
            }
        }

        if (isHtml)
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.Dictionary.Validate.Html"));
        }

        if (checkedLines == 0)
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.Dictionary.Validate.NoContent"));
        }
    }

    /// <summary>行数缓存的文件后缀。名字带点前缀，避免被当成字典列出来。</summary>
    private const string LineCountSuffix = ".linecount";

    /// <summary>数一份文件的真实行数。</summary>
    internal static int CountLines(string path)
    {
        int count = 0;
        using StreamReader reader = new(path, System.Text.Encoding.UTF8,
            detectEncodingFromByteOrderMarks: true);

        while (reader.ReadLine() is not null)
        {
            count++;
        }

        return count;
    }

    /// <summary>把行数写到旁挂的小文件。</summary>
    private static void WriteLineCountCache(string dictionaryPath, int lineCount)
    {
        try
        {
            File.WriteAllText(
                dictionaryPath + LineCountSuffix,
                lineCount.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // 缓存写不进去只影响显示精度，不该让下载失败。
            System.Diagnostics.Debug.WriteLine("写行数缓存失败：" + exception.Message);
        }
    }

    /// <summary>读行数缓存。没有缓存时返回 null，由调用方回落估算值。</summary>
    internal static int? ReadLineCountCache(string dictionaryPath)
    {
        string cachePath = dictionaryPath + LineCountSuffix;

        try
        {
            if (!File.Exists(cachePath))
            {
                return null;
            }

            string text = File.ReadAllText(cachePath).Trim();
            return int.TryParse(text, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out int count)
                ? count
                : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>删除文件，失败时只记日志——清理临时文件不该抛异常打断主流程。</summary>
    internal static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Debug.WriteLine("删除临时文件失败：" + exception.Message);
        }
    }
}

/// <summary>一份可下载的字典。</summary>
public sealed class PasswordDictionaryOption
{
    /// <summary>
    /// 名称的资源键。
    ///
    /// 名称与说明走资源字典而不是写死：<see cref="Available"/> 是静态清单，
    /// 写死中文的话英文界面会露出中文名，而且切换语言后不会变。
    /// </summary>
    public string NameKey { get; init; } = string.Empty;

    /// <summary>说明的资源键。</summary>
    public string DescriptionKey { get; init; } = string.Empty;

    public string Name => Core.LocalizationService.Get(NameKey);

    public string Description => Core.LocalizationService.Get(DescriptionKey);

    /// <summary>保存到本地时用的文件名。</summary>
    public string FileName { get; init; } = string.Empty;

    public string Url { get; init; } = string.Empty;

    /// <summary>预估大小，用于在下拉里显示「约 37 KB」。</summary>
    public long EstimatedBytes { get; init; }

    /// <summary>人类可读的大小文本。</summary>
    public string SizeText => EstimatedBytes switch
    {
        < 1024 => $"{EstimatedBytes} B",
        < 1024 * 1024 => $"{EstimatedBytes / 1024.0:F0} KB",
        _ => $"{EstimatedBytes / 1024.0 / 1024.0:F1} MB"
    };
}

/// <summary>本地已有的字典文件。</summary>
public sealed class PasswordDictionaryFile
{
    public string FilePath { get; init; } = string.Empty;

    public string FileName { get; init; } = string.Empty;

    public long SizeBytes { get; init; }

    /// <summary>估算的行数（按平均 7.8 字节一个口令推算）。</summary>
    public long LineCount { get; init; }

    /// <summary>行数是否为精确值（程序自己下载的文件会数一遍）。</summary>
    public bool IsLineCountExact { get; init; }

    public string SizeText => SizeBytes switch
    {
        < 1024 => $"{SizeBytes} B",
        < 1024 * 1024 => $"{SizeBytes / 1024.0:F0} KB",
        _ => $"{SizeBytes / 1024.0 / 1024.0:F1} MB"
    };

    /// <summary>
    /// 行数文本。精确值不加「约」，估算值必须加——
    /// 把估算值当精确值展示，会在「字典有 10 万条还是 11 万条」这种事上误导。
    /// </summary>
    public string LineCountText
    {
        get
        {
            string prefix = IsLineCountExact
                ? string.Empty
                : Core.LocalizationService.Get("L.Dictionary.LineCount.ApproxPrefix");

            return LineCount >= 10000
                ? prefix + Core.LocalizationService.Format(
                    "L.Dictionary.LineCount.Wan", LineCount / 10000.0)
                : prefix + Core.LocalizationService.Format(
                    "L.Dictionary.LineCount.Plain", LineCount);
        }
    }
}