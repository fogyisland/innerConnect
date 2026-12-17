using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 漏洞库同步：从 NVD 官方按年 feed 下载并解析到本地库。
///
/// ## 为什么必须是离线比对
///
/// 查询漏洞的在线 API（如 <c>services.nvd.nist.gov/rest/json/cves/2.0?cpeName=...</c>）
/// 会把「产品名 + 版本号」作为查询参数发出去——这等于把内网装了什么软件、
/// 什么版本完整告诉第三方。本服务**只下载、不上传**：请求体里不含任何内网信息，
/// 解析与比对全部在本机完成。
///
/// ## 安全性边界（如实说明）
///
/// - 下载的是 GZip 压缩的 JSON **数据**，不是可执行代码。解析只用
///   <see cref="JsonDocument"/> 只读遍历，不做类型反序列化，
///   因此恶意 JSON 无法触发类型实例化或代码执行。
/// - 有响应体大小上限，超大响应会被中断，避免内存耗尽。
/// - 只允许 https，且地址必须是用户配置的 feed 基址（不接受从数据里读出的地址），
///   防止「数据里藏一个 URL 让程序去访问」这类问题。
/// </summary>
public sealed class VulnDatabaseService
{
    /// <summary>单个 feed 的解压后大小上限（字节）。NVD 单年实测约 600 MB，留足余量。</summary>
    private const long MaxDecompressedBytes = 2L * 1024 * 1024 * 1024;

    /// <summary>单个 feed 的压缩包大小上限。</summary>
    private const long MaxCompressedBytes = 256L * 1024 * 1024;

    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromMinutes(5)
    };

    private readonly HttpClient _http;

    public VulnDatabaseService()
        : this(Http)
    {
    }

    /// <summary>HttpClient 可注入，便于测试解析与异常路径而不依赖真实网络。</summary>
    internal VulnDatabaseService(HttpClient http)
    {
        _http = http;
    }

    /// <summary>构建某年的 feed 地址。</summary>
    public static string BuildFeedUrl(string baseUrl, int year)
    {
        string normalized = baseUrl.EndsWith('/') ? baseUrl : baseUrl + "/";
        return $"{normalized}nvdcve-2.0-{year}.json.gz";
    }

    /// <summary>
    /// 按策略同步漏洞库。
    ///
    /// 逐个年份下载：某一年失败不中断其余年份（已下载的仍会入库），
    /// 避免"一个年份 404 就整轮白跑"。最终结果里会写明失败的年份。
    /// </summary>
    public async Task<VulnSyncResult> SyncAsync(
        VulnUpdatePolicy policy,
        IProgress<VulnSyncProgress>? progress,
        CancellationToken cancellationToken)
    {
        if (!IsAllowedFeedUrl(policy.FeedBaseUrl))
        {
            return new VulnSyncResult
            {
                Succeeded = false,
                Message = Core.LocalizationService.Get("L.VulnDb.BadSource")
            };
        }

        int yearSpan = Math.Clamp(policy.YearSpan, 1, 10);
        int endYear = DateTime.Now.Year;
        int startYear = endYear - yearSpan + 1;

        IReadOnlyList<string> filters = ParseVendorFilter(policy.VendorFilter);

        List<VulnEntry> all = new();
        List<string> failures = new();
        int total = endYear - startYear + 1;
        int done = 0;
        int skipped = 0;

        for (int year = startYear; year <= endYear; year++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            progress?.Report(new VulnSyncProgress
            {
                CurrentYear = year,
                CompletedYears = done,
                TotalYears = total,
                Message = Core.LocalizationService.Format("L.VulnDb.DownloadingYear", year)
            });

            string url = BuildFeedUrl(policy.FeedBaseUrl, year);

            try
            {
                (List<VulnEntry> entries, int yearSkipped) = await DownloadYearAsync(
                    url, year, filters, cancellationToken).ConfigureAwait(false);
                skipped += yearSkipped;

                all.AddRange(entries);

                progress?.Report(new VulnSyncProgress
                {
                    CurrentYear = year,
                    CompletedYears = done,
                    TotalYears = total,
                    ParsedCount = all.Count,
                    Message = Core.LocalizationService.Format("L.VulnDb.YearKept", year, entries.Count)
                });
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is HttpRequestException
                                                  or TaskCanceledException
                                                  or InvalidDataException
                                                  or JsonException
                                                  or IOException)
            {
                // 单年失败不影响其余年份。常见原因：当年数据尚未发布（404）、
                // 网络不通、文件损坏。逐条记录，界面上如实呈现。
                failures.Add(Core.LocalizationService.Format(
                    "L.VulnDb.YearFailed", year, exception.Message));
            }

            done++;
        }

        progress?.Report(new VulnSyncProgress
        {
            CurrentYear = endYear,
            CompletedYears = total,
            TotalYears = total,
            ParsedCount = all.Count,
            Message = Core.LocalizationService.Format("L.VulnDb.Writing", all.Count)
        });

        int saved = all.Count == 0 ? 0 : Core.AppServices.Database.SaveVulnEntries(all);

        string filterNote = filters.Count > 0
            ? Core.LocalizationService.Format(
                "L.VulnDb.FilterNote", string.Join(", ", filters))
            : string.Empty;

        string message = failures.Count == 0
            ? Core.LocalizationService.Format(
                "L.VulnDb.SyncDone", saved, filterNote, startYear, endYear)
            : Core.LocalizationService.Format(
                "L.VulnDb.SyncDoneWithFailures",
                saved, filterNote, failures.Count, string.Join("；", failures));

        return new VulnSyncResult
        {
            Succeeded = saved > 0,
            ImportedCount = saved,
            ParsedCount = all.Count,
            SkippedCount = skipped,
            FailedYears = failures,
            Message = message
        };
    }

    /// <summary>
    /// 解析逗号分隔的筛选关键字（去空白、去空项、去重、忽略大小写）。
    /// </summary>
    internal static IReadOnlyList<string> ParseVendorFilter(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return Array.Empty<string>();
        }

        return raw
            .Split(new[] { ',', '，', ';', '；' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(item => item.Trim())
            .Where(item => item.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// 判断条目是否应保留。
    ///
    /// 未启用筛选时全部保留（无产品名的条目也留着，便于人工检索）。
    /// 启用筛选后：
    /// - **丢弃无产品名的条目**：它们永远无法与主机匹配（NVD 富化积压导致，
    ///   实测占全量约三成），留着只是占空间；
    /// - vendor 或 product 含任一关键字才保留（不区分大小写的包含匹配）。
    /// </summary>
    internal static bool ShouldKeep(VulnEntry entry, IReadOnlyList<string> filters)
    {
        if (filters.Count == 0)
        {
            return true;
        }

        if (string.IsNullOrEmpty(entry.Product) && string.IsNullOrEmpty(entry.Vendor))
        {
            return false;
        }

        foreach (string filter in filters)
        {
            if (entry.Vendor.Contains(filter, StringComparison.OrdinalIgnoreCase)
                || entry.Product.Contains(filter, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// 校验数据源地址。
    ///
    /// 只接受 https 且主机是 nvd.nist.gov：feed 地址来自用户配置，
    /// 但仍要防一手——万一配置被改成内部地址或被污染，
    /// 不该让程序去请求任意主机。
    /// </summary>
    internal static bool IsAllowedFeedUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return false;
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
        {
            return false;
        }

        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            return false;
        }

        return uri.Host.Equals("nvd.nist.gov", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<(List<VulnEntry> Entries, int Skipped)> DownloadYearAsync(
        string url, int year, IReadOnlyList<string> filters, CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Get, url);
        // NVD 要求声明 User-Agent，否则可能返回 403。
        request.Headers.TryAddWithoutValidation("User-Agent", "InnerConnect-VulnSync/1.0");

        using HttpResponseMessage response = await _http
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException(
                $"HTTP {(int)response.StatusCode} {response.ReasonPhrase}");
        }

        long? contentLength = response.Content.Headers.ContentLength;
        if (contentLength.HasValue && contentLength.Value > MaxCompressedBytes)
        {
            throw new InvalidDataException(Core.LocalizationService.Format(
                "L.VulnDb.CompressedTooLarge",
                contentLength.Value / 1024 / 1024,
                MaxCompressedBytes / 1024 / 1024));
        }

        await using Stream compressed = await response.Content
            .ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);

        using LimitedStream limited = new(compressed, MaxCompressedBytes);
        using GZipStream gzip = new(limited, CompressionMode.Decompress);

        // 流式提取 vulnerabilities 数组的每个元素。
        // 不能整体 JsonDocument.ParseAsync：2026 年 feed 解压后实测 591 MB，
        // 整体载入会让 DOM 占用 2~4 GB 内存，扫描期间足以让机器卡死。
        List<VulnEntry> entries = ParseFeedStream(
            gzip, year, filters, cancellationToken, out int skipped);
        return (entries, skipped);
    }

    /// <summary>
    /// 流式解析 feed。
    ///
    /// 每个数组元素单独用 <see cref="JsonDocument"/> 解析后立即释放，
    /// 因此内存占用只与"单个 CVE 的大小"有关，与文件总大小无关。
    /// 筛选也在这一步做：不符合条件的条目直接丢弃，不进内存列表。
    /// </summary>
    private static List<VulnEntry> ParseFeedStream(
        Stream stream, int year, IReadOnlyList<string> filters, CancellationToken cancellationToken,
        out int skipped)
    {
        List<VulnEntry> entries = new();
        int skippedCount = 0;
        using JsonArrayElementSplitter splitter = new(stream, "vulnerabilities");

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (splitter.TotalBytesRead > MaxDecompressedBytes)
            {
                throw new InvalidDataException(Core.LocalizationService.Format(
                    "L.VulnDb.DecompressedTooLarge", MaxDecompressedBytes / 1024 / 1024));
            }

            if (!splitter.TryReadNext(out ReadOnlyMemory<byte> element))
            {
                break;
            }

            // 只读解析单个元素：不反序列化任何类型，
            // 恶意 JSON 最多让这个元素解析失败，不会触发类型实例化。
            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(element);
            }
            catch (JsonException)
            {
                // 单个元素格式损坏：跳过它，不让整年数据作废。
                continue;
            }

            using (document)
            {
                // 元素形态是 {"cve": {...}}，复用 ParseFeed 的单条解析逻辑。
                if (document.RootElement.ValueKind != JsonValueKind.Object
                    || !document.RootElement.TryGetProperty("cve", out JsonElement cve))
                {
                    continue;
                }

                List<VulnEntry> parsed = new();
                AppendEntries(cve, parsed);

                // 筛选：不符合条件的直接丢弃，不占内存。
                foreach (VulnEntry entry in parsed)
                {
                    if (ShouldKeep(entry, filters))
                    {
                        entries.Add(entry);
                    }
                    else
                    {
                        skippedCount++;
                    }
                }
            }
        }

        skipped = skippedCount;
        return entries;
    }

    /// <summary>
    /// 判断这条 CVE 是否已被 NVD 撤回（vulnStatus = "Rejected"）。
    ///
    /// 抽成纯函数便于单测：这条判断决定「9 万条不是漏洞的东西」要不要入库。
    /// </summary>
    internal static bool IsRejected(JsonElement cve)
    {
        if (!cve.TryGetProperty("vulnStatus", out JsonElement statusElement))
        {
            return false;
        }

        string? status = statusElement.ValueKind == JsonValueKind.String
            ? statusElement.GetString()
            : null;

        return string.Equals(status, "Rejected", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// 把单条 CVE 展开成若干条漏洞记录（每个 CPE 版本区间一条）。
    /// </summary>
    private static void AppendEntries(JsonElement cve, List<VulnEntry> entries)
    {
        string? cveId = cve.TryGetProperty("id", out JsonElement idElement)
            ? idElement.GetString()
            : null;

        if (string.IsNullOrWhiteSpace(cveId))
        {
            return;
        }

        // **已撤回（Rejected）的 CVE 不是漏洞**，整个跳过。
        //
        // NVD 把「这个 CVE 号从未被使用」「已被撤回」「非安全问题」这类条目
        // 也放进 feed，状态就是 Rejected，描述是 "Rejected reason: ..."。
        // 实测它们占了全部条目的两成多（9.1 万 / 41.9 万），却：
        // - 比对时永远命中不了（没有 CPE，也就没有产品名）；
        // - 占着数据库体积（描述文字是体积的大头）；
        // - 被人按 CVE 号搜到时，看着像一条漏洞（其实是「这条不是漏洞」）。
        //
        // 没有 CPE 但状态正常的条目（尚在分析中的 CVE）仍然入库，
        // 便于人工检索——那是原本的意图，不动。
        if (IsRejected(cve))
        {
            return;
        }

        (double score, string severity) = ReadCvss(cve);
        string description = ReadDescription(cve);
        DateTime? published = ReadPublished(cve);

        List<(string Vendor, string Product, string VersionStart, string VersionEnd, bool StartInc, bool EndInc)>
            matches = ReadCpeMatches(cve);

        if (matches.Count == 0)
        {
            // 没有 CPE 的条目（常见于尚在分析中的 CVE）仍然入库，
            // 便于人工检索；比对时因为没有产品名不会被命中。
            entries.Add(new VulnEntry
            {
                CveId = cveId,
                Severity = severity,
                CvssScore = score,
                Description = description,
                PublishedAt = published,
                Source = Models.VulnEntry.SourceNvd,
                CreatedAt = DateTime.Now
            });
            return;
        }

        foreach ((string vendor, string product, string versionStart, string versionEnd, bool startInc, bool endInc)
                 in matches)
        {
            entries.Add(new VulnEntry
            {
                CveId = cveId,
                Severity = severity,
                CvssScore = score,
                Description = description,
                Vendor = vendor,
                Product = product,
                VersionStart = versionStart,
                VersionEnd = versionEnd,
                StartInclusive = startInc,
                EndInclusive = endInc,
                PublishedAt = published,
                Source = Models.VulnEntry.SourceNvd,
                CreatedAt = DateTime.Now
            });
        }
    }

    /// <summary>
    /// 解析 NVD 2.0 feed（整体解析版）。
    ///
    /// 仅用于测试与小文件；真实同步走 <see cref="ParseFeedStream"/> 流式路径
    /// （NVD 单年解压后约 600 MB，整体载入会占用数 GB 内存）。
    /// 两条路径共用 <see cref="AppendEntries"/>，避免解析规则出现两份实现。
    /// </summary>
    internal static List<VulnEntry> ParseFeed(JsonElement root, int year)
    {
        List<VulnEntry> entries = new();

        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("vulnerabilities", out JsonElement vulnerabilities)
            || vulnerabilities.ValueKind != JsonValueKind.Array)
        {
            return entries;
        }

        foreach (JsonElement item in vulnerabilities.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object
                || !item.TryGetProperty("cve", out JsonElement cve)
                || cve.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            AppendEntries(cve, entries);
        }

        return entries;
    }

    /// <summary>
    /// 读 CVSS 评分与级别。
    ///
    /// 优先级 v3.1 > v3.0 > v2：新的评分标准更严格，同一漏洞的 v2 分数往往偏高。
    /// 都取不到时返回 0 与 Unknown——不能把"没有评分"当成"评分为 0（无风险）"。
    /// </summary>
    private static (double Score, string Severity) ReadCvss(JsonElement cve)
    {
        if (!cve.TryGetProperty("metrics", out JsonElement metrics)
            || metrics.ValueKind != JsonValueKind.Object)
        {
            return (0, VulnSeverity.Unknown);
        }

        foreach (string key in new[] { "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" })
        {
            if (!metrics.TryGetProperty(key, out JsonElement list)
                || list.ValueKind != JsonValueKind.Array
                || list.GetArrayLength() == 0)
            {
                continue;
            }

            JsonElement first = list[0];
            if (!first.TryGetProperty("cvssData", out JsonElement data)
                || data.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            double score = data.TryGetProperty("baseScore", out JsonElement scoreElement)
                && scoreElement.TryGetDouble(out double parsed)
                    ? parsed
                    : 0;

            // baseSeverity 是官方分档，直接用；缺失时按分数自行换算。
            string severity = data.TryGetProperty("baseSeverity", out JsonElement sevElement)
                && sevElement.GetString() is string raw
                && !string.IsNullOrWhiteSpace(raw)
                    ? NormalizeSeverity(raw)
                    : VulnSeverity.FromCvss(score);

            return (score, severity);
        }

        return (0, VulnSeverity.Unknown);
    }

    private static string NormalizeSeverity(string raw) => raw.ToUpperInvariant() switch
    {
        "CRITICAL" => VulnSeverity.Critical,
        "HIGH" => VulnSeverity.High,
        "MEDIUM" => VulnSeverity.Medium,
        "LOW" => VulnSeverity.Low,
        "NONE" => VulnSeverity.Info,
        _ => VulnSeverity.Unknown
    };

    /// <summary>读英文描述。没有英文描述时返回空串，不拿其它语言凑数。</summary>
    private static string ReadDescription(JsonElement cve)
    {
        if (!cve.TryGetProperty("descriptions", out JsonElement list)
            || list.ValueKind != JsonValueKind.Array)
        {
            return string.Empty;
        }

        foreach (JsonElement item in list.EnumerateArray())
        {
            if (item.TryGetProperty("lang", out JsonElement lang)
                && lang.GetString() == "en"
                && item.TryGetProperty("value", out JsonElement value)
                && value.GetString() is string text)
            {
                return text.Length > 1000 ? text[..1000] : text;
            }
        }

        return string.Empty;
    }

    private static DateTime? ReadPublished(JsonElement cve)
    {
        if (!cve.TryGetProperty("published", out JsonElement published)
            || published.GetString() is not string raw)
        {
            return null;
        }

        return DateTime.TryParse(raw, CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind, out DateTime value)
            ? value
            : null;
    }

    /// <summary>
    /// 展开 configurations 里的 CPE 匹配项。
    ///
    /// 只取 <c>vulnerable=true</c> 的条目：NVD 会把"受影响"与"仅存在但不受影响"
    /// 的 CPE 都列出来，后者命中会产生误报。
    /// 版本区间取 versionStart/End 四个字段；都没有时留空，表示"全部版本"。
    /// </summary>
    private static List<(string Vendor, string Product, string VersionStart, string VersionEnd, bool StartInc, bool EndInc)>
        ReadCpeMatches(JsonElement cve)
    {
        List<(string, string, string, string, bool, bool)> matches = new();

        if (!cve.TryGetProperty("configurations", out JsonElement configurations)
            || configurations.ValueKind != JsonValueKind.Array)
        {
            return matches;
        }

        foreach (JsonElement configuration in configurations.EnumerateArray())
        {
            if (!configuration.TryGetProperty("nodes", out JsonElement nodes)
                || nodes.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (JsonElement node in nodes.EnumerateArray())
            {
                if (!node.TryGetProperty("cpeMatch", out JsonElement cpeMatch)
                    || cpeMatch.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (JsonElement match in cpeMatch.EnumerateArray())
                {
                    if (match.TryGetProperty("vulnerable", out JsonElement vulnerable)
                        && vulnerable.ValueKind == JsonValueKind.False)
                    {
                        continue;
                    }

                    if (!match.TryGetProperty("criteria", out JsonElement criteria)
                        || criteria.GetString() is not string cpe)
                    {
                        continue;
                    }

                    (string vendor, string product) = ParseCpe(cpe);
                    if (string.IsNullOrEmpty(product))
                    {
                        continue;
                    }

                    string versionStart = match.TryGetProperty("versionStartIncluding", out JsonElement vsi)
                        && vsi.GetString() is string startIncluding
                            ? startIncluding
                            : match.TryGetProperty("versionStartExcluding", out JsonElement vse)
                                && vse.GetString() is string startExcluding
                                    ? startExcluding
                                    : string.Empty;

                    bool startInclusive = !match.TryGetProperty("versionStartExcluding", out _);

                    string versionEnd = match.TryGetProperty("versionEndExcluding", out JsonElement vee)
                        && vee.GetString() is string endExcluding
                            ? endExcluding
                            : match.TryGetProperty("versionEndIncluding", out JsonElement vei)
                                && vei.GetString() is string endIncluding
                                    ? endIncluding
                                    : string.Empty;

                    bool endInclusive = !match.TryGetProperty("versionEndExcluding", out _);

                    matches.Add((vendor, product, versionStart, versionEnd, startInclusive, endInclusive));
                }
            }
        }

        // 同一 CVE 的同一产品可能重复出现（不同节点），去重避免重复入库。
        return matches
            .Distinct()
            .ToList();
    }

    /// <summary>
    /// 从 CPE 2.3 字符串里取 vendor 与 product。
    ///
    /// 格式：<c>cpe:2.3:{part}:{vendor}:{product}:{version}:...</c>
    ///
    /// **不能直接 <c>Split(':')</c>**：字段内的冒号会被转义成 <c>\:</c>
    /// （厂商名含冒号时 NVD 就是这么写的），朴素分割会把 <c>foo\:bar</c>
    /// 切成两段，导致 vendor/product 错位、比对永远命中不了。
    /// 这里按「未转义的冒号」分割，再去掉转义符。
    /// </summary>
    internal static (string Vendor, string Product) ParseCpe(string cpe)
    {
        if (string.IsNullOrWhiteSpace(cpe))
        {
            return (string.Empty, string.Empty);
        }

        List<string> parts = SplitUnescaped(cpe, ':');
        if (parts.Count < 5)
        {
            return (string.Empty, string.Empty);
        }

        return (CleanCpeField(parts[3]), CleanCpeField(parts[4]));
    }

    /// <summary>按未转义的分隔符分割，保留转义符供后续清理。</summary>
    private static List<string> SplitUnescaped(string value, char separator)
    {
        List<string> parts = new();
        System.Text.StringBuilder current = new();

        for (int index = 0; index < value.Length; index++)
        {
            char character = value[index];

            if (character == '\\' && index + 1 < value.Length)
            {
                // 转义序列整体保留，交给 CleanCpeField 去掉反斜杠。
                current.Append(character);
                current.Append(value[index + 1]);
                index++;
                continue;
            }

            if (character == separator)
            {
                parts.Add(current.ToString());
                current.Clear();
                continue;
            }

            current.Append(character);
        }

        parts.Add(current.ToString());
        return parts;
    }

    private static string CleanCpeField(string value)
    {
        if (string.IsNullOrEmpty(value) || value == "*" || value == "-")
        {
            return string.Empty;
        }

        // 转义符不属于名称本身：foo\:bar 的真实名称是 foo:bar。
        return value.Replace("\\", string.Empty).ToLowerInvariant();
    }

    /// <summary>
    /// 限制读取字节数的流包装。
    ///
    /// 防止「压缩包很小但解压后无限膨胀」（GZip 炸弹）把内存撑爆。
    /// 超限时抛 <see cref="InvalidDataException"/>，由上层按"该年份失败"处理。
    /// </summary>
    private sealed class LimitedStream : Stream
    {
        private readonly Stream _inner;
        private readonly long _limit;
        private long _read;

        public LimitedStream(Stream inner, long limit)
        {
            _inner = inner;
            _limit = limit;
        }

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => _read;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadCore(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer) => ReadCore(buffer);

        private int ReadCore(Span<byte> buffer)
        {
            int read = _inner.Read(buffer);
            _read += read;

            if (_read > _limit)
            {
                throw new InvalidDataException(Core.LocalizationService.Format(
                    "L.VulnDb.TooLarge", _limit / 1024 / 1024));
            }

            return read;
        }

        public override void Flush() => _inner.Flush();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

/// <summary>同步进度。</summary>
public sealed class VulnSyncProgress
{
    public int CurrentYear { get; init; }

    public int CompletedYears { get; init; }

    public int TotalYears { get; init; }

    public int ParsedCount { get; init; }

    public string Message { get; init; } = string.Empty;

    public double Percent => TotalYears == 0 ? 0 : CompletedYears * 100.0 / TotalYears;
}

/// <summary>同步结果。</summary>
public sealed class VulnSyncResult
{
    public bool Succeeded { get; init; }

    public int ParsedCount { get; init; }

    public int ImportedCount { get; init; }

    /// <summary>因厂商筛选被丢弃的条目数。</summary>
    public int SkippedCount { get; init; }

    public IReadOnlyList<string> FailedYears { get; init; } = Array.Empty<string>();

    public string Message { get; init; } = string.Empty;
}
