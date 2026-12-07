using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace InnerConnect.Services;

/// <summary>
/// 目标清单解析工具。供安全检测、端口扫描等页面共用，
/// 避免每个页面各写一套 CSV 解析逻辑。
///
/// 支持的输入形式：
/// 1. 带表头的 CSV：自动识别 IP / Host / Address / 地址 / 主机 / 目标 等列；
/// 2. 无表头的 CSV 或纯文本：取第一列 / 整行；
/// 3. 一行多列混杂：优先取指定列，否则找第一个能解析为 IP 的值。
/// </summary>
public static class TargetListParser
{
    private static readonly string[] HeaderKeywords =
    {
        "ip", "host", "address", "target", "地址", "主机", "目标"
    };

    /// <summary>
    /// 读取目标清单文件。自动判别编码：
    /// Excel 另存的 CSV 在中文系统上默认是 GBK，直接按 UTF-8 读会整列乱码，
    /// 导致表头识别失败、目标也提取不到。这里先按严格 UTF-8 试解码，失败再退到 GBK。
    /// </summary>
    public static string[] ReadAllLines(string filePath)
    {
        byte[] bytes = File.ReadAllBytes(filePath);
        if (bytes.Length == 0)
        {
            return Array.Empty<string>();
        }

        // BOM 优先
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            return SplitLines(new UTF8Encoding(false).GetString(bytes, 3, bytes.Length - 3));
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return SplitLines(Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2));
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            return SplitLines(Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2));
        }

        try
        {
            // throwOnInvalidBytes: 遇到非法 UTF-8 序列直接抛错，用于判定“这不是 UTF-8”
            return SplitLines(new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes));
        }
        catch (DecoderFallbackException)
        {
            // 不是 UTF-8，按中文系统的 GBK 读取
            return SplitLines(GetGbkEncoding().GetString(bytes));
        }
    }

    /// <summary>取得 GBK 编码。.NET 8 默认不带代码页，需要先注册。</summary>
    private static Encoding GetGbkEncoding()
    {
        try
        {
            return Encoding.GetEncoding(936);
        }
        catch (NotSupportedException)
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            return Encoding.GetEncoding(936);
        }
        catch (ArgumentException)
        {
            // 极少数精简运行时拿不到 GBK，退回 UTF-8 宽松解码，至少不抛异常。
            return Encoding.UTF8;
        }
    }

    private static string[] SplitLines(string text)
    {
        string[] lines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');

        // 文件末尾通常带一个换行，会产生一个空元素。
        // 这里去掉尾部空行，让 lines.Length 与用户看到的“行数”一致。
        int end = lines.Length;
        while (end > 0 && lines[end - 1].Length == 0)
        {
            end--;
        }

        if (end == lines.Length)
        {
            return lines;
        }

        string[] trimmed = new string[end];
        Array.Copy(lines, trimmed, end);
        return trimmed;
    }

    /// <summary>解析目标清单文件内容，返回去重后的目标列表。</summary>
    public static (List<string> Targets, string Description) ParseFile(string[] lines)
    {
        List<string> targets = new();
        if (lines.Length == 0)
        {
            return (targets, Core.LocalizationService.Get("L.TargetList.EmptyFile"));
        }

        string[] firstRow = SplitCsvLine(lines[0]);
        int ipColumn = FindTargetColumn(firstRow);
        bool hasHeader = ipColumn >= 0;
        int startRow = hasHeader ? 1 : 0;
        if (!hasHeader)
        {
            ipColumn = 0;
        }

        for (int index = startRow; index < lines.Length; index++)
        {
            if (string.IsNullOrWhiteSpace(lines[index]))
            {
                continue;
            }

            // 支持一行内用逗号串联多个地址（无表头且只有一个字段时）
            string[] cells = SplitCsvLine(lines[index]);
            string? value = ExtractTarget(cells, ipColumn);

            // 若识别出的列并非 IP（例如表头含 hostname 列），回退到该行中第一个 IP。
            if (!string.IsNullOrWhiteSpace(value) && !IPAddress.TryParse(value, out _))
            {
                string? ipInRow = cells
                    .Select(cell => cell.Trim().Trim('"'))
                    .FirstOrDefault(cell => IPAddress.TryParse(cell, out _));
                if (!string.IsNullOrWhiteSpace(ipInRow))
                {
                    value = ipInRow;
                }
            }

            if (string.IsNullOrWhiteSpace(value))
            {
                continue;
            }

            foreach (string item in ExpandTargets(value))
            {
                if (!targets.Contains(item, StringComparer.OrdinalIgnoreCase))
                {
                    targets.Add(item);
                }
            }
        }

        string description = hasHeader
            ? Core.LocalizationService.Format("L.TargetList.HeaderDetected", firstRow[ipColumn].Trim())
            : Core.LocalizationService.Get("L.TargetList.NoHeader");

        return (targets, description);
    }

    /// <summary>解析直接输入的多行文本（每行一个或用逗号/空格分隔）。</summary>
    public static List<string> ParseInputText(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new List<string>();
        }

        string[] separators = { ",", ";", " ", "\r", "\n", "\t" };
        return text.Split(separators, StringSplitOptions.RemoveEmptyEntries)
            .Select(item => item.Trim())
            .Where(item => item.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// 在表头中查找存放目标的列，找不到返回 -1。
    ///
    /// 采用两轮匹配，避免 "hostname,ip" 这类表头把 hostname 列误判为目标列：
    /// 第一轮精确匹配（整列名等于或完全以 IP 关键词开头），
    /// 第二轮才退化为包含匹配。
    /// </summary>
    public static int FindTargetColumn(string[] header)
    {
        // 精确优先：整名等于 ip / ipaddress / ip地址 等
        for (int index = 0; index < header.Length; index++)
        {
            string name = Normalize(header[index]);
            if (name is "ip" or "ipaddress" or "ipaddr" or "ip地址" or "地址")
            {
                return index;
            }
        }

        // 其次：以 IP 开头（ip_addr、ipaddress1）
        for (int index = 0; index < header.Length; index++)
        {
            string name = Normalize(header[index]);
            if (name.StartsWith("ip", StringComparison.Ordinal))
            {
                return index;
            }
        }

        // 最后：包含任一关键词（主机 / 目标 / host / address / target）
        for (int index = 0; index < header.Length; index++)
        {
            string name = Normalize(header[index]);
            // hostname 只作 hosts 语义，不作为目标列优先项
            if (name == "hostname")
            {
                continue;
            }

            if (HeaderKeywords.Any(keyword => name.Contains(keyword, StringComparison.OrdinalIgnoreCase)))
            {
                return index;
            }
        }

        return -1;
    }

    private static string Normalize(string header)
    {
        return header.Trim().Trim('"').Replace(" ", string.Empty).Replace("_", string.Empty).ToLowerInvariant();
    }

    /// <summary>从一行中取出目标：优先指定列，其次任一可解析为 IP 的列，最后取首个非空值。</summary>
    public static string? ExtractTarget(string[] cells, int preferredColumn)
    {
        if (preferredColumn >= 0 && preferredColumn < cells.Length)
        {
            string preferred = cells[preferredColumn].Trim().Trim('"');
            if (preferred.Length > 0)
            {
                return preferred;
            }
        }

        foreach (string cell in cells)
        {
            string value = cell.Trim().Trim('"');
            if (IPAddress.TryParse(value, out _))
            {
                return value;
            }
        }

        return cells.Select(cell => cell.Trim().Trim('"'))
            .FirstOrDefault(value => value.Length > 0);
    }

    /// <summary>把形如 "10.0.0.1 10.0.0.2" 的单元格拆成多个目标。</summary>
    private static IEnumerable<string> ExpandTargets(string value)
    {
        if (value.IndexOfAny(new[] { ' ', ';', '|' }) < 0)
        {
            yield return value;
            yield break;
        }

        foreach (string part in value.Split(new[] { ' ', ';', '|' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = part.Trim();
            if (trimmed.Length > 0)
            {
                yield return trimmed;
            }
        }
    }

    /// <summary>简单 CSV 行解析：支持双引号包裹与转义双引号。</summary>
    public static string[] SplitCsvLine(string line)
    {
        List<string> cells = new();
        System.Text.StringBuilder current = new();
        bool inQuotes = false;

        for (int index = 0; index < line.Length; index++)
        {
            char ch = line[index];
            if (inQuotes)
            {
                if (ch == '"')
                {
                    if (index + 1 < line.Length && line[index + 1] == '"')
                    {
                        current.Append('"');
                        index++;
                    }
                    else
                    {
                        inQuotes = false;
                    }
                }
                else
                {
                    current.Append(ch);
                }
            }
            else if (ch == '"')
            {
                inQuotes = true;
            }
            else if (ch == ',')
            {
                cells.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(ch);
            }
        }

        cells.Add(current.ToString());
        return cells.ToArray();
    }
}