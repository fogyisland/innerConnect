using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using InnerConnect.Data;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 主机清单导入/导出（JSON 与 CSV）。导出内容包含人工维护字段，不含任何密码。
///
/// CSV 用「记录」而不是「行」的概念：字段被双引号包住时，内部的换行属于该字段，
/// 不能拆成两条记录。否则一条多行备注导出再导入，会凭空多出一台 IP 为
/// 「第二行」这种垃圾数据的主机，原备注也被截断。
/// </summary>
public sealed class HostTransferService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly DatabaseService _database;

    public HostTransferService(DatabaseService database)
    {
        _database = database;
    }

    public int ExportJson(string filePath)
    {
        List<HostInfo> hosts = _database.GetAllHosts();
        string json = JsonSerializer.Serialize(hosts, JsonOptions);
        File.WriteAllText(filePath, json, new UTF8Encoding(true));
        return hosts.Count;
    }

    public int ExportCsv(string filePath)
    {
        List<HostInfo> hosts = _database.GetAllHosts();
        StringBuilder builder = new();
        builder.AppendLine("IP,主机名,别名,系统类型,分组,RDP端口,SSH端口,过期日期,备注");
        foreach (HostInfo host in hosts)
        {
            builder.AppendLine(string.Join(",",
                Escape(host.IpAddress),
                Escape(host.Hostname),
                Escape(host.Alias),
                Escape(host.SystemType),
                Escape(host.GroupName),
                host.RdpPort.ToString(CultureInfo.InvariantCulture),
                host.SshPort.ToString(CultureInfo.InvariantCulture),
                Escape(host.ExpiryDate?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? string.Empty),
                Escape(host.Note)));
        }

        File.WriteAllText(filePath, builder.ToString(), new UTF8Encoding(true));
        return hosts.Count;
    }
    /// <summary>
    /// 从 JSON 或 CSV 导入主机。CSV 表头需与导出格式一致（仅要求首列 IP）。
    /// </summary>
    public int Import(string filePath)
    {
        string extension = Path.GetExtension(filePath).ToLowerInvariant();
        List<HostInfo> hosts = extension == ".csv"
            ? ParseCsv(filePath)
            : ParseJson(filePath);

        if (hosts.Count == 0)
        {
            throw new InvalidOperationException(Core.LocalizationService.Get("L.HostTransfer.NoRecords"));
        }

        return _database.UpsertHostMetadata(hosts);
    }

    private static List<HostInfo> ParseJson(string filePath)
    {
        // File.ReadAllText 的 StreamReader 会按 BOM 自动判别编码并跳过 BOM，
        // 所以这里不需要手工剥 BOM。实测 Encoding.UTF8 与默认重载读到的
        // 首字符都是 '['，长度也一致。
        string json = File.ReadAllText(filePath);

        List<HostInfo>? hosts;
        try
        {
            hosts = JsonSerializer.Deserialize<List<HostInfo>>(json, JsonOptions);
        }
        catch (JsonException exception)
        {
            // 原始消息形如 "LineNumber: 3 | BytePositionInLine: 15."，对使用者没有意义。
            // 调用方直接把 message 弹进 MessageBox，所以这里要换成人能读懂的话。
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.HostTransfer.JsonParseFailed"), exception);
        }

        if (hosts is null)
        {
            throw new InvalidOperationException(Core.LocalizationService.Get("L.HostTransfer.JsonNotArray"));
        }

        return hosts.Where(host => !string.IsNullOrWhiteSpace(host.IpAddress)).ToList();
    }

    private static List<HostInfo> ParseCsv(string filePath)
    {
        // 复用共享读取器：自动处理 UTF-8 / UTF-8 BOM / GBK（Excel 默认）。
        return ParseCsvLines(TargetListParser.ReadAllLines(filePath));
    }

    /// <summary>
    /// 从 CSV 的物理行解析主机列表。抽成独立方法是为了不依赖文件与数据库就能测。
    /// </summary>
    internal static List<HostInfo> ParseCsvLines(string[] lines)
    {
        // 必须按「记录」而不是按「行」解析：备注里带换行时，导出的是被引号包住的
        // 多行字段，逐行解析会把第二行当成一条新主机（IP 列是「第二行」这种垃圾数据）。
        List<string> records = JoinMultilineRecords(lines);
        if (records.Count <= 1)
        {
            return new List<HostInfo>();
        }

        Dictionary<string, int> header = BuildHeader(ParseLine(records[0]));
        List<HostInfo> hosts = new();
        for (int index = 1; index < records.Count; index++)
        {
            if (string.IsNullOrWhiteSpace(records[index]))
            {
                continue;
            }

            string[] cells = ParseLine(records[index]);
            string ip = Cell(cells, header, "IP");
            if (string.IsNullOrWhiteSpace(ip))
            {
                continue;
            }

            hosts.Add(new HostInfo
            {
                IpAddress = ip.Trim(),
                Hostname = Cell(cells, header, "主机名"),
                Alias = Cell(cells, header, "别名"),
                SystemType = DefaultIfEmpty(Cell(cells, header, "系统类型"), SystemTypes.Unknown),
                GroupName = Cell(cells, header, "分组"),
                RdpPort = ParsePort(Cell(cells, header, "RDP端口"), 3389),
                SshPort = ParsePort(Cell(cells, header, "SSH端口"), 22),
                ExpiryDate = ParseDate(Cell(cells, header, "过期日期")),
                Note = Cell(cells, header, "备注")
            });
        }

        return hosts;
    }

    /// <summary>
    /// 把物理行合并成逻辑记录：引号内的换行属于同一个字段。
    /// 判据是行内双引号个数为奇数，说明这条记录的引号还没闭合。
    /// </summary>
    private static List<string> JoinMultilineRecords(string[] lines)
    {
        List<string> records = new();
        StringBuilder pending = new();
        bool open = false;

        foreach (string line in lines)
        {
            if (open)
            {
                // 多行字段内部的换行要保留，Excel 导出的就是 \r\n 或 \n。
                pending.Append('\n').Append(line);
            }
            else
            {
                pending.Clear();
                pending.Append(line);
            }

            open = HasUnbalancedQuotes(pending.ToString());
            if (!open)
            {
                records.Add(pending.ToString());
            }
        }

        // 引号一直没闭合（文件被截断）：把已读内容收成最后一条，
        // 由 ParseLine 按现有字符尽力解析，不让整份文件静默丢弃。
        if (open && pending.Length > 0)
        {
            records.Add(pending.ToString());
        }

        return records;
    }

    /// <summary>引号是否未闭合（按成对规则数，转义的 "" 算一个已闭合引号）。</summary>
    private static bool HasUnbalancedQuotes(string text)
    {
        bool inQuotes = false;
        for (int index = 0; index < text.Length; index++)
        {
            if (text[index] != '"')
            {
                continue;
            }

            if (inQuotes && index + 1 < text.Length && text[index + 1] == '"')
            {
                index++;
                continue;
            }

            inQuotes = !inQuotes;
        }

        return inQuotes;
    }

    private static Dictionary<string, int> BuildHeader(string[] cells)
    {
        Dictionary<string, int> header = new(StringComparer.OrdinalIgnoreCase);
        for (int index = 0; index < cells.Length; index++)
        {
            string name = cells[index].Trim().Trim('"').Trim();
            if (name.Length > 0)
            {
                header[name] = index;
            }
        }

        return header;
    }

    private static string Cell(string[] cells, Dictionary<string, int> header, string name) =>
        header.TryGetValue(name, out int index) && index < cells.Length
            ? cells[index].Trim().Trim('"').Trim()
            : string.Empty;

    private static string DefaultIfEmpty(string value, string fallback) =>
        string.IsNullOrWhiteSpace(value) ? fallback : value;

    private static int ParsePort(string value, int fallback) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int port)
            && port is >= 1 and <= 65535
            ? port
            : fallback;

    /// <summary>
    /// 解析日期。除了标准格式，还要接受 Excel 常见的紧凑写法 <c>20260305</c> ——
    /// 用户把导出文件在 Excel 里改完再导回时，这个格式会静默变成「无过期日期」，
    /// 而过期提醒失效是安全问题，不能悄悄吞掉。
    /// 不用 <c>DateTime.TryParse</c> 直接兜底：它对 <c>05/03/2026</c> 按不变文化
    /// 解析成 5 月 3 日，与用户以为的 3 月 5 日相反，日期歧义宁可判失败也不要猜错。
    /// </summary>
    private static DateTime? ParseDate(string value)
    {
        string text = value?.Trim() ?? string.Empty;
        if (text.Length == 0)
        {
            return null;
        }

        if (DateTime.TryParseExact(text, "yyyyMMdd", CultureInfo.InvariantCulture,
                DateTimeStyles.None, out DateTime compact))
        {
            return compact.Date;
        }

        if (DateTime.TryParseExact(text, DateFormats, CultureInfo.InvariantCulture,
                DateTimeStyles.None, out DateTime date))
        {
            return date.Date;
        }

        return DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime loose)
            ? loose.Date
            : null;
    }

    /// <summary>无歧义的日期格式。刻意不含 <c>MM/dd/yyyy</c> 与 <c>dd/MM/yyyy</c>。</summary>
    private static readonly string[] DateFormats =
    {
        "yyyy-MM-dd",
        "yyyy/M/d",
        "yyyy.M.d",
        "yyyy年M月d日",
        "yyyy-MM-dd HH:mm:ss",
        "yyyy/M/d H:mm:ss",
        "yyyy/M/d HH:mm"
    };

    /// <summary>解析一行 CSV，支持双引号包裹与转义双引号。与 <see cref="TargetListParser.SplitCsvLine"/> 同一实现。</summary>
    private static string[] ParseLine(string line) => TargetListParser.SplitCsvLine(line);

    private static string Escape(string value) =>
        $"\"{(value ?? string.Empty).Replace("\"", "\"\"")}\"";
}
