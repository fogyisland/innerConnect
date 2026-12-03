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
            throw new InvalidOperationException("文件中没有可导入的主机记录。");
        }

        return _database.UpsertHostMetadata(hosts);
    }

    private static List<HostInfo> ParseJson(string filePath)
    {
        string json = File.ReadAllText(filePath, Encoding.UTF8);
        List<HostInfo>? hosts = JsonSerializer.Deserialize<List<HostInfo>>(json, JsonOptions);
        if (hosts is null)
        {
            throw new InvalidOperationException("JSON 格式不正确，应为服务器清单数组。");
        }

        return hosts.Where(host => !string.IsNullOrWhiteSpace(host.IpAddress)).ToList();
    }

    private static List<HostInfo> ParseCsv(string filePath)
    {
        // 复用共享读取器：自动处理 UTF-8 / UTF-8 BOM / GBK（Excel 默认）。
        string[] lines = TargetListParser.ReadAllLines(filePath);
        if (lines.Length <= 1)
        {
            return new List<HostInfo>();
        }

        Dictionary<string, int> header = BuildHeader(ParseLine(lines[0]));
        List<HostInfo> hosts = new();
        for (int index = 1; index < lines.Length; index++)
        {
            if (string.IsNullOrWhiteSpace(lines[index]))
            {
                continue;
            }

            string[] cells = ParseLine(lines[index]);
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

    private static DateTime? ParseDate(string value) =>
        DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime date)
            ? date.Date
            : null;

    /// <summary>解析一行 CSV，支持双引号包裹与转义双引号。</summary>
    private static string[] ParseLine(string line)
    {
        List<string> cells = new();
        StringBuilder current = new();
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

    private static string Escape(string value) =>
        $"\"{(value ?? string.Empty).Replace("\"", "\"\"")}\"";
}
