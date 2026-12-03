using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Text.Json;
using InnerConnect.Data;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 设置读写服务：常规设置与自定义工具以 JSON 存于 SQLite 键值表。
/// </summary>
public sealed class SettingsService
{
    private const string GeneralKey = "General";
    private const string ToolsKey = "CustomTools";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    private readonly DatabaseService _database;

    public SettingsService(DatabaseService database)
    {
        _database = database;
    }

    public AppSettings Current { get; private set; } = new();

    public ObservableCollection<CustomTool> Tools { get; } = new();

    public void Load()
    {
        string? generalJson = _database.GetSetting(GeneralKey);
        Current = string.IsNullOrWhiteSpace(generalJson)
            ? new AppSettings()
            : JsonSerializer.Deserialize<AppSettings>(generalJson, JsonOptions) ?? new AppSettings();

        Tools.Clear();
        string? toolsJson = _database.GetSetting(ToolsKey);
        if (!string.IsNullOrWhiteSpace(toolsJson))
        {
            List<CustomTool>? tools = JsonSerializer.Deserialize<List<CustomTool>>(toolsJson, JsonOptions);
            if (tools is not null)
            {
                foreach (CustomTool tool in tools)
                {
                    Tools.Add(tool);
                }
            }
        }
    }

    /// <summary>
    /// 应用编辑后的设置并立即持久化。
    /// </summary>
    public void Apply(AppSettings settings, IEnumerable<CustomTool> tools)
    {
        Current = settings.Clone();
        Tools.Clear();
        foreach (CustomTool tool in tools)
        {
            Tools.Add(tool.Clone());
        }

        Save();
    }

    public void Save()
    {
        Validate(Current);

        string generalJson = JsonSerializer.Serialize(Current, JsonOptions);

        List<CustomTool> snapshot = new();
        foreach (CustomTool tool in Tools)
        {
            snapshot.Add(tool.Clone());
        }

        string toolsJson = JsonSerializer.Serialize(snapshot, JsonOptions);

        // 前置拦截：设置区不允许存放任何疑似凭据字段，避免敏感信息明文落库。
        string? sensitiveKey = FindSensitiveKey(generalJson) ?? FindSensitiveKey(toolsJson);
        if (sensitiveKey is not null)
        {
            throw new InvalidOperationException(
                $"设置中包含疑似凭据字段“{sensitiveKey}”，已拒绝保存。" +
                "密码类信息请使用「分组管理 → 凭据管理」，那里会用 Windows DPAPI 加密存储。");
        }

        _database.SetSetting(GeneralKey, generalJson);
        _database.SetSetting(ToolsKey, toolsJson);
    }

    /// <summary>敏感字段关键词。命中即拒绝，防止凭据被误写进明文设置。</summary>
    private static readonly string[] SensitiveKeywords =
    {
        "password", "passwd", "pwd", "secret", "token",
        "apikey", "api_key", "credential", "cleartext", "privatekey", "private_key"
    };

    /// <summary>
    /// 扫描 JSON 中的所有属性名，返回第一个命中敏感关键词的键名；无命中返回 null。
    /// 只检查键名，不检查值，避免误伤路径或备注。
    /// </summary>
    private static string? FindSensitiveKey(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(json);
            return FindSensitiveKey(document.RootElement);
        }
        catch (JsonException)
        {
            // 解析失败说明数据结构异常，交给后续序列化流程处理。
            return null;
        }
    }

    private static string? FindSensitiveKey(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (SensitiveKeywords.Any(keyword =>
                        property.Name.Contains(keyword, StringComparison.OrdinalIgnoreCase)))
                    {
                        return property.Name;
                    }

                    string? nested = FindSensitiveKey(property.Value);
                    if (nested is not null)
                    {
                        return nested;
                    }
                }

                return null;

            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    string? nested = FindSensitiveKey(item);
                    if (nested is not null)
                    {
                        return nested;
                    }
                }

                return null;

            default:
                return null;
        }
    }

    private static void Validate(AppSettings settings)
    {
        if (settings.PingTimeoutMs is < 50 or > 10000)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.PingTimeoutMs), "Ping 超时需在 50~10000 毫秒之间。");
        }

        if (settings.PortTimeoutMs is < 50 or > 10000)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.PortTimeoutMs), "端口超时需在 50~10000 毫秒之间。");
        }

        if (settings.DnsTimeoutMs is < 100 or > 30000)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.DnsTimeoutMs), "DNS 超时需在 100~30000 毫秒之间。");
        }

        if (settings.MaxConcurrency is < 1 or > 512)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.MaxConcurrency), "并发数需在 1~512 之间。");
        }

        if (settings.PageSize is < 5 or > 500)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.PageSize), "每页条数需在 5~500 之间。");
        }

        ValidatePort(settings.RdpPort, "RDP 默认端口");
        ValidatePort(settings.SshPort, "SSH 默认端口");
        ValidatePort(settings.TelnetPort, "Telnet 默认端口");

        if (settings.AutoLockMinutes is < 0 or > 1440)
        {
            throw new ArgumentOutOfRangeException(
                nameof(settings.AutoLockMinutes), "自动锁定时间需在 0~1440 分钟之间（0 表示不自动锁定）。");
        }
    }

    private static void ValidatePort(int port, string name)
    {
        if (port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(name, $"{name}需在 1~65535 之间。");
        }
    }
}
