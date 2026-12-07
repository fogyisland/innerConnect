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
        // 数据库中的 JSON 可能被手工改坏。启动阶段不能因为一段坏 JSON 就让整个程序起不来，
        // 解析失败时回落到默认值，并把可用配置写回。
        string? generalJson = _database.GetSetting(GeneralKey);
        Current = Deserialize<AppSettings>(generalJson) ?? new AppSettings();

        Tools.Clear();
        string? toolsJson = _database.GetSetting(ToolsKey);
        List<CustomTool>? tools = Deserialize<List<CustomTool>>(toolsJson);
        if (tools is not null)
        {
            foreach (CustomTool tool in tools)
            {
                Tools.Add(tool);
            }
        }

        // 数据库里的 JSON 可能是旧版本写的、也可能被手工改过。
        // 异常值直接进运行环境会让超时/并发/分页全部失控（例如并发 0 导致扫描永久挂起），
        // 因此读取后先夹紧到合法区间，并把修正结果回写，避免每次启动都要重新纠正。
        //
        // 注意：这里只回写 General，不能调用 Save()。Save() 会同时写过 Tools，
        // 而 Tools 刚加载完、可能有旧格式项，不该在"修正设置"这一步顺带重写。
        if (Clamp(Current))
        {
            System.Diagnostics.Debug.WriteLine("设置值超出合法范围，已自动修正为默认值。");
            _database.SetSetting(GeneralKey, JsonSerializer.Serialize(Current, JsonOptions));
        }
    }

    private static T? Deserialize<T>(string? json) where T : class
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(json, JsonOptions);
        }
        catch (JsonException exception)
        {
            System.Diagnostics.Debug.WriteLine(
                $"设置反序列化失败（{typeof(T).Name}），将使用默认值：{exception.Message}");
            return null;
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
            throw new InvalidOperationException(Core.LocalizationService.Format(
                "L.Settings.Validate.SensitiveField", sensitiveKey));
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

    /// <summary>明确只存布尔开关（不含任何凭据内容）的安全键名白名单。</summary>
    private static readonly HashSet<string> AllowedBooleanKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        nameof(AppSettings.RdpGatewayUseSameCredential)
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
                    bool isAllowedBool = AllowedBooleanKeys.Contains(property.Name)
                        && property.Value.ValueKind is JsonValueKind.True or JsonValueKind.False;
                    if (!isAllowedBool && SensitiveKeywords.Any(keyword =>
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

    /// <summary>
    /// 把越界值夹紧到合法区间（越界则回落到默认值）。
    /// 与 <see cref="Validate"/> 的区别：Validate 用于「用户提交」，要明确报错；
    /// 这里用于「加载历史数据」，目标是不阻断启动。
    /// </summary>
    /// <returns>是否发生了修正。</returns>
    private static bool Clamp(AppSettings settings)
    {
        AppSettings defaults = new();
        bool changed = false;

        changed |= ClampInt(settings.PingTimeoutMs, 50, 10000, defaults.PingTimeoutMs, value => settings.PingTimeoutMs = value);
        changed |= ClampInt(settings.PortTimeoutMs, 50, 10000, defaults.PortTimeoutMs, value => settings.PortTimeoutMs = value);
        changed |= ClampInt(settings.DnsTimeoutMs, 100, 30000, defaults.DnsTimeoutMs, value => settings.DnsTimeoutMs = value);
        changed |= ClampInt(settings.MaxConcurrency, 1, 512, defaults.MaxConcurrency, value => settings.MaxConcurrency = value);
        changed |= ClampInt(settings.PageSize, 5, 500, defaults.PageSize, value => settings.PageSize = value);
        changed |= ClampInt(settings.RdpPort, 1, 65535, defaults.RdpPort, value => settings.RdpPort = value);
        changed |= ClampInt(settings.SshPort, 1, 65535, defaults.SshPort, value => settings.SshPort = value);
        changed |= ClampInt(settings.TelnetPort, 1, 65535, defaults.TelnetPort, value => settings.TelnetPort = value);
        changed |= ClampInt(settings.AutoLockMinutes, 0, 1440, defaults.AutoLockMinutes, value => settings.AutoLockMinutes = value);
        changed |= ClampInt(settings.McpPort, 1024, 65535, defaults.McpPort, value => settings.McpPort = value);
        if (string.IsNullOrWhiteSpace(settings.McpHost))
        {
            settings.McpHost = defaults.McpHost;
            changed = true;
        }

        return changed;
    }

    private static bool ClampInt(int value, int min, int max, int fallback, Action<int> assign)
    {
        if (value >= min && value <= max)
        {
            return false;
        }

        assign(fallback);
        return true;
    }

    private static void Validate(AppSettings settings)
    {
        if (settings.PingTimeoutMs is < 50 or > 10000)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.PingTimeoutMs),
                Core.LocalizationService.Get("L.Settings.Validate.PingTimeout"));
        }

        if (settings.PortTimeoutMs is < 50 or > 10000)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.PortTimeoutMs),
                Core.LocalizationService.Get("L.Settings.Validate.PortTimeout"));
        }

        if (settings.DnsTimeoutMs is < 100 or > 30000)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.DnsTimeoutMs),
                Core.LocalizationService.Get("L.Settings.Validate.DnsTimeout"));
        }

        if (settings.MaxConcurrency is < 1 or > 512)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.MaxConcurrency),
                Core.LocalizationService.Get("L.Settings.Validate.MaxConcurrency"));
        }

        if (settings.PageSize is < 5 or > 500)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.PageSize),
                Core.LocalizationService.Get("L.Settings.Validate.PageSize"));
        }

        ValidatePort(settings.RdpPort, "RdpPort");
        ValidatePort(settings.SshPort, "SshPort");
        ValidatePort(settings.TelnetPort, "TelnetPort");

        if (settings.McpPort is < 1024 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.McpPort),
                Core.LocalizationService.Get("L.Settings.Validate.McpPort"));
        }

        if (settings.AutoLockMinutes is < 0 or > 1440)
        {
            throw new ArgumentOutOfRangeException(
                nameof(settings.AutoLockMinutes),
                Core.LocalizationService.Get("L.Settings.Validate.AutoLockMinutes"));
        }
    }

    private static void ValidatePort(int port, string name)
    {
        if (port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(name,
                Core.LocalizationService.Get("L.Settings.Validate.Port"));
        }
    }
}
